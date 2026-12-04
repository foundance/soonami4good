//! SQLite store for profiles, passkey credentials, invitations, memberships and panel
//! preferences.
//!
//! The schema is deliberately narrow: no timestamps, and no column for a seat, lane, identity
//! commitment, nullifier, voter secret, challenge id, ballot, bundle, email address, IP address or
//! user agent (`tests::schema_has_no_linkable_columns`). All tables are WITHOUT ROWID, so rows are
//! ordered by their random keys and not by insertion order, which would otherwise hint at when a
//! profile was created or an invitation was redeemed. `secure_delete` overwrites deleted content.

use super::config::{valid_panel_id, Role, RoleWeights};
use super::sessions::random_bytes;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{Mutex, MutexGuard};

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    user_handle BLOB NOT NULL UNIQUE,
    display_name TEXT,
    academic_verification_status TEXT NOT NULL DEFAULT 'not_offered'
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS passkey_credentials (
    credential_id BLOB PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS invitations (
    code_hash BLOB PRIMARY KEY,
    panel_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('academic', 'think_tank', 'public')),
    redeemed INTEGER NOT NULL DEFAULT 0 CHECK (redeemed IN (0, 1))
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS memberships (
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    panel_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('academic', 'think_tank', 'public')),
    pledged_units INTEGER NOT NULL DEFAULT 0 CHECK (pledged_units >= 0),
    PRIMARY KEY (profile_id, panel_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS panel_prefs (
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    panel_id TEXT NOT NULL,
    followed INTEGER NOT NULL DEFAULT 1 CHECK (followed IN (0, 1)),
    PRIMARY KEY (profile_id, panel_id)
) STRICT, WITHOUT ROWID;
"#;

#[derive(Debug)]
pub struct StoreError(String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "account store error: {}", self.0)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError(e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MembershipView {
    pub panel_id: String,
    pub role: String,
    pub permitted_weight: u32,
    pub pledged: u32,
    pub remaining: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PanelPrefView {
    pub panel_id: String,
    pub followed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileView {
    pub profile_id: String,
    pub display_name: Option<String>,
    pub academic_verification_status: String,
    pub memberships: Vec<MembershipView>,
    pub panel_prefs: Vec<PanelPrefView>,
}

pub struct StoredCredential {
    pub profile_id: String,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub user_handle: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RedeemOutcome {
    Redeemed,
    /// Unknown code or already used: the caller answers both the same way.
    UnknownOrUsed,
    /// The profile already holds a membership for that panel; the invitation stays unused.
    AlreadyMember,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PledgeOutcome {
    Pledged(MembershipView),
    LimitReached(MembershipView),
    NoMembership,
}

/// One validated invitation: SHA-256 of the invite code, panel id, role.
pub type Invitation = ([u8; 32], String, Role);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitesFile {
    invitations: Vec<InvitationRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationRecord {
    code_sha256: String,
    panel_id: String,
    role: String,
}

/// Parses an `INVITES_FILE`:
/// `{ "invitations": [ { "code_sha256": "<64 hex>", "panel_id": "...", "role": "academic|think_tank|public" } ] }`.
/// Unknown fields (an `email`, say) make the whole file invalid: the relay must not receive more
/// than the code hash, the panel and the role. Error messages never echo a hash.
pub fn parse_invites(json: &str) -> Result<Vec<Invitation>, String> {
    let file: InvitesFile =
        serde_json::from_str(json).map_err(|e| format!("INVITES_FILE is not a valid invitations file (line {}): only code_sha256, panel_id and role are allowed", e.line()))?;
    let mut out = Vec::with_capacity(file.invitations.len());
    for (i, rec) in file.invitations.into_iter().enumerate() {
        let hash_hex = rec.code_sha256.to_ascii_lowercase();
        let bytes = hex::decode(&hash_hex).ok().filter(|b| b.len() == 32);
        let Some(bytes) = bytes else {
            return Err(format!("INVITES_FILE entry {i}: code_sha256 must be 64 hex characters"));
        };
        if !valid_panel_id(&rec.panel_id) {
            return Err(format!("INVITES_FILE entry {i}: invalid panel_id"));
        }
        let role = Role::parse(&rec.role).ok_or_else(|| format!("INVITES_FILE entry {i}: role must be academic, think_tank or public"))?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        out.push((hash, rec.panel_id, role));
    }
    Ok(out)
}

fn membership_view(panel_id: String, role: String, pledged: i64, weights: &RoleWeights) -> MembershipView {
    let permitted_weight = Role::parse(&role).map(|r| weights.get(r)).unwrap_or(0);
    let pledged = u32::try_from(pledged).unwrap_or(u32::MAX);
    MembershipView { panel_id, role, permitted_weight, pledged, remaining: permitted_weight.saturating_sub(pledged) }
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &str) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        restrict_permissions(path);
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Creates a profile with its first passkey. Returns None if the credential id is already
    /// registered (nothing is written then).
    pub fn create_profile(
        &self,
        user_handle: &[u8],
        display_name: Option<&str>,
        credential_id: &[u8],
        public_key: &[u8],
        sign_count: u32,
    ) -> Result<Option<String>, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM passkey_credentials WHERE credential_id = ?1)",
            params![credential_id],
            |r| r.get(0),
        )?;
        if exists {
            return Ok(None);
        }
        let profile_id = hex::encode(random_bytes::<16>());
        tx.execute(
            "INSERT INTO profiles (id, user_handle, display_name) VALUES (?1, ?2, ?3)",
            params![profile_id, user_handle, display_name],
        )?;
        tx.execute(
            "INSERT INTO passkey_credentials (credential_id, profile_id, public_key, sign_count) VALUES (?1, ?2, ?3, ?4)",
            params![credential_id, profile_id, public_key, i64::from(sign_count)],
        )?;
        tx.commit()?;
        Ok(Some(profile_id))
    }

    pub fn credential(&self, credential_id: &[u8]) -> Result<Option<StoredCredential>, StoreError> {
        let row = self
            .conn()
            .query_row(
                "SELECT c.profile_id, c.public_key, c.sign_count, p.user_handle
                 FROM passkey_credentials c JOIN profiles p ON p.id = c.profile_id
                 WHERE c.credential_id = ?1",
                params![credential_id],
                |r| {
                    Ok(StoredCredential {
                        profile_id: r.get(0)?,
                        public_key: r.get(1)?,
                        sign_count: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(u32::MAX),
                        user_handle: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Compare-and-set of the signature counter, so two concurrent sign-ins with one counter value
    /// cannot both succeed. Returns false if the stored value changed in between.
    pub fn update_sign_count(&self, credential_id: &[u8], old: u32, new: u32) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "UPDATE passkey_credentials SET sign_count = ?1 WHERE credential_id = ?2 AND sign_count = ?3",
            params![i64::from(new), credential_id, i64::from(old)],
        )?;
        Ok(n == 1)
    }

    pub fn profile(&self, profile_id: &str, weights: &RoleWeights) -> Result<Option<ProfileView>, StoreError> {
        let conn = self.conn();
        let base: Option<(Option<String>, String)> = conn
            .query_row(
                "SELECT display_name, academic_verification_status FROM profiles WHERE id = ?1",
                params![profile_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((display_name, academic_verification_status)) = base else {
            return Ok(None);
        };
        let memberships = conn
            .prepare("SELECT panel_id, role, pledged_units FROM memberships WHERE profile_id = ?1 ORDER BY panel_id")?
            .query_map(params![profile_id], |r| Ok(membership_view(r.get(0)?, r.get(1)?, r.get(2)?, weights)))?
            .collect::<Result<Vec<_>, _>>()?;
        let panel_prefs = conn
            .prepare("SELECT panel_id, followed FROM panel_prefs WHERE profile_id = ?1 ORDER BY panel_id")?
            .query_map(params![profile_id], |r| Ok(PanelPrefView { panel_id: r.get(0)?, followed: r.get::<_, i64>(1)? != 0 }))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(ProfileView {
            profile_id: profile_id.to_string(),
            display_name,
            academic_verification_status,
            memberships,
            panel_prefs,
        }))
    }

    /// `display_name`: None keeps it, Some(None) clears it. `panel_prefs`: None keeps them,
    /// Some(list) replaces them. Returns false if the profile does not exist.
    pub fn update_profile(
        &self,
        profile_id: &str,
        display_name: Option<Option<String>>,
        panel_prefs: Option<Vec<(String, bool)>>,
    ) -> Result<bool, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM profiles WHERE id = ?1)", params![profile_id], |r| r.get(0))?;
        if !exists {
            return Ok(false);
        }
        if let Some(name) = display_name {
            tx.execute("UPDATE profiles SET display_name = ?1 WHERE id = ?2", params![name, profile_id])?;
        }
        if let Some(prefs) = panel_prefs {
            tx.execute("DELETE FROM panel_prefs WHERE profile_id = ?1", params![profile_id])?;
            for (panel_id, followed) in prefs {
                tx.execute(
                    "INSERT INTO panel_prefs (profile_id, panel_id, followed) VALUES (?1, ?2, ?3)",
                    params![profile_id, panel_id, i64::from(followed)],
                )?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// Deletes a profile with its passkeys, memberships and panel preferences (ON DELETE CASCADE).
    /// Invitations are not touched: a redeemed one stays redeemed, so deleting an account and
    /// registering again never frees an invitation or resets a pledge counter. Returns false if the
    /// profile did not exist.
    pub fn delete_profile(&self, profile_id: &str) -> Result<bool, StoreError> {
        let n = self.conn().execute("DELETE FROM profiles WHERE id = ?1", params![profile_id])?;
        Ok(n == 1)
    }

    /// Imports invitation hashes. INSERT OR IGNORE: re-importing never resets a redeemed one.
    /// Returns the number of new rows.
    pub fn import_invitations(&self, list: &[Invitation]) -> Result<usize, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let mut added = 0;
        for (hash, panel_id, role) in list {
            added += tx.execute(
                "INSERT OR IGNORE INTO invitations (code_hash, panel_id, role) VALUES (?1, ?2, ?3)",
                params![&hash[..], panel_id, role.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(added)
    }

    /// Redeems an invitation for a profile: marks it used and adds the membership, in one
    /// transaction. Which invitation a profile redeemed is not recorded.
    pub fn redeem(&self, profile_id: &str, code_hash: &[u8; 32]) -> Result<RedeemOutcome, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let invitation: Option<(String, String)> = tx
            .query_row(
                "SELECT panel_id, role FROM invitations WHERE code_hash = ?1 AND redeemed = 0",
                params![&code_hash[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((panel_id, role)) = invitation else {
            return Ok(RedeemOutcome::UnknownOrUsed);
        };
        let member: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM memberships WHERE profile_id = ?1 AND panel_id = ?2)",
            params![profile_id, panel_id],
            |r| r.get(0),
        )?;
        if member {
            return Ok(RedeemOutcome::AlreadyMember);
        }
        let marked = tx.execute("UPDATE invitations SET redeemed = 1 WHERE code_hash = ?1 AND redeemed = 0", params![&code_hash[..]])?;
        if marked != 1 {
            return Ok(RedeemOutcome::UnknownOrUsed);
        }
        tx.execute(
            "INSERT INTO memberships (profile_id, panel_id, role) VALUES (?1, ?2, ?3)",
            params![profile_id, panel_id, role],
        )?;
        tx.commit()?;
        Ok(RedeemOutcome::Redeemed)
    }

    pub fn membership(&self, profile_id: &str, panel_id: &str, weights: &RoleWeights) -> Result<Option<MembershipView>, StoreError> {
        Self::membership_in(&self.conn(), profile_id, panel_id, weights)
    }

    fn membership_in(conn: &Connection, profile_id: &str, panel_id: &str, weights: &RoleWeights) -> Result<Option<MembershipView>, StoreError> {
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT role, pledged_units FROM memberships WHERE profile_id = ?1 AND panel_id = ?2",
                params![profile_id, panel_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(role, pledged)| membership_view(panel_id.to_string(), role, pledged, weights)))
    }

    /// Pledges `units` vote units against the membership's permitted weight, computed now from
    /// `weights`. One conditional UPDATE, so concurrent pledges can never exceed the weight.
    /// Records nothing about the ballot: no time, no seat, no nullifier.
    pub fn pledge(&self, profile_id: &str, panel_id: &str, units: u32, weights: &RoleWeights) -> Result<PledgeOutcome, StoreError> {
        let conn = self.conn();
        let changed = conn.execute(
            "UPDATE memberships SET pledged_units = pledged_units + ?1
             WHERE profile_id = ?2 AND panel_id = ?3
               AND pledged_units + ?1 <= CASE role WHEN 'academic' THEN ?4 WHEN 'think_tank' THEN ?5 WHEN 'public' THEN ?6 ELSE 0 END",
            params![
                i64::from(units),
                profile_id,
                panel_id,
                i64::from(weights.academic),
                i64::from(weights.think_tank),
                i64::from(weights.public)
            ],
        )?;
        Ok(match Self::membership_in(&conn, profile_id, panel_id, weights)? {
            Some(view) if changed == 1 => PledgeOutcome::Pledged(view),
            Some(view) => PledgeOutcome::LimitReached(view),
            None => PledgeOutcome::NoMembership,
        })
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if path != ":memory:" {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &str) {}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    fn code_hash(code: &str) -> [u8; 32] {
        Sha256::digest(code.as_bytes()).into()
    }

    fn profile(store: &Store) -> String {
        let handle = random_bytes::<32>();
        let cred = random_bytes::<16>();
        store.create_profile(&handle, None, &cred, &[4u8; 65], 0).unwrap().unwrap()
    }

    #[test]
    fn schema_has_no_linkable_columns() {
        let store = Store::open_in_memory().unwrap();
        let conn = store.conn();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(tables, ["invitations", "memberships", "panel_prefs", "passkey_credentials", "profiles"]);
        const FORBIDDEN: [&str; 15] = [
            "seat", "lane", "coi", "commitment", "nullifier", "secret", "challenge", "ballot", "bundle", "email", "ip", "agent",
            "time", "date", "_at",
        ];
        let mut columns = Vec::new();
        for t in &tables {
            let cols: Vec<String> = conn
                .prepare(&format!("PRAGMA table_info({t})"))
                .unwrap()
                .query_map([], |r| r.get(1))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            for c in cols {
                for f in FORBIDDEN {
                    assert!(!c.to_ascii_lowercase().contains(f), "column {t}.{c} contains {f:?}");
                }
                columns.push(format!("{t}.{c}"));
            }
        }
        // The full list, so that any new column fails here and gets a privacy review first.
        assert_eq!(
            columns,
            [
                "invitations.code_hash",
                "invitations.panel_id",
                "invitations.role",
                "invitations.redeemed",
                "memberships.profile_id",
                "memberships.panel_id",
                "memberships.role",
                "memberships.pledged_units",
                "panel_prefs.profile_id",
                "panel_prefs.panel_id",
                "panel_prefs.followed",
                "passkey_credentials.credential_id",
                "passkey_credentials.profile_id",
                "passkey_credentials.public_key",
                "passkey_credentials.sign_count",
                "profiles.id",
                "profiles.user_handle",
                "profiles.display_name",
                "profiles.academic_verification_status",
            ],
            "a new column needs a privacy review and an update of this test"
        );
    }

    #[test]
    fn duplicate_credential_is_refused() {
        let store = Store::open_in_memory().unwrap();
        let cred = random_bytes::<16>();
        assert!(store.create_profile(&random_bytes::<32>(), Some("Ada"), &cred, &[4u8; 65], 0).unwrap().is_some());
        assert!(store.create_profile(&random_bytes::<32>(), None, &cred, &[4u8; 65], 0).unwrap().is_none());
        let stored = store.credential(&cred).unwrap().unwrap();
        assert!(store.update_sign_count(&cred, 0, 3).unwrap());
        assert!(!store.update_sign_count(&cred, 0, 4).unwrap(), "compare-and-set");
        assert_eq!(store.credential(&cred).unwrap().unwrap().sign_count, 3);
        let view = store.profile(&stored.profile_id, &RoleWeights::default()).unwrap().unwrap();
        assert_eq!(view.display_name.as_deref(), Some("Ada"));
        assert_eq!(view.academic_verification_status, "not_offered");
    }

    #[test]
    fn invites_file_parsing() {
        let h = hex::encode(code_hash("code-1"));
        let ok = format!(r#"{{"invitations":[{{"code_sha256":"{h}","panel_id":"ai-2026-q4","role":"think_tank"}}]}}"#);
        let list = parse_invites(&ok).unwrap();
        assert_eq!(list, vec![(code_hash("code-1"), "ai-2026-q4".to_string(), Role::ThinkTank)]);
        let with_email = format!(r#"{{"invitations":[{{"code_sha256":"{h}","panel_id":"ai-2026-q4","role":"academic","email":"a@b.example"}}]}}"#);
        assert!(parse_invites(&with_email).is_err(), "extra fields such as an email are refused");
        for bad in [
            r#"{"invitations":[{"code_sha256":"abcd","panel_id":"ai-2026-q4","role":"academic"}]}"#.to_string(),
            format!(r#"{{"invitations":[{{"code_sha256":"{h}","panel_id":"AI 2026","role":"academic"}}]}}"#),
            format!(r#"{{"invitations":[{{"code_sha256":"{h}","panel_id":"ai-2026-q4","role":"admin"}}]}}"#),
        ] {
            let err = parse_invites(&bad).unwrap_err();
            assert!(!err.contains(&h), "errors never echo a code hash");
        }
    }

    #[test]
    fn invitations_redeem_once_and_reimport_does_not_reset() {
        let store = Store::open_in_memory().unwrap();
        let list = vec![
            (code_hash("academic-1"), "ai-2026-q4".to_string(), Role::Academic),
            (code_hash("tank-1"), "ai-2026-q4".to_string(), Role::ThinkTank),
        ];
        assert_eq!(store.import_invitations(&list).unwrap(), 2);
        let (p1, p2) = (profile(&store), profile(&store));
        assert_eq!(store.redeem(&p1, &code_hash("academic-1")).unwrap(), RedeemOutcome::Redeemed);
        assert_eq!(store.redeem(&p2, &code_hash("academic-1")).unwrap(), RedeemOutcome::UnknownOrUsed);
        assert_eq!(store.redeem(&p1, &code_hash("tank-1")).unwrap(), RedeemOutcome::AlreadyMember);
        assert_eq!(store.redeem(&p2, &code_hash("tank-1")).unwrap(), RedeemOutcome::Redeemed, "the refused attempt left it unused");
        assert_eq!(store.redeem(&p2, &code_hash("nope")).unwrap(), RedeemOutcome::UnknownOrUsed);
        assert_eq!(store.import_invitations(&list).unwrap(), 0, "re-import adds nothing");
        assert_eq!(store.redeem(&profile(&store), &code_hash("academic-1")).unwrap(), RedeemOutcome::UnknownOrUsed);
    }

    #[test]
    fn concurrent_pledges_never_exceed_the_weight() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        store.import_invitations(&[(code_hash("t"), "ai-2026-q4".to_string(), Role::ThinkTank)]).unwrap();
        let p = profile(&store);
        assert_eq!(store.redeem(&p, &code_hash("t")).unwrap(), RedeemOutcome::Redeemed);
        let weights = RoleWeights { think_tank: 3, ..RoleWeights::default() };
        let ok = Arc::new(AtomicU32::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (store, p, ok) = (store.clone(), p.clone(), ok.clone());
                std::thread::spawn(move || {
                    if let PledgeOutcome::Pledged(_) = store.pledge(&p, "ai-2026-q4", 1, &weights).unwrap() {
                        ok.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(ok.load(Ordering::SeqCst), 3);
        let view = store.membership(&p, "ai-2026-q4", &weights).unwrap().unwrap();
        assert_eq!((view.permitted_weight, view.pledged, view.remaining), (3, 3, 0));
        assert_eq!(store.pledge(&p, "other-panel", 1, &weights).unwrap(), PledgeOutcome::NoMembership);
    }

    #[test]
    fn lowering_a_weight_applies_at_the_next_pledge() {
        let store = Store::open_in_memory().unwrap();
        store.import_invitations(&[(code_hash("a"), "ai-2026-q4".to_string(), Role::Academic)]).unwrap();
        let p = profile(&store);
        store.redeem(&p, &code_hash("a")).unwrap();
        let none = RoleWeights { academic: 0, ..RoleWeights::default() };
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 1, &none).unwrap(), PledgeOutcome::LimitReached(_)));
        let two = RoleWeights { academic: 2, ..RoleWeights::default() };
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 2, &two).unwrap(), PledgeOutcome::Pledged(_)));
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 1, &two).unwrap(), PledgeOutcome::LimitReached(_)));
    }

    #[test]
    fn deleting_a_profile_cascades_but_keeps_its_invitation_used() {
        let store = Store::open_in_memory().unwrap();
        store.import_invitations(&[(code_hash("a"), "ai-2026-q4".to_string(), Role::Academic)]).unwrap();
        let cred = random_bytes::<16>();
        let p = store.create_profile(&random_bytes::<32>(), Some("Ada"), &cred, &[4u8; 65], 0).unwrap().unwrap();
        assert_eq!(store.redeem(&p, &code_hash("a")).unwrap(), RedeemOutcome::Redeemed);
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 1, &RoleWeights::default()).unwrap(), PledgeOutcome::Pledged(_)));
        store.update_profile(&p, None, Some(vec![("ai-2026-q4".to_string(), true)])).unwrap();

        assert!(store.delete_profile(&p).unwrap());
        assert!(!store.delete_profile(&p).unwrap(), "already gone");
        assert!(store.profile(&p, &RoleWeights::default()).unwrap().is_none());
        assert!(store.credential(&cred).unwrap().is_none(), "passkey deleted with the profile");
        assert!(store.membership(&p, "ai-2026-q4", &RoleWeights::default()).unwrap().is_none());
        let conn = store.conn();
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(count("SELECT COUNT(*) FROM memberships"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM panel_prefs"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM passkey_credentials"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM invitations WHERE redeemed = 1"), 1, "the invitation stays used");
        drop(conn);
        assert_eq!(store.redeem(&profile(&store), &code_hash("a")).unwrap(), RedeemOutcome::UnknownOrUsed);
    }

    #[test]
    fn file_database_persists_profiles() {
        let dir = std::env::temp_dir().join(format!("sv-relay-test-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relay.sqlite3");
        let path_str = path.to_str().unwrap();
        let id = {
            let store = Store::open(path_str).unwrap();
            profile(&store)
        };
        let store = Store::open(path_str).unwrap();
        assert!(store.profile(&id, &RoleWeights::default()).unwrap().is_some());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
