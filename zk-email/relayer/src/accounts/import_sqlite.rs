//! One-shot import of the account SQLite file of an older relay (`RELAY_DB_PATH` before the MongoDB
//! store) into MongoDB. Enabled by `RELAY_SQLITE_IMPORT_PATH`; read-only on the SQLite side.
//!
//! The import is idempotent: every row keeps its natural key (profile id, credential id, subject hash,
//! code hash, profile and panel), and a row MongoDB already holds is skipped, never overwritten, so
//! running it again, or leaving the variable set across restarts, cannot reset a redeemed invitation,
//! a pledge counter or a profile edited since. Only the fields the SQLite schema had are read; the
//! privacy limits of `store` apply to what lands in MongoDB unchanged.

use super::store::{bin, random_id, GoogleDoc, InvitationDoc, MembershipDoc, PasskeyDoc, PrefDoc, ProfileDoc, Store, StoreError};
use rusqlite::{Connection, OpenFlags};
use std::fmt;

/// Rows read from an old file, before they are written.
#[derive(Default)]
pub struct Legacy {
    profiles: Vec<ProfileDoc>,
    passkeys: Vec<PasskeyDoc>,
    google: Vec<GoogleDoc>,
    invitations: Vec<InvitationDoc>,
    memberships: Vec<MembershipDoc>,
    prefs: Vec<PrefDoc>,
}

/// How many rows each collection gained (rows already present are not counted).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub profiles: usize,
    pub passkeys: usize,
    pub google: usize,
    pub invitations: usize,
    pub memberships: usize,
    pub panel_prefs: usize,
}

impl fmt::Display for ImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "imported {} profiles, {} passkeys, {} Google links, {} invitations, {} memberships, {} panel preferences",
            self.profiles, self.passkeys, self.google, self.invitations, self.memberships, self.panel_prefs
        )
    }
}

fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    conn.query_row(&format!("SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1)"), [column], |r| r.get(0))
}

/// Reads every account row of an old SQLite file. Blocking; call it on a blocking thread.
pub fn read_legacy(path: &str) -> Result<Legacy, String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| format!("cannot open RELAY_SQLITE_IMPORT_PATH: {e}"))?;
    read_all(&conn).map_err(|e| format!("cannot read RELAY_SQLITE_IMPORT_PATH (not an account database of this relay?): {e}"))
}

fn read_all(conn: &Connection) -> rusqlite::Result<Legacy> {
    let mut out = Legacy::default();
    // Tables an older file may not have yet are simply empty.
    let table = |name: &str| -> rusqlite::Result<bool> {
        conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)", [name], |r| r.get(0))
    };
    if table("profiles")? {
        let mut q = conn.prepare("SELECT id, user_handle, display_name, academic_verification_status FROM profiles")?;
        out.profiles = q
            .query_map([], |r| {
                Ok(ProfileDoc { id: r.get(0)?, user_handle: bin(&r.get::<_, Vec<u8>>(1)?), display_name: r.get(2)?, academic_verification_status: r.get(3)? })
            })?
            .collect::<Result<_, _>>()?;
    }
    if table("passkey_credentials")? {
        let mut q = conn.prepare("SELECT credential_id, profile_id, public_key, sign_count FROM passkey_credentials")?;
        out.passkeys = q
            .query_map([], |r| {
                Ok(PasskeyDoc {
                    id: random_id(),
                    credential_id: bin(&r.get::<_, Vec<u8>>(0)?),
                    profile_id: r.get(1)?,
                    public_key: bin(&r.get::<_, Vec<u8>>(2)?),
                    sign_count: r.get(3)?,
                })
            })?
            .collect::<Result<_, _>>()?;
    }
    if table("google_identities")? {
        let mut q = conn.prepare("SELECT subject_hash, profile_id FROM google_identities")?;
        out.google = q
            .query_map([], |r| Ok(GoogleDoc { id: random_id(), subject_hash: bin(&r.get::<_, Vec<u8>>(0)?), profile_id: r.get(1)? }))?
            .collect::<Result<_, _>>()?;
    }
    if table("invitations")? {
        let gas = if has_column(conn, "invitations", "gas")? { "gas" } else { "'role_default'" };
        let mut q = conn.prepare(&format!("SELECT code_hash, panel_id, role, redeemed, {gas} FROM invitations"))?;
        out.invitations = q
            .query_map([], |r| {
                Ok(InvitationDoc {
                    id: random_id(),
                    code_hash: bin(&r.get::<_, Vec<u8>>(0)?),
                    panel_id: r.get(1)?,
                    role: r.get(2)?,
                    redeemed: r.get::<_, i64>(3)? != 0,
                    gas: r.get(4)?,
                })
            })?
            .collect::<Result<_, _>>()?;
    }
    if table("memberships")? {
        let gas = if has_column(conn, "memberships", "gas")? { "gas" } else { "'role_default'" };
        let mut q = conn.prepare(&format!("SELECT profile_id, panel_id, role, pledged_units, {gas} FROM memberships"))?;
        out.memberships = q
            .query_map([], |r| {
                Ok(MembershipDoc { id: random_id(), profile_id: r.get(0)?, panel_id: r.get(1)?, role: r.get(2)?, pledged_units: r.get(3)?, gas: r.get(4)? })
            })?
            .collect::<Result<_, _>>()?;
    }
    if table("panel_prefs")? {
        let mut q = conn.prepare("SELECT profile_id, panel_id, followed FROM panel_prefs")?;
        out.prefs = q
            .query_map([], |r| Ok(PrefDoc { id: random_id(), profile_id: r.get(0)?, panel_id: r.get(1)?, followed: r.get::<_, i64>(2)? != 0 }))?
            .collect::<Result<_, _>>()?;
    }
    Ok(out)
}

/// Writes the rows, skipping any MongoDB already holds. Profiles first, so no credential or link
/// ever points at a profile that is not there.
pub async fn write_legacy(store: &Store, legacy: Legacy) -> Result<ImportReport, StoreError> {
    let mut report = ImportReport::default();
    for d in legacy.profiles {
        report.profiles += usize::from(store.insert_if_absent(super::store::PROFILES, d).await?);
    }
    for d in legacy.passkeys {
        report.passkeys += usize::from(store.insert_if_absent(super::store::PASSKEYS, d).await?);
    }
    for d in legacy.google {
        report.google += usize::from(store.insert_if_absent(super::store::GOOGLE, d).await?);
    }
    for d in legacy.invitations {
        report.invitations += usize::from(store.insert_if_absent(super::store::INVITATIONS, d).await?);
    }
    for d in legacy.memberships {
        report.memberships += usize::from(store.insert_if_absent(super::store::MEMBERSHIPS, d).await?);
    }
    for d in legacy.prefs {
        report.panel_prefs += usize::from(store.insert_if_absent(super::store::PANEL_PREFS, d).await?);
    }
    Ok(report)
}

/// Reads `path` and imports it into `store`.
pub async fn import_sqlite(store: &Store, path: &str) -> Result<ImportReport, String> {
    let path = path.to_string();
    let legacy = tokio::task::spawn_blocking(move || read_legacy(&path)).await.map_err(|_| "import task failed".to_string())??;
    write_legacy(store, legacy).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::config::RoleWeights;
    use crate::accounts::sessions::random_bytes;

    /// An account file as the SQLite relay wrote it, before `gas` existed.
    fn old_file() -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("sv-import-test-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relay.sqlite3");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE profiles (id TEXT PRIMARY KEY, user_handle BLOB NOT NULL UNIQUE, display_name TEXT, academic_verification_status TEXT NOT NULL DEFAULT 'not_offered') STRICT, WITHOUT ROWID;
             CREATE TABLE passkey_credentials (credential_id BLOB PRIMARY KEY, profile_id TEXT NOT NULL, public_key BLOB NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0) STRICT, WITHOUT ROWID;
             CREATE TABLE google_identities (subject_hash BLOB PRIMARY KEY, profile_id TEXT NOT NULL UNIQUE) STRICT, WITHOUT ROWID;
             CREATE TABLE invitations (code_hash BLOB PRIMARY KEY, panel_id TEXT NOT NULL, role TEXT NOT NULL, redeemed INTEGER NOT NULL DEFAULT 0) STRICT, WITHOUT ROWID;
             CREATE TABLE memberships (profile_id TEXT NOT NULL, panel_id TEXT NOT NULL, role TEXT NOT NULL, pledged_units INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (profile_id, panel_id)) STRICT, WITHOUT ROWID;
             CREATE TABLE panel_prefs (profile_id TEXT NOT NULL, panel_id TEXT NOT NULL, followed INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (profile_id, panel_id)) STRICT, WITHOUT ROWID;
             INSERT INTO profiles VALUES ('aa11', x'0101', 'Ada', 'not_offered'), ('bb22', x'0202', NULL, 'not_offered');
             INSERT INTO passkey_credentials VALUES (x'c1', 'aa11', x'04', 7);
             INSERT INTO google_identities VALUES (x'0909', 'bb22');
             INSERT INTO invitations VALUES (x'f1', 'ai-2026-q4', 'academic', 1), (x'f2', 'ai-2026-q4', 'think_tank', 0);
             INSERT INTO memberships VALUES ('aa11', 'ai-2026-q4', 'academic', 1);
             INSERT INTO panel_prefs VALUES ('aa11', 'ai-2026-q4', 0);",
        )
        .unwrap();
        let s = path.to_str().unwrap().to_string();
        (dir, s)
    }

    #[tokio::test]
    async fn an_old_sqlite_file_is_imported_once_and_never_overwrites() {
        let (dir, path) = old_file();
        let store = Store::open_test().await;
        let report = import_sqlite(&store, &path).await.unwrap();
        assert_eq!(report, ImportReport { profiles: 2, passkeys: 1, google: 1, invitations: 2, memberships: 1, panel_prefs: 1 });

        let w = RoleWeights::default();
        let ada = store.profile("aa11", &w).await.unwrap().unwrap();
        assert_eq!(ada.display_name.as_deref(), Some("Ada"));
        assert_eq!((ada.memberships[0].pledged, ada.memberships[0].gas.as_str()), (1, "role_default"), "gas defaults for a pre-gas file");
        assert_eq!(ada.panel_prefs.iter().map(|p| p.followed).collect::<Vec<_>>(), [false]);
        let cred = store.credential(&[0xc1]).await.unwrap().unwrap();
        assert_eq!((cred.profile_id.as_str(), cred.sign_count, cred.user_handle), ("aa11", 7, vec![1, 1]));
        assert_eq!(store.google_rows().await, vec![(vec![9u8, 9], "bb22".to_string())], "the imported Google link");

        // A second run, after the member changed things in MongoDB, changes nothing.
        store.update_profile("aa11", Some(Some("Ada L".into())), None).await.unwrap();
        let again = import_sqlite(&store, &path).await.unwrap();
        assert_eq!(again, ImportReport::default());
        assert_eq!(store.profile("aa11", &w).await.unwrap().unwrap().display_name.as_deref(), Some("Ada L"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_missing_or_foreign_file_is_an_error_and_nothing_is_created() {
        let store = Store::open_test().await;
        assert!(import_sqlite(&store, "/no/such/file.sqlite3").await.is_err());
        let dir = std::env::temp_dir().join(format!("sv-import-test-{}", hex::encode(random_bytes::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        let junk = dir.join("junk.sqlite3");
        std::fs::write(&junk, b"this is not a database").unwrap();
        assert!(import_sqlite(&store, junk.to_str().unwrap()).await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
