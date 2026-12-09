//! MongoDB store for profiles, passkey credentials, Google sign-in links, invitations, memberships
//! and panel preferences (collections of the same names).
//!
//! The documents are deliberately narrow: no timestamps, and no field for a seat, lane, identity
//! commitment, nullifier, voter secret, challenge id, ballot, bundle, email address, institution,
//! IP address or user agent (`tests::documents_have_no_linkable_fields`). A Google account is stored
//! only as a keyed hash of its account number (`google::subject_hash`), never its email address,
//! name or hosted domain. Every document gets an explicit random `_id`: the driver's default
//! `ObjectId` embeds a creation time, which would date a profile or an invitation redemption. Reads
//! that return lists are sorted by key, never by insertion order. (WiredTiger still keeps records in
//! insertion order on disk, and deleted content is not overwritten: protect the volume and its
//! backups like the secret that keys the Google hash.)
//!
//! A standalone `mongod` has no multi-document transactions, so every operation is built from unique
//! indexes and single-document conditional updates, and the few two-step writes undo the first step
//! when the second is refused. All of it works on a replica set too.

use super::config::{valid_panel_id, Role, RoleWeights};
use super::sessions::random_bytes;
use futures_util::TryStreamExt;
use mongodb::bson::{doc, spec::BinarySubtype, Binary, Bson, Document};
use mongodb::error::{ErrorKind, WriteFailure};
use mongodb::options::{Acknowledgment, ClientOptions, IndexOptions, WriteConcern};
use mongodb::{Client, Collection, Database, IndexModel};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

pub(super) const PROFILES: &str = "profiles";
pub(super) const PASSKEYS: &str = "passkey_credentials";
pub(super) const GOOGLE: &str = "google_identities";
pub(super) const INVITATIONS: &str = "invitations";
pub(super) const MEMBERSHIPS: &str = "memberships";
pub(super) const PANEL_PREFS: &str = "panel_prefs";
const DUPLICATE_KEY: i32 = 11000;

/// How long `Store::open` waits for the server before giving up (the relay then exits: fail closed).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct StoreError(String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "account store error: {}", self.0)
    }
}

/// Server messages can quote the offending key (a duplicate-key message holds the credential id or
/// the subject hash), so only a coarse class is kept: nothing from a request reaches a log.
impl From<mongodb::error::Error> for StoreError {
    fn from(e: mongodb::error::Error) -> Self {
        let class = match &*e.kind {
            ErrorKind::Io(_) | ErrorKind::ServerSelection { .. } | ErrorKind::ConnectionPoolCleared { .. } => "database unreachable",
            ErrorKind::Write(_) | ErrorKind::Command(_) => "database refused the operation",
            _ => "database operation failed",
        };
        StoreError(class.to_string())
    }
}

fn is_duplicate(e: &mongodb::error::Error) -> bool {
    matches!(&*e.kind, ErrorKind::Write(WriteFailure::WriteError(w)) if w.code == DUPLICATE_KEY)
}

pub(super) fn bin(bytes: &[u8]) -> Binary {
    Binary { subtype: BinarySubtype::Generic, bytes: bytes.to_vec() }
}

pub(super) fn random_id() -> String {
    hex::encode(random_bytes::<16>())
}

fn role_default() -> String {
    "role_default".to_string()
}

#[derive(Serialize, Deserialize)]
pub(super) struct ProfileDoc {
    #[serde(rename = "_id")]
    pub id: String,
    pub user_handle: Binary,
    pub display_name: Option<String>,
    pub academic_verification_status: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct PasskeyDoc {
    #[serde(rename = "_id")]
    pub id: String,
    pub credential_id: Binary,
    pub profile_id: String,
    pub public_key: Binary,
    pub sign_count: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct GoogleDoc {
    #[serde(rename = "_id")]
    pub id: String,
    pub subject_hash: Binary,
    pub profile_id: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct InvitationDoc {
    #[serde(rename = "_id")]
    pub id: String,
    pub code_hash: Binary,
    pub panel_id: String,
    pub role: String,
    pub redeemed: bool,
    #[serde(default = "role_default")]
    pub gas: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct MembershipDoc {
    #[serde(rename = "_id")]
    pub id: String,
    pub profile_id: String,
    pub panel_id: String,
    pub role: String,
    pub pledged_units: i64,
    #[serde(default = "role_default")]
    pub gas: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct PrefDoc {
    #[serde(rename = "_id")]
    pub id: String,
    pub profile_id: String,
    pub panel_id: String,
    pub followed: bool,
}

fn index(keys: Document, unique: bool) -> IndexModel {
    IndexModel::builder().keys(keys).options(IndexOptions::builder().unique(unique).build()).build()
}

/// Who pays the gas of a member's ballot, per invitation. `RoleDefault`: the panel manifest's
/// `gas_policy.roles` decides (academics and think tanks sponsored by the DAO vault by default, the
/// public pays). `SelfPaid`: the coordinator's switch for one think-tank invitation (v1 allows it for
/// think tanks only). The relay records the switch; the app applies it when it submits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GasOverride {
    RoleDefault,
    SelfPaid,
}

impl GasOverride {
    pub fn as_str(self) -> &'static str {
        match self {
            GasOverride::RoleDefault => "role_default",
            GasOverride::SelfPaid => "self_paid",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MembershipView {
    pub panel_id: String,
    pub role: String,
    pub permitted_weight: u32,
    pub pledged: u32,
    pub remaining: u32,
    /// "role_default" or "self_paid" (`GasOverride`).
    pub gas: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PanelPrefView {
    pub panel_id: String,
    pub followed: bool,
}

/// How a member can sign in to this profile, so the app can warn when a passkey on one device is the
/// only way back in. Says nothing about which Google account it is.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct SignInMethods {
    pub passkeys: u32,
    pub google: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileView {
    pub profile_id: String,
    pub display_name: Option<String>,
    pub academic_verification_status: String,
    pub sign_in_methods: SignInMethods,
    pub memberships: Vec<MembershipView>,
    pub panel_prefs: Vec<PanelPrefView>,
}

/// Outcome of linking a Google account to a signed-in profile.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkOutcome {
    Linked,
    /// This Google account was already linked to this profile.
    AlreadyLinked,
    /// The profile already has another Google account: unlink it first.
    ProfileHasAnother,
    /// This Google account belongs to another profile.
    LinkedElsewhere,
    ProfileGone,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UnlinkOutcome {
    Unlinked,
    NotLinked,
    /// Google is the profile's only sign-in method; add a passkey first.
    LastMethod,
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

/// One validated invitation: SHA-256 of the invite code, panel id, role and gas switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub code_hash: [u8; 32],
    pub panel_id: String,
    pub role: Role,
    pub gas: GasOverride,
}

impl Invitation {
    #[cfg(test)]
    pub fn new(code_hash: [u8; 32], panel_id: impl Into<String>, role: Role) -> Self {
        Self { code_hash, panel_id: panel_id.into(), role, gas: GasOverride::RoleDefault }
    }
}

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
    #[serde(default)]
    gas: Option<String>,
}

/// Parses an `INVITES_FILE`:
/// `{ "invitations": [ { "code_sha256": "<64 hex>", "panel_id": "...", "role": "academic|think_tank|public",
///   "gas": "self_paid" (optional, think tanks only) } ] }`.
/// Unknown fields (an `email`, say) make the whole file invalid: the relay must not receive more
/// than the code hash, the panel, the role and the gas switch. Error messages never echo a hash.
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
        let gas = match rec.gas.as_deref() {
            None | Some("role_default") => GasOverride::RoleDefault,
            Some("self_paid") if role == Role::ThinkTank => GasOverride::SelfPaid,
            Some("self_paid") => {
                return Err(format!(
                    "INVITES_FILE entry {i}: gas \"self_paid\" is for think_tank invitations only in v1 (academics are sponsored, the public always pays)"
                ))
            }
            Some(_) => return Err(format!("INVITES_FILE entry {i}: gas must be role_default or self_paid")),
        };
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        out.push(Invitation { code_hash: hash, panel_id: rec.panel_id, role, gas });
    }
    Ok(out)
}

fn membership_view(panel_id: String, role: String, pledged: i64, gas: String, weights: &RoleWeights) -> MembershipView {
    let permitted_weight = Role::parse(&role).map(|r| weights.get(r)).unwrap_or(0);
    let pledged = u32::try_from(pledged).unwrap_or(u32::MAX);
    MembershipView { panel_id, role, permitted_weight, pledged, remaining: permitted_weight.saturating_sub(pledged), gas }
}
/// A valid MongoDB database name for `MONGODB_DB`: short, and only characters that need no escaping.
pub fn valid_db_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 63 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub struct Store {
    db: Database,
    /// Test databases are dropped with the store (`Store::open_test`).
    #[cfg(test)]
    ephemeral: Option<(String, String)>,
}

impl Store {
    /// Connects, checks the server answers, and creates the unique indexes (idempotent). `uri` may
    /// carry credentials, so no error ever repeats it.
    pub async fn open(uri: &str, db_name: &str) -> Result<Self, StoreError> {
        if !valid_db_name(db_name) {
            return Err(StoreError("MONGODB_DB must be 1 to 63 letters, digits, underscores or hyphens".into()));
        }
        let mut options = ClientOptions::parse(uri)
            .await
            .map_err(|_| StoreError("MONGODB_URI is not a valid MongoDB connection string".into()))?;
        options.server_selection_timeout = Some(CONNECT_TIMEOUT);
        options.app_name = Some("sv-relay-accounts".to_string());
        options.write_concern = Some(WriteConcern::builder().w(Acknowledgment::Majority).journal(true).build());
        let client = Client::with_options(options)?;
        let store = Self {
            db: client.database(db_name),
            #[cfg(test)]
            ephemeral: None,
        };
        store.db.run_command(doc! { "ping": 1 }).await?;
        store.ensure_indexes().await?;
        Ok(store)
    }

    /// A store on a disposable database of a local MongoDB (`MONGODB_TEST_URI`, default
    /// mongodb://127.0.0.1:27017), dropped when the store is. Fails loudly when no server answers:
    /// a skipped test would be a false green.
    #[cfg(test)]
    pub async fn open_test() -> Self {
        let uri = std::env::var("MONGODB_TEST_URI").unwrap_or_else(|_| "mongodb://127.0.0.1:27017".to_string());
        let name = format!("sv_test_{}", hex::encode(random_bytes::<8>()));
        let mut store = Self::open(&uri, &name)
            .await
            .unwrap_or_else(|e| panic!("account tests need a MongoDB ({e}). Start one (`mongod --dbpath <empty dir>`) or set MONGODB_TEST_URI."));
        store.ephemeral = Some((uri, name));
        store
    }

    async fn ensure_indexes(&self) -> Result<(), StoreError> {
        let by_profile_panel = || doc! { "profile_id": 1, "panel_id": 1 };
        self.coll::<Document>(PROFILES).create_index(index(doc! { "user_handle": 1 }, true)).await?;
        self.coll::<Document>(PASSKEYS).create_index(index(doc! { "credential_id": 1 }, true)).await?;
        self.coll::<Document>(PASSKEYS).create_index(index(doc! { "profile_id": 1 }, false)).await?;
        self.coll::<Document>(GOOGLE).create_index(index(doc! { "subject_hash": 1 }, true)).await?;
        self.coll::<Document>(GOOGLE).create_index(index(doc! { "profile_id": 1 }, true)).await?;
        self.coll::<Document>(INVITATIONS).create_index(index(doc! { "code_hash": 1 }, true)).await?;
        self.coll::<Document>(MEMBERSHIPS).create_index(index(by_profile_panel(), true)).await?;
        self.coll::<Document>(PANEL_PREFS).create_index(index(by_profile_panel(), true)).await?;
        Ok(())
    }

    pub(super) fn coll<T: Send + Sync>(&self, name: &str) -> Collection<T> {
        self.db.collection(name)
    }

    /// Inserts a document unless its unique key is taken (for `import_sqlite`). True if it was added.
    pub(super) async fn insert_if_absent<T: Serialize + Send + Sync>(&self, collection: &str, document: T) -> Result<bool, StoreError> {
        match self.coll::<T>(collection).insert_one(document).await {
            Ok(_) => Ok(true),
            Err(e) if is_duplicate(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    async fn profile_exists(&self, profile_id: &str) -> Result<bool, StoreError> {
        Ok(self.coll::<Document>(PROFILES).count_documents(doc! { "_id": profile_id }).limit(1).await? == 1)
    }

    /// Creates a profile with its first passkey. Returns None if the credential id is already
    /// registered (nothing is left behind then).
    pub async fn create_profile(
        &self,
        user_handle: &[u8],
        display_name: Option<&str>,
        credential_id: &[u8],
        public_key: &[u8],
        sign_count: u32,
    ) -> Result<Option<String>, StoreError> {
        let profile_id = random_id();
        self.coll::<ProfileDoc>(PROFILES)
            .insert_one(ProfileDoc {
                id: profile_id.clone(),
                user_handle: bin(user_handle),
                display_name: display_name.map(str::to_string),
                academic_verification_status: "not_offered".to_string(),
            })
            .await?;
        let passkey = PasskeyDoc {
            id: random_id(),
            credential_id: bin(credential_id),
            profile_id: profile_id.clone(),
            public_key: bin(public_key),
            sign_count: i64::from(sign_count),
        };
        match self.coll::<PasskeyDoc>(PASSKEYS).insert_one(passkey).await {
            Ok(_) => Ok(Some(profile_id)),
            Err(e) => {
                self.coll::<Document>(PROFILES).delete_one(doc! { "_id": &profile_id }).await?;
                if is_duplicate(&e) {
                    Ok(None)
                } else {
                    Err(e.into())
                }
            }
        }
    }

    pub async fn credential(&self, credential_id: &[u8]) -> Result<Option<StoredCredential>, StoreError> {
        let Some(key) = self.coll::<PasskeyDoc>(PASSKEYS).find_one(doc! { "credential_id": bin(credential_id) }).await? else {
            return Ok(None);
        };
        let Some(profile) = self.coll::<ProfileDoc>(PROFILES).find_one(doc! { "_id": &key.profile_id }).await? else {
            return Ok(None);
        };
        Ok(Some(StoredCredential {
            profile_id: key.profile_id,
            public_key: key.public_key.bytes,
            sign_count: u32::try_from(key.sign_count).unwrap_or(u32::MAX),
            user_handle: profile.user_handle.bytes,
        }))
    }

    /// Compare-and-set of the signature counter, so two concurrent sign-ins with one counter value
    /// cannot both succeed. Returns false if the stored value changed in between.
    pub async fn update_sign_count(&self, credential_id: &[u8], old: u32, new: u32) -> Result<bool, StoreError> {
        let r = self
            .coll::<Document>(PASSKEYS)
            .update_one(
                doc! { "credential_id": bin(credential_id), "sign_count": i64::from(old) },
                doc! { "$set": { "sign_count": i64::from(new) } },
            )
            .await?;
        Ok(r.matched_count == 1)
    }

    pub async fn profile(&self, profile_id: &str, weights: &RoleWeights) -> Result<Option<ProfileView>, StoreError> {
        let Some(base) = self.coll::<ProfileDoc>(PROFILES).find_one(doc! { "_id": profile_id }).await? else {
            return Ok(None);
        };
        let sign_in_methods = self.sign_in_methods(profile_id).await?;
        let memberships = self
            .coll::<MembershipDoc>(MEMBERSHIPS)
            .find(doc! { "profile_id": profile_id })
            .sort(doc! { "panel_id": 1 })
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(|m| membership_view(m.panel_id, m.role, m.pledged_units, m.gas, weights))
            .collect();
        let panel_prefs = self
            .coll::<PrefDoc>(PANEL_PREFS)
            .find(doc! { "profile_id": profile_id })
            .sort(doc! { "panel_id": 1 })
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(|p| PanelPrefView { panel_id: p.panel_id, followed: p.followed })
            .collect();
        Ok(Some(ProfileView {
            profile_id: profile_id.to_string(),
            display_name: base.display_name,
            academic_verification_status: base.academic_verification_status,
            sign_in_methods,
            memberships,
            panel_prefs,
        }))
    }

    async fn sign_in_methods(&self, profile_id: &str) -> Result<SignInMethods, StoreError> {
        let passkeys = self.coll::<Document>(PASSKEYS).count_documents(doc! { "profile_id": profile_id }).await?;
        let google = self.coll::<Document>(GOOGLE).count_documents(doc! { "profile_id": profile_id }).limit(1).await? == 1;
        Ok(SignInMethods { passkeys: u32::try_from(passkeys).unwrap_or(u32::MAX), google })
    }

    /// The profile's passkey user handle and its credential ids (for `excludeCredentials` when a
    /// further passkey is added). None if the profile does not exist.
    pub async fn passkey_info(&self, profile_id: &str) -> Result<Option<(Vec<u8>, Vec<Vec<u8>>)>, StoreError> {
        let Some(profile) = self.coll::<ProfileDoc>(PROFILES).find_one(doc! { "_id": profile_id }).await? else {
            return Ok(None);
        };
        let ids = self
            .coll::<PasskeyDoc>(PASSKEYS)
            .find(doc! { "profile_id": profile_id })
            .sort(doc! { "credential_id": 1 })
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(|k| k.credential_id.bytes)
            .collect();
        Ok(Some((profile.user_handle.bytes, ids)))
    }

    /// Adds a passkey to an existing profile. Returns false if the credential id is already
    /// registered or the profile is gone (nothing is left behind then).
    pub async fn add_passkey(&self, profile_id: &str, credential_id: &[u8], public_key: &[u8], sign_count: u32) -> Result<bool, StoreError> {
        if !self.profile_exists(profile_id).await? {
            return Ok(false);
        }
        let passkey = PasskeyDoc {
            id: random_id(),
            credential_id: bin(credential_id),
            profile_id: profile_id.to_string(),
            public_key: bin(public_key),
            sign_count: i64::from(sign_count),
        };
        let id = passkey.id.clone();
        match self.coll::<PasskeyDoc>(PASSKEYS).insert_one(passkey).await {
            Ok(_) => {}
            Err(e) if is_duplicate(&e) => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        if !self.profile_exists(profile_id).await? {
            // The profile was deleted while the passkey was being added.
            self.coll::<Document>(PASSKEYS).delete_one(doc! { "_id": id }).await?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Google sign-in: the profile linked to this Google account, or a new profile (with a fresh
    /// random user handle and no display name) linked to it. Returns the profile id and whether it was
    /// created now. The unique index on the subject hash decides a race between two first sign-ins:
    /// the loser deletes its profile and uses the winner's.
    pub async fn google_sign_in(&self, subject_hash: &[u8; 32]) -> Result<(String, bool), StoreError> {
        let identities = self.coll::<GoogleDoc>(GOOGLE);
        let by_subject = doc! { "subject_hash": bin(subject_hash) };
        if let Some(existing) = identities.find_one(by_subject.clone()).await? {
            if self.profile_exists(&existing.profile_id).await? {
                return Ok((existing.profile_id, false));
            }
            // A link whose profile is gone (an interrupted deletion): drop it and start afresh.
            identities.delete_one(doc! { "_id": existing.id }).await?;
        }
        let profile_id = random_id();
        self.coll::<ProfileDoc>(PROFILES)
            .insert_one(ProfileDoc {
                id: profile_id.clone(),
                user_handle: bin(&random_bytes::<32>()),
                display_name: None,
                academic_verification_status: "not_offered".to_string(),
            })
            .await?;
        let link = GoogleDoc { id: random_id(), subject_hash: bin(subject_hash), profile_id: profile_id.clone() };
        match identities.insert_one(link).await {
            Ok(_) => Ok((profile_id, true)),
            Err(e) => {
                self.coll::<Document>(PROFILES).delete_one(doc! { "_id": &profile_id }).await?;
                if !is_duplicate(&e) {
                    return Err(e.into());
                }
                let winner = identities.find_one(by_subject).await?.ok_or_else(|| StoreError("database operation failed".into()))?;
                Ok((winner.profile_id, false))
            }
        }
    }

    /// Every stored Google value, for tests that check nothing else is stored.
    #[cfg(test)]
    pub async fn google_rows(&self) -> Vec<(Vec<u8>, String)> {
        let mut rows: Vec<_> = self
            .coll::<GoogleDoc>(GOOGLE)
            .find(doc! {})
            .await
            .unwrap()
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .into_iter()
            .map(|g| (g.subject_hash.bytes, g.profile_id))
            .collect();
        rows.sort_by(|a, b| a.1.cmp(&b.1));
        rows
    }

    /// Links a Google account to a signed-in profile (one Google account per profile, one profile per
    /// Google account: two unique indexes).
    pub async fn link_google(&self, profile_id: &str, subject_hash: &[u8; 32]) -> Result<LinkOutcome, StoreError> {
        if !self.profile_exists(profile_id).await? {
            return Ok(LinkOutcome::ProfileGone);
        }
        let identities = self.coll::<GoogleDoc>(GOOGLE);
        let link = GoogleDoc { id: random_id(), subject_hash: bin(subject_hash), profile_id: profile_id.to_string() };
        let id = link.id.clone();
        match identities.insert_one(link).await {
            Ok(_) => {}
            Err(e) if is_duplicate(&e) => {
                let owner = identities.find_one(doc! { "subject_hash": bin(subject_hash) }).await?;
                return Ok(match owner {
                    Some(o) if o.profile_id == profile_id => LinkOutcome::AlreadyLinked,
                    Some(_) => LinkOutcome::LinkedElsewhere,
                    None => LinkOutcome::ProfileHasAnother,
                });
            }
            Err(e) => return Err(e.into()),
        }
        if !self.profile_exists(profile_id).await? {
            identities.delete_one(doc! { "_id": id }).await?;
            return Ok(LinkOutcome::ProfileGone);
        }
        Ok(LinkOutcome::Linked)
    }

    /// Removes the profile's Google link, unless it is the only way to sign in.
    pub async fn unlink_google(&self, profile_id: &str) -> Result<UnlinkOutcome, StoreError> {
        let methods = self.sign_in_methods(profile_id).await?;
        if !methods.google {
            return Ok(UnlinkOutcome::NotLinked);
        }
        if methods.passkeys == 0 {
            return Ok(UnlinkOutcome::LastMethod);
        }
        self.coll::<Document>(GOOGLE).delete_many(doc! { "profile_id": profile_id }).await?;
        Ok(UnlinkOutcome::Unlinked)
    }

    /// `display_name`: None keeps it, Some(None) clears it. `panel_prefs`: None keeps them,
    /// Some(list) replaces them. Returns false if the profile does not exist.
    pub async fn update_profile(
        &self,
        profile_id: &str,
        display_name: Option<Option<String>>,
        panel_prefs: Option<Vec<(String, bool)>>,
    ) -> Result<bool, StoreError> {
        if !self.profile_exists(profile_id).await? {
            return Ok(false);
        }
        if let Some(name) = display_name {
            let value = name.map_or(Bson::Null, Bson::String);
            self.coll::<Document>(PROFILES).update_one(doc! { "_id": profile_id }, doc! { "$set": { "display_name": value } }).await?;
        }
        if let Some(prefs) = panel_prefs {
            let coll = self.coll::<PrefDoc>(PANEL_PREFS);
            coll.delete_many(doc! { "profile_id": profile_id }).await?;
            if !prefs.is_empty() {
                let docs = prefs
                    .into_iter()
                    .map(|(panel_id, followed)| PrefDoc { id: random_id(), profile_id: profile_id.to_string(), panel_id, followed });
                coll.insert_many(docs).await?;
            }
        }
        Ok(true)
    }

    /// Deletes a profile with its passkeys, Google link, memberships and panel preferences. The
    /// dependents go first, so an interrupted deletion leaves a profile nobody can sign in to rather
    /// than a credential or Google link that points nowhere. Invitations are not touched: a redeemed
    /// one stays redeemed, so deleting an account and registering again never frees an invitation or
    /// resets a pledge counter. Returns false if the profile did not exist.
    pub async fn delete_profile(&self, profile_id: &str) -> Result<bool, StoreError> {
        let own = doc! { "profile_id": profile_id };
        for name in [PASSKEYS, GOOGLE, MEMBERSHIPS, PANEL_PREFS] {
            self.coll::<Document>(name).delete_many(own.clone()).await?;
        }
        let r = self.coll::<Document>(PROFILES).delete_one(doc! { "_id": profile_id }).await?;
        Ok(r.deleted_count == 1)
    }

    /// Imports invitation hashes. Upsert with `$setOnInsert`: re-importing never resets a redeemed
    /// one. Returns the number of new documents.
    pub async fn import_invitations(&self, list: &[Invitation]) -> Result<usize, StoreError> {
        let coll = self.coll::<Document>(INVITATIONS);
        let mut added = 0;
        for inv in list {
            let result = coll
                .update_one(
                    doc! { "code_hash": bin(&inv.code_hash) },
                    doc! { "$setOnInsert": {
                        "_id": random_id(),
                        "panel_id": &inv.panel_id,
                        "role": inv.role.as_str(),
                        "redeemed": false,
                        "gas": inv.gas.as_str(),
                    } },
                )
                .upsert(true)
                .await;
            match result {
                Ok(r) if r.upserted_id.is_some() => added += 1,
                Ok(_) => {}
                // Two imports racing for one hash: the other one added it.
                Err(e) if is_duplicate(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(added)
    }

    /// Redeems an invitation for a profile: claims it (one conditional update, so two redeemers
    /// cannot both win) and adds the membership; a refused membership gives the claim back. Which
    /// invitation a profile redeemed is not recorded.
    pub async fn redeem(&self, profile_id: &str, code_hash: &[u8; 32]) -> Result<RedeemOutcome, StoreError> {
        let invitations = self.coll::<InvitationDoc>(INVITATIONS);
        let unused = doc! { "code_hash": bin(code_hash), "redeemed": false };
        let Some(invitation) = invitations.find_one(unused.clone()).await? else {
            return Ok(RedeemOutcome::UnknownOrUsed);
        };
        let memberships = self.coll::<MembershipDoc>(MEMBERSHIPS);
        let held = doc! { "profile_id": profile_id, "panel_id": &invitation.panel_id };
        if memberships.count_documents(held).limit(1).await? == 1 {
            return Ok(RedeemOutcome::AlreadyMember);
        }
        let claimed = invitations.find_one_and_update(unused, doc! { "$set": { "redeemed": true } }).await?;
        let Some(claimed) = claimed else {
            return Ok(RedeemOutcome::UnknownOrUsed);
        };
        let membership = MembershipDoc {
            id: random_id(),
            profile_id: profile_id.to_string(),
            panel_id: claimed.panel_id,
            role: claimed.role,
            pledged_units: 0,
            gas: claimed.gas,
        };
        match memberships.insert_one(membership).await {
            Ok(_) => Ok(RedeemOutcome::Redeemed),
            Err(e) => {
                self.coll::<Document>(INVITATIONS).update_one(doc! { "_id": claimed.id }, doc! { "$set": { "redeemed": false } }).await?;
                if is_duplicate(&e) {
                    Ok(RedeemOutcome::AlreadyMember)
                } else {
                    Err(e.into())
                }
            }
        }
    }

    pub async fn membership(&self, profile_id: &str, panel_id: &str, weights: &RoleWeights) -> Result<Option<MembershipView>, StoreError> {
        let found = self.coll::<MembershipDoc>(MEMBERSHIPS).find_one(doc! { "profile_id": profile_id, "panel_id": panel_id }).await?;
        Ok(found.map(|m| membership_view(m.panel_id, m.role, m.pledged_units, m.gas, weights)))
    }

    /// Pledges `units` vote units against the membership's permitted weight, computed now from
    /// `weights`. One conditional update (`pledged_units <= permitted - units`), so concurrent
    /// pledges can never exceed the weight. Records nothing about the ballot: no time, no seat, no
    /// nullifier.
    pub async fn pledge(&self, profile_id: &str, panel_id: &str, units: u32, weights: &RoleWeights) -> Result<PledgeOutcome, StoreError> {
        let Some(current) = self.membership(profile_id, panel_id, weights).await? else {
            return Ok(PledgeOutcome::NoMembership);
        };
        // The role of a membership never changes, so the weight read here is the weight to enforce.
        let ceiling = i64::from(current.permitted_weight) - i64::from(units);
        let changed = if ceiling < 0 {
            0
        } else {
            self.coll::<Document>(MEMBERSHIPS)
                .update_one(
                    doc! { "profile_id": profile_id, "panel_id": panel_id, "role": &current.role, "pledged_units": { "$lte": ceiling } },
                    doc! { "$inc": { "pledged_units": i64::from(units) } },
                )
                .await?
                .modified_count
        };
        Ok(match self.membership(profile_id, panel_id, weights).await? {
            Some(view) if changed == 1 => PledgeOutcome::Pledged(view),
            Some(view) => PledgeOutcome::LimitReached(view),
            None => PledgeOutcome::NoMembership,
        })
    }
}

/// Drops a test database. A fresh client on a thread of its own: the store's client belongs to the
/// test's runtime, which is blocked while this runs.
#[cfg(test)]
impl Drop for Store {
    fn drop(&mut self) {
        let Some((uri, name)) = self.ephemeral.take() else { return };
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
            rt.block_on(async {
                if let Ok(client) = Client::with_uri_str(&uri).await {
                    let _ = client.database(&name).drop().await;
                }
            });
        })
        .join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    fn code_hash(code: &str) -> [u8; 32] {
        Sha256::digest(code.as_bytes()).into()
    }

    async fn profile(store: &Store) -> String {
        let handle = random_bytes::<32>();
        let cred = random_bytes::<16>();
        store.create_profile(&handle, None, &cred, &[4u8; 65], 0).await.unwrap().unwrap()
    }

    async fn count(store: &Store, collection: &str, filter: Document) -> u64 {
        store.coll::<Document>(collection).count_documents(filter).await.unwrap()
    }

    #[tokio::test]
    async fn documents_have_no_linkable_fields() {
        let store = Store::open_test().await;
        // Exercise every write path so every collection holds a document.
        let w = RoleWeights::default();
        let cred = random_bytes::<16>();
        let p = store.create_profile(&random_bytes::<32>(), Some("Ada"), &cred, &[4u8; 65], 0).await.unwrap().unwrap();
        assert!(store.add_passkey(&p, &random_bytes::<16>(), &[4u8; 65], 0).await.unwrap());
        assert_eq!(store.link_google(&p, &[7u8; 32]).await.unwrap(), LinkOutcome::Linked);
        store.import_invitations(&[Invitation::new(code_hash("a"), "ai-2026-q4", Role::Academic)]).await.unwrap();
        assert_eq!(store.redeem(&p, &code_hash("a")).await.unwrap(), RedeemOutcome::Redeemed);
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 1, &w).await.unwrap(), PledgeOutcome::Pledged(_)));
        store.update_profile(&p, None, Some(vec![("ai-2026-q4".to_string(), true)])).await.unwrap();

        let mut names = store.db.list_collection_names().await.unwrap();
        names.sort();
        assert_eq!(names, ["google_identities", "invitations", "memberships", "panel_prefs", "passkey_credentials", "profiles"]);
        const FORBIDDEN: [&str; 20] = [
            "seat", "lane", "coi", "commitment", "nullifier", "secret", "challenge", "ballot", "bundle", "email", "ip", "agent",
            "time", "date", "_at", "institution", "domain", "hd", "picture", "token",
        ];
        let mut fields = BTreeSet::new();
        for name in &names {
            let docs = store.coll::<Document>(name).find(doc! {}).await.unwrap().try_collect::<Vec<_>>().await.unwrap();
            assert!(!docs.is_empty(), "{name} was exercised");
            for d in docs {
                assert!(matches!(d.get("_id"), Some(Bson::String(_))), "{name}._id is a random string, not a time-bearing ObjectId");
                for key in d.keys() {
                    for f in FORBIDDEN {
                        assert!(!key.to_ascii_lowercase().contains(f), "field {name}.{key} contains {f:?}");
                    }
                    fields.insert(format!("{name}.{key}"));
                }
            }
        }
        // The full list, so that any new field fails here and gets a privacy review first.
        let expected = [
            "google_identities._id",
            "google_identities.profile_id",
            "google_identities.subject_hash",
            "invitations._id",
            "invitations.code_hash",
            "invitations.gas",
            "invitations.panel_id",
            "invitations.redeemed",
            "invitations.role",
            "memberships._id",
            "memberships.gas",
            "memberships.panel_id",
            "memberships.pledged_units",
            "memberships.profile_id",
            "memberships.role",
            "panel_prefs._id",
            "panel_prefs.followed",
            "panel_prefs.panel_id",
            "panel_prefs.profile_id",
            "passkey_credentials._id",
            "passkey_credentials.credential_id",
            "passkey_credentials.profile_id",
            "passkey_credentials.public_key",
            "passkey_credentials.sign_count",
            "profiles._id",
            "profiles.academic_verification_status",
            "profiles.display_name",
            "profiles.user_handle",
        ];
        assert_eq!(fields.into_iter().collect::<Vec<_>>(), expected, "a new field needs a privacy review and an update of this test");
    }

    #[tokio::test]
    async fn unique_indexes_back_the_invariants() {
        let store = Store::open_test().await;
        let cred = random_bytes::<16>();
        let p = store.create_profile(&random_bytes::<32>(), None, &cred, &[4u8; 65], 0).await.unwrap().unwrap();
        // Raw duplicate inserts are refused by the database itself, whatever the Rust code does.
        let dup_cred = PasskeyDoc { id: random_id(), credential_id: bin(&cred), profile_id: p.clone(), public_key: bin(&[1]), sign_count: 0 };
        assert!(is_duplicate(&store.coll::<PasskeyDoc>(PASSKEYS).insert_one(dup_cred).await.unwrap_err()));
        let handle = store.passkey_info(&p).await.unwrap().unwrap().0;
        let dup_handle = ProfileDoc { id: random_id(), user_handle: bin(&handle), display_name: None, academic_verification_status: "x".into() };
        assert!(is_duplicate(&store.coll::<ProfileDoc>(PROFILES).insert_one(dup_handle).await.unwrap_err()));
        store.import_invitations(&[Invitation::new(code_hash("a"), "ai-2026-q4", Role::Academic)]).await.unwrap();
        store.redeem(&p, &code_hash("a")).await.unwrap();
        let dup_member = MembershipDoc { id: random_id(), profile_id: p.clone(), panel_id: "ai-2026-q4".into(), role: "public".into(), pledged_units: 0, gas: "role_default".into() };
        assert!(is_duplicate(&store.coll::<MembershipDoc>(MEMBERSHIPS).insert_one(dup_member).await.unwrap_err()));
    }

    #[tokio::test]
    async fn duplicate_credential_is_refused() {
        let store = Store::open_test().await;
        let cred = random_bytes::<16>();
        assert!(store.create_profile(&random_bytes::<32>(), Some("Ada"), &cred, &[4u8; 65], 0).await.unwrap().is_some());
        assert!(store.create_profile(&random_bytes::<32>(), None, &cred, &[4u8; 65], 0).await.unwrap().is_none());
        assert_eq!(count(&store, PROFILES, doc! {}).await, 1, "the refused attempt left no profile behind");
        let stored = store.credential(&cred).await.unwrap().unwrap();
        assert!(store.update_sign_count(&cred, 0, 3).await.unwrap());
        assert!(!store.update_sign_count(&cred, 0, 4).await.unwrap(), "compare-and-set");
        assert_eq!(store.credential(&cred).await.unwrap().unwrap().sign_count, 3);
        let view = store.profile(&stored.profile_id, &RoleWeights::default()).await.unwrap().unwrap();
        assert_eq!(view.display_name.as_deref(), Some("Ada"));
        assert_eq!(view.academic_verification_status, "not_offered");
    }

    #[test]
    fn invites_file_parsing() {
        let h = hex::encode(code_hash("code-1"));
        let ok = format!(r#"{{"invitations":[{{"code_sha256":"{h}","panel_id":"ai-2026-q4","role":"think_tank"}}]}}"#);
        let list = parse_invites(&ok).unwrap();
        assert_eq!(list, vec![Invitation::new(code_hash("code-1"), "ai-2026-q4", Role::ThinkTank)]);
        let self_paid = format!(r#"{{"invitations":[{{"code_sha256":"{h}","panel_id":"ai-2026-q4","role":"think_tank","gas":"self_paid"}}]}}"#);
        assert_eq!(parse_invites(&self_paid).unwrap()[0].gas, GasOverride::SelfPaid, "the coordinator's switch for one think tank");
        for role in ["academic", "public"] {
            let bad = format!(r#"{{"invitations":[{{"code_sha256":"{h}","panel_id":"ai-2026-q4","role":"{role}","gas":"self_paid"}}]}}"#);
            assert!(parse_invites(&bad).is_err(), "self_paid is for think tanks only ({role})");
        }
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

    #[tokio::test]
    async fn invitations_redeem_once_and_reimport_does_not_reset() {
        let store = Store::open_test().await;
        let list = vec![
            Invitation::new(code_hash("academic-1"), "ai-2026-q4", Role::Academic),
            Invitation::new(code_hash("tank-1"), "ai-2026-q4", Role::ThinkTank),
        ];
        assert_eq!(store.import_invitations(&list).await.unwrap(), 2);
        let (p1, p2) = (profile(&store).await, profile(&store).await);
        assert_eq!(store.redeem(&p1, &code_hash("academic-1")).await.unwrap(), RedeemOutcome::Redeemed);
        assert_eq!(store.redeem(&p2, &code_hash("academic-1")).await.unwrap(), RedeemOutcome::UnknownOrUsed);
        assert_eq!(store.redeem(&p1, &code_hash("tank-1")).await.unwrap(), RedeemOutcome::AlreadyMember);
        assert_eq!(store.redeem(&p2, &code_hash("tank-1")).await.unwrap(), RedeemOutcome::Redeemed, "the refused attempt left it unused");
        assert_eq!(store.redeem(&p2, &code_hash("nope")).await.unwrap(), RedeemOutcome::UnknownOrUsed);
        assert_eq!(store.import_invitations(&list).await.unwrap(), 0, "re-import adds nothing");
        assert_eq!(store.redeem(&profile(&store).await, &code_hash("academic-1")).await.unwrap(), RedeemOutcome::UnknownOrUsed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_redemptions_have_one_winner() {
        let store = Arc::new(Store::open_test().await);
        store.import_invitations(&[Invitation::new(code_hash("once"), "ai-2026-q4", Role::Public)]).await.unwrap();
        let mut ids = Vec::new();
        for _ in 0..8 {
            ids.push(profile(&store).await);
        }
        let tasks: Vec<_> = ids
            .into_iter()
            .map(|p| {
                let store = store.clone();
                tokio::spawn(async move { store.redeem(&p, &code_hash("once")).await.unwrap() })
            })
            .collect();
        let mut wins = 0;
        for t in tasks {
            if t.await.unwrap() == RedeemOutcome::Redeemed {
                wins += 1;
            }
        }
        assert_eq!(wins, 1);
        assert_eq!(count(&store, MEMBERSHIPS, doc! {}).await, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_pledges_never_exceed_the_weight() {
        let store = Arc::new(Store::open_test().await);
        store.import_invitations(&[Invitation::new(code_hash("t"), "ai-2026-q4", Role::ThinkTank)]).await.unwrap();
        let p = profile(&store).await;
        assert_eq!(store.redeem(&p, &code_hash("t")).await.unwrap(), RedeemOutcome::Redeemed);
        let weights = RoleWeights { think_tank: 3, ..RoleWeights::default() };
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let (store, p) = (store.clone(), p.clone());
                tokio::spawn(async move { matches!(store.pledge(&p, "ai-2026-q4", 1, &weights).await.unwrap(), PledgeOutcome::Pledged(_)) })
            })
            .collect();
        let mut ok = 0;
        for t in tasks {
            if t.await.unwrap() {
                ok += 1;
            }
        }
        assert_eq!(ok, 3);
        let view = store.membership(&p, "ai-2026-q4", &weights).await.unwrap().unwrap();
        assert_eq!((view.permitted_weight, view.pledged, view.remaining), (3, 3, 0));
        assert_eq!(store.pledge(&p, "other-panel", 1, &weights).await.unwrap(), PledgeOutcome::NoMembership);
    }

    #[tokio::test]
    async fn lowering_a_weight_applies_at_the_next_pledge() {
        let store = Store::open_test().await;
        store.import_invitations(&[Invitation::new(code_hash("a"), "ai-2026-q4", Role::Academic)]).await.unwrap();
        let p = profile(&store).await;
        store.redeem(&p, &code_hash("a")).await.unwrap();
        let none = RoleWeights { academic: 0, ..RoleWeights::default() };
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 1, &none).await.unwrap(), PledgeOutcome::LimitReached(_)));
        let two = RoleWeights { academic: 2, ..RoleWeights::default() };
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 2, &two).await.unwrap(), PledgeOutcome::Pledged(_)));
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 1, &two).await.unwrap(), PledgeOutcome::LimitReached(_)));
    }

    #[tokio::test]
    async fn deleting_a_profile_cascades_but_keeps_its_invitation_used() {
        let store = Store::open_test().await;
        store.import_invitations(&[Invitation::new(code_hash("a"), "ai-2026-q4", Role::Academic)]).await.unwrap();
        let cred = random_bytes::<16>();
        let p = store.create_profile(&random_bytes::<32>(), Some("Ada"), &cred, &[4u8; 65], 0).await.unwrap().unwrap();
        assert_eq!(store.redeem(&p, &code_hash("a")).await.unwrap(), RedeemOutcome::Redeemed);
        assert!(matches!(store.pledge(&p, "ai-2026-q4", 1, &RoleWeights::default()).await.unwrap(), PledgeOutcome::Pledged(_)));
        store.update_profile(&p, None, Some(vec![("ai-2026-q4".to_string(), true)])).await.unwrap();

        assert!(store.delete_profile(&p).await.unwrap());
        assert!(!store.delete_profile(&p).await.unwrap(), "already gone");
        assert!(store.profile(&p, &RoleWeights::default()).await.unwrap().is_none());
        assert!(store.credential(&cred).await.unwrap().is_none(), "passkey deleted with the profile");
        assert!(store.membership(&p, "ai-2026-q4", &RoleWeights::default()).await.unwrap().is_none());
        assert_eq!(count(&store, MEMBERSHIPS, doc! {}).await, 0);
        assert_eq!(count(&store, PANEL_PREFS, doc! {}).await, 0);
        assert_eq!(count(&store, PASSKEYS, doc! {}).await, 0);
        assert_eq!(count(&store, INVITATIONS, doc! { "redeemed": true }).await, 1, "the invitation stays used");
        assert_eq!(store.redeem(&profile(&store).await, &code_hash("a")).await.unwrap(), RedeemOutcome::UnknownOrUsed);
    }

    #[tokio::test]
    async fn the_gas_switch_follows_the_invitation_into_the_membership() {
        let store = Store::open_test().await;
        let mut tank = Invitation::new(code_hash("tank-pays"), "ai-2026-q4", Role::ThinkTank);
        tank.gas = GasOverride::SelfPaid;
        store.import_invitations(&[tank, Invitation::new(code_hash("tank-default"), "ai-2026-q4", Role::ThinkTank)]).await.unwrap();
        let (p1, p2) = (profile(&store).await, profile(&store).await);
        store.redeem(&p1, &code_hash("tank-pays")).await.unwrap();
        store.redeem(&p2, &code_hash("tank-default")).await.unwrap();
        let w = RoleWeights::default();
        assert_eq!(store.membership(&p1, "ai-2026-q4", &w).await.unwrap().unwrap().gas, "self_paid");
        assert_eq!(store.membership(&p2, "ai-2026-q4", &w).await.unwrap().unwrap().gas, "role_default");
    }

    #[tokio::test]
    async fn google_links_one_account_to_one_profile_and_never_strands_a_profile() {
        let store = Store::open_test().await;
        let w = RoleWeights::default();
        let (g1, g2) = ([1u8; 32], [2u8; 32]);

        // First Google sign-in creates a profile; the next one finds it again (a new device).
        let (p, created) = store.google_sign_in(&g1).await.unwrap();
        assert!(created);
        assert_eq!(store.google_sign_in(&g1).await.unwrap(), (p.clone(), false));
        let view = store.profile(&p, &w).await.unwrap().unwrap();
        assert_eq!(view.sign_in_methods, SignInMethods { passkeys: 0, google: true });
        assert_eq!(view.display_name, None, "nothing from Google lands on the profile");
        assert_eq!(store.unlink_google(&p).await.unwrap(), UnlinkOutcome::LastMethod, "Google is its only way in");

        // A passkey profile links Google for recovery, once.
        let q = profile(&store).await;
        assert_eq!(store.link_google(&q, &g1).await.unwrap(), LinkOutcome::LinkedElsewhere);
        assert_eq!(store.link_google(&q, &g2).await.unwrap(), LinkOutcome::Linked);
        assert_eq!(store.link_google(&q, &g2).await.unwrap(), LinkOutcome::AlreadyLinked);
        assert_eq!(store.link_google(&q, &[3u8; 32]).await.unwrap(), LinkOutcome::ProfileHasAnother);
        assert_eq!(store.google_sign_in(&g2).await.unwrap(), (q.clone(), false), "Google now opens the passkey profile");
        assert_eq!(store.profile(&q, &w).await.unwrap().unwrap().sign_in_methods, SignInMethods { passkeys: 1, google: true });
        assert_eq!(store.unlink_google(&q).await.unwrap(), UnlinkOutcome::Unlinked, "the passkey remains");
        assert_eq!(store.unlink_google(&q).await.unwrap(), UnlinkOutcome::NotLinked);
        assert_eq!(store.link_google("no-such-profile", &g2).await.unwrap(), LinkOutcome::ProfileGone);

        // A further passkey on the Google profile; then Google may be unlinked; deletion cascades.
        let (handle, ids) = store.passkey_info(&p).await.unwrap().unwrap();
        assert_eq!((handle.len(), ids.len()), (32, 0));
        let cred = random_bytes::<16>();
        assert!(store.add_passkey(&p, &cred, &[4u8; 65], 0).await.unwrap());
        assert!(!store.add_passkey(&q, &cred, &[4u8; 65], 0).await.unwrap(), "a credential belongs to one profile");
        assert_eq!(store.passkey_info(&p).await.unwrap().unwrap().1, vec![cred.to_vec()]);
        assert!(store.delete_profile(&p).await.unwrap());
        assert!(store.google_sign_in(&g1).await.unwrap().1, "the link went with the profile; a new profile is created");
        assert_eq!(count(&store, GOOGLE, doc! {}).await, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_google_sign_ins_create_one_profile() {
        let store = Arc::new(Store::open_test().await);
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.google_sign_in(&[9u8; 32]).await.unwrap() })
            })
            .collect();
        let mut seen = BTreeSet::new();
        let mut created = 0;
        for t in tasks {
            let (id, new) = t.await.unwrap();
            seen.insert(id);
            created += usize::from(new);
        }
        assert_eq!((seen.len(), created), (1, 1));
        assert_eq!(count(&store, PROFILES, doc! {}).await, 1, "the losing racers left no profile behind");
    }

    #[tokio::test]
    async fn a_dangling_google_link_is_replaced() {
        let store = Store::open_test().await;
        let (p, _) = store.google_sign_in(&[5u8; 32]).await.unwrap();
        // An interrupted deletion that removed the profile but not its Google link:
        // the next sign-in drops the stale link and creates a fresh profile.
        store.coll::<Document>(PROFILES).delete_one(doc! { "_id": &p }).await.unwrap();
        let (fresh, created) = store.google_sign_in(&[5u8; 32]).await.unwrap();
        assert!(created);
        assert_ne!(fresh, p);
    }

    #[tokio::test]
    async fn profiles_survive_reopening_the_database() {
        let mut first = Store::open_test().await;
        let (uri, name) = first.ephemeral.take().unwrap();
        let id = profile(&first).await;
        drop(first);
        let second = Store::open(&uri, &name).await.unwrap();
        assert!(second.profile(&id, &RoleWeights::default()).await.unwrap().is_some());
        let mut cleanup = second;
        cleanup.ephemeral = Some((uri, name));
    }

    #[tokio::test]
    async fn a_bad_connection_string_or_database_name_is_refused_without_echoing_it() {
        let err = Store::open("not-a-mongo-uri://user:hunter2@host", "db").await.err().unwrap().to_string();
        assert!(!err.contains("hunter2"));
        assert!(Store::open("mongodb://127.0.0.1:27017", "bad name").await.is_err());
        assert!(valid_db_name("scientific_vote") && !valid_db_name("") && !valid_db_name("a.b"));
    }
}
