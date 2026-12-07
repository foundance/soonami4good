//! SQLite store of the cast queue and ballot board. A separate database file (CAST_QUEUE_DB_PATH),
//! never the account database: no profile, session, account, invitation, email address, IP address,
//! user agent or time is stored with a cast (`tests::schema_has_no_account_or_time_columns`). Rows are
//! keyed by panel and nullifier in a WITHOUT ROWID table, so their order says nothing about when a
//! ballot arrived, and every list the board publishes is sorted by nullifier.

use super::validate::{Gas, ValidCast};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

const SCHEMA: &str = r#"
PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS casts (
    panel_id TEXT NOT NULL,
    nullifier TEXT NOT NULL,
    coi_flag INTEGER NOT NULL CHECK (coi_flag IN (0, 1)),
    gas TEXT NOT NULL CHECK (gas IN ('sponsored', 'self_paid')),
    status TEXT NOT NULL CHECK (status IN ('queued', 'submitted', 'rejected', 'reported', 'confirmed')),
    tx_hash TEXT,
    cast_json TEXT NOT NULL,
    PRIMARY KEY (panel_id, nullifier)
) STRICT, WITHOUT ROWID;
"#;

/// Upper bound on casts per panel. Honest ballots are at most 511 per lane; the relay cannot check
/// the Groth16 proof, so junk could otherwise grow the board without limit.
pub const MAX_CASTS_PER_PANEL: i64 = 4096;

// Status of a cast (column `status`):
// * queued: sponsored, waiting for the DAO vault's next batch.
// * submitted: sponsored, sent on-chain by the vault (transaction hash recorded).
// * rejected: the vault's simulation or the chain refused it (or a self-paid report did not check out).
// * reported: self-paid; the voter's transaction hash is recorded but not yet checked on-chain.
// * confirmed: self-paid, checked on-chain by the submitter.

#[derive(Debug)]
pub struct StoreError(String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cast store error: {}", self.0)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError(e.to_string())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddOutcome {
    Added(&'static str),
    /// This nullifier is already on the board for the panel (its status).
    Exists(String),
    Full,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Receipt {
    pub nullifier: String,
    pub status: String,
    pub tx_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishedBallot {
    pub nullifier: String,
    pub lane: &'static str,
    pub gas: String,
    pub status: String,
    pub tx_hash: Option<String>,
    #[serde(flatten)]
    pub cast: serde_json::Value,
}

/// A queued sponsored cast as the vault submitter receives it (calldata only).
#[derive(Debug, Clone, Serialize)]
pub struct PendingCast {
    pub nullifier: String,
    pub calldata: serde_json::Value,
    pub ballot_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingReport {
    pub nullifier: String,
    pub tx_hash: Option<String>,
    pub ballot_hash: String,
}

/// Counts per status for one lane.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct LaneCounts {
    pub queued: u32,
    pub submitted: u32,
    pub rejected: u32,
    pub reported: u32,
    pub confirmed: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    Updated,
    Unknown,
    /// The transition is not allowed from the current status.
    WrongState(String),
}

pub fn lane_key(coi: i64) -> &'static str {
    if coi == 0 {
        "sci"
    } else {
        "stk"
    }
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &str) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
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

    /// Adds a validated cast: `queued` when sponsored, `reported` when self-paid. A nullifier is
    /// accepted once per panel.
    pub fn add(&self, panel_id: &str, cast: &ValidCast) -> Result<AddOutcome, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let existing: Option<String> = tx
            .query_row("SELECT status FROM casts WHERE panel_id = ?1 AND nullifier = ?2", params![panel_id, cast.nullifier], |r| r.get(0))
            .optional()?;
        if let Some(status) = existing {
            return Ok(AddOutcome::Exists(status));
        }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM casts WHERE panel_id = ?1", params![panel_id], |r| r.get(0))?;
        if count >= MAX_CASTS_PER_PANEL {
            return Ok(AddOutcome::Full);
        }
        let status = match cast.gas {
            Gas::Sponsored => "queued",
            Gas::SelfPaid => "reported",
        };
        tx.execute(
            "INSERT INTO casts (panel_id, nullifier, coi_flag, gas, status, tx_hash, cast_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![panel_id, cast.nullifier, i64::from(cast.coi_flag), cast.gas.as_str(), status, cast.tx_hash, cast.stored_json],
        )?;
        tx.commit()?;
        Ok(AddOutcome::Added(status))
    }

    /// Counts per lane ("sci", "stk") and status.
    pub fn counts(&self, panel_id: &str) -> Result<[LaneCounts; 2], StoreError> {
        let conn = self.conn();
        let mut out = [LaneCounts::default(), LaneCounts::default()];
        let mut stmt = conn.prepare("SELECT coi_flag, status, COUNT(*) FROM casts WHERE panel_id = ?1 GROUP BY coi_flag, status")?;
        let rows = stmt.query_map(params![panel_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
        for row in rows {
            let (coi, status, n) = row?;
            let lane = &mut out[usize::from(coi == 1)];
            let n = u32::try_from(n).unwrap_or(u32::MAX);
            match status.as_str() {
                "queued" => lane.queued = n,
                "submitted" => lane.submitted = n,
                "rejected" => lane.rejected = n,
                "reported" => lane.reported = n,
                "confirmed" => lane.confirmed = n,
                _ => {}
            }
        }
        Ok(out)
    }

    /// Outcomes the vault or the chain has decided (submitted, confirmed, rejected), sorted by
    /// nullifier. Queued and reported casts are not listed one by one: a list that grows as ballots
    /// arrive would tell an observer when each anonymous ballot was cast.
    pub fn receipts(&self, panel_id: &str) -> Result<Vec<Receipt>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT nullifier, status, tx_hash FROM casts WHERE panel_id = ?1 AND status IN ('submitted', 'confirmed', 'rejected') ORDER BY nullifier",
        )?;
        let rows = stmt.query_map(params![panel_id], |r| Ok(Receipt { nullifier: r.get(0)?, status: r.get(1)?, tx_hash: r.get(2)? }))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Ballots that are on-chain (submitted by the vault, or self-paid and confirmed), sorted by
    /// nullifier, with their payloads: the input of the live results.
    pub fn ballots(&self, panel_id: &str) -> Result<Vec<PublishedBallot>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT nullifier, coi_flag, gas, status, tx_hash, cast_json FROM casts WHERE panel_id = ?1 AND status IN ('submitted', 'confirmed') ORDER BY nullifier",
        )?;
        let rows = stmt.query_map(params![panel_id], |r| {
            let json: String = r.get(5)?;
            let mut cast: serde_json::Value = serde_json::from_str(&json).unwrap_or(serde_json::Value::Null);
            // The published entry carries the payload and its hash; the calldata is on-chain anyway.
            if let Some(obj) = cast.as_object_mut() {
                obj.remove("calldata");
            }
            Ok(PublishedBallot { nullifier: r.get(0)?, lane: lane_key(r.get(1)?), gas: r.get(2)?, status: r.get(3)?, tx_hash: r.get(4)?, cast })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// What the vault submitter works on: queued sponsored casts (to submit) and self-paid reports (to
    /// check on-chain), sorted by nullifier, so the batch order says nothing about arrival.
    pub fn pending(&self, panel_id: &str) -> Result<(Vec<PendingCast>, Vec<PendingReport>), StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT nullifier, status, tx_hash, cast_json FROM casts WHERE panel_id = ?1 AND status IN ('queued', 'reported') ORDER BY nullifier")?;
        let rows = stmt.query_map(params![panel_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, String>(3)?)))?;
        let (mut casts, mut reports) = (Vec::new(), Vec::new());
        for row in rows {
            let (nullifier, status, tx_hash, json) = row?;
            let cast: serde_json::Value = serde_json::from_str(&json).unwrap_or(serde_json::Value::Null);
            let ballot_hash = cast["ballot_hash"].as_str().unwrap_or_default().to_string();
            if status == "queued" {
                casts.push(PendingCast { nullifier, calldata: cast["calldata"].clone(), ballot_hash });
            } else {
                reports.push(PendingReport { nullifier, tx_hash, ballot_hash });
            }
        }
        Ok((casts, reports))
    }

    /// Records the vault's outcome for one cast. Allowed: queued -> submitted (with a transaction
    /// hash) or rejected; reported -> confirmed or rejected.
    pub fn update(&self, panel_id: &str, nullifier: &str, status: &str, tx_hash: Option<&str>) -> Result<UpdateOutcome, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let current: Option<String> = tx
            .query_row("SELECT status FROM casts WHERE panel_id = ?1 AND nullifier = ?2", params![panel_id, nullifier], |r| r.get(0))
            .optional()?;
        let Some(current) = current else { return Ok(UpdateOutcome::Unknown) };
        let allowed = matches!(
            (current.as_str(), status, tx_hash.is_some()),
            ("queued", "submitted", true) | ("queued", "rejected", _) | ("reported", "confirmed", _) | ("reported", "rejected", _)
        );
        if !allowed {
            return Ok(UpdateOutcome::WrongState(current));
        }
        if let Some(h) = tx_hash.filter(|_| status == "submitted") {
            tx.execute("UPDATE casts SET status = ?1, tx_hash = ?2 WHERE panel_id = ?3 AND nullifier = ?4", params![status, h, panel_id, nullifier])?;
        } else {
            tx.execute("UPDATE casts SET status = ?1 WHERE panel_id = ?2 AND nullifier = ?3", params![status, panel_id, nullifier])?;
        }
        tx.commit()?;
        Ok(UpdateOutcome::Updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::casts::validate::testkit::{cast, request, rules};
    use crate::casts::validate::validate;

    fn valid(coi: u8, gas: Gas) -> ValidCast {
        validate(request(&cast("ai-2026-q4", coi, 0, gas)), &rules("ai-2026-q4")).unwrap()
    }

    #[test]
    fn schema_has_no_account_or_time_columns() {
        let store = Store::open_in_memory().unwrap();
        let conn = store.conn();
        let cols: Vec<String> = conn.prepare("PRAGMA table_info(casts)").unwrap().query_map([], |r| r.get(1)).unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(cols, ["panel_id", "nullifier", "coi_flag", "gas", "status", "tx_hash", "cast_json"], "a new column needs a privacy review");
        let tables: Vec<String> = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(tables, ["casts"]);
        for c in &cols {
            for f in ["profile", "account", "session", "token", "invite", "email", "ip", "agent", "time", "date", "_at"] {
                assert!(!c.contains(f), "{c} contains {f}");
            }
        }
    }

    #[test]
    fn a_nullifier_is_accepted_once_and_moves_through_its_states() {
        let store = Store::open_in_memory().unwrap();
        let a = valid(0, Gas::Sponsored);
        assert_eq!(store.add("ai-2026-q4", &a).unwrap(), AddOutcome::Added("queued"));
        assert_eq!(store.add("ai-2026-q4", &a).unwrap(), AddOutcome::Exists("queued".into()));
        let b = valid(1, Gas::SelfPaid);
        assert_eq!(store.add("ai-2026-q4", &b).unwrap(), AddOutcome::Added("reported"));
        let counts = store.counts("ai-2026-q4").unwrap();
        assert_eq!((counts[0].queued, counts[1].reported), (1, 1));
        assert!(store.receipts("ai-2026-q4").unwrap().is_empty(), "nothing is listed one by one before the vault or chain decides");
        assert!(store.ballots("ai-2026-q4").unwrap().is_empty());

        let (pending, reports) = store.pending("ai-2026-q4").unwrap();
        assert_eq!((pending.len(), reports.len()), (1, 1));
        assert_eq!(pending[0].calldata["public_inputs"].as_array().unwrap().len(), 12);

        let tx = format!("0x{}", "cd".repeat(32));
        assert_eq!(store.update("ai-2026-q4", &a.nullifier, "submitted", None).unwrap(), UpdateOutcome::WrongState("queued".into()), "a submission needs its transaction hash");
        assert_eq!(store.update("ai-2026-q4", &a.nullifier, "confirmed", None).unwrap(), UpdateOutcome::WrongState("queued".into()));
        assert_eq!(store.update("ai-2026-q4", &a.nullifier, "submitted", Some(&tx)).unwrap(), UpdateOutcome::Updated);
        assert_eq!(store.update("ai-2026-q4", &a.nullifier, "rejected", None).unwrap(), UpdateOutcome::WrongState("submitted".into()));
        assert_eq!(store.update("ai-2026-q4", &b.nullifier, "confirmed", None).unwrap(), UpdateOutcome::Updated);
        assert_eq!(store.update("ai-2026-q4", "0x00", "confirmed", None).unwrap(), UpdateOutcome::Unknown);

        let receipts = store.receipts("ai-2026-q4").unwrap();
        assert_eq!(receipts.len(), 2);
        assert!(receipts.windows(2).all(|w| w[0].nullifier < w[1].nullifier), "sorted by nullifier, not arrival");
        let ballots = store.ballots("ai-2026-q4").unwrap();
        assert_eq!(ballots.len(), 2);
        let sci = ballots.iter().find(|x| x.lane == "sci").unwrap();
        assert_eq!(sci.tx_hash.as_deref(), Some(tx.as_str()));
        assert!(sci.cast.get("calldata").is_none() && sci.cast["ballot_payload"]["lane"] == "sci");
        let counts = store.counts("ai-2026-q4").unwrap();
        assert_eq!((counts[0].submitted, counts[1].confirmed, counts[0].queued), (1, 1, 0));
        assert_eq!(store.counts("other-panel").unwrap(), [LaneCounts::default(), LaneCounts::default()]);
    }
}
