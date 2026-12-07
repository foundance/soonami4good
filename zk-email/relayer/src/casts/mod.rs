//! Cast queue and ballot board: the relay side of the gas policy.
//!
//! "Signed payload in, vault submission later." A sealed ballot (proof, public inputs, voter key, the
//! voter's P-256 signature and the ballot payload) is POSTed here:
//! * sponsored casts (invited academics, and think tanks unless switched to self-paid) wait in a queue
//!   until the DAO vault submits them on its batch cadence (the vault pays the gas; it cannot change a
//!   ballot, which the proof and the voter's signature bind);
//! * self-paid casts (the public, and any self-paid invitation) are already on-chain from the voter's
//!   wallet; the app reports them with the transaction hash so the board can show them once checked.
//! The board publishes per-lane counts, the decided receipts and the on-chain ballots that live
//! results are computed from. Design and privacy limits: zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md.
//!
//! Unlinkable from accounts by construction: this module has its own database file
//! (CAST_QUEUE_DB_PATH), never reads the account store, refuses any request that carries an
//! Authorization header, and its CORS policy does not even let a browser send one. It can run on a
//! separately operated host (manifest policies.submission.relayer_url).
//!
//! Enabled only when CAST_QUEUE_DB_PATH is set. Nothing here broadcasts a transaction: the vault
//! submitter (zk-email/vault/vault-batch.mjs) pulls the queue with VAULT_SUBMITTER_SECRET, prepares a
//! batch for the DAO vault to execute, and reports the outcome back.

pub mod routes;
pub mod store;
pub mod validate;

#[cfg(test)]
mod tests;

use actix_cors::Cors;
use actix_web::http::{header, Method};
use actix_web::{middleware, web};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use store::Store;
use validate::{hex_bytes, parse_field, PanelRules};

/// Largest accepted cast body (a payload with a few dozen rationales fits easily).
pub const MAX_CAST_BODY: usize = 64 * 1024;
/// Minimum length of VAULT_SUBMITTER_SECRET.
pub const MIN_VAULT_SECRET_LEN: usize = 32;

/// The DAO vault as the manifest describes it (`gas_policy.vault`). A placeholder until the owner
/// creates it: `address` and `chain_id` stay null, and the board says so.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Vault {
    pub kind: String,
    pub address: Option<String>,
    pub chain_id: Option<u64>,
    pub batch_cadence: String,
}

/// Who pays per invited role (`gas_policy.roles.<role>.mode`): "sponsored" or "self_paid".
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RoleModes {
    pub academic: String,
    pub think_tank: String,
    pub public: String,
}

/// One panel the queue accepts casts for.
#[derive(Debug, Clone)]
pub struct PanelEntry {
    /// None while the manifest has no chain id or PanelRegistry address: nothing can be submitted.
    pub rules: Option<PanelRules>,
    pub roles: RoleModes,
    pub vault: Vault,
}

pub struct CastsState {
    pub store: Store,
    pub panels: HashMap<String, PanelEntry>,
    /// SHA-256 of VAULT_SUBMITTER_SECRET; None disables the submitter endpoints.
    pub vault_secret_digest: Option<[u8; 32]>,
}

#[derive(Deserialize)]
struct ManifestSubset {
    panel_id: String,
    election_epoch: u64,
    config: ConfigSubset,
    lanes: Vec<LaneSubset>,
    invited_roles: HashMap<String, InvitedRoleSubset>,
    gas_policy: GasPolicySubset,
}

#[derive(Deserialize)]
struct ConfigSubset {
    chain_id: Option<u64>,
    registry_address: Option<String>,
    panel_merkle_root: Option<String>,
}

#[derive(Deserialize)]
struct LaneSubset {
    key: String,
    coi_flag: Option<u8>,
}

#[derive(Deserialize)]
struct InvitedRoleSubset {
    default_lane: String,
}

#[derive(Deserialize)]
struct GasPolicySubset {
    roles: HashMap<String, ModeSubset>,
    vault: Vault,
}

#[derive(Deserialize)]
struct ModeSubset {
    mode: String,
}

/// Reads what the queue needs from a panel manifest (panels/<id>/manifest.json; the full format is
/// checked by panels/panel-manifest.mjs in CI). A lane is sponsored when the invited role whose
/// default lane it is has mode "sponsored".
pub fn panel_from_manifest(json: &str) -> Result<(String, PanelEntry), String> {
    let m: ManifestSubset = serde_json::from_str(json).map_err(|e| format!("not a panel manifest with gas_policy (line {})", e.line()))?;
    let mode = |role: &str| -> Result<String, String> {
        let mode = m.gas_policy.roles.get(role).map(|r| r.mode.clone()).ok_or_else(|| format!("gas_policy.roles.{role} is missing"))?;
        if mode != "sponsored" && mode != "self_paid" {
            return Err(format!("gas_policy.roles.{role}.mode must be sponsored or self_paid"));
        }
        Ok(mode)
    };
    let roles = RoleModes { academic: mode("academic")?, think_tank: mode("think_tank")?, public: mode("public")? };
    if roles.public != "self_paid" {
        return Err("gas_policy.roles.public.mode must be self_paid: the public pays its own gas in v1".to_string());
    }
    let mut sponsored = [false, false];
    for (role, inv) in &m.invited_roles {
        let Some(lane) = m.lanes.iter().find(|l| l.key == inv.default_lane) else { continue };
        let role_mode = match role.as_str() {
            "academic" => &roles.academic,
            "think_tank" => &roles.think_tank,
            "public" => &roles.public,
            _ => continue,
        };
        if let Some(coi @ 0..=1) = lane.coi_flag {
            sponsored[usize::from(coi)] |= role_mode == "sponsored";
        }
    }
    let rules = match (m.config.chain_id, m.config.registry_address.as_deref()) {
        (Some(chain_id), Some(addr)) => Some(PanelRules {
            panel_id: m.panel_id.clone(),
            chain_id,
            registry: hex_bytes::<20>(addr).ok_or("config.registry_address must be a 0x address")?,
            election_epoch: m.election_epoch,
            panel_merkle_root: match m.config.panel_merkle_root.as_deref() {
                Some(r) => Some(parse_field(r).ok_or("config.panel_merkle_root must be a field element")?),
                None => None,
            },
            sponsored,
        }),
        _ => None,
    };
    if let Some(addr) = &m.gas_policy.vault.address {
        hex_bytes::<20>(addr).ok_or("gas_policy.vault.address must be a 0x address or null")?;
    }
    Ok((m.panel_id, PanelEntry { rules, roles, vault: m.gas_policy.vault }))
}

#[derive(Debug, Clone)]
pub struct CastsConfig {
    pub db_path: String,
    pub manifest_paths: Vec<String>,
    pub vault_secret: Option<String>,
}

/// Ok(None) when CAST_QUEUE_DB_PATH is unset (module disabled). Otherwise CAST_PANEL_MANIFESTS is
/// required, and VAULT_SUBMITTER_SECRET, when set, must be at least 32 characters.
pub fn config_from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<CastsConfig>, String> {
    let var = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let Some(db_path) = var("CAST_QUEUE_DB_PATH") else {
        if var("VAULT_SUBMITTER_SECRET").is_some() || var("CAST_PANEL_MANIFESTS").is_some() {
            return Err("CAST_PANEL_MANIFESTS or VAULT_SUBMITTER_SECRET is set but CAST_QUEUE_DB_PATH is not".to_string());
        }
        return Ok(None);
    };
    let manifest_paths: Vec<String> = var("CAST_PANEL_MANIFESTS")
        .ok_or("CAST_PANEL_MANIFESTS is required when CAST_QUEUE_DB_PATH is set (comma-separated panel manifest files)")?
        .split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if manifest_paths.is_empty() {
        return Err("CAST_PANEL_MANIFESTS lists no manifest".to_string());
    }
    let vault_secret = var("VAULT_SUBMITTER_SECRET");
    if vault_secret.as_ref().is_some_and(|s| s.len() < MIN_VAULT_SECRET_LEN) {
        return Err(format!("VAULT_SUBMITTER_SECRET must be at least {MIN_VAULT_SECRET_LEN} characters (openssl rand -hex 32)"));
    }
    Ok(Some(CastsConfig { db_path, manifest_paths, vault_secret }))
}

impl CastsState {
    pub fn new(store: Store, panels: HashMap<String, PanelEntry>, vault_secret: Option<&str>) -> Self {
        Self { store, panels, vault_secret_digest: vault_secret.map(|s| Sha256::digest(s.trim().as_bytes()).into()) }
    }

    /// Opens the database and reads every listed manifest. Any error stops the relay (fail closed).
    pub fn from_config(config: &CastsConfig) -> Result<Self, String> {
        let store = Store::open(&config.db_path).map_err(|e| format!("cannot open CAST_QUEUE_DB_PATH: {e}"))?;
        let mut panels = HashMap::new();
        for path in &config.manifest_paths {
            let json = std::fs::read_to_string(path).map_err(|e| format!("cannot read panel manifest {path}: {e}"))?;
            let (id, entry) = panel_from_manifest(&json).map_err(|e| format!("panel manifest {path}: {e}"))?;
            if panels.insert(id.clone(), entry).is_some() {
                return Err(format!("panel {id} is listed twice in CAST_PANEL_MANIFESTS"));
            }
        }
        Ok(Self::new(store, panels, config.vault_secret.as_deref()))
    }
}

/// CORS for the public board: the listed origins only, GET and POST, and only the Content-Type and
/// Accept request headers, so a browser cannot attach an Authorization header to a cast.
pub fn casts_cors(origins: &[String]) -> Cors {
    let mut cors = Cors::default()
        .allowed_methods(vec![Method::GET, Method::POST])
        .allowed_headers(vec![header::CONTENT_TYPE, header::ACCEPT])
        .block_on_origin_mismatch(true)
        .max_age(crate::accounts::CORS_MAX_AGE_SECS);
    for origin in origins {
        cors = cors.allowed_origin(origin);
    }
    cors
}

/// Registers /api/v1/casts (public, CORS from CORS_ALLOWED_ORIGINS without wildcards) and
/// /api/v1/vault (the vault submitter, server to server, no CORS). Register before any empty-prefix scope.
pub fn configure(cfg: &mut web::ServiceConfig, state: web::Data<CastsState>, cors_origins: &[String]) {
    let no_store = || middleware::DefaultHeaders::new().add((header::CACHE_CONTROL, "no-store"));
    cfg.service(
        web::scope("/api/v1/casts")
            .app_data(state.clone())
            .app_data(routes::json_config())
            .wrap(no_store())
            .wrap(casts_cors(cors_origins))
            .configure(routes::cast_routes),
    )
    .service(
        web::scope("/api/v1/vault")
            .app_data(state)
            .app_data(routes::json_config())
            .wrap(no_store())
            .configure(routes::vault_routes),
    );
}
