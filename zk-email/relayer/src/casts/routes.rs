//! HTTP handlers of the cast queue and ballot board. Design: zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md;
//! browser client: zk-email/client/src/cast-submission.js; vault side: zk-email/vault/vault-batch.mjs.
//!
//! * A cast never carries an account credential: a request with an Authorization header is refused,
//!   and the CORS policy does not allow the header at all.
//! * Errors are `{"error": "..."}` with fixed descriptions; they never echo the request.
//! * Nothing is logged with a nullifier, transaction hash, IP address or time.

use super::store::{AddOutcome, UpdateOutcome};
use super::validate::{hex_bytes, validate, CastRequest};
use super::{CastsState, MAX_CAST_BODY};
use actix_web::error::{InternalError, JsonPayloadError};
use actix_web::http::{header, StatusCode};
use actix_web::{web, HttpRequest, HttpResponse, ResponseError};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt;
use tracing::error;

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: Cow<'static, str>,
    extra: Option<serde_json::Value>,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self { status, message: message.into(), extra: None }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl ResponseError for ApiError {
    fn status_code(&self) -> StatusCode {
        self.status
    }

    fn error_response(&self) -> HttpResponse {
        let mut body = json!({ "error": self.message });
        if let Some(extra) = &self.extra {
            if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
                b.extend(e.clone());
            }
        }
        HttpResponse::build(self.status).json(body)
    }
}

pub fn json_config() -> web::JsonConfig {
    web::JsonConfig::default().limit(MAX_CAST_BODY).error_handler(|err, _req| {
        let message = match &err {
            JsonPayloadError::Overflow { .. } | JsonPayloadError::OverflowKnownLength { .. } => "request body too large",
            JsonPayloadError::ContentType => "Content-Type must be application/json",
            _ => "invalid request body",
        };
        InternalError::from_response(err, ApiError::new(StatusCode::BAD_REQUEST, message).error_response()).into()
    })
}

/// /api/v1/casts
pub fn cast_routes(cfg: &mut web::ServiceConfig) {
    cfg.service(web::resource("/{panel_id}").route(web::get().to(summary)).route(web::post().to(add_cast)))
        .route("/{panel_id}/receipts", web::get().to(receipts))
        .route("/{panel_id}/ballots", web::get().to(ballots));
}

/// /api/v1/vault (VAULT_SUBMITTER_SECRET in X-Vault-Secret)
pub fn vault_routes(cfg: &mut web::ServiceConfig) {
    cfg.route("/{panel_id}/queue", web::get().to(vault_queue)).route("/{panel_id}/results", web::post().to(vault_results));
}

async fn with_store<T, F>(state: &web::Data<CastsState>, f: F) -> Result<T, ApiError>
where
    F: FnOnce(&super::store::Store) -> Result<T, super::store::StoreError> + Send + 'static,
    T: Send + 'static,
{
    let state = state.clone();
    match web::block(move || f(&state.store)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            error!("{e}");
            Err(ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
        }
        Err(_) => {
            error!("cast store task failed");
            Err(ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
        }
    }
}

fn panel<'a>(state: &'a CastsState, panel_id: &str) -> Result<&'a super::PanelEntry, ApiError> {
    if !crate::accounts::config::valid_panel_id(panel_id) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid panel id"));
    }
    state.panels.get(panel_id).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "this relay takes no casts for that panel"))
}

fn vault_json(entry: &super::PanelEntry) -> serde_json::Value {
    let v = &entry.vault;
    json!({
        "kind": v.kind,
        "address": v.address,
        "chain_id": v.chain_id,
        "batch_cadence": v.batch_cadence,
        "configured": v.address.is_some() && v.chain_id.is_some(),
    })
}

/// POST /api/v1/casts/{panel_id}: a sealed ballot, sponsored (queued for the DAO vault) or self-paid
/// (reported with the voter's transaction hash).
async fn add_cast(state: web::Data<CastsState>, req: HttpRequest, path: web::Path<String>, body: web::Json<CastRequest>) -> Result<HttpResponse, ApiError> {
    if req.headers().contains_key(header::AUTHORIZATION) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "a cast must not carry an account token: ballots are never linked to accounts"));
    }
    let panel_id = path.into_inner();
    let entry = panel(&state, &panel_id)?;
    let rules = entry.rules.as_ref().ok_or_else(|| {
        ApiError::new(StatusCode::CONFLICT, "this panel has no deployed PanelRegistry yet (manifest config.chain_id and registry_address), so nothing can be submitted")
    })?;
    let cast = validate(body.into_inner(), rules).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let vault = vault_json(entry);
    let (gas, nullifier) = (cast.gas, cast.nullifier.clone());
    let id = panel_id.clone();
    match with_store(&state, move |s| s.add(&id, &cast)).await? {
        AddOutcome::Added(status) => Ok(HttpResponse::Accepted().json(json!({
            "panel_id": panel_id,
            "nullifier": nullifier,
            "gas": gas.as_str(),
            "status": status,
            "vault": vault,
        }))),
        AddOutcome::Exists(status) => Err(ApiError {
            status: StatusCode::CONFLICT,
            message: Cow::Borrowed("this ballot's nullifier is already on the board"),
            extra: Some(json!({ "status": status })),
        }),
        AddOutcome::Full => Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "the board for this panel is full")),
    }
}

/// GET /api/v1/casts/{panel_id}: gas policy, vault, and per-lane counts by status.
async fn summary(state: web::Data<CastsState>, path: web::Path<String>) -> Result<HttpResponse, ApiError> {
    let panel_id = path.into_inner();
    let entry = panel(&state, &panel_id)?;
    let id = panel_id.clone();
    let [sci, stk] = with_store(&state, move |s| s.counts(&id)).await?;
    Ok(HttpResponse::Ok().json(json!({
        "panel_id": panel_id,
        "deployed": entry.rules.is_some(),
        "gas_policy": entry.roles,
        "vault": vault_json(entry),
        "lanes": { "sci": sci, "stk": stk },
    })))
}

/// GET /api/v1/casts/{panel_id}/receipts: every decided outcome, so a voter checks a receipt by
/// looking up their nullifier locally instead of asking for it.
async fn receipts(state: web::Data<CastsState>, path: web::Path<String>) -> Result<HttpResponse, ApiError> {
    let panel_id = path.into_inner();
    panel(&state, &panel_id)?;
    let id = panel_id.clone();
    let list = with_store(&state, move |s| s.receipts(&id)).await?;
    Ok(HttpResponse::Ok().json(json!({ "panel_id": panel_id, "receipts": list })))
}

/// GET /api/v1/casts/{panel_id}/ballots: the on-chain ballots with their payloads (live results).
async fn ballots(state: web::Data<CastsState>, path: web::Path<String>) -> Result<HttpResponse, ApiError> {
    let panel_id = path.into_inner();
    panel(&state, &panel_id)?;
    let id = panel_id.clone();
    let list = with_store(&state, move |s| s.ballots(&id)).await?;
    Ok(HttpResponse::Ok().json(json!({ "panel_id": panel_id, "ballots": list })))
}

fn vault_auth(state: &CastsState, req: &HttpRequest) -> Result<(), ApiError> {
    let Some(expected) = state.vault_secret_digest else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "the vault submitter interface is not enabled (VAULT_SUBMITTER_SECRET)"));
    };
    let presented = req.headers().get("X-Vault-Secret").and_then(|h| h.to_str().ok()).unwrap_or_default();
    let digest: [u8; 32] = Sha256::digest(presented.trim().as_bytes()).into();
    if crate::ct_eq(&digest, &expected) && !presented.is_empty() {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

/// GET /api/v1/vault/{panel_id}/queue: queued sponsored casts (calldata) and self-paid reports to check.
async fn vault_queue(state: web::Data<CastsState>, req: HttpRequest, path: web::Path<String>) -> Result<HttpResponse, ApiError> {
    vault_auth(&state, &req)?;
    let panel_id = path.into_inner();
    let entry = panel(&state, &panel_id)?;
    let id = panel_id.clone();
    let (casts, reports) = with_store(&state, move |s| s.pending(&id)).await?;
    let rules = entry.rules.as_ref();
    Ok(HttpResponse::Ok().json(json!({
        "panel_id": panel_id,
        "chain_id": rules.map(|r| r.chain_id),
        "registry_address": rules.map(|r| format!("0x{}", hex::encode(r.registry))),
        "vault": vault_json(entry),
        "casts": casts,
        "reports": reports,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultsRequest {
    results: Vec<ResultEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultEntry {
    nullifier: String,
    status: String,
    #[serde(default)]
    tx_hash: Option<String>,
}

/// POST /api/v1/vault/{panel_id}/results: what happened to each cast (submitted with a transaction
/// hash, rejected, or a self-paid report confirmed on-chain).
async fn vault_results(state: web::Data<CastsState>, req: HttpRequest, path: web::Path<String>, body: web::Json<ResultsRequest>) -> Result<HttpResponse, ApiError> {
    vault_auth(&state, &req)?;
    let panel_id = path.into_inner();
    panel(&state, &panel_id)?;
    let results = body.into_inner().results;
    if results.len() > 2048 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "at most 2048 results per request"));
    }
    for r in &results {
        if hex_bytes::<32>(&r.nullifier).is_none() || r.nullifier != r.nullifier.to_ascii_lowercase() {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "nullifier must be 0x and 64 lower-case hex digits"));
        }
        if !["submitted", "rejected", "confirmed"].contains(&r.status.as_str()) {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "status must be submitted, rejected or confirmed"));
        }
        if r.tx_hash.as_deref().is_some_and(|t| hex_bytes::<32>(t).is_none()) {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "tx_hash must be 0x and 64 hex digits"));
        }
    }
    let id = panel_id.clone();
    let outcomes = with_store(&state, move |s| {
        results
            .iter()
            .map(|r| s.update(&id, &r.nullifier, &r.status, r.tx_hash.as_deref().map(str::to_ascii_lowercase).as_deref()).map(|o| (r.nullifier.clone(), o)))
            .collect::<Result<Vec<_>, _>>()
    })
    .await?;
    let updated = outcomes.iter().filter(|(_, o)| *o == UpdateOutcome::Updated).count();
    let refused: Vec<_> = outcomes
        .iter()
        .filter_map(|(n, o)| match o {
            UpdateOutcome::Updated => None,
            UpdateOutcome::Unknown => Some(json!({ "nullifier": n, "reason": "unknown" })),
            UpdateOutcome::WrongState(s) => Some(json!({ "nullifier": n, "reason": format!("not allowed from {s}") })),
        })
        .collect();
    Ok(HttpResponse::Ok().json(json!({ "panel_id": panel_id, "updated": updated, "refused": refused })))
}
