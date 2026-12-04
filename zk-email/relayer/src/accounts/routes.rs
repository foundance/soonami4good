//! HTTP handlers of the account module. API: zk-email/docs/11_ACCOUNTS_PLEDGES_AND_PRIVACY.md;
//! browser client: zk-email/client/src/relay-account.js.
//!
//! Rules every handler follows:
//! * Request bodies are JSON with `deny_unknown_fields` at the top level, so a seat, lane,
//!   commitment, nullifier, ballot or email address can never be sent along and stored.
//! * Errors are `{"error": "..."}` and never echo the request.
//! * Nothing is logged with an identifier: no profile id, token, credential id, user handle,
//!   invitation code or hash, IP address or time. Only store failures are logged, without ids.
//! * Sign-in failures (unknown credential, signature, counter, user handle) share one message.

use super::config::{valid_panel_id, validate_display_name, MAX_ROLE_WEIGHT};
use super::sessions::{random_bytes, CeremonyKind};
use super::store::{MembershipView, PledgeOutcome, RedeemOutcome, Store, StoreError};
use super::webauthn::{b64url_decode, b64url_encode, check_sign_count, ct_eq, verify_assertion, verify_registration};
use super::{config::RoleWeights, AccountsState, MAX_JSON_BODY};
use actix_web::error::{InternalError, JsonPayloadError};
use actix_web::http::{header, StatusCode};
use actix_web::{web, HttpRequest, HttpResponse, ResponseError};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use tracing::error;

/// WebAuthn `timeout` hint sent to the browser (the ceremony itself lives `CEREMONY_TTL_MS`).
pub const WEBAUTHN_TIMEOUT_MS: u64 = 120_000;
pub const MAX_PANEL_PREFS: usize = 100;
pub const MIN_INVITE_CODE_LEN: usize = 16;
pub const MAX_INVITE_CODE_LEN: usize = 128;
const DEFAULT_DISPLAY_NAME: &str = "Scientific Vote member";
const SIGN_IN_FAILED: &str = "passkey sign-in failed";
const UNKNOWN_CEREMONY: &str = "unknown or expired ceremony";

// ---------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: Cow<'static, str>,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn bad_request(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized")
    }

    fn sign_in_failed() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, SIGN_IN_FAILED)
    }

    fn not_found(message: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    fn conflict(message: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    fn busy() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "too many sign-ins in progress; retry shortly")
    }

    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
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
        HttpResponse::build(self.status).json(json!({ "error": self.message }))
    }
}

/// JSON extractor settings for the account scopes: a small body limit and a generic 400 that never
/// echoes the request (unknown fields, wrong types, wrong Content-Type, oversized bodies).
pub fn json_config() -> web::JsonConfig {
    web::JsonConfig::default().limit(MAX_JSON_BODY).error_handler(|err, _req| {
        let message = match &err {
            JsonPayloadError::Overflow { .. } | JsonPayloadError::OverflowKnownLength { .. } => "request body too large",
            JsonPayloadError::ContentType => "Content-Type must be application/json",
            _ => "invalid request body",
        };
        InternalError::from_response(err, ApiError::bad_request(message).error_response()).into()
    })
}

// ---------------------------------------------------------------------------------------
// Route tables
// ---------------------------------------------------------------------------------------

/// /api/v1/auth
pub fn auth_routes(cfg: &mut web::ServiceConfig) {
    cfg.route("/passkey/register/options", web::post().to(register_options))
        .route("/passkey/register/verify", web::post().to(register_verify))
        .route("/passkey/login/options", web::post().to(login_options))
        .route("/passkey/login/verify", web::post().to(login_verify))
        .route("/logout", web::post().to(logout));
}

/// /api/v1/profile
pub fn profile_routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource("")
            .route(web::get().to(get_profile))
            .route(web::put().to(put_profile))
            .route(web::delete().to(delete_profile)),
    )
    .route("/invitations", web::post().to(redeem_invitation));
}

/// /api/v1/pledges
pub fn pledge_routes(cfg: &mut web::ServiceConfig) {
    cfg.service(web::resource("/{panel_id}").route(web::get().to(pledge_status)).route(web::post().to(pledge)));
}

// ---------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------

/// Runs a store call on the blocking thread pool. Store errors are logged without identifiers.
async fn with_store<T, F>(state: &web::Data<AccountsState>, f: F) -> Result<T, ApiError>
where
    F: FnOnce(&Store, &RoleWeights) -> Result<T, StoreError> + Send + 'static,
    T: Send + 'static,
{
    let state = state.clone();
    match web::block(move || f(&state.store, &state.weights)).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => {
            error!("{e}");
            Err(ApiError::internal())
        }
        Err(_) => {
            error!("account store task failed");
            Err(ApiError::internal())
        }
    }
}

/// `Authorization: Bearer <token>` (scheme case-insensitive).
fn bearer(req: &HttpRequest) -> Option<&str> {
    let value = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty() && token.len() <= 256).then_some(token)
}

/// Profile id of the session presented with the request, or 401.
fn session_profile(state: &AccountsState, req: &HttpRequest) -> Result<String, ApiError> {
    let token = bearer(req).ok_or_else(ApiError::unauthorized)?;
    state.sessions.validate(token).ok_or_else(ApiError::unauthorized)
}

fn decode_field(value: &str, what: &'static str) -> Result<Vec<u8>, ApiError> {
    b64url_decode(value).map_err(|_| ApiError::bad_request(what))
}

fn check_panel_id(panel_id: &str) -> Result<(), ApiError> {
    if valid_panel_id(panel_id) {
        Ok(())
    } else {
        Err(ApiError::bad_request("invalid panel id"))
    }
}

/// Answers a successful registration or sign-in: a new session and the profile.
async fn signed_in(state: &web::Data<AccountsState>, profile_id: String) -> Result<HttpResponse, ApiError> {
    let id = profile_id.clone();
    let profile = with_store(state, move |s, w| s.profile(&id, w)).await?.ok_or_else(ApiError::sign_in_failed)?;
    let token = state.sessions.create(&profile_id).ok_or_else(ApiError::busy)?;
    Ok(HttpResponse::Ok().json(json!({
        "session_token": token,
        "expires_in": state.sessions.idle_secs(),
        "profile": profile,
    })))
}

// ---------------------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterOptionsRequest {
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyRequest {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterVerifyRequest {
    ceremony_id: String,
    credential: AttestationCredential,
}

/// navigator.credentials.create() result as relay-account.js encodes it. Unknown fields inside the
/// credential are ignored (browsers add some, e.g. clientExtensionResults).
#[derive(Deserialize)]
pub struct AttestationCredential {
    id: String,
    #[serde(rename = "rawId")]
    raw_id: String,
    #[serde(rename = "type")]
    kind: String,
    response: AttestationResponse,
}

#[derive(Deserialize)]
pub struct AttestationResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginVerifyRequest {
    ceremony_id: String,
    credential: AssertionCredential,
}

/// navigator.credentials.get() result as relay-account.js encodes it.
#[derive(Deserialize)]
pub struct AssertionCredential {
    id: String,
    #[serde(rename = "rawId")]
    raw_id: String,
    #[serde(rename = "type")]
    kind: String,
    response: AssertionResponse,
}

#[derive(Deserialize)]
pub struct AssertionResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(rename = "userHandle", default)]
    user_handle: Option<String>,
}

/// Distinguishes an absent field (None: keep) from `null` (Some(None): clear).
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileUpdate {
    #[serde(default, deserialize_with = "present")]
    display_name: Option<Option<String>>,
    #[serde(default)]
    panel_prefs: Option<Vec<PanelPref>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelPref {
    panel_id: String,
    followed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationRequest {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PledgeRequest {
    units: u32,
}

// ---------------------------------------------------------------------------------------
// /api/v1/auth
// ---------------------------------------------------------------------------------------

/// POST /api/v1/auth/passkey/register/options: a creation ceremony for a new account with a fresh,
/// random user handle (it identifies the account to the authenticator and nothing else).
async fn register_options(state: web::Data<AccountsState>, body: web::Json<RegisterOptionsRequest>) -> Result<HttpResponse, ApiError> {
    let display_name = match body.into_inner().display_name {
        None => None,
        Some(raw) => validate_display_name(&raw).map_err(ApiError::bad_request)?,
    };
    let user_handle = random_bytes::<32>();
    let label = hex::encode(random_bytes::<4>());
    let (ceremony_id, challenge) = state
        .ceremonies
        .begin(CeremonyKind::Register { user_handle, display_name: display_name.clone() })
        .ok_or_else(ApiError::busy)?;
    let rp = &state.rp;
    Ok(HttpResponse::Ok().json(json!({
        "ceremony_id": ceremony_id,
        "public_key": {
            "challenge": b64url_encode(&challenge),
            "rp": { "id": rp.id, "name": rp.name },
            "user": {
                "id": b64url_encode(&user_handle),
                "name": format!("{DEFAULT_DISPLAY_NAME} {label}"),
                "displayName": display_name.as_deref().unwrap_or(DEFAULT_DISPLAY_NAME),
            },
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "timeout": WEBAUTHN_TIMEOUT_MS,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": rp.user_verification(),
            },
            "excludeCredentials": [],
        }
    })))
}

/// POST /api/v1/auth/passkey/register/verify: checks the new credential and creates the profile.
async fn register_verify(state: web::Data<AccountsState>, body: web::Json<RegisterVerifyRequest>) -> Result<HttpResponse, ApiError> {
    let RegisterVerifyRequest { ceremony_id, credential } = body.into_inner();
    let ceremony = state.ceremonies.take(&ceremony_id).ok_or_else(|| ApiError::bad_request(UNKNOWN_CEREMONY))?;
    let CeremonyKind::Register { user_handle, display_name } = ceremony.kind else {
        return Err(ApiError::bad_request(UNKNOWN_CEREMONY));
    };
    if credential.kind != "public-key" {
        return Err(ApiError::bad_request("credential type must be public-key"));
    }
    let raw_id = decode_field(&credential.raw_id, "malformed rawId")?;
    if decode_field(&credential.id, "malformed credential id")? != raw_id {
        return Err(ApiError::bad_request("credential id does not match rawId"));
    }
    let client_data_json = decode_field(&credential.response.client_data_json, "malformed clientDataJSON")?;
    let attestation_object = decode_field(&credential.response.attestation_object, "malformed attestationObject")?;
    let new = verify_registration(&state.rp, &ceremony.challenge, &client_data_json, &attestation_object, &raw_id)
        .map_err(|e| ApiError::bad_request(format!("passkey registration failed: {e}")))?;

    let created = with_store(&state, move |s, _| {
        s.create_profile(&user_handle, display_name.as_deref(), &new.credential_id, &new.public_key, new.sign_count)
    })
    .await?;
    let profile_id = created.ok_or_else(|| ApiError::conflict("this passkey is already registered"))?;
    signed_in(&state, profile_id).await
}

/// POST /api/v1/auth/passkey/login/options: a request ceremony for any discoverable credential of
/// this relying party (empty allowCredentials, so the relay does not learn who is signing in first).
async fn login_options(state: web::Data<AccountsState>, _body: web::Json<EmptyRequest>) -> Result<HttpResponse, ApiError> {
    let (ceremony_id, challenge) = state.ceremonies.begin(CeremonyKind::Login).ok_or_else(ApiError::busy)?;
    Ok(HttpResponse::Ok().json(json!({
        "ceremony_id": ceremony_id,
        "public_key": {
            "challenge": b64url_encode(&challenge),
            "rpId": state.rp.id,
            "timeout": WEBAUTHN_TIMEOUT_MS,
            "userVerification": state.rp.user_verification(),
            "allowCredentials": [],
        }
    })))
}

/// POST /api/v1/auth/passkey/login/verify
async fn login_verify(state: web::Data<AccountsState>, body: web::Json<LoginVerifyRequest>) -> Result<HttpResponse, ApiError> {
    let LoginVerifyRequest { ceremony_id, credential } = body.into_inner();
    let ceremony = state.ceremonies.take(&ceremony_id).ok_or_else(|| ApiError::bad_request(UNKNOWN_CEREMONY))?;
    if !matches!(ceremony.kind, CeremonyKind::Login) {
        return Err(ApiError::bad_request(UNKNOWN_CEREMONY));
    }
    if credential.kind != "public-key" {
        return Err(ApiError::bad_request("credential type must be public-key"));
    }
    let raw_id = decode_field(&credential.raw_id, "malformed rawId")?;
    if decode_field(&credential.id, "malformed credential id")? != raw_id {
        return Err(ApiError::bad_request("credential id does not match rawId"));
    }
    let r = &credential.response;
    let client_data_json = decode_field(&r.client_data_json, "malformed clientDataJSON")?;
    let authenticator_data = decode_field(&r.authenticator_data, "malformed authenticatorData")?;
    let signature = decode_field(&r.signature, "malformed signature")?;
    let user_handle = match r.user_handle.as_deref() {
        Some(h) => Some(decode_field(h, "malformed userHandle")?),
        None => None,
    };

    let lookup = raw_id.clone();
    let stored = with_store(&state, move |s, _| s.credential(&lookup)).await?.ok_or_else(ApiError::sign_in_failed)?;
    if let Some(handle) = &user_handle {
        if !ct_eq(handle, &stored.user_handle) {
            return Err(ApiError::sign_in_failed());
        }
    }
    let presented = verify_assertion(&state.rp, &ceremony.challenge, &client_data_json, &authenticator_data, &signature, &stored.public_key)
        .map_err(|_| ApiError::sign_in_failed())?;
    check_sign_count(stored.sign_count, presented).map_err(|_| ApiError::sign_in_failed())?;
    let old = stored.sign_count;
    if !with_store(&state, move |s, _| s.update_sign_count(&raw_id, old, presented)).await? {
        return Err(ApiError::sign_in_failed());
    }
    signed_in(&state, stored.profile_id).await
}

/// POST /api/v1/auth/logout
async fn logout(state: web::Data<AccountsState>, req: HttpRequest) -> Result<HttpResponse, ApiError> {
    let token = bearer(&req).ok_or_else(ApiError::unauthorized)?;
    if state.sessions.revoke(token) {
        Ok(HttpResponse::NoContent().finish())
    } else {
        Err(ApiError::unauthorized())
    }
}

// ---------------------------------------------------------------------------------------
// /api/v1/profile
// ---------------------------------------------------------------------------------------

/// GET /api/v1/profile
async fn get_profile(state: web::Data<AccountsState>, req: HttpRequest) -> Result<HttpResponse, ApiError> {
    let profile_id = session_profile(&state, &req)?;
    let profile = with_store(&state, move |s, w| s.profile(&profile_id, w)).await?.ok_or_else(ApiError::unauthorized)?;
    Ok(HttpResponse::Ok().json(profile))
}

/// PUT /api/v1/profile: display name (absent keeps it, null or blank clears it) and followed panels
/// (absent keeps them, a list replaces them).
async fn put_profile(state: web::Data<AccountsState>, req: HttpRequest, body: web::Json<ProfileUpdate>) -> Result<HttpResponse, ApiError> {
    let profile_id = session_profile(&state, &req)?;
    let ProfileUpdate { display_name, panel_prefs } = body.into_inner();
    let display_name = match display_name {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => Some(validate_display_name(&raw).map_err(ApiError::bad_request)?),
    };
    let panel_prefs = match panel_prefs {
        None => None,
        Some(list) => {
            if list.len() > MAX_PANEL_PREFS {
                return Err(ApiError::bad_request("at most 100 panel_prefs"));
            }
            let mut seen = HashSet::new();
            let mut prefs = Vec::with_capacity(list.len());
            for p in list {
                check_panel_id(&p.panel_id)?;
                if !seen.insert(p.panel_id.clone()) {
                    return Err(ApiError::bad_request("duplicate panel_id in panel_prefs"));
                }
                prefs.push((p.panel_id, p.followed));
            }
            Some(prefs)
        }
    };
    let id = profile_id.clone();
    if !with_store(&state, move |s, _| s.update_profile(&id, display_name, panel_prefs)).await? {
        return Err(ApiError::unauthorized());
    }
    let profile = with_store(&state, move |s, w| s.profile(&profile_id, w)).await?.ok_or_else(ApiError::unauthorized)?;
    Ok(HttpResponse::Ok().json(profile))
}

/// DELETE /api/v1/profile: deletes the profile with its passkeys, memberships and preferences, and
/// ends all its sessions. Redeemed invitations stay redeemed, so deleting an account never frees an
/// invitation or resets a pledge counter.
async fn delete_profile(state: web::Data<AccountsState>, req: HttpRequest) -> Result<HttpResponse, ApiError> {
    let profile_id = session_profile(&state, &req)?;
    let id = profile_id.clone();
    with_store(&state, move |s, _| s.delete_profile(&id)).await?;
    state.sessions.revoke_profile(&profile_id);
    Ok(HttpResponse::NoContent().finish())
}

/// POST /api/v1/profile/invitations: redeems an invitation code (academic, think tank or public) for
/// one panel. The relay knows only SHA-256 of each code, and does not record which code a profile
/// redeemed.
async fn redeem_invitation(state: web::Data<AccountsState>, req: HttpRequest, body: web::Json<InvitationRequest>) -> Result<HttpResponse, ApiError> {
    let profile_id = session_profile(&state, &req)?;
    let code = body.into_inner().code;
    let code = code.trim();
    if !(MIN_INVITE_CODE_LEN..=MAX_INVITE_CODE_LEN).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ApiError::bad_request("invitation code must be 16 to 128 printable ASCII characters"));
    }
    let code_hash: [u8; 32] = Sha256::digest(code.as_bytes()).into();
    let id = profile_id.clone();
    match with_store(&state, move |s, _| s.redeem(&id, &code_hash)).await? {
        RedeemOutcome::Redeemed => {
            let profile = with_store(&state, move |s, w| s.profile(&profile_id, w)).await?.ok_or_else(ApiError::unauthorized)?;
            Ok(HttpResponse::Ok().json(profile))
        }
        RedeemOutcome::UnknownOrUsed => Err(ApiError::not_found("invitation code unknown or already used")),
        RedeemOutcome::AlreadyMember => Err(ApiError::conflict("this account already holds an invitation for that panel")),
    }
}

// ---------------------------------------------------------------------------------------
// /api/v1/pledges
// ---------------------------------------------------------------------------------------

const NO_MEMBERSHIP: &str = "this account holds no invitation for that panel";

/// GET /api/v1/pledges/{panel_id}: the member's role, permitted weight, pledged and remaining units.
async fn pledge_status(state: web::Data<AccountsState>, req: HttpRequest, path: web::Path<String>) -> Result<HttpResponse, ApiError> {
    let profile_id = session_profile(&state, &req)?;
    let panel_id = path.into_inner();
    check_panel_id(&panel_id)?;
    let view = with_store(&state, move |s, w| s.membership(&profile_id, &panel_id, w)).await?.ok_or_else(|| ApiError::not_found(NO_MEMBERSHIP))?;
    Ok(HttpResponse::Ok().json(view))
}

/// POST /api/v1/pledges/{panel_id} with {"units": n}: pledges vote units against the invited role's
/// permitted voting weight. 409 once the weight is used up. The request carries no ballot data and
/// the relay records only the counter.
async fn pledge(state: web::Data<AccountsState>, req: HttpRequest, path: web::Path<String>, body: web::Json<PledgeRequest>) -> Result<HttpResponse, ApiError> {
    let profile_id = session_profile(&state, &req)?;
    let panel_id = path.into_inner();
    check_panel_id(&panel_id)?;
    let units = body.into_inner().units;
    if units == 0 || units > MAX_ROLE_WEIGHT {
        return Err(ApiError::bad_request("units must be between 1 and 1000"));
    }
    match with_store(&state, move |s, w| s.pledge(&profile_id, &panel_id, units, w)).await? {
        PledgeOutcome::Pledged(view) => Ok(HttpResponse::Ok().json(view)),
        PledgeOutcome::LimitReached(view) => Ok(limit_reached(view)),
        PledgeOutcome::NoMembership => Err(ApiError::not_found(NO_MEMBERSHIP)),
    }
}

fn limit_reached(view: MembershipView) -> HttpResponse {
    HttpResponse::Conflict().json(json!({
        "error": "pledge limit reached: the invited role's permitted voting weight is used up",
        "membership": view,
    }))
}
