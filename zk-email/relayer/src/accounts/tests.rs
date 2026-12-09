//! HTTP tests of the account module, through `crate::configure_app` (the same wiring as `main`), so
//! routing, CORS and the challenge routes next to the account scopes are covered too. A software
//! authenticator (`webauthn::testkit`) plays the browser's passkey.

use super::config::{parse_cors_origins, Role, RoleWeights};
use super::sessions::testclock::{advance_secs, manual};
use super::sessions::Clock;
use super::store::Store;
use super::webauthn::testkit::{client_data, SoftAuthenticator};
use super::webauthn::{b64url_decode, b64url_encode, RelyingParty, FLAG_AT, FLAG_UP, FLAG_UV};
use super::AccountsState;
use crate::{configure_app, ChallengeBroker, RelayConfig};
use actix_web::body::MessageBody;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::header::{self, HeaderMap};
use actix_web::http::{Method, StatusCode};
use actix_web::{test as atest, web, App};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const RP_ID: &str = "app.example";
const ORIGIN: &str = "https://app.example";
const EVIL: &str = "https://evil.example";
const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
const PANEL: &str = "ai-2026-q4";
const CODE_ACADEMIC: &str = "invite-academic-0001-abcdef";
const CODE_TANK: &str = "invite-think-tank-0001-abcdef";
const CODE_OTHER_PANEL: &str = "invite-academic-other-0001";
const SIGN_IN_FAILED: &str = "passkey sign-in failed";

trait TestApp<B>: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error> {}
impl<T, B> TestApp<B> for T where T: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error> {}

async fn state(weights: RoleWeights, clock: Clock) -> web::Data<AccountsState> {
    let rp = RelyingParty { id: RP_ID.into(), name: "Scientific Vote".into(), origins: vec![ORIGIN.into()], require_uv: true };
    let store = Store::open_test().await;
    let invitations = [
        (CODE_ACADEMIC, PANEL, Role::Academic),
        (CODE_TANK, PANEL, Role::ThinkTank),
        (CODE_OTHER_PANEL, "other-panel", Role::Academic),
    ];
    let list: Vec<super::store::Invitation> =
        invitations.iter().map(|(c, p, r)| super::store::Invitation::new(Sha256::digest(c.as_bytes()).into(), *p, *r)).collect();
    assert_eq!(store.import_invitations(&list).await.unwrap(), 3);
    web::Data::new(AccountsState::new(store, rp, weights, 60, 600, clock))
}

async fn default_state() -> web::Data<AccountsState> {
    state(RoleWeights::default(), manual().0).await
}

fn relay_config() -> RelayConfig {
    RelayConfig::from_secret(Some(SECRET.into())).unwrap()
}

/// Builds the app exactly as `main` does (macros, because the service type cannot be named).
macro_rules! app_with {
    ($broker:expr, $accounts:expr) => {{
        let (broker, accounts) = ($broker, $accounts);
        atest::init_service(App::new().configure(move |c| configure_app(c, broker, relay_config(), accounts, None))).await
    }};
}

macro_rules! app {
    ($state:expr, $origins:expr) => {
        app_with!(Arc::new(ChallengeBroker::new()), Some(($state, $origins)))
    };
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }
}

async fn send<S: TestApp<B>, B: MessageBody>(app: &S, req: atest::TestRequest) -> Reply {
    let resp = atest::call_service(app, req.to_request()).await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = atest::read_body(resp).await;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    Reply { status, headers, body }
}

fn request(method: Method, uri: &str, body: Option<Value>, token: Option<&str>) -> atest::TestRequest {
    let mut r = atest::TestRequest::default().method(method).uri(uri);
    if let Some(b) = body {
        r = r.set_json(b);
    }
    if let Some(t) = token {
        r = r.insert_header((header::AUTHORIZATION, format!("Bearer {t}")));
    }
    r
}

fn post(uri: &str, body: Value) -> atest::TestRequest {
    request(Method::POST, uri, Some(body), None)
}

fn ceremony_of(v: &Value) -> (String, Vec<u8>) {
    let id = v["ceremony_id"].as_str().unwrap().to_string();
    assert_eq!(id.len(), 32);
    (id, b64url_decode(v["public_key"]["challenge"].as_str().unwrap()).unwrap())
}

fn registration_body(a: &SoftAuthenticator, ceremony: &str, challenge: &[u8], origin: &str) -> Value {
    let ad = a.auth_data(RP_ID, FLAG_UP | FLAG_UV | FLAG_AT, Some(&a.cose_key_with_alg(-7)));
    let id = b64url_encode(&a.credential_id);
    json!({
        "ceremony_id": ceremony,
        "credential": {
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(&client_data("webauthn.create", challenge, origin)),
                "attestationObject": b64url_encode(&a.attestation_object(&ad)),
            },
            // Browsers add fields like this one; they are tolerated inside `credential`.
            "clientExtensionResults": {}
        }
    })
}

fn assertion_body(a: &SoftAuthenticator, ceremony: &str, challenge: &[u8], origin: &str) -> Value {
    let ad = a.auth_data(RP_ID, FLAG_UP | FLAG_UV, None);
    let cdj = client_data("webauthn.get", challenge, origin);
    let sig = a.sign(&ad, &cdj);
    let id = b64url_encode(&a.credential_id);
    json!({
        "ceremony_id": ceremony,
        "credential": {
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(&cdj),
                "authenticatorData": b64url_encode(&ad),
                "signature": b64url_encode(&sig),
                "userHandle": b64url_encode(&a.user_handle),
            }
        }
    })
}

async fn register_options<S: TestApp<B>, B: MessageBody>(app: &S, body: Value) -> Reply {
    send(app, post("/api/v1/auth/passkey/register/options", body)).await
}

/// Registers a new account with `a`; returns the session token and the profile.
async fn register<S: TestApp<B>, B: MessageBody>(app: &S, a: &mut SoftAuthenticator, display_name: Option<&str>) -> (String, Value) {
    let opts = register_options(app, display_name.map_or_else(|| json!({}), |n| json!({ "display_name": n }))).await;
    assert_eq!(opts.status, 200, "{}", opts.body);
    let (ceremony, challenge) = ceremony_of(&opts.body);
    a.user_handle = b64url_decode(opts.body["public_key"]["user"]["id"].as_str().unwrap()).unwrap();
    let r = send(app, post("/api/v1/auth/passkey/register/verify", registration_body(a, &ceremony, &challenge, ORIGIN))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["expires_in"], 60);
    (r.body["session_token"].as_str().unwrap().to_string(), r.body["profile"].clone())
}

async fn login_options<S: TestApp<B>, B: MessageBody>(app: &S) -> (String, Vec<u8>) {
    let r = send(app, post("/api/v1/auth/passkey/login/options", json!({}))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["public_key"]["rpId"], RP_ID);
    assert_eq!(r.body["public_key"]["allowCredentials"], json!([]));
    ceremony_of(&r.body)
}

async fn login<S: TestApp<B>, B: MessageBody>(app: &S, a: &SoftAuthenticator) -> Reply {
    let (ceremony, challenge) = login_options(app).await;
    send(app, post("/api/v1/auth/passkey/login/verify", assertion_body(a, &ceremony, &challenge, ORIGIN))).await
}

async fn profile<S: TestApp<B>, B: MessageBody>(app: &S, token: &str) -> Reply {
    send(app, request(Method::GET, "/api/v1/profile", None, Some(token))).await
}

async fn authed<S: TestApp<B>, B: MessageBody>(app: &S, method: Method, uri: &str, body: Option<Value>, token: &str) -> Reply {
    send(app, request(method, uri, body, Some(token))).await
}

// ---------------------------------------------------------------------------------------

#[actix_web::test]
async fn register_profile_logout_and_login_again() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let opts = register_options(&app, json!({})).await;
    let pk = &opts.body["public_key"];
    assert_eq!(pk["rp"], json!({ "id": RP_ID, "name": "Scientific Vote" }));
    assert_eq!(pk["attestation"], "none");
    assert_eq!(pk["pubKeyCredParams"], json!([{ "type": "public-key", "alg": -7 }]));
    assert_eq!(pk["authenticatorSelection"]["userVerification"], "required");
    assert_eq!(pk["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(b64url_decode(pk["user"]["id"].as_str().unwrap()).unwrap().len(), 32);
    assert_eq!(pk["user"]["displayName"], "Scientific Vote member");
    assert!(pk["user"]["name"].as_str().unwrap().starts_with("Scientific Vote member "));

    let mut a = SoftAuthenticator::new();
    let (token, created) = register(&app, &mut a, Some("Ada")).await;
    assert_eq!(created["display_name"], "Ada");
    assert_eq!(created["academic_verification_status"], "not_offered");
    assert_eq!(created["memberships"], json!([]));

    let r = profile(&app, &token).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(r.body["profile_id"], created["profile_id"]);
    let mut keys: Vec<&str> = r.body.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["academic_verification_status", "display_name", "memberships", "panel_prefs", "profile_id", "sign_in_methods"]);
    assert_eq!(r.body["sign_in_methods"], json!({ "passkeys": 1, "google": false }));

    let r = authed(&app, Method::POST, "/api/v1/auth/logout", None, &token).await;
    assert_eq!(r.status, 204);
    assert_eq!(r.headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    let r = profile(&app, &token).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, "unauthorized"));
    assert_eq!(r.headers.get(header::CACHE_CONTROL).unwrap(), "no-store", "errors are not cached either");
    assert_eq!(authed(&app, Method::POST, "/api/v1/auth/logout", None, &token).await.status, 401);
    assert_eq!(send(&app, request(Method::POST, "/api/v1/auth/logout", None, None)).await.status, 401);
    let r = send(&app, request(Method::GET, "/api/v1/profile", None, None).insert_header((header::AUTHORIZATION, "Basic abc"))).await;
    assert_eq!(r.status, 401);

    let r = login(&app, &a).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["profile"]["profile_id"], created["profile_id"]);
    let token2 = r.body["session_token"].as_str().unwrap();
    assert_ne!(token2, token);
    assert_eq!(profile(&app, token2).await.body["display_name"], "Ada");
}

#[actix_web::test]
async fn ceremonies_are_single_use_and_bound_to_origin_and_kind() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let mut a = SoftAuthenticator::new();

    // A registration ceremony works once.
    let (c, ch) = ceremony_of(&register_options(&app, json!({})).await.body);
    let body = registration_body(&a, &c, &ch, ORIGIN);
    assert_eq!(send(&app, post("/api/v1/auth/passkey/register/verify", body.clone())).await.status, 200);
    let replay = send(&app, post("/api/v1/auth/passkey/register/verify", body)).await;
    assert_eq!((replay.status, replay.error()), (StatusCode::BAD_REQUEST, "unknown or expired ceremony"));

    // The same passkey cannot open a second account.
    let (c, ch) = ceremony_of(&register_options(&app, json!({})).await.body);
    let dup = send(&app, post("/api/v1/auth/passkey/register/verify", registration_body(&a, &c, &ch, ORIGIN))).await;
    assert_eq!(dup.status, 409);

    // Wrong origin: refused, and the ceremony is spent.
    let mut b = SoftAuthenticator::new();
    let (c, ch) = ceremony_of(&register_options(&app, json!({})).await.body);
    let wrong = send(&app, post("/api/v1/auth/passkey/register/verify", registration_body(&b, &c, &ch, EVIL))).await;
    assert_eq!(wrong.status, 400);
    assert!(wrong.error().contains("origin not allowed"), "{}", wrong.body);
    let again = send(&app, post("/api/v1/auth/passkey/register/verify", registration_body(&b, &c, &ch, ORIGIN))).await;
    assert_eq!(again.error(), "unknown or expired ceremony");

    // A sign-in ceremony cannot finish a registration, and the other way round.
    let (c, ch) = login_options(&app).await;
    let r = send(&app, post("/api/v1/auth/passkey/register/verify", registration_body(&b, &c, &ch, ORIGIN))).await;
    assert_eq!(r.error(), "unknown or expired ceremony");
    let (c, ch) = ceremony_of(&register_options(&app, json!({})).await.body);
    a.sign_count = 1;
    let r = send(&app, post("/api/v1/auth/passkey/login/verify", assertion_body(&a, &c, &ch, ORIGIN))).await;
    assert_eq!(r.error(), "unknown or expired ceremony");

    // A sign-in from another origin fails like every other sign-in failure.
    let (c, ch) = login_options(&app).await;
    let r = send(&app, post("/api/v1/auth/passkey/login/verify", assertion_body(&a, &c, &ch, EVIL))).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, SIGN_IN_FAILED));

    // Unknown and expired ceremony ids.
    let r = send(&app, post("/api/v1/auth/passkey/login/verify", assertion_body(&a, &"0".repeat(32), &[0u8; 32], ORIGIN))).await;
    assert_eq!(r.error(), "unknown or expired ceremony");
    register(&app, &mut b, None).await;
}

#[actix_web::test]
async fn ceremonies_expire() {
    let (clock, t) = manual();
    let app = app!(state(RoleWeights::default(), clock).await, vec![ORIGIN.into()]);
    let a = SoftAuthenticator::new();
    let (c, ch) = ceremony_of(&register_options(&app, json!({})).await.body);
    advance_secs(&t, 5 * 60 + 1);
    let r = send(&app, post("/api/v1/auth/passkey/register/verify", registration_body(&a, &c, &ch, ORIGIN))).await;
    assert_eq!(r.error(), "unknown or expired ceremony");
}

#[actix_web::test]
async fn sign_in_failures_are_one_generic_401() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let mut a = SoftAuthenticator::new();
    register(&app, &mut a, None).await;
    assert_eq!(login(&app, &a).await.status, 200, "counter 0 stays accepted while the stored value is 0");

    // Unknown credential.
    let stranger = SoftAuthenticator::new();
    let r = login(&app, &stranger).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, SIGN_IN_FAILED));

    // User handle of another account.
    let mut swapped = SoftAuthenticator { key: a.key.clone(), credential_id: a.credential_id.clone(), sign_count: 0, user_handle: vec![9u8; 32] };
    let r = login(&app, &swapped).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, SIGN_IN_FAILED));
    swapped.user_handle = a.user_handle.clone();

    // Tampered authenticator data (signature no longer matches).
    let (c, ch) = login_options(&app).await;
    let mut body = assertion_body(&a, &c, &ch, ORIGIN);
    let mut ad = b64url_decode(body["credential"]["response"]["authenticatorData"].as_str().unwrap()).unwrap();
    ad[36] ^= 1;
    body["credential"]["response"]["authenticatorData"] = json!(b64url_encode(&ad));
    let r = send(&app, post("/api/v1/auth/passkey/login/verify", body)).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, SIGN_IN_FAILED));

    // Signature counter: must increase once it is non-zero (a cloned authenticator would repeat it).
    a.sign_count = 5;
    assert_eq!(login(&app, &a).await.status, 200);
    let r = login(&app, &a).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, SIGN_IN_FAILED));
    swapped.sign_count = 4;
    assert_eq!(login(&app, &swapped).await.status, 401, "a lower counter is refused too");
    a.sign_count = 6;
    assert_eq!(login(&app, &a).await.status, 200);

    // Malformed encodings are request errors, not sign-in failures.
    let (c, ch) = login_options(&app).await;
    let mut body = assertion_body(&a, &c, &ch, ORIGIN);
    body["credential"]["response"]["signature"] = json!("not base64url!");
    assert_eq!(send(&app, post("/api/v1/auth/passkey/login/verify", body)).await.status, 400);
}

#[actix_web::test]
async fn sessions_expire_after_the_idle_timeout() {
    let (clock, t) = manual();
    let app = app!(state(RoleWeights::default(), clock).await, vec![ORIGIN.into()]);
    let mut a = SoftAuthenticator::new();
    let (token, _) = register(&app, &mut a, None).await;
    advance_secs(&t, 59);
    assert_eq!(profile(&app, &token).await.status, 200);
    advance_secs(&t, 59);
    assert_eq!(profile(&app, &token).await.status, 200, "each use extends the idle deadline");
    advance_secs(&t, 61);
    assert_eq!(profile(&app, &token).await.status, 401, "idle for more than 60 s");
    let fresh = login(&app, &a).await;
    assert_eq!(fresh.status, 200);
}

#[actix_web::test]
async fn invitations_and_the_pledge_weight_limit() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let (token, _) = register(&app, &mut SoftAuthenticator::new(), None).await;
    let invite = |code: &str| Some(json!({ "code": code }));

    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", invite("unknown-invitation-code-0000"), &token).await;
    assert_eq!((r.status, r.error()), (StatusCode::NOT_FOUND, "invitation code unknown or already used"));
    assert_eq!(authed(&app, Method::POST, "/api/v1/profile/invitations", invite("short"), &token).await.status, 400);
    assert_eq!(authed(&app, Method::POST, "/api/v1/profile/invitations", invite("has inner spaces 0123456789"), &token).await.status, 400);
    assert_eq!(send(&app, request(Method::POST, "/api/v1/profile/invitations", invite(CODE_ACADEMIC), None)).await.status, 401);

    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", invite(&format!("  {CODE_ACADEMIC}  ")), &token).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["memberships"], json!([{ "panel_id": PANEL, "role": "academic", "permitted_weight": 1, "pledged": 0, "remaining": 1, "gas": "role_default" }]));
    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", invite(CODE_TANK), &token).await;
    assert_eq!(r.status, 409, "one invitation (one role) per panel and account");

    let pledges = format!("/api/v1/pledges/{PANEL}");
    let r = authed(&app, Method::GET, &pledges, None, &token).await;
    assert_eq!((r.status, r.body["remaining"].clone()), (StatusCode::OK, json!(1)));
    let one = || Some(json!({ "units": 1 }));
    let r = authed(&app, Method::POST, &pledges, one(), &token).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!((r.body["pledged"].clone(), r.body["remaining"].clone()), (json!(1), json!(0)));
    let r = authed(&app, Method::POST, &pledges, one(), &token).await;
    assert_eq!(r.status, 409, "the academic weight (1) is used up");
    assert!(r.error().starts_with("pledge limit reached"), "{}", r.body);
    assert_eq!(r.body["membership"]["remaining"], 0);
    assert_eq!(authed(&app, Method::GET, &pledges, None, &token).await.body["pledged"], 1, "a refused pledge adds nothing");

    let r = authed(&app, Method::POST, "/api/v1/pledges/other-panel", one(), &token).await;
    assert_eq!(r.status, 404, "no invitation for that panel");
    assert_eq!(authed(&app, Method::GET, "/api/v1/pledges/other-panel", None, &token).await.status, 404);
    assert_eq!(authed(&app, Method::GET, "/api/v1/pledges/Not_A_Panel", None, &token).await.status, 400);
    assert_eq!(send(&app, request(Method::POST, &pledges, one(), None)).await.status, 401);
    for bad in [json!({ "units": 0 }), json!({ "units": 1001 }), json!({ "units": -1 }), json!({ "units": "1" }), json!({ "units": 1, "nullifier": "0x1" }), json!({})] {
        let r = authed(&app, Method::POST, &pledges, Some(bad.clone()), &token).await;
        assert_eq!(r.status, 400, "{bad}");
        assert!(!r.body.to_string().contains("0x1"), "errors never echo the request");
    }

    // Another member cannot reuse the academic invitation; the think-tank one still works once.
    let (token_b, _) = register(&app, &mut SoftAuthenticator::new(), None).await;
    assert_eq!(authed(&app, Method::POST, "/api/v1/profile/invitations", invite(CODE_ACADEMIC), &token_b).await.status, 404);
    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", invite(CODE_TANK), &token_b).await;
    assert_eq!(r.body["memberships"][0]["role"], "think_tank");
    assert_eq!(authed(&app, Method::POST, &pledges, one(), &token_b).await.status, 200);
    assert_eq!(authed(&app, Method::POST, &pledges, one(), &token_b).await.status, 409);
}

#[actix_web::test]
async fn a_configured_role_weight_is_enforced() {
    let weights = RoleWeights::parse("think_tank=3").unwrap();
    let app = app!(state(weights, manual().0).await, vec![ORIGIN.into()]);
    let (token, _) = register(&app, &mut SoftAuthenticator::new(), None).await;
    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", Some(json!({ "code": CODE_TANK })), &token).await;
    assert_eq!(r.body["memberships"][0]["permitted_weight"], 3);
    let pledges = format!("/api/v1/pledges/{PANEL}");
    for remaining in [2, 1, 0] {
        let r = authed(&app, Method::POST, &pledges, Some(json!({ "units": 1 })), &token).await;
        assert_eq!((r.status, r.body["remaining"].clone()), (StatusCode::OK, json!(remaining)));
    }
    let r = authed(&app, Method::POST, &pledges, Some(json!({ "units": 1 })), &token).await;
    assert_eq!(r.status, 409);

    // Several units at once never overshoot the weight.
    let (token_b, _) = register(&app, &mut SoftAuthenticator::new(), None).await;
    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", Some(json!({ "code": CODE_ACADEMIC })), &token_b).await;
    assert_eq!(r.body["memberships"][0]["permitted_weight"], 1, "academics keep the default weight");
    assert_eq!(authed(&app, Method::POST, &pledges, Some(json!({ "units": 2 })), &token_b).await.status, 409);
    assert_eq!(authed(&app, Method::POST, &pledges, Some(json!({ "units": 1 })), &token_b).await.status, 200);
}

#[actix_web::test]
async fn request_bodies_are_strict_and_errors_do_not_echo_them() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let (token, _) = register(&app, &mut SoftAuthenticator::new(), None).await;

    for bad in [json!({ "display_name": "ada@uni.example" }), json!({ "display_name": "Ada", "seat_id": 3 }), json!({ "email": "ada@uni.example" })] {
        let r = register_options(&app, bad.clone()).await;
        assert_eq!(r.status, 400, "{bad}");
        assert!(!r.body.to_string().contains("uni.example"), "{}", r.body);
    }
    let r = send(&app, atest::TestRequest::post().uri("/api/v1/auth/passkey/login/options").insert_header((header::CONTENT_TYPE, "text/plain")).set_payload("{}")).await;
    assert_eq!((r.status, r.error()), (StatusCode::BAD_REQUEST, "Content-Type must be application/json"));
    assert_eq!(send(&app, post("/api/v1/auth/passkey/login/options", json!({ "panel": PANEL }))).await.status, 400);
    let huge = json!({ "display_name": "x".repeat(20 * 1024) });
    let r = register_options(&app, huge).await;
    assert_eq!((r.status, r.error()), (StatusCode::BAD_REQUEST, "request body too large"));

    let put = |body: Value| request(Method::PUT, "/api/v1/profile", Some(body), Some(token.as_str()));
    for bad in [
        json!({ "email": "ada@uni.example" }),
        json!({ "display_name": "Ada", "nullifier": "0x1" }),
        json!({ "panel_prefs": [{ "panel_id": PANEL, "followed": true, "seat": 1 }] }),
        json!({ "panel_prefs": [{ "panel_id": PANEL, "followed": true }, { "panel_id": PANEL, "followed": false }] }),
        json!({ "panel_prefs": [{ "panel_id": "../etc", "followed": true }] }),
        json!({ "panel_prefs": (0..101).map(|i| json!({ "panel_id": format!("p-{i}"), "followed": true })).collect::<Vec<_>>() }),
        json!({ "display_name": "a\u{7}b" }),
    ] {
        let r = send(&app, put(bad.clone())).await;
        assert_eq!(r.status, 400, "{bad}");
        assert!(!r.body.to_string().contains("uni.example") && !r.body.to_string().contains("0x1"), "{}", r.body);
    }
    let r = send(&app, put(json!({ "display_name": "Grace", "panel_prefs": [{ "panel_id": PANEL, "followed": true }] }))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!((r.body["display_name"].clone(), r.body["panel_prefs"].clone()), (json!("Grace"), json!([{ "panel_id": PANEL, "followed": true }])));
    let r = send(&app, put(json!({}))).await;
    assert_eq!(r.body["display_name"], "Grace", "absent fields are kept");
    let r = send(&app, put(json!({ "display_name": null }))).await;
    assert_eq!((r.body["display_name"].clone(), r.body["panel_prefs"].clone()), (Value::Null, json!([{ "panel_id": PANEL, "followed": true }])));
    let r = send(&app, put(json!({ "panel_prefs": [] }))).await;
    assert_eq!(r.body["panel_prefs"], json!([]));
    assert_eq!(send(&app, request(Method::PUT, "/api/v1/profile", Some(json!({})), None)).await.status, 401);

    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", Some(json!({ "code": CODE_ACADEMIC, "email": "ada@uni.example" })), &token).await;
    assert_eq!(r.status, 400);
}

#[actix_web::test]
async fn deleting_the_profile_ends_its_sessions_and_keeps_invitations_used() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let mut a = SoftAuthenticator::new();
    let (token1, _) = register(&app, &mut a, Some("Ada")).await;
    let r = login(&app, &a).await;
    let token2 = r.body["session_token"].as_str().unwrap().to_string();
    assert_eq!(authed(&app, Method::POST, "/api/v1/profile/invitations", Some(json!({ "code": CODE_ACADEMIC })), &token1).await.status, 200);
    assert_eq!(authed(&app, Method::POST, &format!("/api/v1/pledges/{PANEL}"), Some(json!({ "units": 1 })), &token2).await.status, 200);

    let r = authed(&app, Method::DELETE, "/api/v1/profile", None, &token1).await;
    assert_eq!(r.status, 204);
    assert_eq!(profile(&app, &token1).await.status, 401);
    assert_eq!(profile(&app, &token2).await.status, 401, "every session of the profile ended");
    assert_eq!(authed(&app, Method::DELETE, "/api/v1/profile", None, &token1).await.status, 401);
    assert_eq!(login(&app, &a).await.status, 401, "the passkey was deleted with the profile");

    // A new account cannot pick up the redeemed invitation (no fresh pledge budget by re-registering).
    let (token3, _) = register(&app, &mut SoftAuthenticator::new(), None).await;
    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", Some(json!({ "code": CODE_ACADEMIC })), &token3).await;
    assert_eq!(r.status, 404);
}

async fn preflight<S: TestApp<B>, B: MessageBody>(app: &S, origin: &str, method: &str, uri: &str, headers: &str) -> Reply {
    let req = atest::TestRequest::default()
        .method(Method::OPTIONS)
        .uri(uri)
        .insert_header((header::ORIGIN, origin))
        .insert_header((header::ACCESS_CONTROL_REQUEST_METHOD, method))
        .insert_header((header::ACCESS_CONTROL_REQUEST_HEADERS, headers));
    send(app, req).await
}

#[actix_web::test]
async fn account_cors_allows_only_the_configured_origins() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let allow_origin = |r: &Reply| r.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).map(|v| v.to_str().unwrap().to_string());

    let r = preflight(&app, ORIGIN, "POST", "/api/v1/auth/passkey/login/options", "content-type").await;
    assert_eq!(r.status, 200);
    assert_eq!(allow_origin(&r).as_deref(), Some(ORIGIN));
    let methods = r.headers.get(header::ACCESS_CONTROL_ALLOW_METHODS).unwrap().to_str().unwrap().to_string();
    for m in ["GET", "POST", "PUT", "DELETE"] {
        assert!(methods.contains(m), "{methods}");
    }
    assert!(r.headers.get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS).is_none(), "bearer token only, no cookies");
    assert_eq!(r.headers.get(header::ACCESS_CONTROL_MAX_AGE).unwrap(), "600");
    // PUT and DELETE preflights reach the account policy (the GET-only policy would refuse them).
    assert_eq!(preflight(&app, ORIGIN, "PUT", "/api/v1/profile", "authorization,content-type").await.status, 200);
    assert_eq!(preflight(&app, ORIGIN, "DELETE", "/api/v1/profile", "authorization").await.status, 200);
    assert_eq!(preflight(&app, ORIGIN, "POST", "/api/v1/pledges/ai-2026-q4", "authorization,content-type").await.status, 200);
    assert_ne!(preflight(&app, ORIGIN, "POST", "/api/v1/profile/invitations", "x-other-header").await.status, 200);

    // Another origin: preflight refused, and an actual request is refused before the handler runs.
    let r = preflight(&app, EVIL, "POST", "/api/v1/auth/passkey/login/options", "content-type").await;
    assert_eq!(r.status, 400);
    assert!(allow_origin(&r).is_none());
    let r = send(&app, post("/api/v1/auth/passkey/login/options", json!({})).insert_header((header::ORIGIN, EVIL))).await;
    assert_eq!(r.status, 400);
    assert!(r.body.get("ceremony_id").is_none());
    let r = send(&app, post("/api/v1/auth/passkey/login/options", json!({})).insert_header((header::ORIGIN, ORIGIN))).await;
    assert_eq!((r.status, allow_origin(&r).as_deref()), (StatusCode::OK, Some(ORIGIN)));

    // The challenge routes keep their own (GET-only) policy next to the account scopes.
    let r = send(&app, atest::TestRequest::get().uri("/health")).await;
    assert_eq!(r.status, 200);
    if std::env::var("CORS_ALLOWED_ORIGINS").map(|v| v.trim().is_empty()).unwrap_or(true) {
        let r = send(&app, atest::TestRequest::get().uri("/health").insert_header((header::ORIGIN, EVIL))).await;
        assert_eq!(r.status, 200, "unset CORS_ALLOWED_ORIGINS still allows any origin for GET routes, as before");
    }

    // '*' never opens the account endpoints: with no valid origin every browser request is refused.
    let (origins, warnings) = parse_cors_origins("*");
    assert!(origins.is_empty() && warnings.len() == 1);
    let closed = app_with!(Arc::new(ChallengeBroker::new()), Some((default_state().await, origins)));
    assert_eq!(preflight(&closed, ORIGIN, "POST", "/api/v1/auth/passkey/login/options", "content-type").await.status, 400);
    let r = send(&closed, post("/api/v1/auth/passkey/login/options", json!({})).insert_header((header::ORIGIN, ORIGIN))).await;
    assert_eq!(r.status, 400);
    assert_eq!(send(&closed, post("/api/v1/auth/passkey/login/options", json!({}))).await.status, 200, "non-browser clients send no Origin");
    assert_eq!(send(&closed, atest::TestRequest::get().uri("/health")).await.status, 200);
}

#[actix_web::test]
async fn challenge_routes_are_unchanged_with_or_without_the_account_module() {
    let cid = "00112233445566778899aabbccddeeff";
    for accounts in [Some((default_state().await, vec![ORIGIN.to_string()])), None] {
        let enabled = accounts.is_some();
        let broker = Arc::new(ChallengeBroker::new());
        let app = app_with!(broker.clone(), accounts);
        let push = |secret: Option<&str>| {
            let mut r = atest::TestRequest::post().uri(&format!("/api/v1/challenge/push/{cid}")).set_payload("From: a\r\n");
            if let Some(s) = secret {
                r = r.insert_header(("X-Worker-Secret", s.to_string()));
            }
            r
        };
        assert_eq!(send(&app, push(None)).await.status, 401);
        assert_eq!(send(&app, push(Some("wrong-secret-wrong-secret-wrong-secret"))).await.status, 401);
        assert_eq!(send(&app, push(Some(SECRET))).await.status, 202);
        assert_eq!(broker.len(), 1);
        let r = send(&app, atest::TestRequest::get().uri("/health")).await;
        assert_eq!((r.status, r.body["challenges"].clone()), (StatusCode::OK, json!(1)));
        let r = send(&app, post("/api/v1/auth/passkey/login/options", json!({}))).await;
        assert_eq!(r.status, if enabled { StatusCode::OK } else { StatusCode::NOT_FOUND });
        assert_eq!(send(&app, atest::TestRequest::get().uri("/api/v1/profile")).await.status, if enabled { 401 } else { 404 });
    }
}

mod google;
