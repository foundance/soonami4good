//! Google sign-in through the HTTP routes: a profile that a new device recovers, ceremonies bound to
//! state, nonce and PKCE, linking Google to a passkey profile for recovery, a further passkey on a
//! Google profile, and unlinking that never strands a profile. A stand-in plays Google here; the
//! ID-token signature checks are in google.rs, and the app browser test runs the real relay binary
//! against a local fake Google with real RS256 tokens.

use super::*;
use crate::accounts::google::{
    now_unix_secs, pkce_challenge, subject_hash, Audience, CodeExchange, GoogleConfig, GoogleError, IdTokenClaims, IdentityProvider, LocalBoxFuture,
    GOOGLE_ISSUER,
};
use crate::accounts::sessions::random_bytes;
use std::collections::HashMap;
use std::sync::Mutex;

const CLIENT: &str = "test-client.apps.googleusercontent.com";
const REDIRECT: &str = "https://app.example/Scientific_Vote_App.html";
const SUBJECT_KEY: &str = "test-subject-key-0123456789abcdef0123";
const ADA: &str = "110248495921238986420";
const GRACE: &str = "117700000000000000001";

/// Stands in for Google. The test issues a code for given claims; the relay exchanges it (the fake
/// records the PKCE verifier and redirect URI it was sent) and gets the claims back as if from a
/// verified ID token.
#[derive(Default)]
struct FakeGoogle {
    codes: Mutex<HashMap<String, IdTokenClaims>>,
    seen: Mutex<Vec<(String, String)>>,
    down: Mutex<bool>,
}

struct Idp(Arc<FakeGoogle>);

impl IdentityProvider for Idp {
    fn exchange_code<'a>(&'a self, req: CodeExchange<'a>) -> LocalBoxFuture<'a, Result<String, GoogleError>> {
        Box::pin(async move {
            if *self.0.down.lock().unwrap() {
                return Err(GoogleError::Unavailable("token endpoint unreachable"));
            }
            self.0.seen.lock().unwrap().push((req.code_verifier.to_string(), req.redirect_uri.to_string()));
            if self.0.codes.lock().unwrap().contains_key(req.code) {
                Ok(req.code.to_string())
            } else {
                Err(GoogleError::Rejected("authorization code refused"))
            }
        })
    }

    fn verified_claims<'a>(&'a self, id_token: &'a str) -> LocalBoxFuture<'a, Result<IdTokenClaims, GoogleError>> {
        // Codes are single use at Google too.
        Box::pin(async move { self.0.codes.lock().unwrap().remove(id_token).ok_or(GoogleError::Rejected("unknown token")) })
    }
}

fn config() -> GoogleConfig {
    GoogleConfig {
        client_id: CLIENT.into(),
        client_secret: "test-client-secret".into(),
        redirect_uris: vec![REDIRECT.into()],
        subject_key: SUBJECT_KEY.as_bytes().to_vec(),
        auth_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".into(),
        token_endpoint: "https://oauth2.googleapis.com/token".into(),
        jwks_uri: "https://www.googleapis.com/oauth2/v3/certs".into(),
    }
}

async fn google_state(fake: &Arc<FakeGoogle>, clock: Clock) -> web::Data<AccountsState> {
    let base = state(RoleWeights::default(), clock).await;
    let inner = Arc::try_unwrap(base.into_inner()).ok().expect("unshared state");
    web::Data::new(inner.with_google(config(), Box::new(Idp(fake.clone()))))
}

struct Start {
    ceremony: String,
    state: String,
    nonce: String,
    challenge: String,
    url: String,
}

fn query_param(url: &str, name: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    let raw = q.split('&').find_map(|kv| kv.strip_prefix(&format!("{name}="))).unwrap_or_else(|| panic!("{name} missing in {url}"));
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            out.push(u8::from_str_radix(&raw[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

async fn start<S: TestApp<B>, B: MessageBody>(app: &S, link: Option<&str>) -> Start {
    let body = if link.is_some() { json!({ "redirect_uri": REDIRECT, "link": true }) } else { json!({ "redirect_uri": REDIRECT }) };
    let r = send(app, request(Method::POST, "/api/v1/auth/google/start", Some(body), link)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let url = r.body["authorization_url"].as_str().unwrap().to_string();
    Start {
        ceremony: r.body["ceremony_id"].as_str().unwrap().to_string(),
        state: query_param(&url, "state"),
        nonce: query_param(&url, "nonce"),
        challenge: query_param(&url, "code_challenge"),
        url,
    }
}

fn issue(fake: &FakeGoogle, nonce: &str, sub: &str) -> String {
    let now = now_unix_secs();
    let code = format!("4/code-{}", hex::encode(random_bytes::<8>()));
    let claims = IdTokenClaims {
        iss: GOOGLE_ISSUER.into(),
        aud: Audience::One(CLIENT.into()),
        azp: Some(CLIENT.into()),
        sub: sub.into(),
        exp: now + 3600,
        iat: now,
        nonce: Some(nonce.into()),
    };
    fake.codes.lock().unwrap().insert(code.clone(), claims);
    code
}

async fn verify<S: TestApp<B>, B: MessageBody>(app: &S, s: &Start, state: &str, code: &str) -> Reply {
    send(app, post("/api/v1/auth/google/verify", json!({ "ceremony_id": s.ceremony, "state": state, "code": code }))).await
}

/// Full sign-in: start, Google issues a code for `sub`, verify.
async fn sign_in<S: TestApp<B>, B: MessageBody>(app: &S, fake: &FakeGoogle, sub: &str) -> Reply {
    let s = start(app, None).await;
    let code = issue(fake, &s.nonce, sub);
    verify(app, &s, &s.state, &code).await
}

#[actix_web::test]
async fn google_sign_in_creates_a_profile_that_a_new_device_recovers() {
    let fake = Arc::new(FakeGoogle::default());
    let st = google_state(&fake, manual().0).await;
    let app = app!(st.clone(), vec![ORIGIN.into()]);

    let m = send(&app, atest::TestRequest::get().uri("/api/v1/auth/methods")).await;
    assert_eq!(m.body, json!({ "passkey": true, "google": true }));

    let s = start(&app, None).await;
    assert!(s.url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?client_id=test-client.apps.googleusercontent.com&"), "{}", s.url);
    assert_eq!(query_param(&s.url, "scope"), "openid", "no email, profile or other scope");
    assert_eq!(query_param(&s.url, "redirect_uri"), REDIRECT);
    assert_eq!(query_param(&s.url, "code_challenge_method"), "S256");
    assert!(!s.url.contains(&s.ceremony), "the ceremony id never goes into a URL");
    assert!(!s.url.contains("test-client-secret"));

    let code = issue(&fake, &s.nonce, ADA);
    let r = verify(&app, &s, &s.state, &code).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["google"], json!({ "created": true }));
    assert_eq!(r.body["profile"]["sign_in_methods"], json!({ "passkeys": 0, "google": true }));
    assert_eq!(r.body["profile"]["display_name"], Value::Null, "nothing from Google lands on the profile");
    let (verifier, redirect) = fake.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(pkce_challenge(&verifier), s.challenge, "the code is exchanged with the ceremony's PKCE verifier");
    assert_eq!(redirect, REDIRECT);
    let token = r.body["session_token"].as_str().unwrap().to_string();
    let profile_id = r.body["profile"]["profile_id"].clone();

    // The profile holds an invitation and a pledge, synced on the relay, not in the browser.
    let r = authed(&app, Method::POST, "/api/v1/profile/invitations", Some(json!({ "code": CODE_ACADEMIC })), &token).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(authed(&app, Method::POST, &format!("/api/v1/pledges/{PANEL}"), Some(json!({ "units": 1 })), &token).await.status, 200);

    // A new laptop: only Google, no passkey, no local state. Same profile, same membership.
    let r = sign_in(&app, &fake, ADA).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["google"], json!({ "created": false }));
    assert_eq!(r.body["profile"]["profile_id"], profile_id);
    assert_eq!(r.body["profile"]["memberships"][0]["pledged"], 1, "the pledge counter followed the profile");

    // Another Google account is another profile.
    let r = sign_in(&app, &fake, GRACE).await;
    assert_ne!(r.body["profile"]["profile_id"], profile_id);

    // Only keyed hashes are stored: neither account number appears, and the key decides the value.
    let rows = st.store.google_rows().await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|(h, p)| h.as_slice() == subject_hash(SUBJECT_KEY.as_bytes(), ADA) && json!(p) == profile_id));
    for (h, _) in &rows {
        assert_eq!(h.len(), 32);
        assert!(!String::from_utf8_lossy(h).contains(ADA));
    }
}

#[actix_web::test]
async fn google_ceremonies_are_bound_to_state_and_nonce_and_used_once() {
    let fake = Arc::new(FakeGoogle::default());
    let app = app!(google_state(&fake, manual().0).await, vec![ORIGIN.into()]);

    // Wrong state: the generic failure, and the ceremony is spent.
    let s = start(&app, None).await;
    let code = issue(&fake, &s.nonce, ADA);
    let r = verify(&app, &s, "c3RhdGUtZnJvbS1hbm90aGVyLWJyb3dzZXI", &code).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, "Google sign-in failed"));
    assert_eq!(verify(&app, &s, &s.state, &code).await.error(), "unknown or expired ceremony");

    // A token minted for another ceremony's nonce is refused.
    let a = start(&app, None).await;
    let b = start(&app, None).await;
    let code_for_b = issue(&fake, &b.nonce, ADA);
    let r = verify(&app, &a, &a.state, &code_for_b).await;
    assert_eq!((r.status, r.error()), (StatusCode::UNAUTHORIZED, "Google sign-in failed"));

    // Replay of a successful ceremony.
    let s = start(&app, None).await;
    let code = issue(&fake, &s.nonce, ADA);
    assert_eq!(verify(&app, &s, &s.state, &code).await.status, 200);
    assert_eq!(verify(&app, &s, &s.state, &code).await.error(), "unknown or expired ceremony");

    // A passkey ceremony cannot finish a Google sign-in; malformed and unknown inputs.
    let (passkey_ceremony, _) = login_options(&app).await;
    let r = send(&app, post("/api/v1/auth/google/verify", json!({ "ceremony_id": passkey_ceremony, "state": "x", "code": "y" }))).await;
    assert_eq!(r.error(), "unknown or expired ceremony");
    let s = start(&app, None).await;
    assert_eq!(verify(&app, &s, &s.state, "has spaces").await.status, 400);
    let s = start(&app, None).await;
    assert_eq!(verify(&app, &s, &s.state, "4/never-issued").await.status, 401);
    let r = send(&app, post("/api/v1/auth/google/start", json!({ "redirect_uri": "https://evil.example/" }))).await;
    assert_eq!(r.status, 400, "only the configured redirect URIs");
    let r = send(&app, post("/api/v1/auth/google/start", json!({ "redirect_uri": REDIRECT, "email": "ada@uni.example" }))).await;
    assert_eq!(r.status, 400, "strict request bodies");
    assert!(!r.body.to_string().contains("uni.example"));
    let r = send(&app, post("/api/v1/auth/google/start", json!({ "redirect_uri": REDIRECT, "link": true }))).await;
    assert_eq!(r.status, 401, "linking needs a session");

    // Google down: 502, not a sign-in failure.
    *fake.down.lock().unwrap() = true;
    let s = start(&app, None).await;
    let code = issue(&fake, &s.nonce, ADA);
    assert_eq!(verify(&app, &s, &s.state, &code).await.status, StatusCode::BAD_GATEWAY);
}

#[actix_web::test]
async fn google_ceremonies_expire_after_ten_minutes() {
    let fake = Arc::new(FakeGoogle::default());
    let (clock, t) = manual();
    let app = app!(google_state(&fake, clock).await, vec![ORIGIN.into()]);
    let s = start(&app, None).await;
    let code = issue(&fake, &s.nonce, ADA);
    advance_secs(&t, 10 * 60 + 1);
    assert_eq!(verify(&app, &s, &s.state, &code).await.error(), "unknown or expired ceremony");
}

#[actix_web::test]
async fn a_passkey_profile_links_google_for_recovery_and_unlinks_it_safely() {
    let fake = Arc::new(FakeGoogle::default());
    let app = app!(google_state(&fake, manual().0).await, vec![ORIGIN.into()]);
    let mut a = SoftAuthenticator::new();
    let (token, created) = register(&app, &mut a, Some("Ada")).await;

    let s = start(&app, Some(&token)).await;
    let code = issue(&fake, &s.nonce, ADA);
    let r = verify(&app, &s, &s.state, &code).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["profile"]["profile_id"], created["profile_id"], "linked to the signed-in profile");
    assert_eq!(r.body["profile"]["sign_in_methods"], json!({ "passkeys": 1, "google": true }));

    // The passkey device is lost: Google opens the same profile.
    let r = sign_in(&app, &fake, ADA).await;
    assert_eq!(r.body["profile"]["profile_id"], created["profile_id"]);
    assert_eq!(r.body["profile"]["display_name"], "Ada");

    // Another profile cannot take this Google account.
    let (other, _) = register(&app, &mut SoftAuthenticator::new(), None).await;
    let s = start(&app, Some(&other)).await;
    let code = issue(&fake, &s.nonce, ADA);
    assert_eq!(verify(&app, &s, &s.state, &code).await.status, 409);

    // Unlinking keeps a way in: the passkey profile may unlink, a Google-only profile may not.
    let r = authed(&app, Method::DELETE, "/api/v1/profile/google", None, &token).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["sign_in_methods"], json!({ "passkeys": 1, "google": false }));
    assert_eq!(authed(&app, Method::DELETE, "/api/v1/profile/google", None, &token).await.status, 404);
    let google_only = sign_in(&app, &fake, GRACE).await;
    let t = google_only.body["session_token"].as_str().unwrap();
    let r = authed(&app, Method::DELETE, "/api/v1/profile/google", None, t).await;
    assert_eq!(r.status, 409);
    assert!(r.error().contains("add a passkey first"));
}

#[actix_web::test]
async fn a_google_profile_adds_a_passkey_on_a_new_device() {
    let fake = Arc::new(FakeGoogle::default());
    let app = app!(google_state(&fake, manual().0).await, vec![ORIGIN.into()]);
    let r = sign_in(&app, &fake, ADA).await;
    let token = r.body["session_token"].as_str().unwrap().to_string();
    let profile_id = r.body["profile"]["profile_id"].clone();

    assert_eq!(send(&app, post("/api/v1/auth/passkey/add/options", json!({}))).await.status, 401);
    let opts = authed(&app, Method::POST, "/api/v1/auth/passkey/add/options", Some(json!({})), &token).await;
    assert_eq!(opts.status, 200, "{}", opts.body);
    assert_eq!(opts.body["public_key"]["excludeCredentials"], json!([]));
    let (ceremony, challenge) = ceremony_of(&opts.body);
    let mut a = SoftAuthenticator::new();
    a.user_handle = b64url_decode(opts.body["public_key"]["user"]["id"].as_str().unwrap()).unwrap();

    // Another profile's session cannot finish this ceremony (and the attempt spends it).
    let other = sign_in(&app, &fake, GRACE).await;
    let other_token = other.body["session_token"].as_str().unwrap();
    let r = authed(&app, Method::POST, "/api/v1/auth/passkey/add/verify", Some(registration_body(&a, &ceremony, &challenge, ORIGIN)), other_token).await;
    assert_eq!(r.error(), "unknown or expired ceremony");

    let opts = authed(&app, Method::POST, "/api/v1/auth/passkey/add/options", Some(json!({})), &token).await;
    let (ceremony, challenge) = ceremony_of(&opts.body);
    let r = authed(&app, Method::POST, "/api/v1/auth/passkey/add/verify", Some(registration_body(&a, &ceremony, &challenge, ORIGIN)), &token).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["sign_in_methods"], json!({ "passkeys": 1, "google": true }));

    // The new passkey signs in to the same profile, and it is excluded from the next ceremony.
    let r = login(&app, &a).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["profile"]["profile_id"], profile_id);
    let opts = authed(&app, Method::POST, "/api/v1/auth/passkey/add/options", Some(json!({})), &token).await;
    assert_eq!(opts.body["public_key"]["excludeCredentials"][0]["id"], json!(b64url_encode(&a.credential_id)));
    let (ceremony, challenge) = ceremony_of(&opts.body);
    let r = authed(&app, Method::POST, "/api/v1/auth/passkey/add/verify", Some(registration_body(&a, &ceremony, &challenge, ORIGIN)), &token).await;
    assert_eq!(r.status, 409, "the same passkey twice");
}

#[actix_web::test]
async fn without_google_config_the_endpoints_say_so() {
    let app = app!(default_state().await, vec![ORIGIN.into()]);
    let m = send(&app, atest::TestRequest::get().uri("/api/v1/auth/methods")).await;
    assert_eq!(m.body, json!({ "passkey": true, "google": false }));
    let r = send(&app, post("/api/v1/auth/google/start", json!({ "redirect_uri": REDIRECT }))).await;
    assert_eq!((r.status, r.error()), (StatusCode::NOT_FOUND, "Google sign-in is not configured on this relay"));
}
