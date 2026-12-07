//! Google sign-in: a recoverable profile that follows the member to a new phone, laptop or tablet.
//!
//! OpenID Connect authorization code flow with PKCE. The relay is the confidential client: the
//! client secret (`GOOGLE_CLIENT_SECRET`) stays on the relay, and the app never holds a client secret
//! or a client id (the relay builds the authorization URL). Design and privacy:
//! zk-email/docs/13_GOOGLE_SIGN_IN_AND_RECOVERY.md.
//!
//! * Scope `openid` only. Google then returns an account number (`sub`) and no email address, name,
//!   picture or hosted domain. Only iss, aud, azp, sub, exp, iat and nonce are deserialized
//!   (`IdTokenClaims`); anything else Google might add (email, hd, name) is skipped by the parser, so
//!   it cannot be stored or logged.
//! * The relay stores only HMAC-SHA256(GOOGLE_SUBJECT_KEY, issuer and sub) next to the profile
//!   (`subject_hash`). A copy of the database without the key does not reveal which Google account
//!   a profile belongs to.
//! * Binding: `state` ties Google's redirect to the ceremony, `nonce` ties the ID token to it, PKCE
//!   ties the authorization code to it, and the ceremony id, which the app keeps in sessionStorage and
//!   never puts in a URL, must be presented with the code. A leaked authorization URL alone cannot be
//!   completed in another browser.
//! * The ID token comes straight from Google's token endpoint over TLS and its RS256 signature is
//!   still checked against Google's published keys (cached, refreshed on an unknown key id).

use super::sessions::{random_bytes, Clock};
use super::webauthn::{b64url_decode, b64url_encode, ct_eq};
use hmac::{Hmac, Mac};
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GOOGLE_ISSUER_BARE: &str = "accounts.google.com";
pub const DEFAULT_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_JWKS_URI: &str = "https://www.googleapis.com/oauth2/v3/certs";
/// Accepted clock difference between Google and the relay.
pub const CLOCK_SKEW_SECS: u64 = 120;
/// Largest token-endpoint or key-set response read.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Largest ID token accepted.
pub const MAX_ID_TOKEN_LEN: usize = 8 * 1024;
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Key-set cache lifetime when Google sends no usable Cache-Control (and the upper bound otherwise).
const DEFAULT_KEYS_TTL_MS: u64 = 60 * 60 * 1000;
const MAX_KEYS_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// An unknown key id refreshes the key set at most this often.
const MIN_REFRESH_INTERVAL_MS: u64 = 60 * 1000;
/// Domain separation for the stored hash of the Google account number.
const SUBJECT_HASH_DOMAIN: &[u8] = b"scientific-vote/google-oidc-subject/v1";

/// Relay configuration of Google sign-in (`config::google_from_lookup`). Debug output never shows
/// the client secret or the subject key.
#[derive(Clone)]
pub struct GoogleConfig {
    pub client_id: String,
    pub client_secret: String,
    /// Exact redirect URIs the app may ask for; each must also be registered with Google.
    pub redirect_uris: Vec<String>,
    pub subject_key: Vec<u8>,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

impl fmt::Debug for GoogleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_uris", &self.redirect_uris)
            .field("subject_key", &"<redacted>")
            .field("auth_endpoint", &self.auth_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("jwks_uri", &self.jwks_uri)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleError {
    /// Google could not be reached or answered with something unusable: 502, retry later.
    Unavailable(&'static str),
    /// The code, token or claims were refused: one generic 401 for the browser.
    Rejected(&'static str),
}

impl fmt::Display for GoogleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GoogleError::Unavailable(s) => write!(f, "Google unavailable: {s}"),
            GoogleError::Rejected(s) => write!(f, "Google sign-in refused: {s}"),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Authorization request
// ---------------------------------------------------------------------------------------

/// Percent-encoding for query values: everything but RFC 3986 unreserved characters.
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// PKCE S256 code challenge for a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    b64url_encode(&Sha256::digest(verifier.as_bytes()))
}

/// A fresh PKCE verifier (43 base64url characters, 256 bits) and a fresh nonce.
pub fn new_verifier_and_nonce() -> (String, String) {
    (b64url_encode(&random_bytes::<32>()), b64url_encode(&random_bytes::<32>()))
}

/// The URL the app opens. Scope `openid` only; `prompt=select_account` lets a member pick the
/// Google account they linked when a browser holds several.
pub fn authorization_url(cfg: &GoogleConfig, redirect_uri: &str, state: &str, nonce: &str, code_challenge: &str) -> String {
    let params = [
        ("client_id", cfg.client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", state),
        ("nonce", nonce),
        ("code_challenge", code_challenge),
        ("code_challenge_method", "S256"),
        ("prompt", "select_account"),
        ("access_type", "online"),
        ("include_granted_scopes", "false"),
    ];
    let query: Vec<String> = params.iter().map(|(k, v)| format!("{k}={}", query_escape(v))).collect();
    let sep = if cfg.auth_endpoint.contains('?') { '&' } else { '?' };
    format!("{}{sep}{}", cfg.auth_endpoint, query.join("&"))
}

// ---------------------------------------------------------------------------------------
// ID token: structure, signature and claims
// ---------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// The only claims the relay reads. Unknown claims (email, hd, name, picture) are not deserialized.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct IdTokenClaims {
    pub iss: String,
    pub aud: Audience,
    #[serde(default)]
    pub azp: Option<String>,
    pub sub: String,
    pub exp: u64,
    pub iat: u64,
    #[serde(default)]
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, id: &str) -> bool {
        match self {
            Audience::One(a) => a == id,
            Audience::Many(list) => list.iter().any(|a| a == id),
        }
    }

    fn len(&self) -> usize {
        match self {
            Audience::One(_) => 1,
            Audience::Many(list) => list.len(),
        }
    }
}

/// A compact JWS split into its parts: the key id, the signing input, the signature and the decoded
/// payload. Only RS256 with a key id is accepted (no `none`, no HMAC, no embedded keys).
pub struct SignedToken {
    pub kid: String,
    pub signing_input: Vec<u8>,
    pub signature: Vec<u8>,
    pub payload: Vec<u8>,
}

pub fn split_id_token(token: &str) -> Result<SignedToken, GoogleError> {
    let bad = GoogleError::Rejected("malformed ID token");
    if token.is_empty() || token.len() > MAX_ID_TOKEN_LEN {
        return Err(bad);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(bad);
    };
    let header: JwtHeader = serde_json::from_slice(&b64url_decode(h).map_err(|_| bad)?).map_err(|_| bad)?;
    if header.alg != "RS256" {
        return Err(GoogleError::Rejected("ID token algorithm must be RS256"));
    }
    let kid = header.kid.filter(|k| !k.is_empty() && k.len() <= 256).ok_or(bad)?;
    Ok(SignedToken {
        kid,
        signing_input: format!("{h}.{p}").into_bytes(),
        signature: b64url_decode(s).map_err(|_| bad)?,
        payload: b64url_decode(p).map_err(|_| bad)?,
    })
}

/// One RSA signing key from a JWK set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKey {
    pub kid: String,
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(rename = "use", default)]
    usage: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

fn strip_leading_zeros(mut v: Vec<u8>) -> Vec<u8> {
    let zeros = v.iter().take_while(|b| **b == 0).count();
    v.drain(..zeros);
    v
}

/// RSA signature keys of a JWK set (`{"keys": [...]}`). Keys for other algorithms or uses, and RSA
/// moduli shorter than 2048 bits, are skipped.
pub fn parse_jwks(json: &[u8]) -> Result<Vec<RsaKey>, GoogleError> {
    let set: JwkSet = serde_json::from_slice(json).map_err(|_| GoogleError::Unavailable("malformed key set"))?;
    let mut keys = Vec::new();
    for k in set.keys {
        if k.kty != "RSA" || k.alg.as_deref().is_some_and(|a| a != "RS256") || k.usage.as_deref().is_some_and(|u| u != "sig") {
            continue;
        }
        let (Some(kid), Some(n), Some(e)) = (k.kid, k.n, k.e) else { continue };
        let (Ok(n), Ok(e)) = (b64url_decode(&n), b64url_decode(&e)) else { continue };
        let (n, e) = (strip_leading_zeros(n), strip_leading_zeros(e));
        if n.len() < 256 || n.len() > 1024 || e.is_empty() || e.len() > 8 {
            continue;
        }
        keys.push(RsaKey { kid, n, e });
    }
    if keys.is_empty() {
        return Err(GoogleError::Unavailable("the key set holds no RS256 key"));
    }
    Ok(keys)
}

/// RSASSA-PKCS1-v1_5 with SHA-256 (ring; moduli of 2048 to 8192 bits).
pub fn verify_rs256(key: &RsaKey, signing_input: &[u8], signature: &[u8]) -> Result<(), GoogleError> {
    RsaPublicKeyComponents { n: &key.n, e: &key.e }
        .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
        .map_err(|_| GoogleError::Rejected("ID token signature does not verify"))
}

/// Verifies the token's signature with the key named by its key id and decodes the claims the relay
/// reads. The claims still need `validate_claims`.
pub fn verify_with_keys(token: &SignedToken, keys: &[RsaKey]) -> Result<IdTokenClaims, GoogleError> {
    let key = keys.iter().find(|k| k.kid == token.kid).ok_or(GoogleError::Rejected("unknown ID token key id"))?;
    verify_rs256(key, &token.signing_input, &token.signature)?;
    serde_json::from_slice(&token.payload).map_err(|_| GoogleError::Rejected("malformed ID token claims"))
}

/// Checks issuer, audience, authorized party, expiry, issue time, nonce and the subject's form.
/// Returns the subject (Google's account number), which the caller hashes and then drops.
pub fn validate_claims(claims: &IdTokenClaims, client_id: &str, nonce: &str, now_secs: u64) -> Result<String, GoogleError> {
    if claims.iss != GOOGLE_ISSUER && claims.iss != GOOGLE_ISSUER_BARE {
        return Err(GoogleError::Rejected("wrong issuer"));
    }
    if !claims.aud.contains(client_id) {
        return Err(GoogleError::Rejected("wrong audience"));
    }
    match &claims.azp {
        Some(azp) if azp != client_id => return Err(GoogleError::Rejected("wrong authorized party")),
        None if claims.aud.len() > 1 => return Err(GoogleError::Rejected("several audiences without an authorized party")),
        _ => {}
    }
    if claims.exp.saturating_add(CLOCK_SKEW_SECS) <= now_secs {
        return Err(GoogleError::Rejected("ID token expired"));
    }
    if claims.iat > now_secs.saturating_add(CLOCK_SKEW_SECS) {
        return Err(GoogleError::Rejected("ID token issued in the future"));
    }
    match &claims.nonce {
        Some(n) if ct_eq(n.as_bytes(), nonce.as_bytes()) => {}
        _ => return Err(GoogleError::Rejected("nonce mismatch")),
    }
    let sub = &claims.sub;
    if sub.is_empty() || sub.len() > 255 || !sub.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(GoogleError::Rejected("malformed subject"));
    }
    Ok(sub.clone())
}

/// HMAC-SHA256(key, domain || 0 || issuer || 0 || sub): the only form in which a Google account is
/// stored. Both issuer spellings map to one value.
pub fn subject_hash(key: &[u8], sub: &str) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(SUBJECT_HASH_DOMAIN);
    mac.update(&[0]);
    mac.update(GOOGLE_ISSUER.as_bytes());
    mac.update(&[0]);
    mac.update(sub.as_bytes());
    mac.finalize().into_bytes().into()
}

pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `max-age` of a Cache-Control value, in milliseconds, capped at 24 hours.
pub fn cache_max_age_ms(cache_control: Option<&str>) -> u64 {
    cache_control
        .and_then(|v| v.split(',').map(str::trim).find_map(|d| d.strip_prefix("max-age=")))
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.saturating_mul(1000).min(MAX_KEYS_TTL_MS))
        .filter(|ms| *ms > 0)
        .unwrap_or(DEFAULT_KEYS_TTL_MS)
}

// ---------------------------------------------------------------------------------------
// Identity provider: the network part, behind a trait so route tests can stand in for Google
// ---------------------------------------------------------------------------------------

pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

pub struct CodeExchange<'a> {
    pub code: &'a str,
    pub code_verifier: &'a str,
    pub redirect_uri: &'a str,
}

pub trait IdentityProvider: Send + Sync {
    /// Exchanges an authorization code for an ID token. The access token Google also returns is
    /// dropped unread.
    fn exchange_code<'a>(&'a self, req: CodeExchange<'a>) -> LocalBoxFuture<'a, Result<String, GoogleError>>;
    /// Checks the ID token's signature against the provider's keys and decodes its claims.
    fn verified_claims<'a>(&'a self, id_token: &'a str) -> LocalBoxFuture<'a, Result<IdTokenClaims, GoogleError>>;
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

struct KeyCache {
    keys: Vec<RsaKey>,
    expires_ms: u64,
    fetched_ms: Option<u64>,
}

/// Google over HTTPS (rustls with ring, Mozilla roots compiled in; no system certificate store).
pub struct GoogleHttp {
    http: reqwest::Client,
    client_id: String,
    client_secret: String,
    token_endpoint: String,
    jwks_uri: String,
    cache: Mutex<KeyCache>,
    clock: Clock,
}

impl GoogleHttp {
    pub fn new(cfg: &GoogleConfig, clock: Clock) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("scientific-vote-relay")
            .build()
            .map_err(|e| format!("cannot build the HTTPS client for Google sign-in: {e}"))?;
        Ok(Self {
            http,
            client_id: cfg.client_id.clone(),
            client_secret: cfg.client_secret.clone(),
            token_endpoint: cfg.token_endpoint.clone(),
            jwks_uri: cfg.jwks_uri.clone(),
            cache: Mutex::new(KeyCache { keys: Vec::new(), expires_ms: 0, fetched_ms: None }),
            clock,
        })
    }

    fn cached_key_set(&self, kid: &str) -> Option<Vec<RsaKey>> {
        let now = (self.clock)();
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let fresh = now < cache.expires_ms;
        let knows_kid = cache.keys.iter().any(|k| k.kid == kid);
        let may_refresh = cache.fetched_ms.map_or(true, |t| now.saturating_sub(t) >= MIN_REFRESH_INTERVAL_MS);
        if fresh && (knows_kid || !may_refresh) {
            Some(cache.keys.clone())
        } else {
            None
        }
    }

    async fn fetch_key_set(&self) -> Result<Vec<RsaKey>, GoogleError> {
        let resp = self.http.get(&self.jwks_uri).send().await.map_err(|_| GoogleError::Unavailable("key set unreachable"))?;
        if !resp.status().is_success() {
            return Err(GoogleError::Unavailable("key set request failed"));
        }
        let ttl = cache_max_age_ms(resp.headers().get(reqwest::header::CACHE_CONTROL).and_then(|v| v.to_str().ok()));
        let keys = parse_jwks(&read_limited(resp).await?)?;
        let now = (self.clock)();
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        *cache = KeyCache { keys: keys.clone(), expires_ms: now.saturating_add(ttl), fetched_ms: Some(now) };
        Ok(keys)
    }
}

async fn read_limited(mut resp: reqwest::Response) -> Result<Vec<u8>, GoogleError> {
    if resp.content_length().is_some_and(|n| n > MAX_RESPONSE_BYTES as u64) {
        return Err(GoogleError::Unavailable("response too large"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| GoogleError::Unavailable("response interrupted"))? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(GoogleError::Unavailable("response too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl IdentityProvider for GoogleHttp {
    fn exchange_code<'a>(&'a self, req: CodeExchange<'a>) -> LocalBoxFuture<'a, Result<String, GoogleError>> {
        Box::pin(async move {
            let form = [
                ("grant_type", "authorization_code"),
                ("code", req.code),
                ("redirect_uri", req.redirect_uri),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("code_verifier", req.code_verifier),
            ];
            let resp = self
                .http
                .post(&self.token_endpoint)
                .header(reqwest::header::ACCEPT, "application/json")
                .form(&form)
                .send()
                .await
                .map_err(|_| GoogleError::Unavailable("token endpoint unreachable"))?;
            let status = resp.status();
            if status.is_server_error() {
                return Err(GoogleError::Unavailable("token endpoint failed"));
            }
            if !status.is_success() {
                // invalid_grant and friends: a wrong, reused or expired code, or a PKCE mismatch.
                return Err(GoogleError::Rejected("authorization code refused"));
            }
            let body = read_limited(resp).await?;
            let parsed: TokenResponse = serde_json::from_slice(&body).map_err(|_| GoogleError::Unavailable("malformed token response"))?;
            Ok(parsed.id_token)
        })
    }

    fn verified_claims<'a>(&'a self, id_token: &'a str) -> LocalBoxFuture<'a, Result<IdTokenClaims, GoogleError>> {
        Box::pin(async move {
            let token = split_id_token(id_token)?;
            let keys = match self.cached_key_set(&token.kid) {
                Some(keys) => keys,
                None => self.fetch_key_set().await?,
            };
            verify_with_keys(&token, &keys)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "test-client.apps.googleusercontent.com";

    // RS256 fixtures made once with node:crypto (generateKeyPairSync("rsa", { modulusLength: 2048 }));
    // the private key was discarded. Claims: iss https://accounts.google.com, aud and azp CLIENT,
    // sub "110248495921238986420", iat 1765000000, exp 1765003600, nonce "fixture-nonce", plus email,
    // email_verified, hd and name, which the relay must never read.
    const FIXTURE_JWKS: &str = include_str!("testdata/google-jwks.json");
    const FIXTURE_TOKEN: &str = include_str!("testdata/google-id-token.txt");
    const FIXTURE_OTHER_KEY_TOKEN: &str = include_str!("testdata/google-id-token-other-key.txt");

    fn claims(nonce: &str) -> IdTokenClaims {
        IdTokenClaims {
            iss: GOOGLE_ISSUER.into(),
            aud: Audience::One(CLIENT.into()),
            azp: Some(CLIENT.into()),
            sub: "110248495921238986420".into(),
            exp: 2_000,
            iat: 1_000,
            nonce: Some(nonce.into()),
        }
    }

    #[test]
    fn fixture_token_verifies_and_only_the_needed_claims_are_read() {
        let keys = parse_jwks(FIXTURE_JWKS.as_bytes()).unwrap();
        assert_eq!(keys.len(), 1, "the HS256 and short keys in the fixture set are skipped");
        let token = split_id_token(FIXTURE_TOKEN.trim()).unwrap();
        let c = verify_with_keys(&token, &keys).unwrap();
        assert_eq!(c.sub, "110248495921238986420");
        assert_eq!(c.nonce.as_deref(), Some("fixture-nonce"));
        let payload = String::from_utf8(token.payload.clone()).unwrap();
        assert!(payload.contains("\"email\"") && payload.contains("\"hd\""), "the fixture carries email and hd");
        let debug = format!("{c:?}");
        assert!(!debug.contains('@') && !debug.contains("uni.example"), "email and hd are never deserialized: {debug}");
        assert_eq!(validate_claims(&c, CLIENT, "fixture-nonce", 1_765_000_100).unwrap(), "110248495921238986420");
    }

    #[test]
    fn tampered_or_foreign_tokens_are_refused() {
        let keys = parse_jwks(FIXTURE_JWKS.as_bytes()).unwrap();
        let raw = FIXTURE_TOKEN.trim();
        let (h, rest) = raw.split_once('.').unwrap();
        let (p, s) = rest.split_once('.').unwrap();

        // A changed payload no longer matches the signature.
        let mut claims: serde_json::Value = serde_json::from_slice(&b64url_decode(p).unwrap()).unwrap();
        claims["sub"] = serde_json::json!("999");
        let forged = format!("{h}.{}.{s}", b64url_encode(claims.to_string().as_bytes()));
        assert_eq!(verify_with_keys(&split_id_token(&forged).unwrap(), &keys), Err(GoogleError::Rejected("ID token signature does not verify")));

        // Signed by a key that is not in the set, under the same key id.
        assert!(verify_with_keys(&split_id_token(FIXTURE_OTHER_KEY_TOKEN.trim()).unwrap(), &keys).is_err());

        // alg none, HS256 and a missing key id are refused before any key is looked at.
        for header in [r#"{"alg":"none","kid":"k"}"#, r#"{"alg":"HS256","kid":"k"}"#, r#"{"alg":"RS256"}"#] {
            let t = format!("{}.{p}.{s}", b64url_encode(header.as_bytes()));
            assert!(split_id_token(&t).is_err(), "{header}");
        }
        for bad in ["", "a.b", "a.b.c.d", "!!.!!.!!", &"a".repeat(MAX_ID_TOKEN_LEN + 1)] {
            assert!(split_id_token(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn claims_are_checked() {
        let now = 1_500;
        assert_eq!(validate_claims(&claims("n1"), CLIENT, "n1", now).unwrap(), "110248495921238986420");
        let bare = IdTokenClaims { iss: "accounts.google.com".into(), ..claims("n1") };
        assert!(validate_claims(&bare, CLIENT, "n1", now).is_ok(), "both issuer spellings are Google's");

        let cases: Vec<(IdTokenClaims, &str)> = vec![
            (IdTokenClaims { iss: "https://evil.example".into(), ..claims("n1") }, "wrong issuer"),
            (IdTokenClaims { aud: Audience::One("other.apps.googleusercontent.com".into()), ..claims("n1") }, "wrong audience"),
            (IdTokenClaims { azp: Some("other".into()), ..claims("n1") }, "wrong authorized party"),
            (IdTokenClaims { aud: Audience::Many(vec![CLIENT.into(), "x".into()]), azp: None, ..claims("n1") }, "several audiences without an authorized party"),
            (IdTokenClaims { exp: now - CLOCK_SKEW_SECS, ..claims("n1") }, "ID token expired"),
            (IdTokenClaims { iat: now + CLOCK_SKEW_SECS + 1, ..claims("n1") }, "ID token issued in the future"),
            (IdTokenClaims { nonce: None, ..claims("n1") }, "nonce mismatch"),
            (claims("n2"), "nonce mismatch"),
            (IdTokenClaims { sub: String::new(), ..claims("n1") }, "malformed subject"),
            (IdTokenClaims { sub: "a b".into(), ..claims("n1") }, "malformed subject"),
        ];
        for (c, why) in cases {
            assert_eq!(validate_claims(&c, CLIENT, "n1", now), Err(GoogleError::Rejected(why)), "{c:?}");
        }
        let within_skew = IdTokenClaims { exp: now - CLOCK_SKEW_SECS + 1, ..claims("n1") };
        assert!(validate_claims(&within_skew, CLIENT, "n1", now).is_ok());
    }

    #[test]
    fn subject_hash_is_keyed_and_stable() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let a = subject_hash(&k1, "110248495921238986420");
        assert_eq!(a, subject_hash(&k1, "110248495921238986420"));
        assert_ne!(a, subject_hash(&k2, "110248495921238986420"), "another key gives another value");
        assert_ne!(a, subject_hash(&k1, "110248495921238986421"));
        let plain: [u8; 32] = Sha256::digest(b"110248495921238986420").into();
        assert_ne!(a, plain, "not a plain hash a database copy could be checked against");
    }

    #[test]
    fn authorization_url_asks_for_openid_only() {
        let cfg = GoogleConfig {
            client_id: CLIENT.into(),
            client_secret: "never-in-a-url".into(),
            redirect_uris: vec!["https://vote.example/app/".into()],
            subject_key: vec![7; 32],
            auth_endpoint: DEFAULT_AUTH_ENDPOINT.into(),
            token_endpoint: DEFAULT_TOKEN_ENDPOINT.into(),
            jwks_uri: DEFAULT_JWKS_URI.into(),
        };
        let (verifier, nonce) = new_verifier_and_nonce();
        assert_eq!(verifier.len(), 43);
        let challenge = pkce_challenge(&verifier);
        let url = authorization_url(&cfg, "https://vote.example/app/?x=1", "st/ate", &nonce, &challenge);
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?client_id=test-client.apps.googleusercontent.com&"));
        for part in [
            "redirect_uri=https%3A%2F%2Fvote.example%2Fapp%2F%3Fx%3D1",
            "response_type=code",
            "scope=openid&",
            "state=st%2Fate",
            "code_challenge_method=S256",
            "prompt=select_account",
        ] {
            assert!(url.contains(part), "{part} missing in {url}");
        }
        assert!(url.contains(&format!("code_challenge={challenge}")));
        assert!(!url.contains("email") && !url.contains("profile") && !url.contains("never-in-a-url"), "{url}");
        assert!(!format!("{cfg:?}").contains("never-in-a-url"), "Debug redacts the client secret");
        // RFC 7636 appendix B example.
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn key_cache_lifetime_from_cache_control() {
        assert_eq!(cache_max_age_ms(Some("public, max-age=21600, must-revalidate, no-transform")), 21_600_000);
        assert_eq!(cache_max_age_ms(Some("max-age=999999")), MAX_KEYS_TTL_MS);
        assert_eq!(cache_max_age_ms(Some("no-cache")), DEFAULT_KEYS_TTL_MS);
        assert_eq!(cache_max_age_ms(None), DEFAULT_KEYS_TTL_MS);
    }
}
