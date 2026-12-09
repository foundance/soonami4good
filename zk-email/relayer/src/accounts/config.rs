//! Account module configuration and shared input validation.

use super::google::{GoogleConfig, DEFAULT_AUTH_ENDPOINT, DEFAULT_JWKS_URI, DEFAULT_TOKEN_ENDPOINT};
use super::webauthn::RelyingParty;
use std::collections::HashSet;

/// Invited roles. Each has a permitted voting weight (`RoleWeights`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Academic,
    ThinkTank,
    Public,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Academic, Role::ThinkTank, Role::Public];

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Academic => "academic",
            Role::ThinkTank => "think_tank",
            Role::Public => "public",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

/// Upper bound for a configured weight; larger values are almost certainly a typo.
pub const MAX_ROLE_WEIGHT: u32 = 1000;

/// Permitted voting weight per invited role: the number of vote units a member with that role
/// may pledge in one panel. Defaults: one unit for every role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleWeights {
    pub academic: u32,
    pub think_tank: u32,
    pub public: u32,
}

impl Default for RoleWeights {
    fn default() -> Self {
        Self { academic: 1, think_tank: 1, public: 1 }
    }
}

impl RoleWeights {
    pub fn get(&self, role: Role) -> u32 {
        match role {
            Role::Academic => self.academic,
            Role::ThinkTank => self.think_tank,
            Role::Public => self.public,
        }
    }

    /// Parses `academic=1,think_tank=1,public=1`. Roles not listed keep the default (1).
    /// Refuses unknown roles, duplicates, and values that are not non-negative integers up to
    /// `MAX_ROLE_WEIGHT`.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut w = Self::default();
        let mut seen = HashSet::new();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, value) = part
                .split_once('=')
                .ok_or_else(|| format!("ROLE_WEIGHTS entry {part:?} must look like role=weight"))?;
            let role = Role::parse(name.trim()).ok_or_else(|| {
                format!("ROLE_WEIGHTS: unknown role {:?} (expected academic, think_tank or public)", name.trim())
            })?;
            if !seen.insert(role) {
                return Err(format!("ROLE_WEIGHTS: role {} listed twice", role.as_str()));
            }
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("ROLE_WEIGHTS: weight for {} must be a non-negative integer", role.as_str()));
            }
            let n: u32 = value
                .parse()
                .map_err(|_| format!("ROLE_WEIGHTS: weight for {} is too large", role.as_str()))?;
            if n > MAX_ROLE_WEIGHT {
                return Err(format!("ROLE_WEIGHTS: weight for {} exceeds {MAX_ROLE_WEIGHT}", role.as_str()));
            }
            match role {
                Role::Academic => w.academic = n,
                Role::ThinkTank => w.think_tank = n,
                Role::Public => w.public = n,
            }
        }
        Ok(w)
    }
}

pub const DEFAULT_SESSION_IDLE_SECS: u64 = 900;
pub const DEFAULT_SESSION_MAX_SECS: u64 = 28_800;

/// A value that must never reach a log (a MongoDB connection string can carry a password).
#[derive(Clone)]
pub struct Redacted(pub String);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Clone)]
pub struct AccountsConfig {
    /// MONGODB_URI: where profiles, invitations, memberships and preferences live.
    pub mongodb_uri: Redacted,
    /// MONGODB_DB (default `scientific_vote`).
    pub mongodb_db: String,
    /// RELAY_SQLITE_IMPORT_PATH: an account SQLite file of an older relay, imported once at startup.
    pub sqlite_import_path: Option<String>,
    pub rp: RelyingParty,
    pub session_idle_secs: u64,
    pub session_max_secs: u64,
    pub weights: RoleWeights,
    pub invites_file: Option<String>,
    /// Google sign-in, enabled by GOOGLE_CLIENT_ID (`google_from_lookup`).
    pub google: Option<GoogleConfig>,
}

/// Reads the configuration through `get` (the process environment in production, a map in
/// tests). Returns Ok(None) when `MONGODB_URI` is unset: the account module is then disabled.
/// Any other missing or invalid value is an error, so a half-configured module never starts.
pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<AccountsConfig>, String> {
    let var = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let Some(mongodb_uri) = var("MONGODB_URI") else {
        if var("RELAY_DB_PATH").is_some() {
            return Err("RELAY_DB_PATH is no longer used: accounts live in MongoDB now. Set MONGODB_URI (and RELAY_SQLITE_IMPORT_PATH to import the old file once)".to_string());
        }
        return Ok(None);
    };
    if !(mongodb_uri.starts_with("mongodb://") || mongodb_uri.starts_with("mongodb+srv://")) {
        return Err("MONGODB_URI must start with mongodb:// or mongodb+srv://".to_string());
    }
    let mongodb_db = var("MONGODB_DB").unwrap_or_else(|| "scientific_vote".to_string());
    if !super::store::valid_db_name(&mongodb_db) {
        return Err("MONGODB_DB must be 1 to 63 letters, digits, underscores or hyphens".to_string());
    }

    let rp_id = var("WEBAUTHN_RP_ID").ok_or("WEBAUTHN_RP_ID is required when MONGODB_URI is set")?;
    if !valid_rp_id(&rp_id) {
        return Err(format!("WEBAUTHN_RP_ID {rp_id:?} must be a lower-case host name without scheme, port or path"));
    }
    let rp_name = var("WEBAUTHN_RP_NAME").unwrap_or_else(|| "Scientific Vote".to_string());
    if rp_name.chars().count() > 64 || rp_name.chars().any(char::is_control) {
        return Err("WEBAUTHN_RP_NAME must be at most 64 printable characters".to_string());
    }

    let origins_raw = var("WEBAUTHN_ORIGINS").ok_or("WEBAUTHN_ORIGINS is required when MONGODB_URI is set")?;
    let mut origins = Vec::new();
    for o in origins_raw.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        if !valid_origin(o) {
            return Err(format!("WEBAUTHN_ORIGINS entry {o:?} is not an origin like https://app.example"));
        }
        let host = origin_host(o);
        if host != rp_id && !host.ends_with(&format!(".{rp_id}")) {
            return Err(format!("WEBAUTHN_ORIGINS entry {o:?} is not on WEBAUTHN_RP_ID {rp_id:?} or a subdomain of it"));
        }
        origins.push(o.to_string());
    }
    if origins.is_empty() {
        return Err("WEBAUTHN_ORIGINS must list at least one origin".to_string());
    }

    let require_uv = match var("WEBAUTHN_USER_VERIFICATION").as_deref() {
        None | Some("required") => true,
        Some("preferred") => false,
        Some(other) => return Err(format!("WEBAUTHN_USER_VERIFICATION must be required or preferred, not {other:?}")),
    };

    let session_idle_secs = parse_secs(var("SESSION_IDLE_SECS"), "SESSION_IDLE_SECS", DEFAULT_SESSION_IDLE_SECS, 60, 86_400)?;
    let session_max_secs =
        parse_secs(var("SESSION_MAX_SECS"), "SESSION_MAX_SECS", DEFAULT_SESSION_MAX_SECS, session_idle_secs, 604_800)?;
    let weights = match var("ROLE_WEIGHTS") {
        Some(spec) => RoleWeights::parse(&spec)?,
        None => RoleWeights::default(),
    };

    let google = google_from_lookup(get, &origins)?;
    Ok(Some(AccountsConfig {
        mongodb_uri: Redacted(mongodb_uri),
        mongodb_db,
        sqlite_import_path: var("RELAY_SQLITE_IMPORT_PATH"),
        rp: RelyingParty { id: rp_id, name: rp_name, origins, require_uv },
        session_idle_secs,
        session_max_secs,
        weights,
        invites_file: var("INVITES_FILE"),
        google,
    }))
}

/// Minimum length of GOOGLE_SUBJECT_KEY (e.g. `openssl rand -hex 32` gives 64 characters).
pub const MIN_GOOGLE_SUBJECT_KEY_LEN: usize = 32;

/// Google sign-in settings. Ok(None) when GOOGLE_CLIENT_ID is unset (Google sign-in is then not
/// offered). Once the client id is set, the client secret, the redirect URIs and the subject key are
/// required, so a half-configured Google sign-in never starts. `app_origins` are the WebAuthn origins:
/// every redirect URI must lead back to one of them, because the app there completes the sign-in.
/// GOOGLE_AUTH_ENDPOINT, GOOGLE_TOKEN_ENDPOINT and GOOGLE_JWKS_URI default to Google's and exist for
/// local tests (http only on a loopback host).
pub fn google_from_lookup(get: &dyn Fn(&str) -> Option<String>, app_origins: &[String]) -> Result<Option<GoogleConfig>, String> {
    let var = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let Some(client_id) = var("GOOGLE_CLIENT_ID") else {
        for k in ["GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URIS", "GOOGLE_SUBJECT_KEY"] {
            if var(k).is_some() {
                return Err(format!("{k} is set but GOOGLE_CLIENT_ID is not: set both, or neither"));
            }
        }
        return Ok(None);
    };
    let printable = |s: &str| s.bytes().all(|b| b.is_ascii_graphic());
    if client_id.len() > 200 || !printable(&client_id) || !client_id.ends_with(".apps.googleusercontent.com") {
        return Err("GOOGLE_CLIENT_ID must be an OAuth client id ending in .apps.googleusercontent.com".to_string());
    }
    let client_secret = var("GOOGLE_CLIENT_SECRET").ok_or("GOOGLE_CLIENT_SECRET is required when GOOGLE_CLIENT_ID is set")?;
    if client_secret.len() < 10 || client_secret.len() > 200 || !printable(&client_secret) {
        return Err("GOOGLE_CLIENT_SECRET must be 10 to 200 printable characters".to_string());
    }
    let subject_key = var("GOOGLE_SUBJECT_KEY").ok_or("GOOGLE_SUBJECT_KEY is required when GOOGLE_CLIENT_ID is set")?;
    if subject_key.len() < MIN_GOOGLE_SUBJECT_KEY_LEN {
        return Err(format!("GOOGLE_SUBJECT_KEY must be at least {MIN_GOOGLE_SUBJECT_KEY_LEN} characters (openssl rand -hex 32)"));
    }
    let raw = var("GOOGLE_REDIRECT_URIS").ok_or("GOOGLE_REDIRECT_URIS is required when GOOGLE_CLIENT_ID is set")?;
    let mut redirect_uris: Vec<String> = Vec::new();
    for uri in raw.split(',').map(str::trim).filter(|u| !u.is_empty()) {
        if !valid_redirect_uri(uri) {
            return Err(format!("GOOGLE_REDIRECT_URIS entry {uri:?} must be an absolute https URL (http only on localhost) without a fragment"));
        }
        let origin = url_origin(uri);
        if !app_origins.iter().any(|o| o == origin) {
            return Err(format!("GOOGLE_REDIRECT_URIS entry {uri:?} is not on one of the WEBAUTHN_ORIGINS (the app completes the sign-in)"));
        }
        if !redirect_uris.iter().any(|u| u == uri) {
            redirect_uris.push(uri.to_string());
        }
    }
    if redirect_uris.is_empty() {
        return Err("GOOGLE_REDIRECT_URIS must list at least one URL".to_string());
    }
    let endpoint = |name: &str, default: &str| -> Result<String, String> {
        match var(name) {
            None => Ok(default.to_string()),
            Some(u) if valid_redirect_uri(&u) => Ok(u),
            Some(u) => Err(format!("{name} {u:?} must be an https URL (http only on a loopback host, for tests)")),
        }
    };
    Ok(Some(GoogleConfig {
        client_id,
        client_secret,
        redirect_uris,
        subject_key: subject_key.into_bytes(),
        auth_endpoint: endpoint("GOOGLE_AUTH_ENDPOINT", DEFAULT_AUTH_ENDPOINT)?,
        token_endpoint: endpoint("GOOGLE_TOKEN_ENDPOINT", DEFAULT_TOKEN_ENDPOINT)?,
        jwks_uri: endpoint("GOOGLE_JWKS_URI", DEFAULT_JWKS_URI)?,
    }))
}

/// `scheme://host[:port]` of an absolute URL (the part before the path).
fn url_origin(u: &str) -> &str {
    let after = u.find("://").map(|i| i + 3).unwrap_or(0);
    match u[after..].find(['/', '?', '#']) {
        Some(i) => &u[..after + i],
        None => u,
    }
}

fn loopback_http(u: &str) -> bool {
    ["http://localhost", "http://127.0.0.1"]
        .iter()
        .any(|p| u.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/', '?'])))
}

/// A URL the relay sends a browser to or calls: https (http only on localhost or 127.0.0.1), a valid
/// origin, printable ASCII, no fragment.
pub fn valid_redirect_uri(u: &str) -> bool {
    u.len() <= 2048
        && u.bytes().all(|b| b.is_ascii_graphic())
        && !u.contains('#')
        && (u.starts_with("https://") || loopback_http(u))
        && valid_origin(url_origin(u))
}

fn parse_secs(raw: Option<String>, name: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let Some(raw) = raw else { return Ok(default.clamp(min, max)) };
    let n: u64 = raw.parse().map_err(|_| format!("{name} must be a whole number of seconds"))?;
    if n < min || n > max {
        return Err(format!("{name} must be between {min} and {max} seconds"));
    }
    Ok(n)
}

/// Lower-case DNS host name (or `localhost`), no scheme, port, path or trailing dot.
pub fn valid_rp_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// `http(s)://host[:port]` with a lower-case host name and nothing after it. No wildcards.
pub fn valid_origin(o: &str) -> bool {
    let rest = match o.strip_prefix("https://").or_else(|| o.strip_prefix("http://")) {
        Some(r) => r,
        None => return false,
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    valid_rp_id(host)
}

fn origin_host(o: &str) -> &str {
    let rest = o.strip_prefix("https://").or_else(|| o.strip_prefix("http://")).unwrap_or(o);
    rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest)
}

/// Origins from `CORS_ALLOWED_ORIGINS` that the account endpoints accept. Unlike the existing GET
/// endpoints, `*` and an empty list never open the account endpoints. Returns the origins and the
/// warnings to log once at startup.
pub fn parse_cors_origins(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut origins = Vec::new();
    let mut warnings = Vec::new();
    for o in raw.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        if o == "*" {
            warnings.push("CORS_ALLOWED_ORIGINS contains '*': not applied to account endpoints".to_string());
        } else if valid_origin(o) {
            if !origins.iter().any(|x| x == o) {
                origins.push(o.to_string());
            }
        } else {
            warnings.push(format!("CORS_ALLOWED_ORIGINS entry {o:?} is not a valid origin; ignored for account endpoints"));
        }
    }
    (origins, warnings)
}

/// Panel ids as used in manifests and URLs: `^[a-z0-9][a-z0-9-]{0,63}$`.
pub fn valid_panel_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Display names are optional labels. At most 64 characters, no control characters, and no '@'
/// so that a panel email address is not stored on the profile by accident. Blank means "none".
pub fn validate_display_name(raw: &str) -> Result<Option<String>, &'static str> {
    let name = raw.trim();
    if name.is_empty() {
        return Ok(None);
    }
    if name.chars().count() > 64 {
        return Err("display_name must be at most 64 characters");
    }
    if name.chars().any(char::is_control) {
        return Err("display_name must not contain control characters");
    }
    if name.contains('@') {
        return Err("display_name must not contain '@' (do not use your panel email address)");
    }
    Ok(Some(name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| map.get(k).cloned()
    }

    const BASE: [(&str, &str); 3] = [
        ("MONGODB_URI", "mongodb://127.0.0.1:27017"),
        ("WEBAUTHN_RP_ID", "vote.example"),
        ("WEBAUTHN_ORIGINS", "https://vote.example, https://app.vote.example:8443"),
    ];

    #[test]
    fn role_weights_defaults_and_overrides() {
        assert_eq!(RoleWeights::parse("").unwrap(), RoleWeights::default());
        assert_eq!(RoleWeights::default(), RoleWeights { academic: 1, think_tank: 1, public: 1 });
        let w = RoleWeights::parse("think_tank=2, public=0").unwrap();
        assert_eq!((w.academic, w.think_tank, w.public), (1, 2, 0));
        assert_eq!(w.get(Role::ThinkTank), 2);
        for bad in ["admin=1", "academic=-1", "academic=1.5", "academic=abc", "academic=", "academic", "academic=1,academic=2", "public=1001"] {
            assert!(RoleWeights::parse(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn disabled_without_mongodb_uri() {
        assert!(from_lookup(&lookup(&[])).unwrap().is_none());
        assert!(from_lookup(&lookup(&[("MONGODB_URI", "  ")])).unwrap().is_none());
    }

    #[test]
    fn the_old_sqlite_variable_alone_is_an_error_not_a_silent_disable() {
        let err = from_lookup(&lookup(&[("RELAY_DB_PATH", "/data/relay.sqlite3")])).unwrap_err();
        assert!(err.contains("MONGODB_URI") && err.contains("RELAY_SQLITE_IMPORT_PATH"));
    }

    #[test]
    fn mongodb_settings_are_validated_and_never_printed() {
        let c = from_lookup(&lookup(&BASE)).unwrap().unwrap();
        assert_eq!(c.mongodb_db, "scientific_vote", "default database name");
        let mut pairs = BASE.to_vec();
        pairs[0] = ("MONGODB_URI", "mongodb://relay:hunter2@127.0.0.1:27017/?authSource=admin");
        pairs.push(("MONGODB_DB", "rational_process"));
        let c = from_lookup(&lookup(&pairs)).unwrap().unwrap();
        assert_eq!(c.mongodb_db, "rational_process");
        assert!(!format!("{c:?}").contains("hunter2"), "the connection string is redacted in Debug output");
        for bad in [("MONGODB_URI", "postgres://x"), ("MONGODB_DB", "a b"), ("MONGODB_DB", "a.b")] {
            let mut pairs = BASE.to_vec();
            pairs.push(bad);
            assert!(from_lookup(&lookup(&pairs)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn enabled_config_parses() {
        let c = from_lookup(&lookup(&BASE)).unwrap().unwrap();
        assert_eq!(c.rp.id, "vote.example");
        assert_eq!(c.rp.origins, ["https://vote.example", "https://app.vote.example:8443"]);
        assert!(c.rp.require_uv, "user verification is required by default");
        assert_eq!((c.session_idle_secs, c.session_max_secs), (900, 28_800));
        assert_eq!(c.weights, RoleWeights::default());
        assert!(c.invites_file.is_none());

        let mut pairs = BASE.to_vec();
        pairs.extend([("WEBAUTHN_USER_VERIFICATION", "preferred"), ("SESSION_IDLE_SECS", "300"), ("ROLE_WEIGHTS", "think_tank=3")]);
        let c = from_lookup(&lookup(&pairs)).unwrap().unwrap();
        assert!(!c.rp.require_uv);
        assert_eq!(c.session_idle_secs, 300);
        assert_eq!(c.weights.think_tank, 3);
    }

    #[test]
    fn enabled_config_refuses_bad_values() {
        let cases: &[(&str, &str)] = &[
            ("WEBAUTHN_RP_ID", ""),
            ("WEBAUTHN_RP_ID", "https://vote.example"),
            ("WEBAUTHN_ORIGINS", ""),
            ("WEBAUTHN_ORIGINS", "*"),
            ("WEBAUTHN_ORIGINS", "https://evil.example"),
            ("WEBAUTHN_ORIGINS", "https://vote.example/path"),
            ("WEBAUTHN_USER_VERIFICATION", "discouraged"),
            ("SESSION_IDLE_SECS", "5"),
            ("SESSION_MAX_SECS", "60"),
            ("ROLE_WEIGHTS", "admin=5"),
        ];
        for (k, v) in cases {
            let mut pairs: Vec<(&str, &str)> = BASE.iter().filter(|(bk, _)| bk != k).copied().collect();
            pairs.push((k, v));
            assert!(from_lookup(&lookup(&pairs)).is_err(), "{k}={v:?} must be refused");
        }
    }

    const GOOGLE: [(&str, &str); 4] = [
        ("GOOGLE_CLIENT_ID", "1234-abc.apps.googleusercontent.com"),
        ("GOOGLE_CLIENT_SECRET", "placeholder-secret-for-tests"),
        ("GOOGLE_REDIRECT_URIS", "https://vote.example/app/, https://app.vote.example:8443/Scientific_Vote_App.html"),
        ("GOOGLE_SUBJECT_KEY", "0123456789abcdef0123456789abcdef"),
    ];

    #[test]
    fn google_sign_in_is_off_without_a_client_id_and_complete_with_one() {
        let c = from_lookup(&lookup(&BASE)).unwrap().unwrap();
        assert!(c.google.is_none(), "no GOOGLE_CLIENT_ID: Google sign-in is not offered");

        let mut pairs = BASE.to_vec();
        pairs.extend(GOOGLE);
        let g = from_lookup(&lookup(&pairs)).unwrap().unwrap().google.unwrap();
        assert_eq!(g.redirect_uris, ["https://vote.example/app/", "https://app.vote.example:8443/Scientific_Vote_App.html"]);
        assert_eq!(g.token_endpoint, "https://oauth2.googleapis.com/token");
        assert_eq!(g.jwks_uri, "https://www.googleapis.com/oauth2/v3/certs");
        let debug = format!("{g:?}");
        assert!(!debug.contains("placeholder-secret-for-tests") && !debug.contains("0123456789abcdef0123456789abcdef"), "{debug}");

        // Loopback endpoints for local tests.
        pairs.push(("GOOGLE_TOKEN_ENDPOINT", "http://127.0.0.1:9999/token"));
        assert_eq!(from_lookup(&lookup(&pairs)).unwrap().unwrap().google.unwrap().token_endpoint, "http://127.0.0.1:9999/token");
    }

    #[test]
    fn half_configured_google_sign_in_is_refused() {
        // A Google setting without the client id.
        let mut pairs = BASE.to_vec();
        pairs.push(("GOOGLE_SUBJECT_KEY", "0123456789abcdef0123456789abcdef"));
        assert!(from_lookup(&lookup(&pairs)).is_err());

        let cases: &[(&str, &str)] = &[
            ("GOOGLE_CLIENT_ID", "not-a-client-id"),
            ("GOOGLE_CLIENT_SECRET", ""),
            ("GOOGLE_CLIENT_SECRET", "short"),
            ("GOOGLE_SUBJECT_KEY", "too-short"),
            ("GOOGLE_REDIRECT_URIS", ""),
            ("GOOGLE_REDIRECT_URIS", "https://evil.example/app/"),
            ("GOOGLE_REDIRECT_URIS", "http://vote.example/app/"),
            ("GOOGLE_REDIRECT_URIS", "https://vote.example/app/#frag"),
            ("GOOGLE_TOKEN_ENDPOINT", "http://oauth2.googleapis.com/token"),
            ("GOOGLE_JWKS_URI", "ftp://keys.example/certs"),
        ];
        for (k, v) in cases {
            let mut pairs: Vec<(&str, &str)> = BASE.to_vec();
            pairs.extend(GOOGLE.iter().filter(|(gk, _)| gk != k).copied());
            pairs.push((k, v));
            assert!(from_lookup(&lookup(&pairs)).is_err(), "{k}={v:?} must be refused");
        }
        assert!(valid_redirect_uri("http://localhost:8080/Scientific_Vote_App.html"));
        assert!(!valid_redirect_uri("http://localhost.evil.example/"));
        assert_eq!(url_origin("https://a.example:8443/x/y?z"), "https://a.example:8443");
    }

    #[test]
    fn cors_origins_never_include_wildcards() {
        let (o, w) = parse_cors_origins("*");
        assert!(o.is_empty());
        assert_eq!(w.len(), 1);
        let (o, w) = parse_cors_origins("https://a.example, *, https://a.example, not-an-origin, http://localhost:8080");
        assert_eq!(o, ["https://a.example", "http://localhost:8080"]);
        assert_eq!(w.len(), 2);
        assert!(parse_cors_origins("").0.is_empty());
    }

    #[test]
    fn panel_ids_and_display_names() {
        assert!(valid_panel_id("ai-2026-q4"));
        for bad in ["", "-ai", "AI-2026", "ai_2026", "ai 2026", "../x", &"a".repeat(65)] {
            assert!(!valid_panel_id(bad), "{bad:?}");
        }
        assert_eq!(validate_display_name("  Ada  ").unwrap().as_deref(), Some("Ada"));
        assert_eq!(validate_display_name("   ").unwrap(), None);
        assert!(validate_display_name("ada@uni.example").is_err());
        assert!(validate_display_name("a\u{7}b").is_err());
        assert!(validate_display_name(&"x".repeat(65)).is_err());
    }
}
