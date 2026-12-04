//! Account module configuration and shared input validation.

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

#[derive(Debug, Clone)]
pub struct AccountsConfig {
    pub db_path: String,
    pub rp: RelyingParty,
    pub session_idle_secs: u64,
    pub session_max_secs: u64,
    pub weights: RoleWeights,
    pub invites_file: Option<String>,
}

/// Reads the configuration through `get` (the process environment in production, a map in
/// tests). Returns Ok(None) when `RELAY_DB_PATH` is unset: the account module is then disabled.
/// Any other missing or invalid value is an error, so a half-configured module never starts.
pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<AccountsConfig>, String> {
    let var = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let Some(db_path) = var("RELAY_DB_PATH") else {
        return Ok(None);
    };

    let rp_id = var("WEBAUTHN_RP_ID").ok_or("WEBAUTHN_RP_ID is required when RELAY_DB_PATH is set")?;
    if !valid_rp_id(&rp_id) {
        return Err(format!("WEBAUTHN_RP_ID {rp_id:?} must be a lower-case host name without scheme, port or path"));
    }
    let rp_name = var("WEBAUTHN_RP_NAME").unwrap_or_else(|| "Scientific Vote".to_string());
    if rp_name.chars().count() > 64 || rp_name.chars().any(char::is_control) {
        return Err("WEBAUTHN_RP_NAME must be at most 64 printable characters".to_string());
    }

    let origins_raw = var("WEBAUTHN_ORIGINS").ok_or("WEBAUTHN_ORIGINS is required when RELAY_DB_PATH is set")?;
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

    Ok(Some(AccountsConfig {
        db_path,
        rp: RelyingParty { id: rp_id, name: rp_name, origins, require_uv },
        session_idle_secs,
        session_max_secs,
        weights,
        invites_file: var("INVITES_FILE"),
    }))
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
        ("RELAY_DB_PATH", "/data/relay.sqlite3"),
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
    fn disabled_without_db_path() {
        assert!(from_lookup(&lookup(&[])).unwrap().is_none());
        assert!(from_lookup(&lookup(&[("RELAY_DB_PATH", "  ")])).unwrap().is_none());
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
