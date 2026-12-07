//! In-memory sessions and WebAuthn ceremonies. Nothing here is written to disk, so the relay keeps
//! no session timestamps; a restart signs everyone out.

use super::webauthn::b64url_encode;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

/// Monotonic milliseconds. Injectable so tests can move time.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    let origin = Instant::now();
    Arc::new(move || u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX))
}

/// Memory-exhaustion guards.
pub const MAX_SESSIONS: usize = 100_000;
pub const MAX_CEREMONIES: usize = 10_000;
/// A registration or sign-in ceremony must finish within 5 minutes.
pub const CEREMONY_TTL_MS: u64 = 5 * 60 * 1000;
/// A Google sign-in may take longer (account choice, two-step verification at Google).
pub const GOOGLE_CEREMONY_TTL_MS: u64 = 10 * 60 * 1000;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// The only form in which a session token is kept.
pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Session {
    profile_id: String,
    idle_deadline: u64,
    absolute_deadline: u64,
}

pub struct SessionStore {
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    idle_ms: u64,
    max_ms: u64,
    idle_secs: u64,
    clock: Clock,
}

impl SessionStore {
    pub fn new(idle_secs: u64, max_secs: u64, clock: Clock) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            idle_ms: idle_secs.saturating_mul(1000),
            max_ms: max_secs.max(idle_secs).saturating_mul(1000),
            idle_secs,
            clock,
        }
    }

    pub fn idle_secs(&self) -> u64 {
        self.idle_secs
    }

    fn sweep(map: &mut HashMap<[u8; 32], Session>, now: u64) {
        map.retain(|_, s| now < s.idle_deadline && now < s.absolute_deadline);
    }

    /// New bearer token (32 random bytes, base64url). Returns None when the store is full.
    pub fn create(&self, profile_id: &str) -> Option<String> {
        let now = (self.clock)();
        let token = b64url_encode(&random_bytes::<32>());
        let mut map = lock(&self.sessions);
        Self::sweep(&mut map, now);
        if map.len() >= MAX_SESSIONS {
            return None;
        }
        let absolute_deadline = now.saturating_add(self.max_ms);
        map.insert(
            token_hash(&token),
            Session {
                profile_id: profile_id.to_string(),
                idle_deadline: now.saturating_add(self.idle_ms).min(absolute_deadline),
                absolute_deadline,
            },
        );
        Some(token)
    }

    /// Profile id for a live token. Each successful use extends the idle deadline, never beyond
    /// the absolute one. An expired token is removed.
    pub fn validate(&self, token: &str) -> Option<String> {
        let now = (self.clock)();
        let key = token_hash(token);
        let mut map = lock(&self.sessions);
        let session = map.get_mut(&key)?;
        if now >= session.idle_deadline || now >= session.absolute_deadline {
            map.remove(&key);
            return None;
        }
        session.idle_deadline = now.saturating_add(self.idle_ms).min(session.absolute_deadline);
        Some(session.profile_id.clone())
    }

    pub fn revoke(&self, token: &str) -> bool {
        lock(&self.sessions).remove(&token_hash(token)).is_some()
    }

    /// Ends every session of a profile (account deletion). Returns how many were ended.
    pub fn revoke_profile(&self, profile_id: &str) -> usize {
        let mut map = lock(&self.sessions);
        let before = map.len();
        map.retain(|_, s| s.profile_id != profile_id);
        before - map.len()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        lock(&self.sessions).len()
    }

    #[cfg(test)]
    pub fn stored_keys(&self) -> Vec<[u8; 32]> {
        lock(&self.sessions).keys().copied().collect()
    }
}

pub enum CeremonyKind {
    Register { user_handle: [u8; 32], display_name: Option<String> },
    Login,
    /// A further passkey for a signed-in profile (the profile's user handle, so authenticators group them).
    AddPasskey { profile_id: String },
    /// Google sign-in. The ceremony challenge, base64url encoded, is the OAuth `state`. With
    /// `link_profile_id` the Google account is linked to that (signed-in) profile instead of signing in.
    Google { nonce: String, code_verifier: String, redirect_uri: String, link_profile_id: Option<String> },
}

impl CeremonyKind {
    fn ttl_ms(&self) -> u64 {
        match self {
            CeremonyKind::Google { .. } => GOOGLE_CEREMONY_TTL_MS,
            _ => CEREMONY_TTL_MS,
        }
    }
}

pub struct Ceremony {
    pub kind: CeremonyKind,
    pub challenge: [u8; 32],
    deadline: u64,
}

pub struct CeremonyStore {
    ceremonies: Mutex<HashMap<String, Ceremony>>,
    clock: Clock,
}

impl CeremonyStore {
    pub fn new(clock: Clock) -> Self {
        Self { ceremonies: Mutex::new(HashMap::new()), clock }
    }

    /// Starts a ceremony: returns its id (32 hex chars) and a fresh 32-byte challenge, or None when
    /// too many ceremonies are open.
    pub fn begin(&self, kind: CeremonyKind) -> Option<(String, [u8; 32])> {
        let now = (self.clock)();
        let mut map = lock(&self.ceremonies);
        map.retain(|_, c| now < c.deadline);
        if map.len() >= MAX_CEREMONIES {
            return None;
        }
        let id = hex::encode(random_bytes::<16>());
        let challenge = random_bytes::<32>();
        let deadline = now.saturating_add(kind.ttl_ms());
        map.insert(id.clone(), Ceremony { kind, challenge, deadline });
        Some((id, challenge))
    }

    /// Removes and returns a live ceremony. Single use: a second call with the same id, or a call
    /// after the deadline, returns None whatever the outcome of the first attempt.
    pub fn take(&self, id: &str) -> Option<Ceremony> {
        let now = (self.clock)();
        let c = lock(&self.ceremonies).remove(id)?;
        (now < c.deadline).then_some(c)
    }
}

#[cfg(test)]
pub(crate) mod testclock {
    use super::Clock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    /// Manual clock in milliseconds.
    pub fn manual() -> (Clock, Arc<AtomicU64>) {
        let t = Arc::new(AtomicU64::new(1_000));
        let c = t.clone();
        (Arc::new(move || c.load(Ordering::SeqCst)), t)
    }

    pub fn advance_secs(t: &AtomicU64, secs: u64) {
        t.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::testclock::{advance_secs, manual};
    use super::*;

    #[test]
    fn token_is_stored_only_as_its_hash() {
        let (clock, _) = manual();
        let s = SessionStore::new(60, 600, clock);
        let token = s.create("p1").unwrap();
        assert_eq!(token.len(), 43, "32 bytes in base64url");
        assert_eq!(s.stored_keys(), vec![token_hash(&token)]);
        assert_ne!(&token_hash(&token)[..], token.as_bytes());
        assert_eq!(s.validate(&token).as_deref(), Some("p1"));
        assert_eq!(s.validate("not-a-token"), None);
    }

    #[test]
    fn idle_timeout_and_extension() {
        let (clock, t) = manual();
        let s = SessionStore::new(10, 100, clock);
        let token = s.create("p1").unwrap();
        advance_secs(&t, 9);
        assert!(s.validate(&token).is_some(), "used before the idle deadline");
        advance_secs(&t, 9);
        assert!(s.validate(&token).is_some(), "the idle deadline moved with the last use");
        advance_secs(&t, 11);
        assert!(s.validate(&token).is_none(), "idle for longer than 10 s");
        assert_eq!(s.len(), 0, "expired sessions are removed");
    }

    #[test]
    fn absolute_expiry() {
        let (clock, t) = manual();
        let s = SessionStore::new(10, 25, clock);
        let token = s.create("p1").unwrap();
        for _ in 0..3 {
            advance_secs(&t, 8);
            assert!(s.validate(&token).is_some());
        }
        advance_secs(&t, 2); // 26 s after creation, never idle for 10 s
        assert!(s.validate(&token).is_none(), "the absolute lifetime is 25 s");
    }

    #[test]
    fn revoke() {
        let (clock, _) = manual();
        let s = SessionStore::new(60, 600, clock);
        let token = s.create("p1").unwrap();
        assert!(s.revoke(&token));
        assert!(s.validate(&token).is_none());
        assert!(!s.revoke(&token));
    }

    #[test]
    fn revoke_profile_ends_all_its_sessions_only() {
        let (clock, _) = manual();
        let s = SessionStore::new(60, 600, clock);
        let (a1, a2, b) = (s.create("a").unwrap(), s.create("a").unwrap(), s.create("b").unwrap());
        assert_eq!(s.revoke_profile("a"), 2);
        assert!(s.validate(&a1).is_none() && s.validate(&a2).is_none());
        assert_eq!(s.validate(&b).as_deref(), Some("b"));
        assert_eq!(s.revoke_profile("a"), 0);
    }

    #[test]
    fn ceremonies_are_single_use_and_expire() {
        let (clock, t) = manual();
        let c = CeremonyStore::new(clock);
        let (id, challenge) = c.begin(CeremonyKind::Login).unwrap();
        assert_eq!(id.len(), 32);
        let first = c.take(&id).unwrap();
        assert_eq!(first.challenge, challenge);
        assert!(c.take(&id).is_none(), "replay");
        let (id, _) = c.begin(CeremonyKind::Login).unwrap();
        advance_secs(&t, CEREMONY_TTL_MS / 1000 + 1);
        assert!(c.take(&id).is_none(), "expired");
    }

    #[test]
    fn google_ceremonies_live_ten_minutes() {
        let (clock, t) = manual();
        let c = CeremonyStore::new(clock);
        let google = || CeremonyKind::Google { nonce: "n".into(), code_verifier: "v".into(), redirect_uri: "https://a.example/".into(), link_profile_id: None };
        let (id, _) = c.begin(google()).unwrap();
        advance_secs(&t, CEREMONY_TTL_MS / 1000 + 1);
        assert!(c.take(&id).is_some(), "still open after 5 minutes");
        let (id, _) = c.begin(google()).unwrap();
        advance_secs(&t, GOOGLE_CEREMONY_TTL_MS / 1000 + 1);
        assert!(c.take(&id).is_none(), "expired after 10 minutes");
    }
}
