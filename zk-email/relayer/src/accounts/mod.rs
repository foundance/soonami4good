//! Account module: Google and passkey (WebAuthn) sign-in, profiles, invitations and pledges.
//!
//! Step 1 of the agreed app flow (sign in, vote, seal and cast, then results). Signing in creates an
//! account session. It never says which seat or lane a member holds, and nothing here receives or
//! stores the voter secret, a seat, an identity commitment, a nullifier, a challenge id or a ballot:
//! request bodies are parsed with `deny_unknown_fields`, and the MongoDB documents have no field for
//! any of them (`store::tests::documents_have_no_linkable_fields`). Design and privacy limits:
//! zk-email/docs/11_ACCOUNTS_PLEDGES_AND_PRIVACY.md. Google sign-in, the recoverable profile that
//! follows a member to a new device: zk-email/docs/13_GOOGLE_SIGN_IN_AND_RECOVERY.md.
//!
//! The module is enabled only when `MONGODB_URI` is set (`config::from_lookup`). The challenge
//! broker, the worker push path and `WORKER_SECRET` handling in main.rs do not depend on it.

pub mod cbor;
pub mod config;
pub mod google;
pub mod import_sqlite;
pub mod kyc;
pub mod routes;
pub mod sessions;
pub mod store;
pub mod webauthn;

#[cfg(test)]
mod tests;

use actix_cors::Cors;
use actix_web::http::{header, Method};
use actix_web::{middleware, web};
use config::{AccountsConfig, RoleWeights};
use google::{GoogleConfig, GoogleHttp, IdentityProvider};
use sessions::{CeremonyStore, Clock, SessionStore};
use store::Store;
use webauthn::RelyingParty;

/// Largest accepted JSON request body on the account endpoints.
pub const MAX_JSON_BODY: usize = 16 * 1024;
/// How long a browser may cache an account preflight answer.
pub const CORS_MAX_AGE_SECS: usize = 600;

/// Shared state of the account endpoints. Build it once (outside the per-worker app factory) so every
/// worker sees the same sessions and ceremonies.
pub struct AccountsState {
    pub store: Store,
    pub sessions: SessionStore,
    pub ceremonies: CeremonyStore,
    pub rp: RelyingParty,
    pub weights: RoleWeights,
    /// Google sign-in, when GOOGLE_CLIENT_ID is configured.
    pub google: Option<GoogleState>,
}

/// Google sign-in settings and the identity provider (Google over HTTPS; a stand-in in tests).
pub struct GoogleState {
    pub config: GoogleConfig,
    pub idp: Box<dyn IdentityProvider>,
}

impl AccountsState {
    pub fn new(
        store: Store,
        rp: RelyingParty,
        weights: RoleWeights,
        session_idle_secs: u64,
        session_max_secs: u64,
        clock: Clock,
    ) -> Self {
        Self {
            store,
            sessions: SessionStore::new(session_idle_secs, session_max_secs, clock.clone()),
            ceremonies: CeremonyStore::new(clock),
            rp,
            weights,
            google: None,
        }
    }

    pub fn with_google(mut self, config: GoogleConfig, idp: Box<dyn IdentityProvider>) -> Self {
        self.google = Some(GoogleState { config, idp });
        self
    }

    pub fn from_config(store: Store, config: &AccountsConfig, clock: Clock) -> Result<Self, String> {
        let state = Self::new(store, config.rp.clone(), config.weights, config.session_idle_secs, config.session_max_secs, clock.clone());
        Ok(match &config.google {
            Some(g) => {
                let idp = GoogleHttp::new(g, clock)?;
                state.with_google(g.clone(), Box::new(idp))
            }
            None => state,
        })
    }
}

/// CORS for the account endpoints: only the listed origins (never any origin), the methods and headers
/// the app uses, and no `Access-Control-Allow-Credentials` (the session is a bearer token kept in the
/// app's memory, not a cookie). A request whose Origin is not listed is refused before the handler
/// runs. With an empty list every browser request is refused (fail closed).
pub fn account_cors(origins: &[String]) -> Cors {
    let mut cors = Cors::default()
        .allowed_methods(vec![Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allowed_headers(vec![header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT])
        .block_on_origin_mismatch(true)
        .max_age(CORS_MAX_AGE_SECS);
    for origin in origins {
        cors = cors.allowed_origin(origin);
    }
    cors
}

/// Registers the account endpoints under /api/v1/auth, /api/v1/profile and /api/v1/pledges, each
/// with its own strict CORS policy and `Cache-Control: no-store`. `cors_origins` must come from
/// `config::parse_cors_origins` (no wildcard). Register these before any empty-prefix scope.
pub fn configure(cfg: &mut web::ServiceConfig, state: web::Data<AccountsState>, cors_origins: &[String]) {
    let no_store = || middleware::DefaultHeaders::new().add((header::CACHE_CONTROL, "no-store"));
    cfg.service(
        web::scope("/api/v1/auth")
            .app_data(state.clone())
            .app_data(routes::json_config())
            .wrap(no_store())
            .wrap(account_cors(cors_origins))
            .configure(routes::auth_routes),
    )
    .service(
        web::scope("/api/v1/profile")
            .app_data(state.clone())
            .app_data(routes::json_config())
            .wrap(no_store())
            .wrap(account_cors(cors_origins))
            .configure(routes::profile_routes),
    )
    .service(
        web::scope("/api/v1/pledges")
            .app_data(state)
            .app_data(routes::json_config())
            .wrap(no_store())
            .wrap(account_cors(cors_origins))
            .configure(routes::pledge_routes),
    );
}
