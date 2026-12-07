//! HTTP tests of the cast queue and ballot board through `crate::configure_app`, next to the account
//! module, so the scopes, CORS and the "no account token on a cast" rule are covered as wired in main.

use super::store::Store;
use super::validate::testkit::{cast, CHAIN_ID, REGISTRY};
use super::validate::Gas;
use super::{panel_from_manifest, CastsState};
use crate::{configure_app, ChallengeBroker, RelayConfig};
use actix_web::body::MessageBody;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::header::{self, HeaderMap};
use actix_web::http::{Method, StatusCode};
use actix_web::{test as atest, web, App};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

const PANEL: &str = "ai-2026-q4";
const ORIGIN: &str = "https://app.example";
const VAULT_SECRET: &str = "vault-submitter-secret-0123456789abcdef";
const WORKER_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

trait TestApp<B>: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error> {}
impl<T, B> TestApp<B> for T where T: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error> {}

/// The demo manifest with a placeholder deployment (local chain id 31337, a made-up registry), so
/// casts can be accepted in tests. The repository's demo manifest has no deployment and refuses casts.
fn manifest(think_tank_mode: &str, deployed: bool) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../panels/ai-2026-q4/manifest.json");
    let mut m: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    if deployed {
        m["config"]["chain_id"] = json!(CHAIN_ID);
        m["config"]["registry_address"] = json!(REGISTRY);
    }
    m["gas_policy"]["roles"]["think_tank"]["mode"] = json!(think_tank_mode);
    m.to_string()
}

fn state(think_tank_mode: &str, deployed: bool, secret: Option<&str>) -> web::Data<CastsState> {
    let (id, entry) = panel_from_manifest(&manifest(think_tank_mode, deployed)).unwrap();
    let panels = HashMap::from([(id, entry)]);
    web::Data::new(CastsState::new(Store::open_in_memory().unwrap(), panels, secret))
}

macro_rules! app {
    ($state:expr) => {{
        let st = $state;
        atest::init_service(App::new().configure(move |c| {
            configure_app(c, Arc::new(ChallengeBroker::new()), RelayConfig::from_secret(Some(WORKER_SECRET.into())).unwrap(), None, Some((st, vec![ORIGIN.into()])))
        }))
        .await
    }};
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn send<S: TestApp<B>, B: MessageBody>(app: &S, req: atest::TestRequest) -> Reply {
    let resp = atest::call_service(app, req.to_request()).await;
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = atest::read_body(resp).await;
    let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
    Reply { status, headers, body }
}

fn post_cast(body: &Value) -> atest::TestRequest {
    atest::TestRequest::post().uri(&format!("/api/v1/casts/{PANEL}")).set_json(body)
}

fn get(uri: &str) -> atest::TestRequest {
    atest::TestRequest::get().uri(uri)
}

fn vault(method: Method, uri: &str, body: Option<Value>, secret: Option<&str>) -> atest::TestRequest {
    let mut r = atest::TestRequest::default().method(method).uri(uri);
    if let Some(b) = body {
        r = r.set_json(b);
    }
    if let Some(s) = secret {
        r = r.insert_header(("X-Vault-Secret", s.to_string()));
    }
    r
}

#[actix_web::test]
async fn a_sponsored_cast_waits_for_the_vault_then_counts_in_the_results() {
    let app = app!(state("sponsored", true, Some(VAULT_SECRET)));

    let summary = send(&app, get(&format!("/api/v1/casts/{PANEL}"))).await;
    assert_eq!(summary.status, 200);
    assert_eq!(summary.headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(summary.body["deployed"], true);
    assert_eq!(summary.body["gas_policy"], json!({ "academic": "sponsored", "think_tank": "sponsored", "public": "self_paid" }));
    assert_eq!(summary.body["vault"]["configured"], false, "the vault is a placeholder in the demo manifest");
    assert_eq!(summary.body["vault"]["batch_cadence"], "daily");

    let academic = cast(PANEL, 0, 0, Gas::Sponsored);
    let r = send(&app, post_cast(&academic)).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    assert_eq!((r.body["status"].clone(), r.body["gas"].clone()), (json!("queued"), json!("sponsored")));
    let nullifier = r.body["nullifier"].as_str().unwrap().to_string();
    let again = send(&app, post_cast(&academic)).await;
    assert_eq!((again.status, again.body["status"].clone()), (StatusCode::CONFLICT, json!("queued")));

    // Pending: counted, but not listed one by one and not in the results yet.
    let summary = send(&app, get(&format!("/api/v1/casts/{PANEL}"))).await;
    assert_eq!(summary.body["lanes"]["sci"]["queued"], 1);
    assert_eq!(send(&app, get(&format!("/api/v1/casts/{PANEL}/receipts"))).await.body["receipts"], json!([]));
    assert_eq!(send(&app, get(&format!("/api/v1/casts/{PANEL}/ballots"))).await.body["ballots"], json!([]));

    // The vault submitter pulls the batch and reports the transaction.
    assert_eq!(send(&app, vault(Method::GET, &format!("/api/v1/vault/{PANEL}/queue"), None, None)).await.status, 401);
    assert_eq!(send(&app, vault(Method::GET, &format!("/api/v1/vault/{PANEL}/queue"), None, Some("wrong-secret-wrong-secret-wrong-secret"))).await.status, 401);
    let q = send(&app, vault(Method::GET, &format!("/api/v1/vault/{PANEL}/queue"), None, Some(VAULT_SECRET))).await;
    assert_eq!(q.status, 200, "{}", q.body);
    assert_eq!(q.body["registry_address"], REGISTRY);
    assert_eq!(q.body["casts"][0]["nullifier"], json!(nullifier));
    assert_eq!(q.body["casts"][0]["ballot_hash"], academic["ballot_hash"]);
    assert!(q.body["casts"][0].get("ballot_payload").is_none(), "the vault needs calldata only");
    let tx = format!("0x{}", "cd".repeat(32));
    let results = json!({ "results": [{ "nullifier": nullifier, "status": "submitted", "tx_hash": tx }] });
    let r = send(&app, vault(Method::POST, &format!("/api/v1/vault/{PANEL}/results"), Some(results), Some(VAULT_SECRET))).await;
    assert_eq!((r.status, r.body["updated"].clone()), (StatusCode::OK, json!(1)), "{}", r.body);

    let receipts = send(&app, get(&format!("/api/v1/casts/{PANEL}/receipts"))).await;
    assert_eq!(receipts.body["receipts"], json!([{ "nullifier": nullifier, "status": "submitted", "tx_hash": tx }]));
    let ballots = send(&app, get(&format!("/api/v1/casts/{PANEL}/ballots"))).await;
    let b = &ballots.body["ballots"][0];
    assert_eq!((b["lane"].clone(), b["status"].clone(), b["gas"].clone()), (json!("sci"), json!("submitted"), json!("sponsored")));
    assert_eq!(b["ballot_payload"], academic["ballot_payload"]);
    assert!(b.get("calldata").is_none());
    let summary = send(&app, get(&format!("/api/v1/casts/{PANEL}"))).await;
    assert_eq!((summary.body["lanes"]["sci"]["queued"].clone(), summary.body["lanes"]["sci"]["submitted"].clone()), (json!(0), json!(1)));
}

#[actix_web::test]
async fn a_self_paid_cast_is_reported_and_counts_once_confirmed() {
    let app = app!(state("self_paid", true, Some(VAULT_SECRET)));
    // Think tanks switched to self-paid: the vault does not take their casts.
    let tank = cast(PANEL, 1, 0, Gas::Sponsored);
    let r = send(&app, post_cast(&tank)).await;
    assert_eq!(r.status, 400);
    assert!(r.body["error"].as_str().unwrap().contains("does not sponsor this lane"));

    let paid = cast(PANEL, 1, 3, Gas::SelfPaid);
    let r = send(&app, post_cast(&paid)).await;
    assert_eq!((r.status, r.body["status"].clone()), (StatusCode::ACCEPTED, json!("reported")), "{}", r.body);
    let nullifier = r.body["nullifier"].as_str().unwrap().to_string();
    assert_eq!(send(&app, get(&format!("/api/v1/casts/{PANEL}"))).await.body["lanes"]["stk"]["reported"], 1);
    assert_eq!(send(&app, get(&format!("/api/v1/casts/{PANEL}/ballots"))).await.body["ballots"], json!([]), "not before an on-chain check");

    let q = send(&app, vault(Method::GET, &format!("/api/v1/vault/{PANEL}/queue"), None, Some(VAULT_SECRET))).await;
    assert_eq!(q.body["reports"][0]["tx_hash"], paid["tx_hash"]);
    let results = json!({ "results": [{ "nullifier": nullifier, "status": "confirmed" }, { "nullifier": format!("0x{}", "00".repeat(32)), "status": "confirmed" }] });
    let r = send(&app, vault(Method::POST, &format!("/api/v1/vault/{PANEL}/results"), Some(results), Some(VAULT_SECRET))).await;
    assert_eq!(r.body["updated"], 1);
    assert_eq!(r.body["refused"][0]["reason"], "unknown");
    let ballots = send(&app, get(&format!("/api/v1/casts/{PANEL}/ballots"))).await;
    assert_eq!(ballots.body["ballots"][0]["lane"], "stk");
    assert_eq!(ballots.body["ballots"][0]["gas"], "self_paid");
}

#[actix_web::test]
async fn casts_are_never_linked_to_an_account() {
    let app = app!(state("sponsored", true, None));
    let body = cast(PANEL, 0, 0, Gas::Sponsored);
    let r = send(&app, post_cast(&body).insert_header((header::AUTHORIZATION, "Bearer some-session-token"))).await;
    assert_eq!(r.status, 400);
    assert!(r.body["error"].as_str().unwrap().contains("must not carry an account token"));
    assert!(!r.body.to_string().contains("some-session-token"));

    // The browser cannot even send the header: the preflight refuses it.
    let pre = |headers: &str| {
        atest::TestRequest::default()
            .method(Method::OPTIONS)
            .uri(&format!("/api/v1/casts/{PANEL}"))
            .insert_header((header::ORIGIN, ORIGIN))
            .insert_header((header::ACCESS_CONTROL_REQUEST_METHOD, "POST"))
            .insert_header((header::ACCESS_CONTROL_REQUEST_HEADERS, headers.to_string()))
    };
    assert_eq!(send(&app, pre("content-type")).await.status, 200);
    assert_ne!(send(&app, pre("authorization,content-type")).await.status, 200);
    let other = atest::TestRequest::default()
        .method(Method::OPTIONS)
        .uri(&format!("/api/v1/casts/{PANEL}"))
        .insert_header((header::ORIGIN, "https://evil.example"))
        .insert_header((header::ACCESS_CONTROL_REQUEST_METHOD, "POST"));
    assert_ne!(send(&app, other).await.status, 200, "only the configured origins");

    // Without VAULT_SUBMITTER_SECRET the submitter interface does not exist.
    let r = send(&app, vault(Method::GET, &format!("/api/v1/vault/{PANEL}/queue"), None, Some(VAULT_SECRET))).await;
    assert_eq!(r.status, 404);
}

#[actix_web::test]
async fn undeployed_and_unknown_panels_take_no_casts() {
    let app = app!(state("sponsored", false, None));
    let r = send(&app, post_cast(&cast(PANEL, 0, 0, Gas::Sponsored))).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body["error"].as_str().unwrap().contains("no deployed PanelRegistry"));
    let s = send(&app, get(&format!("/api/v1/casts/{PANEL}"))).await;
    assert_eq!((s.status, s.body["deployed"].clone()), (StatusCode::OK, json!(false)), "the board still answers, labelled");
    assert_eq!(send(&app, get("/api/v1/casts/other-panel")).await.status, 404);
    assert_eq!(send(&app, get("/api/v1/casts/Not_A_Panel")).await.status, 400);
    let r = send(&app, atest::TestRequest::post().uri(&format!("/api/v1/casts/{PANEL}")).set_json(json!({ "gas": "sponsored", "email": "a@b.example" }))).await;
    assert_eq!(r.status, 400);
    assert!(!r.body.to_string().contains("b.example"), "errors never echo the request");
}

#[test]
fn manifests_decide_the_sponsored_lanes() {
    let (_, e) = panel_from_manifest(&manifest("sponsored", true)).unwrap();
    assert_eq!(e.rules.unwrap().sponsored, [true, true]);
    let (_, e) = panel_from_manifest(&manifest("self_paid", true)).unwrap();
    assert_eq!(e.rules.unwrap().sponsored, [true, false]);
    let (_, e) = panel_from_manifest(&manifest("sponsored", false)).unwrap();
    assert!(e.rules.is_none(), "the repository's demo manifest has no deployment");
    let mut m: Value = serde_json::from_str(&manifest("sponsored", true)).unwrap();
    m["gas_policy"]["roles"]["public"]["mode"] = json!("sponsored");
    assert!(panel_from_manifest(&m.to_string()).is_err(), "the public always pays in v1");
    let lookup = |pairs: &'static [(&'static str, &'static str)]| move |k: &str| pairs.iter().find(|(pk, _)| *pk == k).map(|(_, v)| v.to_string());
    assert!(super::config_from_lookup(&lookup(&[])).unwrap().is_none());
    assert!(super::config_from_lookup(&lookup(&[("CAST_QUEUE_DB_PATH", "/data/casts.sqlite3")])).is_err(), "manifests are required");
    assert!(super::config_from_lookup(&lookup(&[("CAST_QUEUE_DB_PATH", "x"), ("CAST_PANEL_MANIFESTS", "m.json"), ("VAULT_SUBMITTER_SECRET", "short")])).is_err());
    assert!(super::config_from_lookup(&lookup(&[("VAULT_SUBMITTER_SECRET", "vault-submitter-secret-0123456789abcdef")])).is_err(), "half-configured");
    let c = super::config_from_lookup(&lookup(&[("CAST_QUEUE_DB_PATH", "x"), ("CAST_PANEL_MANIFESTS", "a.json, b.json")])).unwrap().unwrap();
    assert_eq!(c.manifest_paths, ["a.json", "b.json"]);
}
