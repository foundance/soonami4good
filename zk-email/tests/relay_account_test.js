// Browser client for the relay account API (client/src/relay-account.js), against a fake relay and a fake
// authenticator. Checks the wire format, that the bearer token stays in memory, and that no request ever
// carries ballot, seat, secret, commitment or nullifier data. The relay itself is tested by `cargo test`.
// Run: node tests/relay_account_test.js   (part of `npm test`)
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  b64urlDecode, b64urlEncode, GOOGLE_PENDING_KEY, OAUTH_RETURN_PARAMS, RelayAccount, RelayError, saveGooglePending, takeGoogleReturn, utf8,
} from "../client/src/relay-account.js";

const FORBIDDEN = /seat|nullifier|commitment|secret|ballot|lane|coi|challenge_id|email/i;

function fakeRelay({ weight = 1 } = {}) {
  const calls = [];
  let pledged = 0;
  const profile = { profile_id: "p1", display_name: null, academic_verification_status: "not_offered", memberships: [], panel_prefs: [] };
  const json = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });
  const fetch = async (url, init) => {
    const u = new URL(url);
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ path: u.pathname, method: init.method, auth: init.headers.Authorization || null, body, credentials: init.credentials });
    const authed = init.headers.Authorization === "Bearer tok-123";
    switch (`${init.method} ${u.pathname}`) {
      case "POST /api/v1/auth/passkey/register/options":
        return json(200, { ceremony_id: "c".repeat(32), public_key: { challenge: b64urlEncode(utf8("chal-reg")), rp: { id: "app.example.org", name: "Scientific Vote" }, user: { id: b64urlEncode(new Uint8Array(32).fill(7)), name: "Scientific Vote member 1a2b", displayName: "Scientific Vote member" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }], timeout: 120000, attestation: "none", authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" } } });
      case "POST /api/v1/auth/passkey/register/verify":
      case "POST /api/v1/auth/passkey/login/verify":
        return json(200, { session_token: "tok-123", expires_in: 900, profile });
      case "POST /api/v1/auth/passkey/login/options":
        return json(200, { ceremony_id: "d".repeat(32), public_key: { challenge: b64urlEncode(utf8("chal-login")), rpId: "app.example.org", timeout: 120000, userVerification: "required", allowCredentials: [] } });
      case "POST /api/v1/auth/logout":
        return authed ? { status: 204, ok: true, json: async () => null } : json(401, { error: "unauthorized" });
      case "GET /api/v1/profile":
        return authed ? json(200, profile) : json(401, { error: "unauthorized" });
      case "POST /api/v1/profile/invitations":
        if (!authed) return json(401, { error: "unauthorized" });
        profile.memberships = [{ panel_id: "ai-2026-q4", role: "academic", permitted_weight: weight, pledged, remaining: weight - pledged }];
        return json(200, profile);
      case "POST /api/v1/pledges/ai-2026-q4": {
        if (!authed) return json(401, { error: "unauthorized" });
        if (pledged + body.units > weight) return json(409, { error: "pledge limit reached" });
        pledged += body.units;
        return json(200, { panel_id: "ai-2026-q4", role: "academic", permitted_weight: weight, pledged, remaining: weight - pledged });
      }
      default:
        return json(404, { error: "not found" });
    }
  };
  return { fetch, calls };
}

function fakeAuthenticator() {
  const seen = {};
  return {
    seen,
    async create({ publicKey }) {
      seen.create = publicKey;
      return { id: "cred1", type: "public-key", rawId: new Uint8Array([1, 2, 3]).buffer, response: { clientDataJSON: utf8('{"type":"webauthn.create"}').buffer, attestationObject: new Uint8Array([0xa0]).buffer } };
    },
    async get({ publicKey }) {
      seen.get = publicKey;
      return { id: "cred1", type: "public-key", rawId: new Uint8Array([1, 2, 3]).buffer, response: { clientDataJSON: utf8('{"type":"webauthn.get"}').buffer, authenticatorData: new Uint8Array(37).buffer, signature: new Uint8Array([0x30, 0x06]).buffer, userHandle: new Uint8Array(32).fill(7).buffer } };
    },
  };
}

test("register and login speak the relay's WebAuthn JSON and keep the token in memory", async () => {
  const relay = fakeRelay();
  const auth = fakeAuthenticator();
  const acct = new RelayAccount("https://relay.example.org/", { fetch: relay.fetch, credentials: auth });
  assert.equal(acct.authenticated, false);
  await acct.register({ displayName: "Ada" });
  assert.equal(acct.authenticated, true);
  assert.deepEqual([...auth.seen.create.challenge], [...utf8("chal-reg")], "challenge decoded to bytes");
  assert.equal(auth.seen.create.user.id.length, 32);
  const verify = relay.calls.find((c) => c.path.endsWith("/register/verify"));
  assert.equal(verify.body.ceremony_id, "c".repeat(32));
  assert.deepEqual([...b64urlDecode(verify.body.credential.rawId)], [1, 2, 3]);
  assert.equal(verify.body.credential.response.attestationObject, "oA");

  await acct.logout();
  assert.equal(acct.authenticated, false);
  await acct.login();
  const lv = relay.calls.find((c) => c.path.endsWith("/login/verify"));
  assert.ok(lv.body.credential.response.signature && lv.body.credential.response.authenticatorData && lv.body.credential.response.userHandle);
  assert.deepEqual(auth.seen.get.allowCredentials, []);
  const prof = await acct.refreshProfile();
  assert.equal(prof.profile_id, "p1");
  assert.equal(relay.calls.at(-1).auth, "Bearer tok-123");
  assert.ok(relay.calls.every((c) => c.credentials === "omit"), "no cookies: bearer token only");
  await assert.rejects(() => acct.register({ displayName: "ada@uni.example.org" }), /email address/);
});

test("pledges stop at the invited role's permitted weight; no request carries ballot data", async () => {
  const relay = fakeRelay({ weight: 1 });
  const acct = new RelayAccount("https://relay.example.org", { fetch: relay.fetch, credentials: fakeAuthenticator() });
  await acct.login();
  const p = await acct.redeemInvitation("  invite-code-abc  ");
  assert.equal(p.memberships[0].role, "academic");
  assert.equal(relay.calls.at(-1).body.code, "invite-code-abc");
  const first = await acct.pledge("ai-2026-q4");
  assert.equal(first.remaining, 0);
  await assert.rejects(() => acct.pledge("ai-2026-q4"), (e) => e instanceof RelayError && e.status === 409 && /pledge limit/.test(e.message));
  for (const c of relay.calls) {
    const keys = JSON.stringify(c.body || {}, (k, v) => v).match(/"([^"]+)":/g) || [];
    for (const k of keys) assert.doesNotMatch(k, FORBIDDEN, `request ${c.path} has field ${k}`);
  }
});

test("a 401 clears the in-memory session", async () => {
  const relay = fakeRelay();
  const acct = new RelayAccount("https://relay.example.org", { fetch: relay.fetch, credentials: fakeAuthenticator() });
  await acct.login();
  acct.token = "expired";
  await assert.rejects(() => acct.refreshProfile(), (e) => e.status === 401);
  assert.equal(acct.authenticated, false);
  assert.equal(acct.profile, null);
  assert.throws(() => new RelayAccount(null), /no relay URL/);
});

// ---- Google sign-in (recoverable profile) --------------------------------------------------------------------

function memoryStorage() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), size: () => m.size };
}

function fakeGoogleRelay() {
  const calls = [];
  const json = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });
  const fetch = async (url, init) => {
    const u = new URL(url);
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ path: u.pathname, method: init.method, auth: init.headers.Authorization || null, body, credentials: init.credentials });
    switch (`${init.method} ${u.pathname}`) {
      case "GET /api/v1/auth/methods":
        return json(200, { passkey: true, google: true });
      case "POST /api/v1/auth/google/start":
        return json(200, { ceremony_id: "e".repeat(32), authorization_url: `https://accounts.google.com/o/oauth2/v2/auth?client_id=x.apps.googleusercontent.com&scope=openid&state=st-123&nonce=n` });
      case "POST /api/v1/auth/google/verify":
        return body.state === "st-123" && body.code === "4/abc"
          ? json(200, { session_token: "tok-g", expires_in: 900, profile: { profile_id: "pg", sign_in_methods: { passkeys: 0, google: true }, memberships: [] }, google: { created: true } })
          : json(401, { error: "Google sign-in failed" });
      case "DELETE /api/v1/profile/google":
        return json(409, { error: "Google is this profile's only sign-in method: add a passkey first" });
      default:
        return json(404, { error: "not found" });
    }
  };
  return { fetch, calls };
}

test("Google sign-in: the relay builds the URL, the app keeps only the ceremony and state, no token unless linking", async () => {
  const relay = fakeGoogleRelay();
  const acct = new RelayAccount("https://relay.example.org", { fetch: relay.fetch, credentials: fakeAuthenticator() });
  assert.deepEqual(await acct.methods(), { passkey: true, google: true });
  const started = await acct.startGoogle({ redirectUri: "https://vote.example/app/" });
  assert.equal(started.state, "st-123", "the state is read from the authorization URL");
  assert.deepEqual(relay.calls.at(-1).body, { redirect_uri: "https://vote.example/app/" });
  assert.equal(relay.calls.at(-1).auth, null);
  await assert.rejects(() => acct.startGoogle({ redirectUri: "https://vote.example/app/", link: true }), /sign in first/);

  const { profile, created } = await acct.completeGoogle({ ceremonyId: started.ceremony_id, state: started.state, code: "4/abc" });
  assert.equal(created, true);
  assert.equal(profile.sign_in_methods.google, true);
  assert.equal(acct.authenticated, true);
  await acct.startGoogle({ redirectUri: "https://vote.example/app/", link: true });
  assert.equal(relay.calls.at(-1).auth, "Bearer tok-g", "linking sends the session");
  assert.deepEqual(relay.calls.at(-1).body, { redirect_uri: "https://vote.example/app/", link: true });
  await assert.rejects(() => acct.unlinkGoogle(), (e) => e.status === 409 && /add a passkey first/.test(e.message));
  await assert.rejects(() => acct.completeGoogle({ ceremonyId: "e".repeat(32), state: "wrong", code: "4/abc" }), (e) => e.status === 401);
  for (const c of relay.calls) {
    assert.equal(c.credentials, "omit");
    const keys = JSON.stringify(c.body || {}).match(/"([^"]+)":/g) || [];
    for (const k of keys) assert.doesNotMatch(k, FORBIDDEN, `request ${c.path} has field ${k}`);
  }
});

test("the Google return trip: single use, bound to this tab's state, expires, and reports a cancel", () => {
  const store = memoryStorage();
  const params = (q) => new URLSearchParams(q);
  assert.equal(takeGoogleReturn(store, params("panel=ai-2026-q4")), null, "no OAuth result in the URL");

  saveGooglePending(store, { ceremonyId: "c1", state: "st-1", panelId: "ai-2026-q4", view: "step1", now: 1000 });
  const ok = takeGoogleReturn(store, params("code=4/x&state=st-1&scope=openid&authuser=0"), 2000);
  assert.deepEqual(ok, { ok: true, ceremonyId: "c1", state: "st-1", code: "4/x", panelId: "ai-2026-q4", view: "step1", link: false, invite: null });
  assert.equal(store.getItem(GOOGLE_PENDING_KEY), null, "single use");
  assert.deepEqual(takeGoogleReturn(store, params("code=4/x&state=st-1"), 2000), { ok: false, reason: "no_pending" }, "a replayed URL finds nothing");

  saveGooglePending(store, { ceremonyId: "c5", state: "st-5", panelId: "p", invite: "svi1-abc", now: 1000 });
  assert.equal(takeGoogleReturn(store, params("code=4/x&state=st-5"), 2000).invite, "svi1-abc", "an invitation code survives the redirect");
  assert.equal(store.size(), 0, "and leaves storage with the record");
  saveGooglePending(store, { ceremonyId: "c2", state: "st-2", panelId: "p", link: true, now: 1000 });
  assert.equal(takeGoogleReturn(store, params("code=4/x&state=st-OTHER"), 2000).reason, "state_mismatch");
  saveGooglePending(store, { ceremonyId: "c3", state: "st-3", panelId: "p", now: 1000 });
  assert.equal(takeGoogleReturn(store, params("code=4/x&state=st-3"), 1000 + 11 * 60 * 1000).reason, "expired");
  saveGooglePending(store, { ceremonyId: "c4", state: "st-4", panelId: "p", now: 1000 });
  const cancelled = takeGoogleReturn(store, params("error=access_denied&state=st-4"), 2000);
  assert.deepEqual([cancelled.ok, cancelled.reason, cancelled.panelId], [false, "cancelled", "p"]);
  for (const k of ["code", "state", "scope", "authuser", "prompt", "hd", "error", "iss"]) assert.ok(OAUTH_RETURN_PARAMS.includes(k), k);
});
