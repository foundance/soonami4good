// Product brief, end to end against the REAL relay binary:
//   - Google sign-in through the app's redirect, with a local stand-in for Google that issues real RS256 ID
//     tokens and checks PKCE and the client secret, so everything but Google itself runs: the relay exchanges
//     the code, verifies the token against the key set, and keeps only a keyed hash of the account number;
//   - recovery: a new device (a fresh browser context, no storage) signs in with Google and finds the same
//     profile with its invitation; a passkey profile links Google for recovery;
//   - nothing from Google (email address, hosted domain, name, account number) reaches the relay database or log;
//   - step 3 shows who pays the gas per invitation (academic sponsored, a self-paid think tank) and the KYC hook;
//   - live results are public, grouped as academics, think tanks and the public: a sponsored cast waits as
//     "pending" until the vault submitter (zk-email/vault/vault-batch.mjs) reports it, then it is tallied.
// No real Google client id or secret is used; the placeholders below exist only in this process.
// Needs the relay binary and a Chromium-based browser; skipped with a message otherwise (unless REQUIRE_RELAY=1).
// Run from the repository root: npm run test:app
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createAppServer, REPO_ROOT } from "../../scripts/serve-app.mjs";
import { findBrowser, launchBrowser } from "./cdp.mjs";
import { dropDb, dumpDb, mongoMissing, mongoUri, newDbName } from "./mongo.mjs";
import { exportBatch, reportResults } from "../../zk-email/vault/vault-batch.mjs";

const exe = findBrowser();
const relayBin = process.env.RELAY_BIN
  || [".exe", ""].map((ext) => path.join(REPO_ROOT, "zk-email", "relayer", "target", "debug", `zk-email-relayer${ext}`)).find((p) => fs.existsSync(p));
const missing = [!exe && "a Chromium-based browser (CHROME_PATH)", !relayBin && "the relay binary (cargo build in zk-email/relayer, or RELAY_BIN)", mongoMissing].filter(Boolean);
if (missing.length && process.env.REQUIRE_RELAY === "1") throw new Error(`REQUIRE_RELAY=1 but missing: ${missing.join(", ")}`);
const mongoDb = newDbName();
const skip = missing.length ? `missing ${missing.join(" and ")}` : false;
if (skip) console.log(`SKIP app + Google + results browser test: ${skip}`);

const PANEL = "google-test-panel";
const CHAIN_ID = 31337; // local development chain id: nothing is deployed anywhere
const REGISTRY = "0x00000000000000000000000000000000000c0de1"; // made-up test address
const VAULT = "0x000000000000000000000000000000000000da0a"; // made-up test address
const CLIENT_ID = "test-client.apps.googleusercontent.com"; // placeholder, not a real OAuth client
const CLIENT_SECRET = `test-only-${crypto.randomBytes(12).toString("hex")}`;
const VAULT_SECRET = crypto.randomBytes(32).toString("hex");
const GOOGLE_EMAIL = "ada.lovelace@uni.example";
const GOOGLE_HD = "uni.example";
const SUB_ADA = "110248495921238986420";
const SUB_GRACE = "117700000000000000001";
const CODE_TANK_PAYS = `test-invite-tank-pays-${crypto.randomBytes(10).toString("hex")}`;
const CODE_ACADEMIC = `test-invite-academic-${crypto.randomBytes(10).toString("hex")}`;
const sha256hex = (s) => crypto.createHash("sha256").update(s).digest("hex");
const b64url = (b) => Buffer.from(b).toString("base64url");

const BASE_MANIFEST = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "panels", "ai-2026-q4", "manifest.json"), "utf8"));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

// ---- A local stand-in for Google's authorization, token and key endpoints -------------------------------
function fakeGoogle() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "test-key", alg: "RS256", use: "sig" };
  const codes = new Map();
  const state = { nextSub: SUB_ADA, tokenRequests: [], authorizeRequests: [] };
  const sign = (claims) => {
    const h = b64url(JSON.stringify({ alg: "RS256", kid: "test-key", typ: "JWT" }));
    const p = b64url(JSON.stringify(claims));
    return `${h}.${p}.${b64url(crypto.sign("RSA-SHA256", Buffer.from(`${h}.${p}`), privateKey))}`;
  };
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (req.method === "GET" && u.pathname === "/authorize") {
      const q = u.searchParams;
      state.authorizeRequests.push(Object.fromEntries(q));
      const ok = q.get("client_id") === CLIENT_ID && q.get("response_type") === "code" && q.get("scope") === "openid" && q.get("code_challenge_method") === "S256";
      if (!ok) return res.writeHead(400).end("bad authorization request");
      const code = `4/${crypto.randomBytes(12).toString("hex")}`;
      codes.set(code, { nonce: q.get("nonce"), challenge: q.get("code_challenge"), redirect: q.get("redirect_uri"), sub: state.nextSub });
      const back = new URL(q.get("redirect_uri"));
      back.searchParams.set("code", code);
      back.searchParams.set("state", q.get("state"));
      back.searchParams.set("scope", "openid");
      back.searchParams.set("authuser", "0");
      return res.writeHead(302, { Location: back.toString() }).end();
    }
    if (req.method === "POST" && u.pathname === "/token") {
      let body = "";
      for await (const chunk of req) body += chunk;
      const f = new URLSearchParams(body);
      state.tokenRequests.push(Object.fromEntries(f));
      const c = codes.get(f.get("code"));
      codes.delete(f.get("code"));
      const pkceOk = c && b64url(crypto.createHash("sha256").update(f.get("code_verifier") || "").digest()) === c.challenge;
      if (!c || !pkceOk || f.get("client_secret") !== CLIENT_SECRET || f.get("client_id") !== CLIENT_ID || f.get("redirect_uri") !== c.redirect || f.get("grant_type") !== "authorization_code") {
        return res.writeHead(400, { "Content-Type": "application/json" }).end(JSON.stringify({ error: "invalid_grant" }));
      }
      const now = Math.floor(Date.now() / 1000);
      // Google would send email, hd and name only with other scopes; they are here to prove the relay drops them.
      const id_token = sign({ iss: "https://accounts.google.com", azp: CLIENT_ID, aud: CLIENT_ID, sub: c.sub, email: GOOGLE_EMAIL, email_verified: true, hd: GOOGLE_HD, name: "Ada Lovelace", iat: now, exp: now + 3600, nonce: c.nonce });
      return res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ access_token: "ya29.test-access-token", expires_in: 3599, id_token, scope: "openid", token_type: "Bearer" }));
    }
    if (req.method === "GET" && u.pathname === "/certs") {
      return res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "public, max-age=60" }).end(JSON.stringify({ keys: [jwk] }));
    }
    return res.writeHead(404).end();
  });
  return { server, state };
}

// ---- A sealed cast, built the way the app seals a ballot (canonical JSON, 213 domain bytes, low-s P-256) -----
const canonicalJson = (obj) => {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",") + "}";
};
const P256_N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
const hex32 = (n) => BigInt(n).toString(16).padStart(64, "0");

function sealedCast({ lane = "sci", seat = 0, position = 7, rationale = "Test rationale from the board." }) {
  const coi = lane === "sci" ? 0 : 1;
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const j = publicKey.export({ format: "jwk" });
  const x = Buffer.from(j.x, "base64url").toString("hex");
  const y = Buffer.from(j.y, "base64url").toString("hex");
  const pubkey = `0x04${x}${y}`;
  const nullifier = BigInt("0x0" + crypto.randomBytes(31).toString("hex"));
  const payload = {
    domain: { name: "PanelRegistry.BallotVote.v1", chainId: CHAIN_ID, verifyingContract: REGISTRY, electionEpoch: BASE_MANIFEST.election_epoch, merkleRoot: null },
    panel_id: PANEL,
    manifest_revision: 1,
    manifest_sha256: "0".repeat(64),
    lane,
    is_anonymous: seat === 0,
    public_seat_id: seat,
    stakeholder_disclosure: null,
    voter_ephemeral_pubkey: pubkey,
    votes: BASE_MANIFEST.questions.map((q, i) => ({ statement_id: q.id, statement_text: q.text, position: i === 0 ? position : 5, strength_weight: "con", rationale: i === 0 ? rationale : null })),
  };
  const ballotHash = sha256hex(canonicalJson(payload));
  const msg = Buffer.from(
    "d4c7c32fc6edca770a9141c64dc162cefcb8257c9fdfd7f1f6a45bf64a374849" + hex32(CHAIN_ID) + REGISTRY.slice(2) + hex32(BASE_MANIFEST.election_epoch)
      + hex32(nullifier) + hex32(seat) + coi.toString(16).padStart(2, "0") + ballotHash,
    "hex",
  );
  assert.equal(msg.length, 213);
  const sig = crypto.sign("sha256", msg, { key: privateKey, dsaEncoding: "ieee-p1363" });
  let s = BigInt("0x" + sig.subarray(32).toString("hex"));
  if (s > P256_N / 2n) s = P256_N - s;
  const limb = (h) => BigInt("0x" + h).toString();
  const w = (n) => "0x" + hex32(n);
  return {
    gas: "sponsored",
    ballot_hash: "0x" + ballotHash,
    ballot_payload: payload,
    calldata: {
      public_inputs: [nullifier.toString(), "0", "12345", limb(x.slice(0, 32)), limb(x.slice(32)), limb(y.slice(0, 32)), limb(y.slice(32)), String(seat), String(coi), String(BASE_MANIFEST.election_epoch), String(CHAIN_ID), BigInt(REGISTRY).toString()],
      proof: { a: [w(1), w(2)], b: [[w(3), w(4)], [w(5), w(6)]], c: [w(7), w(8)] },
      voter_pubkey: pubkey,
      ballot_sig_r: "0x" + sig.subarray(0, 32).toString("hex"),
      ballot_sig_s: "0x" + hex32(s),
    },
  };
}

let server;
let appPort;
let appOrigin;
let relay;
let relayPort;
let relayLog = "";
let google;
let googlePort;
let tmp;
let browser;

before(async () => {
  if (skip) return;
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sv-google-e2e-"));
  [relayPort, googlePort] = [await freePort(), await freePort()];
  google = fakeGoogle();
  await new Promise((resolve) => google.server.listen(googlePort, "127.0.0.1", resolve));

  const m = structuredClone(BASE_MANIFEST);
  m.panel_id = PANEL;
  m.config.relay_url = `http://localhost:${relayPort}`;
  m.config.chain_id = CHAIN_ID;
  m.config.registry_address = REGISTRY;
  m.policies.submission = { ...m.policies.submission, mode: "relayer", relayer_url: `http://localhost:${relayPort}` };
  m.gas_policy.vault = { ...m.gas_policy.vault, address: VAULT, chain_id: CHAIN_ID };
  fs.writeFileSync(path.join(tmp, "manifest.json"), JSON.stringify(m));
  server = createAppServer({ overrides: { [`panels/${PANEL}/manifest.json`]: { body: JSON.stringify(m), type: "application/json" } } });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  appPort = server.address().port;
  appOrigin = `http://localhost:${appPort}`;
  fs.writeFileSync(path.join(tmp, "invites.json"), JSON.stringify({
    invitations: [
      { code_sha256: sha256hex(CODE_TANK_PAYS), panel_id: PANEL, role: "think_tank", gas: "self_paid" },
      { code_sha256: sha256hex(CODE_ACADEMIC), panel_id: PANEL, role: "academic" },
    ],
  }));
  const g = `http://127.0.0.1:${googlePort}`;
  relay = spawn(relayBin, [], {
    env: {
      ...process.env,
      // Throw-away values for this test process only; none is a deployment secret.
      WORKER_SECRET: crypto.randomBytes(32).toString("hex"),
      BIND_ADDR: `127.0.0.1:${relayPort}`,
      MONGODB_URI: mongoUri,
      MONGODB_DB: mongoDb,
      WEBAUTHN_RP_ID: "localhost",
      WEBAUTHN_ORIGINS: appOrigin,
      CORS_ALLOWED_ORIGINS: appOrigin,
      INVITES_FILE: path.join(tmp, "invites.json"),
      GOOGLE_CLIENT_ID: CLIENT_ID,
      GOOGLE_CLIENT_SECRET: CLIENT_SECRET,
      GOOGLE_REDIRECT_URIS: `${appOrigin}/Scientific_Vote_App.html`,
      GOOGLE_SUBJECT_KEY: crypto.randomBytes(32).toString("hex"),
      GOOGLE_AUTH_ENDPOINT: `${g}/authorize`,
      GOOGLE_TOKEN_ENDPOINT: `${g}/token`,
      GOOGLE_JWKS_URI: `${g}/certs`,
      CAST_QUEUE_DB_PATH: path.join(tmp, "casts.sqlite3"),
      CAST_PANEL_MANIFESTS: path.join(tmp, "manifest.json"),
      VAULT_SUBMITTER_SECRET: VAULT_SECRET,
      RUST_LOG: "info",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  relay.stdout.on("data", (d) => (relayLog += d));
  relay.stderr.on("data", (d) => (relayLog += d));
  const deadline = Date.now() + 20_000;
  for (;;) {
    try {
      if ((await fetch(`http://127.0.0.1:${relayPort}/health`)).ok) break;
    } catch {
      // not up yet
    }
    if (relay.exitCode !== null || Date.now() > deadline) throw new Error(`relay did not start: ${relayLog}`);
    await new Promise((r) => setTimeout(r, 150));
  }
  browser = await launchBrowser(exe);
});

after(async () => {
  if (browser) await browser.close();
  if (relay) relay.kill();
  if (!skip) dropDb(mongoDb);
  if (server) await new Promise((resolve) => server.close(resolve));
  if (google) await new Promise((resolve) => google.server.close(resolve));
  if (tmp) {
    for (let i = 0; i < 20; i++) {
      try {
        fs.rmSync(tmp, { recursive: true, force: true });
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 250)); // the relay may still hold the database on Windows
      }
    }
  }
});

async function openApp(page, query) {
  page.errors.length = 0;
  await page.goto(`${appOrigin}/Scientific_Vote_App.html${query}`);
  await page.waitFor(`["ready", "error"].includes(document.body.dataset.appState) && document.body.dataset.appState`, { what: "app start" });
  assert.equal(await page.eval("document.body.dataset.appState"), "ready", await page.text("#app-fatal"));
}

/** Clicks "Continue with Google" (or "Link Google"), follows the redirect and waits for the app to finish. */
async function googleSignIn(page, button = "#btn-google") {
  await page.waitFor(`document.body.dataset.googleSignIn === "on"`, { what: "Google sign-in offered" });
  await page.click(button);
  await page.waitFor(`document.body.dataset.googleReturn === "done" || document.body.dataset.googleReturn === "failed"`, { what: "Google return", timeout: 30_000 });
  assert.equal(await page.eval("document.body.dataset.googleReturn"), "done", await page.text("#auth-error"));
  assert.equal(await page.eval(`location.search.includes("code=") || location.search.includes("state=")`), false, "OAuth parameters leave the address bar");
}

const accountTag = async (page) => (await page.text("#session-detail")).match(/account ([0-9a-f]{8})…/)[1];

test("Google sign-in creates a recoverable profile: a new device opens it with its invitation; nothing from Google is stored", { skip }, async () => {
  const page = await browser.newIsolatedPage();
  await openApp(page, `?panel=${PANEL}&invite=${CODE_TANK_PAYS}`);
  await page.waitFor(`document.body.dataset.googleSignIn`, { what: "the relay's sign-in methods" });
  assert.equal(await page.eval(`document.querySelector("#btn-google").disabled`), false, "the relay offers Google");
  await googleSignIn(page);
  assert.equal(await page.eval("document.body.dataset.session"), "relay");
  assert.equal(await page.eval("document.body.dataset.signInMethod"), "google");
  assert.equal(await page.text("#session-kind"), "Signed in with Google.");
  assert.match(await page.text("#session-detail"), /new profile/);
  assert.match(await page.text("#recovery-status"), /Google linked/);
  const authorize = google.state.authorizeRequests.at(-1);
  assert.equal(authorize.scope, "openid", "the app's relay asks Google for the account number only");
  assert.equal(authorize.redirect_uri, `${appOrigin}/Scientific_Vote_App.html`);
  assert.equal(google.state.tokenRequests.at(-1).client_secret, CLIENT_SECRET, "the relay, not the app, holds the client secret");
  const html = await page.eval("document.documentElement.outerHTML");
  assert.ok(!html.includes(CLIENT_SECRET), "no client secret in the app");

  // Redeem the think-tank invitation the coordinator switched to self-paid.
  assert.equal(await page.eval(`document.querySelector("#invite-code-input").value`), CODE_TANK_PAYS, "the invitation survived the Google redirect");
  await page.click("#btn-redeem-invite");
  await page.waitFor(`/Think tank/.test(document.querySelector("#membership-status").textContent)`, { what: "membership" });
  assert.match(await page.text("#membership-status"), /Think tank · permitted voting weight 1 · used 0 · left 1 · you pay the gas/);
  const tag = await accountTag(page);

  // Step 3: the gas row follows the invitation; the KYC hook is visible and a no-op.
  await page.click('.step[data-go="step2"]');
  await page.click("#demo-fill-btn");
  await page.click('.step[data-go="step3"]');
  assert.equal(await page.eval("document.body.dataset.gasMode"), "self_paid");
  assert.match(await page.text('#cast-checklist [data-check="gas"] .detail'), /^Self-paid: your own wallet/);
  assert.match(await page.text('#cast-checklist [data-check="kyc"] .detail'), /Not required in v1.*never touches your seat, panel leaf or nullifier/);
  await page.click("#sim-dkim-btn");
  await page.waitFor(`document.querySelector("#proof-status-card").dataset.proofStatus === "simulated"`, { what: "simulated proof" });
  assert.equal(await page.eval(`document.querySelector("#cast-vote-btn").disabled`), true, "the honesty gate still holds");

  // A new laptop: a fresh browser context with no storage. Google opens the same profile and invitation.
  const laptop = await browser.newIsolatedPage();
  await openApp(laptop, `?panel=${PANEL}`);
  await googleSignIn(laptop);
  assert.equal(await accountTag(laptop), tag, "same profile on the new device");
  assert.doesNotMatch(await laptop.text("#session-detail"), /new profile/);
  assert.match(await laptop.text("#membership-status"), /Think tank · permitted voting weight 1 · used 0 · left 1 · you pay the gas/);

  // Another Google account is another profile.
  google.state.nextSub = SUB_GRACE;
  const other = await browser.newIsolatedPage();
  await openApp(other, `?panel=${PANEL}`);
  await googleSignIn(other);
  assert.notEqual(await accountTag(other), tag);
  google.state.nextSub = SUB_ADA;

  // Nothing Google sent besides the account number is stored or logged; the number itself only as a keyed hash.
  const db = dumpDb(mongoDb);
  for (const s of [GOOGLE_EMAIL, GOOGLE_HD, "Ada Lovelace", SUB_ADA, SUB_GRACE, "ya29."]) {
    assert.ok(!db.includes(s), `relay database contains ${s}`);
    assert.ok(!relayLog.includes(s), `relay log contains ${s}`);
  }
  assert.deepEqual(page.errors.filter((e) => !/status of 40\d/.test(e)), []);
});

test("a passkey profile links Google for recovery, then Google opens it on a new device", { skip }, async () => {
  google.state.nextSub = "105555555555555555555";
  const page = await browser.newIsolatedPage();
  await page.send("WebAuthn.enable", { enableUI: false });
  await page.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await openApp(page, `?panel=${PANEL}&invite=${CODE_ACADEMIC}`);
  await page.type("#display-name-input", "Grace");
  await page.click("#btn-passkey-register");
  await page.waitFor(`document.body.dataset.session === "relay"`, { what: "passkey registration" });
  await page.click("#btn-redeem-invite");
  await page.waitFor(`/Academic/.test(document.querySelector("#membership-status").textContent)`, { what: "membership" });
  assert.match(await page.text("#membership-status"), /gas paid by the DAO vault/);
  await page.waitFor(`!document.querySelector("#recovery-card").hidden && !document.querySelector("#btn-link-google").hidden`, { what: "recovery card" });
  assert.match(await page.text("#recovery-status"), /1 passkey.*link Google so you can recover this profile on a new device/);
  const tag = await accountTag(page);

  await googleSignIn(page, "#btn-link-google");
  assert.equal(await accountTag(page), tag, "linked to the passkey profile, not a new one");
  assert.match(await page.text("#session-detail"), /Google linked for recovery/);
  assert.match(await page.text("#recovery-status"), /Google linked · 1 passkey/);
  assert.equal(await page.eval(`document.querySelector("#btn-link-google").hidden`), true);

  // Step 3 for an academic: sponsored by the DAO vault.
  await page.click('.step[data-go="step3"]');
  assert.equal(await page.eval("document.body.dataset.gasMode"), "sponsored");
  assert.match(await page.text('#cast-checklist [data-check="gas"] .detail'), /^Sponsored: you sign, the cast queue keeps your sealed ballot, and the DAO vault pays and submits it in its daily batch/);

  const phone = await browser.newIsolatedPage();
  await openApp(phone, `?panel=${PANEL}`);
  await googleSignIn(phone);
  assert.equal(await accountTag(phone), tag, "the lost passkey's profile is recovered with Google");
  assert.match(await phone.text("#session-detail"), /^Grace · account /);
  assert.match(await phone.text("#membership-status"), /Academic/);
  google.state.nextSub = SUB_ADA;
});

test("a Google return that this tab did not start is refused", { skip }, async () => {
  const page = await browser.newIsolatedPage();
  await openApp(page, `?panel=${PANEL}&code=4/forged&state=forged-state`);
  await page.waitFor(`document.body.dataset.googleReturn === "failed"`, { what: "refused return" });
  assert.match(await page.text("#auth-error"), /not started in this browser tab/);
  assert.equal(await page.eval("document.body.dataset.session ?? null"), null);
  assert.equal(await page.eval(`location.search`), `?panel=${PANEL}`, "the forged parameters left the address bar");
});

test("live results are public and grouped; a sponsored cast is pending until the vault reports it, then it is tallied", { skip }, async () => {
  // Without signing in: the results step is public; the board answers with zero recorded ballots.
  const page = await browser.newIsolatedPage();
  await openApp(page, `?panel=${PANEL}&view=results`);
  assert.equal(await page.eval("document.body.dataset.screen"), "step4");
  await page.waitFor(`document.body.dataset.resultsSource === "board"`, { what: "ballot board" });
  const counts = () => page.eval(`[...document.querySelectorAll("#pr-counts > div")].map((d) => [d.querySelector(".k").textContent, d.querySelector(".v").textContent, d.querySelector(".s").textContent])`);
  assert.deepEqual((await counts()).slice(0, 3).map(([k, v]) => [k, v]), [["Academics", "0"], ["Think tanks", "0"], ["Public", "0"]]);
  assert.match(await page.text("#pr-source"), /Relay ballot board/);
  assert.equal(await page.eval(`document.querySelector("#pr-sample-banner").hidden`), true, "no sample data next to live counts");
  assert.match(await page.text("#pr-empty"), /No ballots are recorded yet/);

  // A sealed sponsored ballot reaches the cast queue (as the app would send it: no account token).
  await page.eval("delete document.body.dataset.resultsSource");
  const cast = sealedCast({ lane: "sci", seat: 0, position: 7 });
  const posted = await fetch(`http://127.0.0.1:${relayPort}/api/v1/casts/${PANEL}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(cast) });
  const queued = await posted.json();
  assert.equal(posted.status, 202, JSON.stringify(queued));
  assert.equal(queued.status, "queued");
  await page.reload();
  await page.waitFor(`document.body.dataset.resultsSource === "board"`, { what: "ballot board after the cast" });
  const pending = await counts();
  assert.equal(pending[0][1], "0");
  assert.match(pending[0][2], /1 pending \(vault daily batch/, "a gasless ballot lags until the vault submits it");

  // The vault submitter exports the batch (nothing signed or sent) and, after execution, reports the transaction.
  const batch = await exportBatch({ relay: `http://127.0.0.1:${relayPort}`, panel: PANEL, secret: VAULT_SECRET, outDir: path.join(tmp, "vault") });
  assert.equal(batch.safeBatch.transactions.length, 1);
  assert.equal(batch.safeBatch.transactions[0].to, REGISTRY);
  assert.ok(batch.safeBatch.transactions[0].data.startsWith("0xe8824778"), "claimAndCastBallot");
  assert.deepEqual(batch.nullifiers, [queued.nullifier]);
  const tx = "0x" + crypto.randomBytes(32).toString("hex");
  const reported = await reportResults({ relay: `http://127.0.0.1:${relayPort}`, panel: PANEL, secret: VAULT_SECRET, results: [{ nullifier: queued.nullifier, status: "submitted", tx_hash: tx }] });
  assert.equal(reported.updated, 1);
  await page.eval("delete document.body.dataset.resultsSource");

  await page.reload();
  await page.waitFor(`document.querySelector("#results-tag").textContent === "Live"`, { what: "live results" });
  const live = await counts();
  assert.deepEqual([live[0][0], live[0][1], live[0][2]], ["Academics", "1", "recorded"]);
  const bars = await page.eval(`[...document.querySelectorAll('#pr-result-0 .pr-bar[data-lane="sci"]')].map((b) => b.getAttribute("aria-label"))`);
  assert.match(bars[6], /Academics, position 7: 100% of votes/);
  await page.click('#pr-result-0 .pr-bar[data-lane="sci"][data-pos="7"]');
  await page.waitFor(`!document.querySelector("#pr-cmp-0").hidden`, { what: "comparison" });
  assert.match(await page.text("#pr-cmp-0"), /Anonymous ballot/);
  assert.match(await page.text("#pr-cmp-0"), /Test rationale from the board\./);
  assert.match(await page.text("#pr-cmp-0"), /From the ballot board/);

  // Receipts: every decided outcome is listed, so a voter looks up their nullifier locally.
  const receipts = await (await fetch(`http://127.0.0.1:${relayPort}/api/v1/casts/${PANEL}/receipts`)).json();
  assert.deepEqual(receipts.receipts, [{ nullifier: queued.nullifier, status: "submitted", tx_hash: tx }]);
  assert.deepEqual(page.errors.filter((e) => !/status of 40\d/.test(e)), []);
});
