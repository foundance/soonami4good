// The agreed flow against the REAL relay account module: the app's step 1 signs in with a passkey on the
// relay (a CDP virtual authenticator stands in for Touch ID or a security key), redeems an invitation that
// sets the invited role and its permitted voting weight, and still cannot seal with a simulated proof.
// Also: sign-out and sign-in again, single-use invitations, and CORS refusing an origin that is not listed.
//
// Needs the relay binary (cargo build in zk-email/relayer, or RELAY_BIN) and a Chromium-based browser
// (CHROME_PATH). Without them the test is skipped with a message, unless REQUIRE_RELAY=1 (CI).
// Run from the repository root: npm run test:app
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createAppServer, REPO_ROOT } from "../../scripts/serve-app.mjs";
import { findBrowser, launchBrowser } from "./cdp.mjs";
import { dropDb, dumpDb, mongoMissing, mongoUri, newDbName } from "./mongo.mjs";

const exe = findBrowser();
const relayBin = process.env.RELAY_BIN
  || [".exe", ""].map((ext) => path.join(REPO_ROOT, "zk-email", "relayer", "target", "debug", `zk-email-relayer${ext}`)).find((p) => fs.existsSync(p));
const missing = [!exe && "a Chromium-based browser (CHROME_PATH)", !relayBin && "the relay binary (cargo build in zk-email/relayer, or RELAY_BIN)", mongoMissing].filter(Boolean);
if (missing.length && process.env.REQUIRE_RELAY === "1") throw new Error(`REQUIRE_RELAY=1 but missing: ${missing.join(", ")}`);
const mongoDb = newDbName();
const skip = missing.length ? `missing ${missing.join(" and ")}` : false;
if (skip) console.log(`SKIP app + relay browser test: ${skip}`);

const MANIFEST = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "panels", "ai-2026-q4", "manifest.json"), "utf8"));
const ACADEMIC_CODE = `test-invite-academic-${crypto.randomBytes(12).toString("hex")}`;
const TANK_CODE = `test-invite-thinktank-${crypto.randomBytes(12).toString("hex")}`;
const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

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

let server;
let appPort;
let relay;
let relayPort;
let relayLog = "";
let tmp;
let browser;

before(async () => {
  if (skip) return;
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sv-relay-e2e-"));
  relayPort = await freePort();
  const m = structuredClone(MANIFEST);
  m.panel_id = "relay-test-panel";
  m.config.relay_url = `http://localhost:${relayPort}`;
  server = createAppServer({ overrides: { "panels/relay-test-panel/manifest.json": { body: JSON.stringify(m), type: "application/json" } } });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  appPort = server.address().port;
  fs.writeFileSync(path.join(tmp, "invites.json"), JSON.stringify({
    invitations: [
      { code_sha256: sha256(ACADEMIC_CODE), panel_id: "relay-test-panel", role: "academic" },
      { code_sha256: sha256(TANK_CODE), panel_id: "relay-test-panel", role: "think_tank" },
    ],
  }));
  const appOrigin = `http://localhost:${appPort}`;
  relay = spawn(relayBin, [], {
    env: {
      ...process.env,
      // A throw-away value for this test process only; it is not a deployment secret.
      WORKER_SECRET: crypto.randomBytes(32).toString("hex"),
      BIND_ADDR: `127.0.0.1:${relayPort}`,
      MONGODB_URI: mongoUri,
      MONGODB_DB: mongoDb,
      WEBAUTHN_RP_ID: "localhost",
      WEBAUTHN_ORIGINS: appOrigin,
      CORS_ALLOWED_ORIGINS: appOrigin,
      INVITES_FILE: path.join(tmp, "invites.json"),
      ROLE_WEIGHTS: "academic=1,think_tank=1,public=1",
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

async function openApp(page, origin, query) {
  page.errors.length = 0;
  await page.goto(`${origin}/Scientific_Vote_App.html${query}`);
  await page.waitFor(`["ready", "error"].includes(document.body.dataset.appState) && document.body.dataset.appState`, { what: "app start" });
}

test("step 1 signs in on the real relay with a passkey; the invitation sets the role and weight; a simulated proof still cannot seal", { skip }, async () => {
  const page = await browser.newPage();
  await page.send("WebAuthn.enable", { enableUI: false });
  await page.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const origin = `http://localhost:${appPort}`;
  await openApp(page, origin, `?panel=relay-test-panel&invite=${ACADEMIC_CODE}`);
  assert.equal(await page.eval("document.body.dataset.appState"), "ready", await page.text("#app-fatal"));
  assert.equal(await page.eval(`location.search.includes("invite=")`), false, "the invitation code leaves the address bar");
  assert.equal(await page.eval(`document.querySelector("#relay-missing").hidden`), true, "no local fallback when a relay is configured");
  assert.equal(await page.eval(`document.querySelector("#relay-auth").hidden`), false);

  // Register a new account with a passkey (navigator.credentials.create answered by the virtual authenticator).
  await page.type("#display-name-input", "Ada");
  await page.click("#btn-passkey-register");
  await page.waitFor(`document.body.dataset.session === "relay" || (!document.querySelector("#auth-error").hidden && document.querySelector("#auth-error").textContent)`, { what: "passkey registration" });
  assert.equal(await page.eval("document.body.dataset.session"), "relay", await page.text("#auth-error"));
  assert.equal(await page.text("#session-badge"), "Signed in");
  assert.match(await page.text("#session-detail"), /^Ada · account [0-9a-f]{8}…$/);

  // Redeem the invitation from the link: role academic, permitted weight 1.
  assert.equal(await page.eval(`document.querySelector("#invite-code-input").value`), ACADEMIC_CODE);
  await page.click("#btn-redeem-invite");
  await page.waitFor(`/Academic/.test(document.querySelector("#membership-status").textContent)`, { what: "membership" });
  assert.match(await page.text("#membership-status"), /Academic · permitted voting weight 1 · used 0 · left 1/);

  // Vote, then seal & cast: signed in and weight left, but the demo proof is simulated, so no seal.
  await page.click('.step[data-go="step2"]');
  await page.click("#demo-fill-btn");
  await page.click('.step[data-go="step3"]');
  assert.match(await page.text("#auto-role-title"), new RegExp(MANIFEST.lanes[0].title), "the academic role suggests the scientific lane");
  const ok = (k) => page.eval(`document.querySelector('#cast-checklist [data-check="${k}"]').dataset.ok`);
  assert.equal(await ok("session"), "true");
  assert.equal(await ok("pledge"), "true");
  assert.equal(await ok("answers"), "true");
  await page.click("#sim-dkim-btn");
  await page.waitFor(`document.querySelector("#proof-status-card").dataset.proofStatus === "simulated"`, { what: "simulated proof" });
  assert.equal(await ok("proof"), "false");
  assert.equal(await page.eval(`document.querySelector("#cast-vote-btn").disabled`), true);
  await page.eval(`(() => { const b = document.querySelector("#cast-vote-btn"); b.disabled = false; b.click(); })()`);
  await page.waitFor(`!document.querySelector("#cast-error").hidden`);
  assert.match(await page.text("#cast-error"), /Only a proof verified in this browser can seal/);

  // Sign out, then sign in again with the same passkey (discoverable credential): nothing was pledged.
  await page.click("#btn-sign-out");
  await page.waitFor(`document.body.dataset.session === undefined`, { what: "sign-out" });
  assert.equal(await page.text("#session-badge"), "Not signed in");
  await page.click('.step[data-go="step3"]');
  assert.equal(await page.eval("document.body.dataset.screen"), "step1", "signed out: back to step 1");
  await page.click("#btn-passkey-login");
  await page.waitFor(`document.body.dataset.session === "relay"`, { what: "passkey sign-in" });
  assert.match(await page.text("#membership-status"), /used 0 · left 1/, "a refused seal consumed no voting weight");

  // A second account cannot reuse the invitation.
  await page.click("#btn-sign-out");
  await page.waitFor(`document.body.dataset.session === undefined`, { what: "sign-out" });
  await page.click("#btn-passkey-register");
  await page.waitFor(`document.body.dataset.session === "relay"`, { what: "second registration" });
  await page.type("#invite-code-input", ACADEMIC_CODE);
  await page.click("#btn-redeem-invite");
  await page.waitFor(`!document.querySelector("#auth-error").hidden`, { what: "redeem error" });
  assert.match(await page.text("#auth-error"), /unknown or was already used/);
  assert.deepEqual(page.errors.filter((e) => !/status of 40\d/.test(e)), []);
  assert.doesNotMatch(relayLog, new RegExp(`${ACADEMIC_CODE}|${sha256(ACADEMIC_CODE)}`), "the relay log has no invitation code or hash");
});

test("an app origin missing from CORS_ALLOWED_ORIGINS cannot use the account endpoints", { skip }, async () => {
  const page = await browser.newPage();
  await openApp(page, `http://127.0.0.1:${appPort}`, "?panel=relay-test-panel");
  await page.click("#btn-passkey-login");
  await page.waitFor(`!document.querySelector("#auth-error").hidden`, { what: "CORS refusal" });
  assert.match(await page.text("#auth-error"), /cannot be reached|CORS_ALLOWED_ORIGINS/);
  assert.equal(await page.eval("document.body.dataset.session ?? null"), null);
});
