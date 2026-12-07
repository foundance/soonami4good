// End-to-end tests of Scientific_Vote_App.html in a real headless browser (first production slice).
//   - the app renders questions, lanes and both lane seat lists from the panel manifest (?panel=);
//   - sign-in comes first; without a relay only a labelled local preview exists, never "signed in";
//   - a simulated proof cannot enable sealing, even when the button is forced; the demo preview is labelled
//     and its bundle says proof_status "simulated", sealed false, with no proof, nullifier or signature;
//   - enrolment: mandatory backup, IndexedDB storage per scope, and restore after storage is cleared.
// Needs a Chromium-based browser (Chrome, Chromium or Edge; CHROME_PATH overrides). Without one the tests
// are skipped with a message, unless REQUIRE_BROWSER=1 (CI), which turns that into a failure.
// Run from the repository root: npm run test:app
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createAppServer, REPO_ROOT } from "../../scripts/serve-app.mjs";
import { findBrowser, launchBrowser } from "./cdp.mjs";
import { decodeBackupCode } from "../../zk-email/client/src/voter-identity.js";
import { describeSecret } from "../../zk-email/client/src/enrolment.js";

const MANIFEST = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "panels", "ai-2026-q4", "manifest.json"), "utf8"));
const executable = findBrowser();
if (!executable && process.env.REQUIRE_BROWSER === "1") throw new Error("REQUIRE_BROWSER=1 but no Chromium-based browser was found (set CHROME_PATH)");
const skip = executable ? false : "no Chromium-based browser found (set CHROME_PATH to run the app browser tests)";
if (skip) console.log(`SKIP app browser tests: ${skip}`);

// A second panel served from memory, to show that nothing panel-specific is hard-coded in the app.
function otherManifest() {
  const m = structuredClone(MANIFEST);
  m.panel_id = "browser-test-panel";
  m.status = "draft";
  m.title = "Climate Panel 2027 · Test Ballot";
  m.topic = "Climate";
  m.questions = Array.from({ length: 7 }, (_, i) => ({ id: `cl-${i + 1}`, text: `Climate test statement number ${i + 1}.` }));
  m.lanes[0].title = "Climate Scientists";
  m.lanes[1].title = "Climate Stakeholders";
  m.seat_lists.lane0.status = "provisional";
  m.seat_lists.lane0.entries = Array.from({ length: 320 }, (_, i) => ({ seat_id: i + 1, display_name: `Test Scientist ${i + 1}` }));
  m.seat_lists.lane1.status = "provisional";
  m.seat_lists.lane1.entries = [{ seat_id: 2, display_name: "Test Stakeholder Two" }, { seat_id: 450, display_name: "Test Stakeholder 450" }];
  return m;
}
function badManifest() {
  const m = structuredClone(MANIFEST);
  m.panel_id = "browser-bad-panel";
  m.kyc_policy.required = true;
  m.seat_lists.lane0.entries.push({ seat_id: 512, display_name: "Too high" });
  return m;
}
const json = (o) => ({ body: JSON.stringify(o), type: "application/json; charset=utf-8" });

let server;
let base;
let browser;
let page;

before(async () => {
  if (skip) return;
  server = createAppServer({
    overrides: {
      "panels/browser-test-panel/manifest.json": json(otherManifest()),
      "panels/browser-bad-panel/manifest.json": json(badManifest()),
    },
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}/Scientific_Vote_App.html`;
  browser = await launchBrowser(executable);
  page = await browser.newPage();
});

after(async () => {
  if (browser) await browser.close();
  if (server) await new Promise((resolve) => server.close(resolve));
});

async function open(query) {
  page.errors.length = 0;
  await page.goto(`${base}${query}`);
  await page.waitFor(`["ready", "error"].includes(document.body.dataset.appState) && document.body.dataset.appState`, { what: "app start" });
}
const screen = () => page.eval("document.body.dataset.screen");
const visible = (sel) => page.eval(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); return Boolean(el && !el.hidden && el.offsetParent !== null); })()`);
const options = () => page.eval(`[...document.querySelectorAll("#seat-select option")].map((o) => [Number(o.value), o.textContent])`);

test("the app renders the questions, lanes and both lane seat lists from the ai-2026-q4 manifest", { skip }, async () => {
  await open("?panel=ai-2026-q4");
  assert.equal(await page.eval("document.body.dataset.appState"), "ready", (await page.text("#app-fatal")) || "");
  assert.equal(await page.text("#panel-title"), MANIFEST.title);
  assert.equal(await visible("#demo-chip"), true, "a demo manifest is labelled as demo");

  const statements = await page.eval(`[...document.querySelectorAll("#qlist .q")].map((q) => [q.dataset.questionId, q.querySelector(".statement").textContent])`);
  assert.deepEqual(statements, MANIFEST.questions.map((q) => [q.id, q.text]));
  assert.match(await page.text("#prog-text"), new RegExp(`0 of ${MANIFEST.questions.length} answered`));

  const laneTitles = await page.eval(`[...document.querySelectorAll("#role-picker .role-card h4")].map((h) => h.textContent)`);
  assert.deepEqual(laneTitles.map((t) => t.replace(/^\d+\.\s*/, "").replace(/ \(demo\)$/, "")), MANIFEST.lanes.map((l) => l.title));
  assert.equal(await page.eval(`document.querySelectorAll("#lane-pills .stage-pill").length`), MANIFEST.lanes.length);

  // Sign-in is step 1: the vote cannot be opened before it.
  await page.click('.step[data-go="step2"]');
  assert.equal(await screen(), "step1");
  assert.match(await page.text("#auth-error"), /Sign in first/);

  // No relay in this manifest: only the labelled local preview, never shown as signed in.
  assert.equal(await visible("#relay-missing"), true);
  assert.equal(await page.eval(`document.querySelector("#relay-auth").hidden`), true);
  await page.click("#btn-local-preview");
  assert.match(await page.text("#session-badge"), /not signed in/i);
  assert.doesNotMatch(await page.text("#session-badge"), /^Signed in/);

  // Seal & cast: both circuit lanes list their seats by 1-based seat_id, with no 300 cap.
  await page.click('.step[data-go="step3"]');
  assert.equal(await screen(), "step3");
  assert.deepEqual((await options()).map(([id]) => id), MANIFEST.seat_lists.lane0.entries.map((e) => e.seat_id));
  assert.ok((await options()).some(([id, label]) => id === 511 && label.startsWith("#511 · ")));
  await page.click('#role-picker .role-card[data-lane="stk"]');
  assert.deepEqual((await options()).map(([id]) => id), MANIFEST.seat_lists.lane1.entries.map((e) => e.seat_id), "the stakeholder lane has its own seat list");
  assert.equal(await visible("#stk-compact-card"), true);
  assert.deepEqual(page.errors, []);
});

test("a different manifest via ?panel= changes the statements, lanes and seats without code changes", { skip }, async () => {
  await open("?panel=browser-test-panel&role=stk&seat=450");
  assert.equal(await page.eval("document.body.dataset.appState"), "ready", (await page.text("#app-fatal")) || "");
  assert.equal(await page.text("#panel-title"), "Climate Panel 2027 · Test Ballot");
  assert.equal(await visible("#demo-chip"), false, "a draft manifest is not labelled demo");
  assert.equal(await page.eval(`document.querySelectorAll("#qlist .q").length`), 7);
  assert.match(await page.text("#q-6 .statement"), /Climate test statement number 7/);
  await page.click("#btn-local-preview");
  await page.click('.step[data-go="step3"]');
  assert.match(await page.text("#auto-role-title"), /Climate Stakeholders/);
  assert.equal(await page.eval(`document.querySelector("#seat-select").value`), "450", "?seat= is the 1-based seat_id, not a list index");
  await page.click('#role-picker .role-card[data-lane="sci"]');
  const sci = await options();
  assert.equal(sci.length, 320, "more than 300 seats in a lane");
  assert.deepEqual(sci.at(-1)[0], 320);
});

test("an invalid panel id or manifest is refused and nothing is rendered", { skip }, async () => {
  await open("?panel=..%2Fsecrets");
  assert.equal(await page.eval("document.body.dataset.appState"), "error");
  assert.match(await page.text("#app-fatal"), /invalid panel id/);

  await open("?panel=browser-bad-panel");
  assert.equal(await page.eval("document.body.dataset.appState"), "error");
  const fatal = await page.text("#app-fatal");
  assert.match(fatal, /kyc_policy\.required must be false/);
  assert.match(fatal, /seat_id must be an integer in 1\.\.511/);
  assert.equal(await page.eval(`document.querySelectorAll("#qlist .q").length`), 0);

  await open("?panel=no-such-panel");
  assert.equal(await page.eval("document.body.dataset.appState"), "error");
  assert.match(await page.text("#app-fatal"), /HTTP 404/);
});

test("a simulated proof cannot enable sealing, even in demo mode; the preview is labelled and never verified", { skip }, async () => {
  await open("?panel=ai-2026-q4&role=sci&seat=301");
  await page.click("#btn-local-preview");
  await page.click('.step[data-go="step2"]');
  await page.click("#demo-fill-btn");
  assert.match(await page.text("#prog-text"), /5 of 5 answered/);
  await page.click('.step[data-go="step3"]');
  assert.equal(await page.eval(`document.querySelector("#seat-select").value`), "301");

  // Run the demo prover (the real zk-prover.worker.js, with simulation allowed because no artifacts exist).
  await page.click("#sim-dkim-btn");
  await page.waitFor(`document.querySelector("#proof-status-card").dataset.proofStatus === "simulated"`, { what: "simulated proof status" });
  assert.match(await page.text("#prover-stage-status"), /DEMO/);
  assert.match(await page.text("#proof-status-text"), /simulated proof/i);
  assert.equal(await page.text("#proof-nullifier"), "none (simulated)");
  assert.equal(await page.eval(`document.querySelector("#cast-vote-btn").disabled`), true, "Seal & cast stays disabled");
  assert.equal(await page.eval(`document.body.dataset.canCast`), "false");
  assert.equal(await page.eval(`document.querySelector('#cast-checklist [data-check="proof"]').dataset.ok`), "false");
  assert.equal(await page.eval(`document.querySelector('#cast-checklist [data-check="answers"]').dataset.ok`), "true");

  // Forcing the button does not help: the handler checks the proof gate again.
  await page.eval(`(() => { const b = document.querySelector("#cast-vote-btn"); b.disabled = false; b.click(); })()`);
  await page.waitFor(`!document.querySelector("#cast-error").hidden`, { what: "cast error" });
  assert.match(await page.text("#cast-error"), /Only a proof verified in this browser can seal/);
  assert.equal(await screen(), "step3");
  assert.equal(await page.eval("document.body.dataset.receipt ?? null"), null, "no receipt was produced");

  // The labelled preview.
  assert.equal(await visible("#preview-bundle-btn"), true);
  await page.click("#preview-bundle-btn");
  await page.waitFor(`document.body.dataset.receipt === "preview"`, { what: "preview receipt" });
  assert.equal(await screen(), "step4");
  assert.equal(await visible("#preview-banner"), true);
  assert.match(await page.text("#receipt-title"), /NOT sealed and NOT cast/);
  assert.equal(await page.text("#rec-proof-status"), "simulated");
  const bundle = JSON.parse(await page.text("#bundle-viewer"));
  assert.equal(bundle.sealed, false);
  assert.equal(bundle.proof_status, "simulated");
  assert.equal(bundle.zk_proof, null);
  assert.equal(bundle.onchain_calldata, null);
  assert.equal(bundle.webcrypto_ecdsa_p256_signature, undefined, "a preview is never signed");
  assert.equal(bundle.ballot_payload.public_seat_id, 301, "named preview shows the 1-based seat id");
  assert.equal(bundle.ballot_payload.votes.length, MANIFEST.questions.length);
  assert.doesNotMatch(JSON.stringify(bundle), /"proof_status":"verified"/);
  assert.deepEqual(page.errors, []);
});

test("enrolment: mandatory backup, IndexedDB storage, ENROLL subject, and restore after clearing storage", { skip }, async () => {
  await open("?panel=ai-2026-q4&view=enrol");
  assert.equal(await screen(), "enrol", "enrolment works without signing in (local only)");
  assert.equal(await page.eval(`document.querySelector("#enrol-window").dataset.window`), "unset");
  assert.equal(await visible("#enrol-existing"), false);

  await page.click("#enrol-generate-btn");
  const code = (await page.text("#enrol-backup-code")).trim();
  assert.match(code, /^svs1:[0-9a-f]{62}:[0-9a-f]{8}$/);

  // A wrong code stores nothing.
  await page.type("#enrol-confirm-input", code.slice(0, -1) + (code.endsWith("0") ? "1" : "0"));
  await page.click("#enrol-confirm-btn");
  await page.waitFor(`!document.querySelector("#enrol-error").hidden`, { what: "enrol error" });
  assert.equal(await visible("#enrol-existing"), false);

  await page.type("#enrol-confirm-input", code);
  await page.click("#enrol-confirm-btn");
  await page.waitFor(`!document.querySelector("#enrol-existing").hidden`, { what: "stored enrolment" });
  const expected = describeSecret(await decodeBackupCode(code));
  assert.equal(await page.text("#enrol-commitment"), expected.idCommitmentHex, "Poseidon(1, s) in the browser equals the reference");
  assert.equal(await page.text("#enrol-subject"), expected.subject);
  assert.match(expected.subject, /^SV-AI-2026-ENROLL:[0-9a-f]{64}$/);
  assert.equal((await page.text("#enrol-backup-code")).trim(), "", "the code is cleared from the page after confirmation");
  assert.equal(await page.eval(`document.querySelector("#enrol-mailto").getAttribute("aria-disabled")`), "true", "no mail domain in the demo manifest");

  // Stored in IndexedDB: a reload still has it.
  await page.reload();
  await page.waitFor(`document.body.dataset.appState === "ready"`);
  await page.waitFor(`!document.querySelector("#enrol-existing").hidden`, { what: "enrolment after reload" });
  assert.equal(await page.text("#enrol-commitment"), expected.idCommitmentHex);

  // Clear storage, then restore from the backup code alone.
  await page.eval(`new Promise((resolve, reject) => { const r = indexedDB.deleteDatabase("ScientificVoteKeystore"); r.onsuccess = resolve; r.onerror = reject; r.onblocked = resolve; })`);
  await page.reload();
  await page.waitFor(`document.body.dataset.appState === "ready"`);
  await page.waitFor(`document.body.dataset.screen === "enrol"`);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(await visible("#enrol-existing"), false, "nothing stored after clearing");
  await page.type("#enrol-restore-input", code);
  await page.click("#enrol-restore-btn");
  await page.waitFor(`!document.querySelector("#enrol-existing").hidden`, { what: "restored enrolment" });
  assert.equal(await page.text("#enrol-commitment"), expected.idCommitmentHex);
  assert.deepEqual(page.errors, []);
});

test("results are public and honestly labelled without a relay: groups by role, local sample source; step 3 shows the KYC hook and who pays", async (t) => {
  if (skip) return t.skip(skip);
  await open("?panel=ai-2026-q4&view=results");
  assert.equal(await screen(), "step4", "the results step opens without signing in");
  assert.equal(await page.eval(`document.querySelector("#tab-results").getAttribute("aria-selected")`), "true");
  await page.waitFor(`document.body.dataset.resultsSource === "local"`, { what: "results source" });
  assert.match(await page.text("#pr-source"), /^Local only: no published ballots can be read/);
  assert.equal(await page.text("#results-tag"), "Sample data");
  assert.equal(await visible("#pr-sample-banner"), true, "sample data is labelled as such");
  const groups = await page.eval(`[...document.querySelectorAll("#pr-counts > div .k")].map((k) => k.textContent)`);
  assert.deepEqual(groups, ["Academics", "Think tanks", "Public", "Record"]);
  const lanes = await page.eval(`[...document.querySelectorAll("#pr-result-0 .pr-lane .nm")].map((n) => n.textContent.trim())`);
  assert.deepEqual(lanes, ["Academics", "Think tanks", "Public"]);
  assert.match(await page.text("#receipt-empty"), /No ballot sealed in this session/);
  assert.equal(await page.eval(`document.querySelector("#submission-box").hidden`), true);

  // Voting still needs a session: step 2 refuses, and the Google button is part of the relay sign-in block.
  await page.click('.step[data-go="step2"]');
  assert.equal(await screen(), "step1");
  assert.equal(await page.eval(`document.querySelector("#btn-google").closest("#relay-auth") !== null`), true);
  await page.click("#btn-local-preview");
  await page.click('.step[data-go="step3"]');
  assert.match(await page.text('#cast-checklist [data-check="kyc"] .detail'), /^Not required in v1/);
  assert.equal(await page.eval(`document.querySelector('#cast-checklist [data-check="kyc"]').dataset.ok`), "info", "the KYC row never gates sealing in v1");
  assert.match(await page.text('#cast-checklist [data-check="gas"] .detail'), /academics and think tanks are sponsored by the DAO vault by default, the public pays its own gas/);
  await page.click('#role-picker .role-card[data-lane="gen"]');
  assert.match(await page.text('#cast-checklist [data-check="gas"] .detail'), /^The public pays its own gas/);
  assert.deepEqual(page.errors, []);
});

test("a dropped signed .eml is canonicalised in the browser and reported, but nothing is proven and nothing can seal", async (t) => {
  if (skip) return t.skip(skip);
  await open("?panel=ai-2026-q4&role=sci&seat=1");
  await page.click("#btn-local-preview");
  await page.click('.step[data-go="step3"]');
  // RFC 8463's signed example message (zk-email/tests/fixtures), as a mail client would save it.
  const eml = path.join(REPO_ROOT, "zk-email", "tests", "fixtures", "rfc8463-signed-message.eml");
  const { root } = await page.send("DOM.getDocument", { depth: -1, pierce: true });
  const { nodeId } = await page.send("DOM.querySelector", { nodeId: root.nodeId, selector: "#eml-upload" });
  await page.send("DOM.setFileInputFiles", { nodeId, files: [eml] });
  await page.waitFor(`document.querySelector("#proof-status-card").dataset.dkim`, { what: "DKIM read" });
  assert.equal(await page.eval(`document.querySelector("#proof-status-card").dataset.dkim`), "parsed");
  const status = await page.text("#proof-status-text");
  assert.match(status, /DKIM signature read; no proof yet\. Signed by football\.example\.com \(selector test, relaxed canonicalisation\), From joe@football\.example\.com, Subject Is dinner ready\?/);
  assert.match(status, /not sent from your seat's domain \(@uni-a\.example\.org\)/);
  assert.match(status, /nothing was proven and this cannot seal/);
  assert.equal(await page.eval(`document.querySelector('#cast-checklist [data-check="proof"]').dataset.ok`), "false");
  assert.equal(await page.eval(`document.querySelector("#cast-vote-btn").disabled`), true);
  assert.deepEqual(page.errors, []);
});
