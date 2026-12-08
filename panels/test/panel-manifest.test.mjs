// Panel manifest v1 (first production slice, item 2). Run: npm run test:panels (repository root).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  BATCH_CADENCES, DISCLOSURE_MODES, GAS_MODES, gasModeFor, LANE_KEYS, lanesWithSeats, manifestPath, MAX_SEAT_ID, PROTOCOL_V1,
  proverArtifactsConfigured, ROLE_NAMES, SELECTION_STATUSES, SUBMISSION_MODES, validatePanelManifest,
} from "../panel-manifest.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const read = (p) => JSON.parse(fs.readFileSync(path.join(here, "..", p), "utf8"));
const example = () => read("ai-2026-q4/manifest.json");
const errorsOf = (m) => validatePanelManifest(m).errors;

test("the ai-2026-q4 example manifest is valid, demo-marked, and has questions and both lane seat lists", () => {
  const m = example();
  assert.deepEqual(errorsOf(m), []);
  assert.equal(m.status, "demo");
  assert.equal(m.questions.length, 5);
  const lanes = lanesWithSeats(m);
  assert.deepEqual(lanes.map((l) => [l.key, l.coi_flag, l.in_circuit]), [["sci", 0, true], ["stk", 1, true], ["gen", null, false]]);
  assert.ok(lanes[0].seats.length > 0 && lanes[1].seats.length > 0, "both circuit lanes have a seat list");
  for (const l of lanes.slice(0, 2)) assert.equal(l.seat_list_status, "demo");
  assert.ok(lanes[0].seats.every((s) => s.seat_id >= 1), "seat ids are 1-based");
  assert.ok(lanes[0].seats.some((s) => s.seat_id > 300), "the demo list shows a seat above 300");
  assert.deepEqual(m.kyc_policy, { required: false, provider: null });
  assert.equal(m.selection.status, "placeholder");
  assert.equal(m.protocol.claim_subject_prefix, "SV-AI-2026-CLAIM:");
  assert.equal(proverArtifactsConfigured(m), false, "no artifacts: the app runs the labelled demo prover");
});

test("the JSON Schema agrees with the validator on the enumerations and the seat cap", () => {
  const s = read("panel-manifest.v1.schema.json");
  assert.deepEqual(s.properties.lanes.items.properties.key.enum, [...LANE_KEYS]);
  assert.deepEqual(s.properties.selection.properties.status.enum, [...SELECTION_STATUSES]);
  assert.deepEqual(s.properties.invited_roles.required, [...ROLE_NAMES]);
  assert.deepEqual(s.properties.policies.properties.stakeholder_disclosure.properties.mode.enum, [...DISCLOSURE_MODES]);
  assert.deepEqual(s.properties.policies.properties.submission.properties.mode.enum, [...SUBMISSION_MODES]);
  assert.equal(s.$defs.seatEntry.properties.seat_id.maximum, MAX_SEAT_ID);
  assert.equal(s.properties.protocol.properties.claim_subject_prefix.const, PROTOCOL_V1.claim_subject_prefix);
  assert.equal(s.properties.kyc_policy.properties.required.const, false);
  assert.deepEqual(s.$defs.gasRole.properties.mode.enum, [...GAS_MODES]);
  assert.deepEqual(s.properties.gas_policy.properties.vault.properties.batch_cadence.enum, [...BATCH_CADENCES]);
  assert.deepEqual(s.properties.gas_policy.properties.roles.required, [...ROLE_NAMES]);
});

test("gas policy: academics and think tanks sponsored by default, the public pays; a think-tank invitation can be switched", () => {
  const m = example();
  assert.deepEqual(Object.fromEntries(Object.entries(m.gas_policy.roles).map(([k, v]) => [k, v.mode])), { academic: "sponsored", think_tank: "sponsored", public: "self_paid" });
  assert.equal(m.gas_policy.vault.address, "0xFfF739B7124795C99a219d41028b5F1f51CcB256", "DEMO Sepolia DemoSafeTreasury stand-in");
  assert.equal(m.gas_policy.vault.chain_id, 11155111);
  assert.equal(gasModeFor(m, "academic"), "sponsored");
  assert.equal(gasModeFor(m, "think_tank"), "sponsored");
  assert.equal(gasModeFor(m, "think_tank", "self_paid"), "self_paid", "the coordinator's per-invitation switch");
  assert.equal(gasModeFor(m, "academic", "self_paid"), "sponsored", "no pay-yourself option for academics in v1");
  assert.equal(gasModeFor(m, "public"), "self_paid");
  const tanksPay = example();
  tanksPay.gas_policy.roles.think_tank.mode = "self_paid";
  assert.deepEqual(errorsOf(tanksPay), [], "the panel-wide switch for think tanks");
  assert.equal(gasModeFor(tanksPay, "think_tank"), "self_paid");

  for (const [mutate, err] of [
    [(x) => (x.gas_policy.roles.public.mode = "sponsored"), /public always pays/],
    [(x) => (x.gas_policy.roles.academic.mode = "self_paid"), /academics are gasless in v1/],
    [(x) => (x.gas_policy.roles.think_tank.mode = "free"), /think_tank\.mode must be one of/],
    [(x) => delete x.gas_policy.roles.public, /exactly academic, think_tank, public/],
    [(x) => delete x.gas_policy, /gas_policy is required/],
    [(x) => (x.gas_policy.vault.address = "0x123"), /vault\.address must be a 0x address/],
    [(x) => (x.gas_policy.vault.batch_cadence = "yearly"), /batch_cadence/],
    [(x) => Object.assign(x.config, { chain_id: 11155111 }) && Object.assign(x.gas_policy.vault, { chain_id: 1 }), /must equal config\.chain_id/],
    [(x) => (x.policies.submission.mode = "direct"), /leaves no way to sponsor/],
    [(x) => (x.policies.submission.mode = "relayer"), /needs relayer_url/],
  ]) {
    const x = example();
    mutate(x);
    assert.match(errorsOf(x).join("\n"), err, String(err));
  }
});

test("no 300 cap: seats up to 511 per lane are valid, 512 is refused (that needs a circuit change)", () => {
  const m = example();
  m.seat_lists.lane0.entries = Array.from({ length: 511 }, (_, i) => ({ seat_id: i + 1, display_name: `Demo ${i + 1}` }));
  m.seat_lists.lane1.entries = Array.from({ length: 450 }, (_, i) => ({ seat_id: i + 1, display_name: `Demo S${i + 1}` }));
  assert.deepEqual(errorsOf(m), []);
  m.seat_lists.lane1.entries.push({ seat_id: 512, display_name: "One too many" });
  assert.match(errorsOf(m).join("\n"), /seat_id must be an integer in 1\.\.511/);
});

test("the manifest refuses data that would weaken privacy, uniqueness or the v1 protocol", () => {
  const cases = [
    [(m) => m.seat_lists.lane0.entries.push({ ...m.seat_lists.lane0.entries[0] }), /duplicated in lane0/],
    [(m) => (m.seat_lists.lane0.entries[0].email = "a@uni-a.example.org"), /manifest is public/],
    [(m) => (m.seat_lists.lane1.entries[0].id_commitment = "0x1"), /manifest is public/],
    [(m) => (m.seat_lists.lane0.entries[0].seat_id = 0), /1\.\.511/],
    [(m) => (m.kyc_policy.required = true), /no KYC provider is implemented in v1/],
    [(m) => (m.protocol.claim_subject_prefix = "SV-BIO-2027-CLAIM:"), /circuit change and a new trusted setup/],
    [(m) => (m.invited_roles.academic.permitted_weight = -1), /permitted_weight/],
    [(m) => delete m.invited_roles.think_tank, /exactly academic, think_tank, public/],
    [(m) => (m.enrolment.window.opens_at = "2026-12-10T00:00:00Z"), /both dates or neither/],
    [(m) => Object.assign(m.enrolment.window, { opens_at: "2026-12-24T00:00:00Z", closes_at: "2026-12-10T00:00:00Z" }), /closes before it opens/],
    [(m) => (m.config.relay_url = "http://relay.example.org"), /relay_url/],
    [(m) => (m.config.mail_domain = "rationalprocess.eth"), /ENS name/],
    [(m) => (m.config.artifacts.wasm_url = "build/c.wasm"), /set all of wasm_url/],
    [(m) => (m.config.dkim_key_snapshot = { href: "panels/ai-2026-q4/dkim-keys.json", sha256: null }), /dkim_key_snapshot needs both href and sha256/],
    [(m) => (m.voters = []), /unknown top-level field voters/],
    [(m) => (m.questions[1].id = m.questions[0].id), /duplicated/],
    [(m) => (m.lanes[1].coi_flag = 0), /two lanes with coi_flag 0|coi_flag 1/],
    [(m) => (m.policies.stakeholder_disclosure.mode = "sometimes"), /stakeholder_disclosure/],
    [(m) => (m.status = "frozen"), /frozen panel/],
  ];
  for (const [mutate, err] of cases) {
    const m = example();
    mutate(m);
    assert.match(errorsOf(m).join("\n"), err, String(err));
  }
});

test("Simon's selection slot: a placeholder carries nothing; a provided result needs provenance and entries or a list file", () => {
  const m = example();
  m.selection.entries = [{ rank: 1, display_name: "x" }];
  assert.match(errorsOf(m).join("\n"), /entries must be \[\] while the selection is a placeholder/);

  const provided = example();
  provided.selection = {
    status: "provided",
    algorithm: "simon-selection",
    source: "https://github.com/foundance/rationalprocess (example)",
    version: "v0.0.0-example",
    produced_at: "2026-12-20T12:00:00Z",
    entries: [
      { rank: 1, display_name: "Example Academic 1", institution: "Example University", mail_domain: "uni.example.org", orcid: null, openalex_id: null, lane_hint: "sci", score: 0.93 },
      { rank: 2, display_name: "Example Academic 2", institution: "Example Lab", mail_domain: "lab.example.com", orcid: "0000-0002-1825-0097", openalex_id: null, lane_hint: "stk", score: 0.91 },
    ],
    list_ref: null,
    notes: "imported",
  };
  assert.deepEqual(errorsOf(provided), []);
  const byFile = example();
  byFile.selection = { ...provided.selection, entries: [], list_ref: { href: "panels/ai-2026-q4/selection.json", sha256: "a".repeat(64) } };
  assert.deepEqual(errorsOf(byFile), []);
  for (const [mutate, err] of [
    [(s) => (s.source = null), /selection\.source is required/],
    [(s) => (s.produced_at = "yesterday"), /produced_at/],
    [(s) => Object.assign(s, { entries: [], list_ref: null }), /needs entries or a list_ref/],
    [(s) => (s.entries[1].rank = 1), /rank 1 is duplicated/],
    [(s) => (s.entries[0].email = "x@uni.example.org"), /manifest is public/],
  ]) {
    const m2 = structuredClone(provided);
    mutate(m2.selection);
    assert.match(errorsOf(m2).join("\n"), err, String(err));
  }
});

test("?panel= ids are validated before they become a path", () => {
  assert.equal(manifestPath("ai-2026-q4"), "panels/ai-2026-q4/manifest.json");
  for (const bad of ["../x", "AI", "", "a/b", "a".repeat(65), "ai 2026"]) assert.throws(() => manifestPath(bad), /invalid panel id/);
});

test("invitation codes: 128-bit codes; the relay file holds only SHA-256, panel and role", async () => {
  const { makeInvites } = await import("../make-invites.mjs");
  const { codes, file } = makeInvites({ panelId: "ai-2026-q4", role: "think_tank", count: 50 });
  assert.equal(new Set(codes).size, 50);
  for (const c of codes) assert.match(c, /^svi1-[0-9a-f]{32}$/);
  assert.equal(file.invitations.length, 50);
  for (const [i, inv] of file.invitations.entries()) {
    assert.deepEqual(Object.keys(inv).sort(), ["code_sha256", "panel_id", "role"]);
    assert.match(inv.code_sha256, /^[0-9a-f]{64}$/);
    assert.equal(inv.panel_id, "ai-2026-q4");
    assert.equal(inv.role, "think_tank");
    assert.ok(!JSON.stringify(inv).includes(codes[i]), "no code in the relay file");
  }
  assert.throws(() => makeInvites({ panelId: "../x", role: "academic", count: 1 }), /invalid panel id/);
  assert.throws(() => makeInvites({ panelId: "ai-2026-q4", role: "admin", count: 1 }), /role must be/);

  // The team's switch: these think-tank invitations pay their own gas. Only the switch is added.
  const paid = makeInvites({ panelId: "ai-2026-q4", role: "think_tank", count: 2, gas: "self_paid" });
  for (const inv of paid.file.invitations) assert.deepEqual(Object.keys(inv).sort(), ["code_sha256", "gas", "panel_id", "role"]);
  assert.equal(paid.file.invitations[0].gas, "self_paid");
  assert.throws(() => makeInvites({ panelId: "ai-2026-q4", role: "academic", count: 1, gas: "self_paid" }), /think_tank invitations only/);
  assert.throws(() => makeInvites({ panelId: "ai-2026-q4", role: "public", count: 1, gas: "self_paid" }), /think_tank invitations only/);
});
