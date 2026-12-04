// Panel manifest v1 (first production slice, item 2). Run: npm run test:panels (repository root).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DISCLOSURE_MODES, LANE_KEYS, lanesWithSeats, manifestPath, MAX_SEAT_ID, PROTOCOL_V1, proverArtifactsConfigured, ROLE_NAMES,
  SELECTION_STATUSES, SUBMISSION_MODES, validatePanelManifest,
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
});
