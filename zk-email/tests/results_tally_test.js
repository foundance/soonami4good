// Live results by group (client/src/results-tally.js): groups named from the manifest's invited roles,
// tallies per statement and lane, board counts with pending ballots, and the source labels.
// Run: node tests/results_tally_test.js   (part of `npm test`)
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { boardCounts, resultGroups, SOURCE, sourceLabel, tallyBallots } from "../client/src/results-tally.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(fs.readFileSync(path.join(here, "..", "..", "panels", "ai-2026-q4", "manifest.json"), "utf8"));

test("groups are the lanes, named after the invited roles: academics, think tanks, the public", () => {
  const groups = resultGroups(manifest);
  assert.deepEqual(groups.map((g) => [g.lane, g.label, g.inCircuit]), [["sci", "Academics", true], ["stk", "Think tanks", true], ["gen", "Public", false]]);
  const m = structuredClone(manifest);
  m.invited_roles.public.default_lane = "stk";
  assert.equal(resultGroups(m)[1].label, "Think tanks and Public");
  assert.equal(resultGroups(m)[2].label, m.lanes[2].title, "a lane no role points to keeps its title");
});

test("tally: distributions, medians, weighted medians and abstentions per statement and group", () => {
  const q = [{ id: "ai-01" }, { id: "ai-02" }];
  const vote = (statement_id, position, strength_weight) => ({ statement_id, position, strength_weight });
  const ballots = [
    { lane: "sci", ballot_payload: { votes: [vote("ai-01", 2, "str"), vote("ai-02", null, "none")] } },
    { lane: "sci", ballot_payload: { votes: [vote("ai-02", 9, "sl"), vote("ai-01", 8, "sl")] } },
    { lane: "sci", ballot_payload: { votes: [vote("ai-01", 9, "sl")] } },
    { lane: "stk", ballot_payload: { votes: [vote("ai-01", 5, "mod")] } },
  ];
  const [s1, s2] = tallyBallots(q, ballots, ["sci", "stk", "gen"]);
  assert.deepEqual(s1.sci.dist, [0, 1, 0, 0, 0, 0, 0, 1, 1, 0]);
  assert.equal(s1.sci.med, 8, "median of 2, 8, 9");
  assert.equal(s1.sci.wmed, 2, "weighted: 2 x4, 8 x1, 9 x1 -> median 2");
  assert.deepEqual(s1.sci.share, [0, 33, 0, 0, 0, 0, 0, 33, 33, 0]);
  assert.equal(s1.stk.med, 5);
  assert.deepEqual([s1.gen.n, s1.gen.med, s1.gen.none], [0, null, 0], "no ballots: no numbers invented");
  assert.deepEqual([s2.sci.n, s2.sci.abstained, s2.sci.none, s2.sci.med], [2, 1, 50, 9], "an abstention counts in n, not in the median");
});

test("board counts separate recorded ballots from those still pending the vault or a chain check", () => {
  const summary = { lanes: { sci: { queued: 3, submitted: 5, rejected: 1, reported: 0, confirmed: 0 }, stk: { queued: 0, submitted: 1, rejected: 0, reported: 2, confirmed: 4 } } };
  const counts = boardCounts(resultGroups(manifest), summary);
  assert.deepEqual(counts.map((c) => [c.lane, c.recorded, c.pending, c.rejected, c.onBoard]), [
    ["sci", 5, 3, 1, true],
    ["stk", 5, 2, 0, true],
    ["gen", 0, 0, 0, false],
  ]);
  assert.match(sourceLabel(SOURCE.LOCAL), /Local only/);
  assert.match(sourceLabel(SOURCE.BOARD), /not connected to a chain/);
  assert.doesNotMatch(sourceLabel(SOURCE.BOARD, { chainConnected: true }), /not connected/);
});
