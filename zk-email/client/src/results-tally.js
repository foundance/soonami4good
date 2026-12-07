/**
 * Live results by group (academics, think tanks, the public), computed from published ballots, with an honest
 * label of where the numbers come from:
 *   "chain"  ballots read from PanelRegistry and their published payloads (needs a deployed registry and an
 *            RPC; not available in this build),
 *   "board"  the relay's ballot board: ballots the DAO vault submitted, or self-paid ballots the submitter
 *            checked on-chain, plus counts of ballots still pending (queued for the vault, or reported),
 *   "local"  nothing published can be read: only the ballot sealed in this browser, next to sample data.
 * Groups are the manifest's lanes, named after the invited roles whose default lane they are, so the panel
 * decides the labels (in ai-2026-q4: sci academics, stk think tanks, gen the public).
 * Design: zk-email/docs/14_GAS_POLICY_VAULT_AND_RESULTS.md.
 */

export const SOURCE = Object.freeze({ CHAIN: "chain", BOARD: "board", LOCAL: "local" });

const ROLE_LABEL = Object.freeze({ academic: "Academics", think_tank: "Think tanks", public: "Public" });
/** Multipliers of the strength-of-opinion scale (none abstains). */
export const WEIGHT_MULT = Object.freeze({ none: 0, sl: 1, mod: 2, con: 3, str: 4 });

/** One group per lane: { lane, label, title, inCircuit, roles }. */
export function resultGroups(m) {
  return m.lanes.map((l) => {
    const roles = Object.entries(m.invited_roles || {}).filter(([, r]) => r && r.default_lane === l.key).map(([name]) => name);
    const label = roles.length ? roles.map((r) => ROLE_LABEL[r] || r).join(" and ") : l.title;
    return { lane: l.key, label, title: l.title, inCircuit: l.in_circuit === true, roles };
  });
}

function median(values) {
  if (!values.length) return null;
  const v = [...values].sort((a, b) => a - b);
  const mid = v.length >> 1;
  return v.length % 2 ? v[mid] : (v[mid - 1] + v[mid]) / 2;
}

/**
 * Tally per statement and group. `ballots`: [{ lane, ballot_payload: { votes: [{ statement_id, position,
 * strength_weight }] } }]. Votes are matched to statements by id. Returns, per question index, per lane:
 * { n, counted, abstained, dist: [10 counts], share: [10 integer percent], none: integer percent,
 *   med, wmed } with med and wmed null when nobody took a position.
 */
export function tallyBallots(questions, ballots, lanes) {
  return questions.map((q) => {
    const byLane = {};
    for (const lane of lanes) {
      const positions = [];
      const weighted = [];
      let abstained = 0;
      let n = 0;
      for (const b of ballots) {
        if (b.lane !== lane) continue;
        const v = (b.ballot_payload && Array.isArray(b.ballot_payload.votes) ? b.ballot_payload.votes : []).find((x) => x.statement_id === q.id);
        if (!v) continue;
        n++;
        const mult = WEIGHT_MULT[v.strength_weight] ?? 0;
        if (!Number.isInteger(v.position) || v.position < 1 || v.position > 10 || mult === 0) {
          abstained++;
          continue;
        }
        positions.push(v.position);
        for (let i = 0; i < mult; i++) weighted.push(v.position);
      }
      const dist = Array.from({ length: 10 }, (_, i) => positions.filter((p) => p === i + 1).length);
      const counted = positions.length;
      byLane[lane] = {
        n,
        counted,
        abstained,
        dist,
        share: dist.map((d) => (counted ? Math.round((d / counted) * 100) : 0)),
        none: n ? Math.round((abstained / n) * 100) : 0,
        med: median(positions),
        wmed: median(weighted),
      };
    }
    return byLane;
  });
}

/**
 * Per-group counts from the board summary (GET /api/v1/casts/{panel_id}): recorded (on-chain), pending
 * (queued for the vault, or self-paid and not yet checked) and rejected. Lanes outside the circuit are not on
 * the board.
 */
export function boardCounts(groups, summary) {
  return groups.map((g) => {
    const c = summary && summary.lanes && summary.lanes[g.lane];
    if (!c) return { ...g, recorded: 0, pending: 0, rejected: 0, onBoard: false };
    return { ...g, recorded: (c.submitted || 0) + (c.confirmed || 0), pending: (c.queued || 0) + (c.reported || 0), rejected: c.rejected || 0, onBoard: true };
  });
}

/** The label shown above the results for a source. */
export function sourceLabel(source, { chainConnected = false } = {}) {
  switch (source) {
    case SOURCE.CHAIN:
      return "On-chain: ballots read from PanelRegistry.";
    case SOURCE.BOARD:
      return chainConnected
        ? "Relay ballot board: ballots the DAO vault submitted or that were checked on-chain."
        : "Relay ballot board: ballots the DAO vault reports as submitted, or self-paid ballots its submitter checked. This app is not connected to a chain, so it does not re-check them; the official tally verifies every ballot on-chain.";
    default:
      return "Local only: no published ballots can be read (no chain connected and no ballot board for this panel). The numbers below are sample data; your own sealed ballot is marked.";
  }
}
