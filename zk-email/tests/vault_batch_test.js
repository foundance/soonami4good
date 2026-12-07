// DAO vault submitter (vault/vault-batch.mjs): the Safe batch built from the relay's queue, refusals while the
// vault is a placeholder, and the outcome report. Nothing is signed or broadcast.
// Run: node tests/vault_batch_test.js   (part of `npm test`)
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildVaultBatch, checkResults, exportBatch, reportResults } from "../vault/vault-batch.mjs";
import { encodeClaimAndCastBallot } from "../client/src/cast-submission.js";

const w = (n) => "0x" + BigInt(n).toString(16).padStart(64, "0");
const REGISTRY = "0x00000000000000000000000000000000000c0de1";
const VAULT = "0x000000000000000000000000000000000000da0a";
const cast = (i) => ({
  nullifier: "0x" + String(i).repeat(64).slice(0, 64),
  ballot_hash: "0x" + "bb".repeat(32),
  calldata: {
    public_inputs: Array.from({ length: 12 }, (_, k) => String(k + i)),
    proof: { a: [w(1), w(2)], b: [[w(3), w(4)], [w(5), w(6)]], c: [w(7), w(8)] },
    voter_pubkey: "0x04" + "aa".repeat(64),
    ballot_sig_r: "0x" + "cc".repeat(32),
    ballot_sig_s: "0x" + "dd".repeat(32),
  },
});
const queue = (over = {}) => ({
  panel_id: "ai-2026-q4",
  chain_id: 11155111,
  registry_address: REGISTRY,
  vault: { kind: "safe", address: VAULT, chain_id: 11155111, batch_cadence: "daily", configured: true },
  casts: [cast(1), cast(2)],
  reports: [{ nullifier: "0x" + "3".repeat(64), tx_hash: "0x" + "ef".repeat(32), ballot_hash: "0x" + "bb".repeat(32) }],
  ...over,
});

test("the Safe batch holds one claimAndCastBallot call per queued cast, to the registry, with no value", () => {
  const { safeBatch, nullifiers, reports, placeholder } = buildVaultBatch(queue(), { now: 1 });
  assert.equal(placeholder, false);
  assert.equal(safeBatch.version, "1.0");
  assert.equal(safeBatch.chainId, "11155111");
  assert.equal(safeBatch.meta.createdFromSafeAddress, VAULT);
  assert.equal(safeBatch.transactions.length, 2);
  for (const [i, t] of safeBatch.transactions.entries()) {
    assert.deepEqual({ to: t.to, value: t.value }, { to: REGISTRY, value: "0" });
    assert.equal(t.data, encodeClaimAndCastBallot(queue().casts[i].calldata, queue().casts[i].ballot_hash));
  }
  assert.deepEqual(nullifiers, [cast(1).nullifier, cast(2).nullifier], "batch order is the relay's");
  assert.equal(reports.length, 1);
});

test("a placeholder vault or registry yields nothing to execute unless asked for a review-only file", () => {
  const placeholderVault = queue({ vault: { kind: "safe", address: null, chain_id: null, batch_cadence: "daily" } });
  assert.throws(() => buildVaultBatch(placeholderVault), /still a placeholder/);
  assert.throws(() => buildVaultBatch(queue({ registry_address: null, chain_id: null })), /still a placeholder/);
  const review = buildVaultBatch(placeholderVault, { allowPlaceholder: true });
  assert.equal(review.placeholder, true);
  assert.match(review.safeBatch.meta.name, /^PLACEHOLDER: do not execute/);
  assert.throws(() => buildVaultBatch(queue({ vault: { ...queue().vault, chain_id: 1 } })), /different chains/);
});

test("export and report talk to the relay with the submitter secret only", async () => {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init, body: init.body ? JSON.parse(init.body) : null });
    const json = (status, body) => ({ ok: status < 300, status, json: async () => body });
    return init.method === "GET" ? json(200, queue()) : json(200, { updated: 1, refused: [] });
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sv-vault-"));
  try {
    const r = await exportBatch({ relay: "http://127.0.0.1:1/", panel: "ai-2026-q4", secret: "s".repeat(40), outDir: dir, fetch });
    assert.equal(JSON.parse(fs.readFileSync(r.safePath, "utf8")).transactions.length, 2);
    assert.deepEqual(JSON.parse(fs.readFileSync(r.listPath, "utf8")).nullifiers, [cast(1).nullifier, cast(2).nullifier]);
    const out = await reportResults({ relay: "http://127.0.0.1:1", panel: "ai-2026-q4", secret: "s".repeat(40), fetch, results: [{ nullifier: cast(1).nullifier, status: "submitted", tx_hash: "0x" + "cd".repeat(32) }] });
    assert.equal(out.updated, 1);
    assert.equal(calls[0].url, "http://127.0.0.1:1/api/v1/vault/ai-2026-q4/queue");
    assert.equal(calls[1].url, "http://127.0.0.1:1/api/v1/vault/ai-2026-q4/results");
    for (const c of calls) {
      assert.equal(c.init.headers["X-Vault-Secret"], "s".repeat(40));
      assert.equal(c.init.headers.Authorization, undefined);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  await assert.rejects(exportBatch({ relay: "x", panel: "../x", secret: "s", outDir: "x", fetch }), /invalid panel id/);
  await assert.rejects(exportBatch({ relay: "x", panel: "ai-2026-q4", secret: "", outDir: "x", fetch }), /VAULT_SUBMITTER_SECRET/);
  assert.throws(() => checkResults([{ nullifier: cast(1).nullifier, status: "submitted" }]), /transaction hash/);
  assert.throws(() => checkResults([{ nullifier: "0x12", status: "rejected" }]), /nullifier/);
  assert.throws(() => checkResults([]), /non-empty/);
});
