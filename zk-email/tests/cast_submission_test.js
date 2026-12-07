// Submission by gas mode (client/src/cast-submission.js): the claimAndCastBallot encoder (pinned against
// Solidity's abi.encodeCall in test/PanelRegistryTest.t.sol), the cast built from a sealed bundle, the queue
// client (never an account token, receipts looked up locally), and the self-paid wallet path with a fake
// EIP-1193 provider. The relay side is tested by `cargo test` (src/casts).
// Run: node tests/cast_submission_test.js   (part of `npm test`)
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  castFromBundle, CastQueue, CastQueueError, confirmOnChain, describeReceipt, encodeClaimAndCastBallot, encodeNullifierToBallotHash, RECEIPT,
  SELECTORS, submitSelfPaid, waitForReceipt,
} from "../client/src/cast-submission.js";

const sha256 = (hex0x) => crypto.createHash("sha256").update(Buffer.from(hex0x.slice(2), "hex")).digest("hex");
const w = (n) => "0x" + BigInt(n).toString(16).padStart(64, "0");
const REGISTRY = "0x00000000000000000000000000000000000c0de1";
const NULLIFIER = "0x" + "12".repeat(32);
const BALLOT_HASH = "0x" + "bb".repeat(32);

function fixedCalldata() {
  return {
    public_inputs: Array.from({ length: 12 }, (_, i) => String(11 + i)),
    proof: { a: [w(1), w(2)], b: [[w(3), w(4)], [w(5), w(6)]], c: [w(7), w(8)] },
    voter_pubkey: "0x04" + "aa".repeat(64),
    ballot_sig_r: "0x" + "cc".repeat(32),
    ballot_sig_s: "0x" + "dd".repeat(32),
  };
}

function sealedBundle() {
  const c = fixedCalldata();
  return {
    schema: "soonami4good.rationalprocess.ebundle.v2",
    sealed: true,
    proof_status: "verified_locally",
    ballot_hash: BALLOT_HASH,
    ballot_payload: { panel_id: "ai-2026-q4", lane: "sci", votes: [] },
    zk_proof: { nullifier: NULLIFIER },
    onchain_calldata: {
      contract_target: "PanelRegistry.claimAndCastBallot",
      registry_address: REGISTRY,
      chain_id: 31337,
      voter_pubkey_65b: c.voter_pubkey,
      ballot_hash: BALLOT_HASH,
      ballot_sig_r: c.ballot_sig_r,
      ballot_sig_s: c.ballot_sig_s,
      public_inputs: c.public_inputs,
      proof: c.proof,
    },
  };
}

test("claimAndCastBallot and nullifierToBallotHash encode exactly as Solidity's abi.encodeCall", () => {
  assert.equal(SELECTORS.claimAndCastBallot, "0xe8824778");
  assert.equal(SELECTORS.nullifierToBallotHash, "0x77bb20b7");
  const data = encodeClaimAndCastBallot(fixedCalldata(), BALLOT_HASH);
  assert.equal((data.length - 2) / 2, 900, "4 + 24 head words + length + 3 words of key");
  // The same SHA-256 is pinned in test/PanelRegistryTest.t.sol for abi.encodeCall with these arguments.
  assert.equal(sha256(data), "729d4e2dbc965a76ad0c93c674bed7271945b37dcfc1ac15475104704d981432");
  assert.equal(sha256(encodeNullifierToBallotHash(NULLIFIER)), "f29c93bda0c935e2d1ea58d79b12ff3c9619df79813d95728e688353108c6129");
  assert.throws(() => encodeClaimAndCastBallot({ ...fixedCalldata(), public_inputs: ["1"] }, BALLOT_HASH), /12 public inputs/);
  assert.throws(() => encodeClaimAndCastBallot({ ...fixedCalldata(), voter_pubkey: "0x02" + "aa".repeat(32) }, BALLOT_HASH), /uncompressed/);
  assert.throws(() => encodeClaimAndCastBallot(fixedCalldata(), "0x12"), /64 hex/);
});

test("a cast is built only from a sealed bundle, and carries no account, time or email field", () => {
  const cast = castFromBundle(sealedBundle(), { gas: "sponsored" });
  assert.deepEqual(Object.keys(cast).sort(), ["ballot_hash", "ballot_payload", "calldata", "gas"]);
  assert.deepEqual(Object.keys(cast.calldata).sort(), ["ballot_sig_r", "ballot_sig_s", "proof", "public_inputs", "voter_pubkey"]);
  const paid = castFromBundle(sealedBundle(), { gas: "self_paid", txHash: "0x" + "AB".repeat(32) });
  assert.equal(paid.tx_hash, "0x" + "ab".repeat(32));
  assert.throws(() => castFromBundle(sealedBundle(), { gas: "self_paid" }), /transaction hash/);
  assert.throws(() => castFromBundle({ ...sealedBundle(), sealed: false, proof_status: "simulated" }, { gas: "sponsored" }), /only a sealed ballot/);
  assert.throws(() => castFromBundle(sealedBundle(), { gas: "free" }), /sponsored or self_paid/);
});

test("the queue client never sends an account token or cookies, and finds a receipt without naming the nullifier", async () => {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    const path = new URL(url).pathname;
    const json = (status, body) => ({ status, ok: status < 300, json: async () => body });
    if (init.method === "POST") return json(202, { status: "queued", nullifier: NULLIFIER, gas: "sponsored", vault: { batch_cadence: "daily", configured: false } });
    if (path.endsWith("/receipts")) return json(200, { receipts: [{ nullifier: "0x" + "01".repeat(32), status: "submitted", tx_hash: null }, { nullifier: NULLIFIER, status: "submitted", tx_hash: "0x" + "cd".repeat(32) }] });
    if (path.endsWith("/nope")) return json(404, { error: "this relay takes no casts for that panel" });
    return json(200, { lanes: {} });
  };
  const q = new CastQueue("https://casts.example/", { fetch });
  const r = await q.submit("ai-2026-q4", castFromBundle(sealedBundle(), { gas: "sponsored" }));
  assert.equal(r.status, "queued");
  const found = await q.findReceipt("ai-2026-q4", NULLIFIER.toUpperCase().replace("0X", "0x"));
  assert.equal(found.tx_hash, "0x" + "cd".repeat(32));
  for (const c of calls) {
    assert.equal(c.init.headers.Authorization, undefined, "never an account token");
    assert.equal(c.init.credentials, "omit");
    assert.ok(!c.url.includes(NULLIFIER.slice(2)), "the board is never asked about one nullifier");
  }
  assert.equal(calls[0].url, "https://casts.example/api/v1/casts/ai-2026-q4");
  await assert.rejects(q.summary("nope"), (e) => e instanceof CastQueueError && e.status === 404);
  assert.throws(() => new CastQueue(null), /relayer_url/);
});

function fakeWallet({ chainId = "0x7a69", minedAfter = 2, stored = BALLOT_HASH, status = "0x1" } = {}) {
  const seen = [];
  let polls = 0;
  return {
    seen,
    async request({ method, params }) {
      seen.push({ method, params });
      switch (method) {
        case "eth_chainId":
          return chainId;
        case "eth_requestAccounts":
          return ["0x000000000000000000000000000000000000beef"];
        case "eth_sendTransaction":
          return "0x" + "ef".repeat(32);
        case "eth_getTransactionReceipt":
          return ++polls >= minedAfter ? { status, blockNumber: "0x10" } : null;
        case "eth_call":
          return stored;
        default:
          throw new Error(`unexpected ${method}`);
      }
    },
  };
}

test("self-paid: the voter's wallet sends the call to the registry, the receipt follows the chain", async () => {
  const wallet = fakeWallet();
  const c = sealedBundle().onchain_calldata;
  const calldata = { public_inputs: c.public_inputs, proof: c.proof, voter_pubkey: c.voter_pubkey_65b, ballot_sig_r: c.ballot_sig_r, ballot_sig_s: c.ballot_sig_s };
  const { txHash, from } = await submitSelfPaid({ provider: wallet, chainId: 31337, registry: REGISTRY, calldata, ballotHash: BALLOT_HASH });
  assert.equal(txHash, "0x" + "ef".repeat(32));
  const sent = wallet.seen.find((s) => s.method === "eth_sendTransaction").params[0];
  assert.deepEqual({ ...sent, data: undefined }, { from, to: REGISTRY, value: "0x0", data: undefined });
  assert.equal(sent.data, encodeClaimAndCastBallot(calldata, BALLOT_HASH));

  const receipt = await waitForReceipt(wallet, txHash, { pollMs: 1, sleep: async () => {} });
  assert.equal(receipt.status, "0x1");
  assert.equal(await confirmOnChain(wallet, REGISTRY, NULLIFIER, BALLOT_HASH), true);
  const call = wallet.seen.find((s) => s.method === "eth_call").params[0];
  assert.deepEqual(call, { to: REGISTRY, data: encodeNullifierToBallotHash(NULLIFIER) });
  assert.equal(await confirmOnChain(fakeWallet({ stored: "0x" + "00".repeat(32) }), REGISTRY, NULLIFIER, BALLOT_HASH), false);

  await assert.rejects(submitSelfPaid({ provider: fakeWallet({ chainId: "0x1" }), chainId: 31337, registry: REGISTRY, calldata, ballotHash: BALLOT_HASH }), /switch your wallet to chain 31337/);
  await assert.rejects(submitSelfPaid({ provider: null, chainId: 31337, registry: REGISTRY, calldata, ballotHash: BALLOT_HASH }), /no wallet found/);
  await assert.rejects(submitSelfPaid({ provider: wallet, chainId: null, registry: null, calldata, ballotHash: BALLOT_HASH }), /no deployed PanelRegistry/);
  let t = 0;
  const never = { request: async () => null };
  assert.equal(await waitForReceipt(never, txHash, { pollMs: 1, timeoutMs: 5, sleep: async () => { t += 3; }, now: () => t }), null);
});

test("receipt states read as pending until the vault or the chain has decided", () => {
  assert.equal(describeReceipt(RECEIPT.QUEUED, { cadence: "daily" }).pending, true);
  assert.match(describeReceipt(RECEIPT.QUEUED, { cadence: "daily" }).text, /daily batch/);
  assert.equal(describeReceipt(RECEIPT.CONFIRMED).pending, false);
  assert.match(describeReceipt(RECEIPT.NOT_SUBMITTED).text, /Nothing was sent on-chain/);
  for (const s of Object.values(RECEIPT)) {
    const d = describeReceipt(s, { txHash: "0x" + "ef".repeat(32) });
    assert.ok(d.label && d.text, s);
    assert.ok(!/\u2014/.test(d.text + d.label), "no em dash in UI copy");
  }
});
