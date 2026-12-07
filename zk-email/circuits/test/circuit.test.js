// Witness-level tests for circom/email_ballot_verifier.circom.
// Requires `npm run compile` first (build/email_ballot_verifier_js/*.wasm). Run: npm test
//
// Throwaway RSA-2048 keys sign synthetic, relaxed-canonical header blocks exactly the way a DKIM
// signer does (RSASSA-PKCS1-v1_5 over SHA-256 of the signed headers). The circom witness
// calculator aborts on any failed `===`, so "witness computes" == "all constraints satisfied"
// (the first test additionally checks the witness against the r1cs when SV_R1CS_CHECK=1).
// Every rejection test names the circuit constraint that must fail (rejectsAt), so an attack that
// is stopped for an unrelated reason (a malformed input, another constraint) fails the test.
//
// What these tests show (see zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md):
//   (a) unlinkability: an anonymous ballot's public signals carry nothing seat- or institution-
//       specific except a nullifier that only the voter secret reproduces (a named ballot, whose
//       seat is public anyway, publishes its DKIM key hash so the key stays auditable);
//   (b) double voting: one enrolled voter always gets the same nullifier in a lane (named or
//       anonymous, any voter key), and every way to obtain a second nullifier for the same seat is
//       rejected.

import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import { WitnessCalculatorBuilder } from "circom_runtime";
import * as snarkjs from "snarkjs";
import {
  buildCircuitInput, buildDkimKeyTree, buildMerkleTree, buildPanelTree, bytesToBigInt, claimSubject, dkimKeyHash,
  enrollSubject, enrolledNullifier, identityCommitment, leafHash, newClaimBlinding, newVoterSecret, panelLeafIndex,
  toJsonInput, unenrolledNullifier, voterPubkeyLimbs, toChunks, F, PARAMS, TAGS,
} from "../scripts/inputs.js";
import { dkimSignedData, verifyDkimSignature } from "../../client/src/dkim-canonical.js";
import { poseidon as widePoseidon } from "../../client/src/poseidon-wide.js";
import { buildClaim } from "../../client/src/claim.js";
import { buildProverInput, dkimKeySet, panelTreeFromAuditList } from "../../client/src/prover-input.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SRC = path.join(root, "circom", "email_ballot_verifier.circom");
const WASM = path.join(root, "build", "email_ballot_verifier_js", "email_ballot_verifier.wasm");
const R1CS = path.join(root, "build", "email_ballot_verifier.r1cs");
const haveBuild = fs.existsSync(WASM);
// A wasm older than the circuit source would test the previous circuit.
const staleBuild = haveBuild && fs.statSync(WASM).mtimeMs < fs.statSync(SRC).mtimeMs;

const CHAIN_ID = 11155111n;
const CONTRACT = 0x34a1d3fff3958843c43ad80f30b94c510645c316n;
const EPOCH = 202610n;
const SCOPE = { electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: CONTRACT };

function rsaKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  return { privateKey, modulus: bytesToBigInt(Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url")) };
}

function newVoterKey() {
  const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  return voterPubkeyLimbs(p256.publicKey.export({ format: "der", type: "spki" }).subarray(-65));
}

// Panel (seat numbers are per lane, as PanelRegistry.isCohortSeatClaimed):
//   lane 0: alice (seat 7) and bob (seat 3) are enrolled scientists at different institutions with
//           different DKIM keys; dave (seat 5) did not enrol; erin holds seat 9.
//   lane 1: carol holds seat 7 (the same number as alice); erin holds seat 2.
//   erin is one person with one address and one voter secret, holding a seat in each lane.
async function buildFixture() {
  const poseidon = await buildPoseidon();
  const eduKey = rsaKey(); // example.edu
  const otherKey = rsaKey(); // other.edu
  const corpKey = rsaKey(); // corp.example
  const strayKey = rsaKey(); // a valid RSA key that is NOT in the allow-listed key set
  const dkimTree = buildDkimKeyTree(poseidon, [eduKey, otherKey, corpKey].map((k) => dkimKeyHash(poseidon, k.modulus)));
  const erinSecret = newVoterSecret();
  const voters = {
    alice: { seatId: 7n, coiFlag: 0n, address: "alice@example.edu", secret: newVoterSecret(), key: eduKey },
    bob: { seatId: 3n, coiFlag: 0n, address: "bob@other.edu", secret: newVoterSecret(), key: otherKey },
    dave: { seatId: 5n, coiFlag: 0n, address: "dave@example.edu", secret: null, key: eduKey },
    carol: { seatId: 7n, coiFlag: 1n, address: "carol@corp.example", secret: newVoterSecret(), key: corpKey },
    erin0: { seatId: 9n, coiFlag: 0n, address: "erin@other.edu", secret: erinSecret, key: otherKey },
    erin1: { seatId: 2n, coiFlag: 1n, address: "erin@other.edu", secret: erinSecret, key: otherKey },
  };
  const seats = Object.values(voters).map((v) => ({
    seatId: v.seatId, coiFlag: v.coiFlag, address: v.address,
    idCommitment: v.secret === null ? 0n : identityCommitment(poseidon, v.secret),
  }));
  const panel = buildPanelTree(poseidon, seats);
  return { poseidon, voters, panel, dkimTree, strayKey };
}
let fixturePromise;
const fixture = () => (fixturePromise ??= buildFixture());

function headersFor(subject, from) {
  return (
    `from:${from}\r\n` +
    `to:verify-00112233445566778899aabbccddeeff@verify.example.org\r\n` +
    `subject:${subject}\r\n` +
    `dkim-signature:v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu; s=sel; h=from:to:subject; bh=AAAA; b=`
  );
}

/**
 * A claim by voter `who`. Defaults model the honest voter; options override single pieces to model
 * attacks. Every claim gets a fresh voter key and blinding unless given.
 *   subjectClaim: (claim) => claim the email Subject commits to (default: the claim itself)
 */
function makeInput(fx, who, opts = {}) {
  const v = fx.voters[who];
  const claim = {
    voterPubkey: opts.voterPubkey ?? newVoterKey(),
    publicSeatId: opts.publicSeatId ?? v.seatId,
    coiFlag: opts.coiFlag ?? v.coiFlag,
    ...SCOPE,
    blinding: opts.blinding ?? newClaimBlinding(),
  };
  const address = opts.address ?? v.address;
  const subject = opts.subject ?? claimSubject(fx.poseidon, opts.subjectClaim ? opts.subjectClaim(claim) : claim);
  const headers = opts.signedHeaders ?? headersFor(subject, `${who} <${address}>`);
  const signer = opts.signer ?? v.key;
  const signature = bytesToBigInt(crypto.sign("sha256", Buffer.from(headers, "latin1"), signer.privateKey));
  const input = buildCircuitInput(fx.poseidon, {
    signedHeaders: headers, signature, modulus: signer.modulus, fromAddress: address,
    seatId: opts.seatId ?? v.seatId,
    voterSecret: "voterSecret" in opts ? opts.voterSecret : v.secret,
    panelTree: opts.panelTree ?? fx.panel,
    dkimTree: fx.dkimTree,
    claim,
  });
  return { input, claim, subject };
}

let wasmBytes;
/** Computes the witness (throws if any constraint fails) and returns the 12 public signals. */
async function publicSignals(input) {
  wasmBytes ??= fs.readFileSync(WASM);
  const wc = await WitnessCalculatorBuilder(wasmBytes);
  const w = await wc.calculateWitness(toJsonInput(input), true);
  return w.slice(1, 13).map(BigInt);
}

const SRC_LINES = fs.readFileSync(SRC, "utf8").split(/\r?\n/);
/** 1-based line number of the one circuit source line that contains `snippet`. */
function lineOf(snippet) {
  const hits = SRC_LINES.flatMap((l, i) => (l.includes(snippet) ? [i + 1] : []));
  assert.equal(hits.length, 1, `circuit source must contain exactly one line with ${JSON.stringify(snippet)}`);
  return hits[0];
}

/**
 * Asserts that the witness fails at the main-template constraint on the source line containing
 * `snippet`. circom reports a failed `===` as "Assert Failed. Error in template <T>_<n> line: <L>",
 * listing the call chain for failures inside sub-templates (the main template's line comes last).
 * `inner`, if given, must also match (e.g. the library template that failed).
 */
async function rejectsAt(input, snippet, inner) {
  const line = lineOf(snippet);
  await assert.rejects(
    () => publicSignals(input),
    (err) => {
      const msg = String(err && err.message);
      assert.match(msg, /Assert Failed/, `expected a failed constraint, got: ${msg}`);
      assert.match(msg, new RegExp(`ScientificVoteEmailBallot_\\d+ line: ${line}\\b`), `expected failure at line ${line} (${snippet}), got: ${msg}`);
      if (inner) assert.match(msg, inner);
      return true;
    },
  );
}

// The constraints the attacks below must hit.
const AT = {
  dkim: "dkimKeyId === ev.pubkeyHash + isAnonymous * (dkimRoot - ev.pubkeyHash);",
  rsa: "ev.signature <== signature;", // EmailVerifier runs when its last input is assigned
  prefix: "subject[i] === prefix[i];",
  commitment: "subject[PREFIX_LEN + i] === commitmentHex[i];",
  seatRange: "Num2Bits(merkleDepth - 1)(seatId);",
  disclosure: "publicSeatId * (publicSeatId - seatId) === 0;",
  namedOnly: "(1 - enrolled) * (publicSeatId - seatId) === 0;",
  panel: "panelRoot === panelMerkleRoot;",
};

const opts = {
  skip: !haveBuild ? "circuit not compiled (run npm run compile)" : staleBuild ? "circuit build is older than the source (run npm run compile)" : false,
  timeout: 30 * 60 * 1000,
};

// ------------------------------------------------------------------------------- valid claims

test("valid named claim satisfies all constraints and exposes the expected 12 public signals", opts, async () => {
  const fx = await fixture();
  const { input, claim } = makeInput(fx, "alice");
  const pub = await publicSignals(input);
  const expected = [
    enrolledNullifier(fx.poseidon, { voterSecret: fx.voters.alice.secret, coiFlag: 0n, ...SCOPE }),
    fx.panel.root,
    dkimKeyHash(fx.poseidon, fx.voters.alice.key.modulus), // named ballot: the key hash, as before SV-20
    ...claim.voterPubkey,
    7n, 0n, EPOCH, CHAIN_ID, CONTRACT,
  ];
  assert.deepEqual(pub, expected, "public signal layout must match contracts/IGroth16Verifier.sol PublicSignals");
  if (process.env.SV_R1CS_CHECK === "1") {
    const out = path.join(os.tmpdir(), `sv-wtns-${process.pid}.wtns`);
    await snarkjs.wtns.calculate(toJsonInput(input), WASM, out);
    try {
      assert.equal(await snarkjs.wtns.check(R1CS, out), true);
    } finally {
      fs.rmSync(out, { force: true });
      // wtns.check builds a multi-threaded bn128 curve (cached by ffjavascript) and never stops its
      // worker threads, which would keep the test process alive after the run.
      await globalThis.curve_bn128?.terminate?.();
    }
  }
});

test("valid anonymous and named claims in lane 1 by the holder of seat 7 there (same number as alice in lane 0)", opts, async () => {
  const fx = await fixture();
  const anon = await publicSignals(makeInput(fx, "carol", { publicSeatId: 0n }).input);
  assert.equal(anon[7], 0n);
  assert.equal(anon[8], 1n);
  assert.equal(anon[0], enrolledNullifier(fx.poseidon, { voterSecret: fx.voters.carol.secret, coiFlag: 1n, ...SCOPE }));
  assert.equal(anon[2], fx.dkimTree.root, "anonymous: only the key-set root");
  const named = await publicSignals(makeInput(fx, "carol").input);
  assert.deepEqual([named[7], named[8]], [7n, 1n]);
  assert.equal(named[0], anon[0], "one nullifier per voter and lane");
  assert.equal(named[2], dkimKeyHash(fx.poseidon, fx.voters.carol.key.modulus), "named: the key hash");
});

test("a seat that did not enrol can still cast a named ballot (seat-derived nullifier)", opts, async () => {
  const fx = await fixture();
  const pub = await publicSignals(makeInput(fx, "dave").input);
  assert.equal(pub[7], 5n);
  assert.equal(pub[0], unenrolledNullifier(fx.poseidon, { seatId: 5n, coiFlag: 0n, ...SCOPE }));
});

// ------------------------------------------------------------------------------- (a) unlinkability

test("(a) anonymous ballots cannot be linked to a seat without the voter secret", opts, async () => {
  const fx = await fixture();
  const { poseidon, voters, panel, dkimTree } = fx;
  // Two anonymous ballots from different seats, institutions and DKIM keys, same lane and voter key.
  const voterPubkey = newVoterKey();
  const a = makeInput(fx, "alice", { publicSeatId: 0n, voterPubkey });
  const b = makeInput(fx, "bob", { publicSeatId: 0n, voterPubkey });
  const pa = await publicSignals(a.input);
  const pb = await publicSignals(b.input);

  // 1. Apart from the nullifier, both ballots publish exactly the same values: neither the seat nor
  //    the institution's DKIM key shows up anywhere.
  assert.deepEqual(pa.slice(1), pb.slice(1));
  assert.notEqual(pa[0], pb[0]);
  const published = new Set([...pa, ...pb]);
  for (const e of panel.publicList) {
    for (const x of [e.seatId, BigInt(panelLeafIndex(e.seatId, e.coiFlag)), e.addrHash, e.leaf, ...(e.enrolled ? [e.idCommitment] : [])]) {
      assert.ok(!published.has(x), `public panel value ${x} must not appear in the public signals`);
    }
  }
  for (const k of dkimTree.keyHashes) assert.ok(!published.has(k), "DKIM key hash must stay private");

  // 2. Enumeration attack with the public panel list, the way the pre-fix nullifier was linked:
  //    every derivation an observer can compute from public data, for every seat, misses.
  for (const e of panel.publicList) {
    const scope = [e.coiFlag, EPOCH, CHAIN_ID, CONTRACT];
    const candidates = [
      F(poseidon, [e.seatId, ...scope]), // pre-fix seatNullifier formula
      unenrolledNullifier(poseidon, { seatId: e.seatId, coiFlag: e.coiFlag, ...SCOPE }),
      ...[e.seatId, e.addrHash, e.leaf, e.idCommitment].map((x) => F(poseidon, [TAGS.NULLIFIER_ENROLLED, x, ...scope])),
    ];
    for (const c of candidates) {
      assert.ok(c !== pa[0] && c !== pb[0], `seat ${e.seatId}: public data must not reproduce an anonymous nullifier`);
    }
  }

  // 3. Only the voter secret reproduces the nullifier.
  assert.equal(pa[0], enrolledNullifier(poseidon, { voterSecret: voters.alice.secret, coiFlag: 0n, ...SCOPE }));
  assert.equal(pb[0], enrolledNullifier(poseidon, { voterSecret: voters.bob.secret, coiFlag: 0n, ...SCOPE }));

  // 4. Anyone who saw the claim email (mail admins, the relay) cannot recompute its Subject from the
  //    public signals: the commitment includes a private random blinding.
  const publicClaim = { voterPubkey, publicSeatId: 0n, coiFlag: 0n, ...SCOPE };
  for (const guess of [0n, 1n, pa[0], panel.root, dkimTree.root]) {
    assert.notEqual(claimSubject(poseidon, { ...publicClaim, blinding: guess }), a.subject);
  }
});

test("(a)+(b) a voter with a seat in each lane: one nullifier per lane, and a named ballot in one lane does not expose the anonymous one", opts, async () => {
  const fx = await fixture();
  const { poseidon, voters } = fx;
  // erin votes named in lane 1 and anonymously in lane 0, each with its own voter key (the client
  // scopes the voter key per election and lane: client/src/ballot-box.js voterKeyScope()).
  const named = await publicSignals(makeInput(fx, "erin1").input);
  const anon = await publicSignals(makeInput(fx, "erin0", { publicSeatId: 0n }).input);
  assert.deepEqual([named[7], named[8], anon[7], anon[8]], [2n, 1n, 0n, 0n]);
  assert.equal(named[0], enrolledNullifier(poseidon, { voterSecret: voters.erin1.secret, coiFlag: 1n, ...SCOPE }));
  assert.equal(anon[0], enrolledNullifier(poseidon, { voterSecret: voters.erin0.secret, coiFlag: 0n, ...SCOPE }));
  assert.notEqual(named[0], anon[0], "the lane is part of the nullifier: one ballot per lane");
  // The only values the two ballots share are the election-wide ones (panel root, epoch, chain,
  // contract). The named ballot publishes erin's institution key hash, the anonymous one only the
  // key-set root.
  assert.equal(anon[2], fx.dkimTree.root);
  assert.equal(named[2], dkimKeyHash(poseidon, voters.erin1.key.modulus));
  const shared = [1, 9, 10, 11];
  for (let i = 0; i < 12; i++) {
    if (shared.includes(i)) assert.equal(named[i], anon[i]);
    else assert.notEqual(named[i], anon[i], `signal ${i} must differ between erin's two ballots`);
  }
  // Knowing the named ballot's nullifier and seat does not give the anonymous one without the secret.
  for (const x of [named[0], 2n, 9n]) {
    assert.notEqual(F(poseidon, [TAGS.NULLIFIER_ENROLLED, x, 0n, EPOCH, CHAIN_ID, CONTRACT]), anon[0]);
  }
});

// ------------------------------------------------------------------------------- (b) double voting

test("(b) one voter always gets the same nullifier: named and anonymous claims, different voter keys", opts, async () => {
  const fx = await fixture();
  const anon = await publicSignals(makeInput(fx, "alice", { publicSeatId: 0n }).input);
  const named = await publicSignals(makeInput(fx, "alice").input);
  assert.notDeepEqual(anon.slice(3, 7), named.slice(3, 7), "the two claims use different voter keys");
  // PanelRegistry.isNullifierSpent therefore rejects whichever comes second
  // (test/PanelRegistryTest.t.sol: test_SameVoterCannotVoteTwiceAcrossNamedAndAnonymous).
  assert.equal(anon[0], named[0]);
});

test("(b) rejects: enrolled seat posing as not enrolled to get the seat-derived (second) nullifier", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { voterSecret: null }).input, AT.panel);
});

test("(b) rejects: enrolled seat with a different voter secret", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { publicSeatId: 0n, voterSecret: newVoterSecret() }).input, AT.panel);
});

test("(b) rejects: a second leaf for the same seat placed elsewhere in the panel tree, in either lane's subtree", opts, async () => {
  const fx = await fixture();
  // Someone who could add a leaf (seat 7, lane 0, alice's address, their own secret) to the tree:
  // at a free position in lane 0 (100), or at seat 7's position in lane 1's subtree (519).
  const evilSecret = newVoterSecret();
  const evilLeaf = leafHash(fx.poseidon, { seatId: 7n, coiFlag: 0n, address: "alice@example.edu", idCommitment: identityCommitment(fx.poseidon, evilSecret) });
  for (const at of [100, panelLeafIndex(7n, 1n)]) {
    const leaves = [...fx.panel.leaves];
    leaves[at] = evilLeaf;
    const forged = buildMerkleTree(fx.poseidon, leaves);
    const forgedTree = { root: forged.root, proof: () => forged.proof(at) };
    // Path directions come from seatId (7) and the lane (0), so a leaf anywhere but index 7 never
    // reaches the root.
    await rejectsAt(makeInput(fx, "alice", { publicSeatId: 0n, voterSecret: evilSecret, panelTree: forgedTree }).input, AT.panel);
  }
});

test("(b) rejects: switching lane (coiFlag) onto the other lane's seat with the same number", opts, async () => {
  const fx = await fixture();
  // Lane 1 seat 7 belongs to carol; alice's lane-0 leaf does not open it.
  await rejectsAt(makeInput(fx, "alice", { coiFlag: 1n }).input, AT.panel);
  await rejectsAt(makeInput(fx, "alice", { coiFlag: 1n, publicSeatId: 0n }).input, AT.panel);
});

test("(b) rejects: a seat number outside the per-lane range 1..511", opts, async () => {
  const fx = await fixture();
  // The 9-bit decomposition makes the path directions exactly the seat's bits; the lane bit comes
  // only from coiFlag.
  const { input } = makeInput(fx, "alice", { publicSeatId: 0n });
  input.seatId = 512n + 7n;
  await rejectsAt(input, AT.seatRange);
});

test("rejects: anonymous ballot from a seat that did not enrol (its nullifier would be linkable)", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "dave", { publicSeatId: 0n }).input, AT.namedOnly);
});

test("rejects: seat that did not enrol claiming a voter secret", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "dave", { publicSeatId: 0n, voterSecret: newVoterSecret() }).input, AT.panel);
});

// ------------------------------------------------------------------------------- DKIM, binding, eligibility

test("rejects: anonymous ballot under a valid DKIM key that is not in the allow-listed key set", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { signer: fx.strayKey, publicSeatId: 0n }).input, AT.dkim);
});

test("named ballot under a key outside the set publishes that key's hash (the contract's key-hash allow-list rejects it)", opts, async () => {
  const fx = await fixture();
  const pub = await publicSignals(makeInput(fx, "alice", { signer: fx.strayKey }).input);
  const strayHash = dkimKeyHash(fx.poseidon, fx.strayKey.modulus);
  assert.equal(pub[2], strayHash);
  assert.ok(!fx.dkimTree.keyHashes.includes(strayHash));
  // test/PanelRegistryTest.t.sol test_RevertOnUnregisteredDkimKeyHash covers the on-chain rejection.
});

test("rejects: a named ballot that hides its DKIM key behind the key-set root, or an anonymous one that publishes it", opts, async () => {
  const fx = await fixture();
  const named = makeInput(fx, "alice").input;
  named.dkimKeyId = fx.dkimTree.root;
  await rejectsAt(named, AT.dkim);
  const anon = makeInput(fx, "alice", { publicSeatId: 0n }).input;
  anon.dkimKeyId = dkimKeyHash(fx.poseidon, fx.voters.alice.key.modulus);
  await rejectsAt(anon, AT.dkim);
});

test("rejects: signature from a different RSA key than the one supplied", opts, async () => {
  const fx = await fixture();
  const { input } = makeInput(fx, "alice");
  const other = makeInput(fx, "alice", { signer: fx.voters.bob.key }); // signed by bob's institution key
  input.signature = other.input.signature;
  await rejectsAt(input, AT.rsa, /RSAVerifier65537/);
});

test("rejects: header tampered after signing", opts, async () => {
  const fx = await fixture();
  const { input } = makeInput(fx, "alice");
  const i = input.emailHeader.indexOf("e".charCodeAt(0));
  input.emailHeader[i] = "E".charCodeAt(0);
  await rejectsAt(input, AT.rsa, /RSAVerifier65537/);
});

test("rejects: From address not in the panel tree", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { address: "mallory@example.edu" }).input, AT.panel);
});

test("rejects: publicSeatId that is neither 0 nor the real seat", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { publicSeatId: 3n }).input, AT.disclosure);
});

test("rejects: Subject commitment for a different voter key (key substitution)", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { subjectClaim: (c) => ({ ...c, voterPubkey: c.voterPubkey.map((x, i) => (i === 3 ? x ^ 1n : x)) }) }).input, AT.commitment);
});

test("rejects: Subject commitment bound to another chain or contract (replay)", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { subjectClaim: (c) => ({ ...c, chainId: 1n }) }).input, AT.commitment);
  await rejectsAt(makeInput(fx, "alice", { subjectClaim: (c) => ({ ...c, verifyingContract: CONTRACT + 1n }) }).input, AT.commitment);
});

test("rejects: Subject commitment with a different blinding than the one proven", opts, async () => {
  const fx = await fixture();
  await rejectsAt(makeInput(fx, "alice", { subjectClaim: (c) => ({ ...c, blinding: c.blinding + 1n }) }).input, AT.commitment);
});

test("rejects: an enrolment email presented as a ballot claim", opts, async () => {
  const fx = await fixture();
  const subject = enrollSubject(identityCommitment(fx.poseidon, fx.voters.alice.secret));
  await rejectsAt(makeInput(fx, "alice", { subject }).input, AT.prefix);
});

test("a raw signed email as a mail server sends it, canonicalised in the browser, satisfies the circuit", opts, async () => {
  // The real proof path: the relay forwards the claim email's headers verbatim (transport headers, folding,
  // mixed case, whitespace around colons, extra signed headers); client/src/dkim-canonical.js rebuilds the
  // signed bytes; inputs.js builds the circuit input from them. Canonicalisation itself is checked against
  // RFC 8463's published signature in zk-email/tests/dkim_canonical_test.js.
  const fx = await fixture();
  const v = fx.voters.alice;
  const claim = { voterPubkey: newVoterKey(), publicSeatId: 0n, coiFlag: 0n, ...SCOPE, blinding: newClaimBlinding() };
  const subject = claimSubject(fx.poseidon, claim);
  const unsigned = [
    "Received: from mail.example.edu (mail.example.edu [192.0.2.10])",
    "\tby mx.verify.example.org with ESMTPS id 4abc; Mon, 7 Dec 2026 10:00:01 +0000",
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu;",
    " s=sel; t=1765101601; h=From:To:Subject:Date:Message-ID;",
    " bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=",
    "From:   Alice  Example <alice@example.edu>",
    "To: verify-00112233445566778899aabbccddeeff@verify.example.org",
    `SUBJECT :  ${subject}`,
    "Date: Mon, 7 Dec 2026 10:00:00 +0000",
    "Message-ID: <claim-1@example.edu>",
    "MIME-Version: 1.0",
    "",
    "",
  ].join("\r\n");
  // Sign the way a DKIM signer does: canonical bytes with an empty b=, then insert the folded signature.
  const { signedHeaders } = dkimSignedData(unsigned);
  const b64 = crypto.sign("sha256", Buffer.from(signedHeaders, "latin1"), v.key.privateKey).toString("base64");
  const raw = unsigned.replace("; b=\r\n", `; b=${b64.slice(0, 60)}\r\n\t${b64.slice(60, 180)}\r\n ${b64.slice(180)}\r\n`);

  const parsed = dkimSignedData(raw);
  assert.equal(parsed.signedHeaders, signedHeaders, "the signature value never enters the signed bytes");
  assert.equal(await verifyDkimSignature(parsed, { modulus: v.key.modulus }), true, "checked in the browser before proving");
  assert.equal(parsed.fromAddress, v.address);
  assert.equal(parsed.subject, subject);
  assert.ok(!parsed.signedHeaders.includes("received:") && !parsed.signedHeaders.includes("mime-version:"), "only the h= headers are signed");

  const input = buildCircuitInput(fx.poseidon, {
    signedHeaders: parsed.signedHeaders, signature: parsed.signatureBigInt, modulus: v.key.modulus, fromAddress: parsed.fromAddress,
    seatId: v.seatId, voterSecret: v.secret, panelTree: fx.panel, dkimTree: fx.dkimTree, claim,
  });
  const pub = await publicSignals(input);
  assert.equal(pub[0], enrolledNullifier(fx.poseidon, { voterSecret: v.secret, coiFlag: 0n, ...SCOPE }));
  assert.equal(pub[2], fx.dkimTree.root, "anonymous: only the key-set root");
  assert.deepEqual(pub.slice(3, 8), [...claim.voterPubkey, 0n]);
});

test("the circuit input the browser assembles from the published lists alone satisfies the circuit", opts, async () => {
  // client/src/prover-input.js with the client Poseidon: the panel tree rebuilt from the audit list, the key
  // set from the key-hash list and the keys' DNS records, the claim from claim.js. No private seat data: the
  // browser never learns another seat's address, and asks no server for its own path or key.
  const fx = await fixture();
  const v = fx.voters.bob; // enrolled, other.edu
  const record = (k) => `v=DKIM1; k=rsa; p=${crypto.createPublicKey(k.privateKey).export({ type: "spki", format: "der" }).toString("base64")}`;
  const published = {
    auditList: JSON.parse(JSON.stringify(toJsonInput(fx.panel.publicList))),
    keyHashes: fx.dkimTree.keyHashes.map(String),
    keySnapshot: [["example.edu", fx.voters.alice.key], ["other.edu", v.key], ["corp.example", fx.voters.carol.key]].map(([domain, k]) => ({ domain, selector: "sel", record: record(k) })),
  };
  const panelTree = panelTreeFromAuditList(widePoseidon, published.auditList);
  const keySet = dkimKeySet(widePoseidon, published);
  const pubkeyHex = "0x" + crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "der", type: "spki" }).subarray(-65).toString("hex");
  const claim = buildClaim({ pubkeyHex, publicSeatId: 0, coiFlag: 0, electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: "0x" + CONTRACT.toString(16).padStart(40, "0") });
  const unsigned = [
    "Received: from mail.other.edu by mx.verify.example.org; Tue, 8 Dec 2026 09:00:01 +0000",
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=other.edu; s=sel; h=From:To:Subject:Date;",
    " bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=",
    `From: Bob <${v.address}>`,
    "To: verify-00112233445566778899aabbccddeeff@verify.example.org",
    `Subject: ${claimSubject(fx.poseidon, claim)}`,
    "Date: Tue, 8 Dec 2026 09:00:00 +0000",
    "",
    "",
  ].join("\r\n");
  const b64 = crypto.sign("sha256", Buffer.from(dkimSignedData(unsigned).signedHeaders, "latin1"), v.key.privateKey).toString("base64");
  const raw = unsigned.replace("; b=\r\n", `; b=${b64.slice(0, 64)}\r\n ${b64.slice(64)}\r\n`);

  const { input, seatId } = await buildProverInput(widePoseidon, {
    raw, claim, panelTree, keySet, voterSecret: v.secret,
    expected: { panelMerkleRoot: fx.panel.root.toString(), dkimKeySetRoot: fx.dkimTree.root.toString() },
  });
  assert.equal(seatId, v.seatId, "the seat is found by the From address in the audit list");
  const pub = await publicSignals(input);
  assert.deepEqual(pub, [
    enrolledNullifier(fx.poseidon, { voterSecret: v.secret, coiFlag: 0n, ...SCOPE }),
    fx.panel.root,
    fx.dkimTree.root, // anonymous: only the key-set root
    ...claim.voterPubkey,
    0n, 0n, EPOCH, CHAIN_ID, CONTRACT,
  ]);
});

test("sanity: tree depths, seat range and constraint markers match the circuit source", () => {
  assert.equal(PARAMS.merkleDepth, 10);
  assert.equal(PARAMS.dkimDepth, 12);
  assert.ok(PARAMS.maxSeatId < 2 ** (PARAMS.merkleDepth - 1), "per-lane seat numbers must fit below the lane bit");
  assert.equal(toChunks(1n, PARAMS.n, PARAMS.k).length, 17);
  const main = SRC_LINES.find((l) => /^\s*ScientificVoteEmailBallot\(\d/.test(l));
  assert.ok(main && main.includes(`(1024, 121, 17, ${PARAMS.merkleDepth}, ${PARAMS.dkimDepth}, 64, 128)`), "main component parameters");
  for (const snippet of Object.values(AT)) lineOf(snippet); // each marker names exactly one source line
});
