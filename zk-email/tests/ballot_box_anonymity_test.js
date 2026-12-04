// Client-side anonymity checks for client/src/ballot-box.js (zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md).
// The circuit keeps the seat out of the public signals; these tests check that the published ballot
// bundle does not put it (or anything else that names the voter) back in.
// Run: node tests/ballot_box_anonymity_test.js   (part of `npm test`)

import { test } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { BallotBox } from "../client/src/ballot-box.js";
import { WebCryptoKeyManager } from "../client/src/webcrypto-key-manager.js";

if (!globalThis.crypto) globalThis.crypto = webcrypto;
const subtle = globalThis.crypto.subtle;

const CONFIG = { chainId: 11155111, verifyingContract: "0x34A1D3fff3958843C43aD80F30b94c510645C316", electionEpoch: 202610 };
const SEAT = 137;

/**
 * Key managers that share one store, as IndexedDB does in a browser (Node has no IndexedDB, so each
 * WebCryptoKeyManager would otherwise get its own in-memory store).
 */
function sharedKeystore() {
  const store = new Map();
  const scopes = [];
  const factory = (keyScope) => {
    scopes.push(keyScope);
    const km = new WebCryptoKeyManager("https://relay.example.test", { keyScope });
    km.inMemoryStore = store;
    return km;
  };
  return { factory, scopes };
}

function limbs(pubkeyHex) {
  const x = BigInt("0x" + pubkeyHex.slice(2, 66));
  const y = BigInt("0x" + pubkeyHex.slice(66, 130));
  const m = (1n << 128n) - 1n;
  return [x >> 128n, x & m, y >> 128n, y & m];
}

/** snarkjs-shaped prover output for the box's current key, plus the private extras a careless caller may pass. */
function proverOutput(box, { publicSeatId, coiFlag, pubkeyHex = box.keyManager.pubkeyHex }) {
  const publicSignals = [
    0x1234567890abcdefn, 111n, 222n, ...limbs(pubkeyHex), BigInt(publicSeatId), BigInt(coiFlag), 202610n, 11155111n,
    BigInt(CONFIG.verifyingContract),
  ].map(String);
  return {
    proof: { pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"], protocol: "groth16", curve: "bn128" },
    publicSignals,
    // Things that must never be published:
    input: { seatId: String(SEAT), voterSecret: "987654321987654321", claimBlinding: "555555555555", fromEmailIndex: 6 },
    seatId: SEAT,
    email: "yoshua.bengio@umontreal.ca",
    rawHeaders: "from:Yoshua <yoshua.bengio@umontreal.ca>\r\nsubject:SV-AI-2026-CLAIM:00",
  };
}

// JSON keys are matched with their quotes ("seat_id" must not match "public_seat_id").
const PRIVATE_MARKERS = ["voterSecret", "987654321987654321", "claimBlinding", "555555555555", "umontreal", "yoshua", "rawHeaders", "\"seat_id\"", "\"seatId\"", "fromEmailIndex"];

async function verifySignature(bundle, box) {
  const sig = Uint8Array.from(Buffer.from(bundle.ballot.signatureHex, "hex"));
  const data = new TextEncoder().encode(bundle.ballot.canonicalString);
  return subtle.verify({ name: "ECDSA", hash: { name: "SHA-256" } }, box.keyManager.keyPair.publicKey, sig, data);
}

test("voter key: one per election and lane, stable within a lane", async () => {
  const ks = sharedKeystore();
  const box = new BallotBox({ ...CONFIG, keyManagerFactory: ks.factory });
  box.setIdentityBinding(SEAT, false, true);
  const lane0 = await box.ensureVoterKey();
  assert.match(box.keyScope, /^11155111:0x34a1d3fff3958843c43ad80f30b94c510645c316:202610:lane0$/);

  box.setIdentityBinding(SEAT, true, false); // the same person's seat in the other lane
  const lane1 = await box.ensureVoterKey();
  assert.notEqual(lane1, lane0, "a named ballot in lane 1 must not share a key with an anonymous ballot in lane 0");

  box.setIdentityBinding(SEAT, false, true);
  assert.equal(await box.ensureVoterKey(), lane0, "back in lane 0: the stored lane-0 key is reused");

  const nextElection = new BallotBox({ ...CONFIG, electionEpoch: 202704, keyManagerFactory: ks.factory });
  nextElection.setIdentityBinding(SEAT, false, true);
  const next = await nextElection.ensureVoterKey();
  assert.ok(next !== lane0 && next !== lane1, "a new election never reuses a key");
  assert.equal(new Set(ks.scopes).size, 3);
});

test("anonymous bundle: no seat, no private prover data, no creation time, valid signature", async () => {
  const box = new BallotBox({ ...CONFIG, keyManagerFactory: sharedKeystore().factory });
  box.setIdentityBinding(SEAT, false, true);
  await box.init();
  // The mail path and the relay saw the claim Subject and the challenge address next to the From
  // address, so the bundle must repeat neither.
  const claimHex = "c1a1".repeat(16);
  const mail = box.prepareEmailClaim({ recipientDomain: "verify.example.org", subject: `SV-AI-2026-CLAIM:${claimHex}` });
  box.recordAnswer("s1", 7, "str");
  box.setVerificationProof(proverOutput(box, { publicSeatId: 0, coiFlag: 0 }));
  const bundle = await box.finalizeBallotBundle();
  const json = JSON.stringify(bundle);

  assert.equal(bundle.ballot.payload.public_seat_id, 0);
  assert.equal(bundle.ballot.payload.anonymous, true);
  for (const marker of [...PRIVATE_MARKERS, claimHex, "SV-AI-2026-CLAIM", mail.challengeId]) {
    assert.ok(!json.includes(marker), `bundle must not contain ${marker}`);
  }
  assert.ok(!(`timestamp` in bundle.ballot.payload) && !(`created_at` in bundle), "no creation time on anonymous ballots");
  assert.deepEqual(Object.keys(bundle.zk_proof).sort(), ["proof", "publicSignals"]);
  assert.equal(bundle.zk_proof.publicSignals.length, 12);
  assert.equal(bundle.nullifier, bundle.zk_proof.publicSignals[0]);
  assert.equal(await verifySignature(bundle, box), true);
});

test("named bundle: publishes the seat (by choice) and a timestamp, still no private prover data", async () => {
  const box = new BallotBox({ ...CONFIG, keyManagerFactory: sharedKeystore().factory });
  box.setIdentityBinding(SEAT, false, false);
  await box.init();
  box.setVerificationProof(proverOutput(box, { publicSeatId: SEAT, coiFlag: 0 }));
  const bundle = await box.finalizeBallotBundle();
  const json = JSON.stringify(bundle);
  assert.equal(bundle.ballot.payload.public_seat_id, SEAT);
  assert.equal(typeof bundle.ballot.payload.timestamp, "number");
  for (const marker of ["voterSecret", "claimBlinding", "umontreal", "rawHeaders"]) assert.ok(!json.includes(marker));
  assert.equal(await verifySignature(bundle, box), true);
});

test("refuses bundles whose proof discloses something else than the ballot declares", async () => {
  const box = new BallotBox({ ...CONFIG, keyManagerFactory: sharedKeystore().factory });
  box.setIdentityBinding(SEAT, false, true);
  await box.init();

  // Toggled to anonymous after proving a named claim: the proof would publish the seat.
  box.setVerificationProof(proverOutput(box, { publicSeatId: SEAT, coiFlag: 0 }));
  await assert.rejects(() => box.finalizeBallotBundle(), /discloses a seat but the ballot is anonymous/);

  // Wrong lane.
  box.setVerificationProof(proverOutput(box, { publicSeatId: 0, coiFlag: 1 }));
  await assert.rejects(() => box.finalizeBallotBundle(), /lane/);

  // Proved with the lane-0 key, then switched to lane 1: the bundle would sign with another key.
  const lane0Proof = proverOutput(box, { publicSeatId: 0, coiFlag: 1 });
  box.setIdentityBinding(SEAT, true, true);
  box.setVerificationProof(lane0Proof);
  await assert.rejects(() => box.finalizeBallotBundle(), /another voter key/);

  // Prover output of the wrong shape.
  assert.throws(() => box.setVerificationProof({ publicSignals: [] }), /Groth16 proof/);
  assert.throws(() => box.setVerificationProof({ proof: { pi_a: [], pi_b: [], pi_c: [] }, publicSignals: ["1"] }), /12 public signals/);
});
