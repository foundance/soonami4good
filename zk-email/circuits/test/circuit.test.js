// Witness-level tests for circom/email_ballot_verifier.circom.
// Requires `npm run compile` first (build/email_ballot_verifier_js/*.wasm). Run: npm test
//
// A throwaway RSA-2048 key signs a synthetic, relaxed-canonical header block exactly the way a
// DKIM signer does (RSASSA-PKCS1-v1_5 over SHA-256 of the signed headers). The circom witness
// calculator aborts on any failed `===`, so "witness computes" == "all constraints satisfied"
// (and the positive case is additionally checked against the r1cs with snarkjs wtns check).

import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import * as snarkjs from "snarkjs";
import {
  buildCircuitInput, buildMerkleTree, bytesToBigInt, claimSubject, leafHash, seatNullifier, toJsonInput, voterPubkeyLimbs, pubkeyHash, toChunks, PARAMS,
} from "../scripts/inputs.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WASM = path.join(root, "build", "email_ballot_verifier_js", "email_ballot_verifier.wasm");
const R1CS = path.join(root, "build", "email_ballot_verifier.r1cs");
const haveBuild = fs.existsSync(WASM);

const CHAIN_ID = 11155111n;
const CONTRACT = 0x34a1d3fff3958843c43ad80f30b94c510645c316n;
const EPOCH = 202610n;
const ADDRESS = "alice@example.edu";
const SEAT = 7n;

async function fixture() {
  const poseidon = await buildPoseidon();
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  const modulus = bytesToBigInt(Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url"));
  const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const voterPubkey = voterPubkeyLimbs(p256.publicKey.export({ format: "der", type: "spki" }).subarray(-65));

  const leaves = [];
  leaves[3] = leafHash(poseidon, 3n, 0n, "bob@example.edu");
  leaves[SEAT] = leafHash(poseidon, SEAT, 0n, ADDRESS);
  leaves[12] = leafHash(poseidon, 12n, 1n, "carol@corp.example");
  const tree = buildMerkleTree(poseidon, Array.from({ length: 13 }, (_, i) => leaves[i] ?? 0n));
  return { poseidon, privateKey, modulus, voterPubkey, tree };
}

function headersFor(subject, from = `Alice Example <${ADDRESS}>`) {
  return (
    `from:${from}\r\n` +
    `to:verify-00112233445566778899aabbccddeeff@verify.example.org\r\n` +
    `subject:${subject}\r\n` +
    `dkim-signature:v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.edu; s=sel; h=from:to:subject; bh=AAAA; b=`
  );
}

function makeInput(fx, { publicSeatId = SEAT, coiFlag = 0n, seatId = SEAT, subjectClaim, signedHeaders, from, address = ADDRESS } = {}) {
  const claim = { voterPubkey: fx.voterPubkey, publicSeatId, coiFlag, electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: CONTRACT };
  const headers = signedHeaders ?? headersFor(claimSubject(fx.poseidon, subjectClaim ?? claim), from);
  const signature = bytesToBigInt(crypto.sign("sha256", Buffer.from(headers, "latin1"), fx.privateKey));
  return buildCircuitInput(fx.poseidon, {
    signedHeaders: headers, signature, modulus: fx.modulus, fromAddress: address, seatId, coiFlag, publicSeatId,
    merkleProof: fx.tree.proof(Number(seatId)), root: fx.tree.root, claim,
  });
}

async function witness(input) {
  const out = path.join(os.tmpdir(), `sv-wtns-${process.pid}-${Math.random().toString(16).slice(2)}.wtns`);
  await snarkjs.wtns.calculate(toJsonInput(input), WASM, out);
  return out;
}

async function rejects(input) {
  await assert.rejects(() => witness(input));
}

const opts = { skip: haveBuild ? false : "circuit not compiled (run npm run compile)", timeout: 30 * 60 * 1000 };

test("valid named claim satisfies all constraints and exposes the expected 12 public signals", opts, async () => {
  const fx = await fixture();
  const input = makeInput(fx);
  const w = await witness(input);
  const wtns = await snarkjs.wtns.exportJson(w);
  const pub = wtns.slice(1, 13).map(BigInt);
  const expected = [
    seatNullifier(fx.poseidon, { seatId: SEAT, coiFlag: 0n, electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: CONTRACT }),
    fx.tree.root,
    pubkeyHash(fx.poseidon, toChunks(fx.modulus, PARAMS.n, PARAMS.k)),
    ...fx.voterPubkey,
    SEAT, 0n, EPOCH, CHAIN_ID, CONTRACT,
  ];
  assert.deepEqual(pub, expected, "public signal layout must match contracts/IGroth16Verifier.sol PublicSignals");
  if (process.env.SV_R1CS_CHECK === "1") assert.equal(await snarkjs.wtns.check(R1CS, w), true);
});

test("anonymous claim (publicSeatId = 0) is accepted", opts, async () => {
  const fx = await fixture();
  await witness(makeInput(fx, { publicSeatId: 0n }));
});

test("rejects: publicSeatId that is neither 0 nor the real seat", opts, async () => {
  const fx = await fixture();
  await rejects(makeInput(fx, { publicSeatId: 3n }));
});

test("rejects: subject commitment for a different voter key (key substitution)", opts, async () => {
  const fx = await fixture();
  const other = { voterPubkey: fx.voterPubkey.map((x, i) => (i === 3 ? x ^ 1n : x)), publicSeatId: SEAT, coiFlag: 0n, electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: CONTRACT };
  await rejects(makeInput(fx, { subjectClaim: other }));
});

test("rejects: commitment bound to another chain / contract (replay)", opts, async () => {
  const fx = await fixture();
  const otherChain = { voterPubkey: fx.voterPubkey, publicSeatId: SEAT, coiFlag: 0n, electionEpoch: EPOCH, chainId: 1n, verifyingContract: CONTRACT };
  await rejects(makeInput(fx, { subjectClaim: otherChain }));
});

test("rejects: switching cohort (coiFlag) without a matching leaf", opts, async () => {
  const fx = await fixture();
  await rejects(makeInput(fx, { coiFlag: 1n }));
});

test("rejects: From address not in the panel tree", opts, async () => {
  const fx = await fixture();
  const claim = { voterPubkey: fx.voterPubkey, publicSeatId: SEAT, coiFlag: 0n, electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: CONTRACT };
  const headers = headersFor(claimSubject(fx.poseidon, claim), "Mallory <mallory@example.edu>");
  await rejects(makeInput(fx, { signedHeaders: headers, address: "mallory@example.edu" }));
});

test("rejects: header tampered after signing", opts, async () => {
  const fx = await fixture();
  const input = makeInput(fx);
  const i = input.emailHeader.indexOf("e".charCodeAt(0));
  input.emailHeader[i] = "E".charCodeAt(0);
  await rejects(input);
});

test("rejects: signature from a different RSA key", opts, async () => {
  const fx = await fixture();
  const input = makeInput(fx);
  const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const claim = { voterPubkey: fx.voterPubkey, publicSeatId: SEAT, coiFlag: 0n, electionEpoch: EPOCH, chainId: CHAIN_ID, verifyingContract: CONTRACT };
  const headers = headersFor(claimSubject(fx.poseidon, claim));
  input.signature = toChunks(bytesToBigInt(crypto.sign("sha256", Buffer.from(headers, "latin1"), privateKey)), PARAMS.n, PARAMS.k);
  await rejects(input);
});
