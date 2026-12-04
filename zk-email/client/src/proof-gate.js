/**
 * Proof honesty gate for the ballot app (Scientific_Vote_App.html completeVerification and the seal step).
 *
 * A ballot may be sealed only with a proof that
 *   1. the prover reported as real (`simulated === false`; anything else counts as simulated),
 *   2. is a complete snarkjs Groth16 proof (pi_a, pi_b, pi_c; protocol "groth16"),
 *   3. passed snarkjs.groth16.verify(verificationKey, publicSignals, proof) in this browser, and
 *   4. carries the 12 public signals the ballot declares (contracts/IGroth16Verifier.sol PublicSignals).
 *
 * The verdict's proof_status is one of:
 *   "verified_locally"  all four checks passed; the nullifier is publicSignals[0];
 *   "simulated"         demo prover output: never sealable, never reported as verified;
 *   "rejected"          a real-looking result that failed a check (missing proof, failed verify, mismatch).
 * There is no plain "verified": local verification is not on-chain acceptance.
 */

export const PROOF_STATUS = Object.freeze({
  VERIFIED_LOCALLY: "verified_locally",
  SIMULATED: "simulated",
  REJECTED: "rejected",
});

export const N_PUBLIC_SIGNALS = 12;
/** Index of each public signal, as contracts/IGroth16Verifier.sol PublicSignals. */
export const SIGNAL = Object.freeze({
  NULLIFIER: 0,
  PANEL_MERKLE_ROOT: 1,
  DKIM_KEY_ID: 2,
  VOTER_PK_X_HI: 3,
  VOTER_PK_X_LO: 4,
  VOTER_PK_Y_HI: 5,
  VOTER_PK_Y_LO: 6,
  PUBLIC_SEAT_ID: 7,
  COI_FLAG: 8,
  ELECTION_EPOCH: 9,
  CHAIN_ID: 10,
  VERIFYING_CONTRACT: 11,
});

const DECIMAL = /^(0|[1-9][0-9]{0,77})$/;

function isFieldString(x) {
  return typeof x === "string" && DECIMAL.test(x);
}

/** True for a snarkjs groth16 proof object ({ pi_a: [3], pi_b: [3][2], pi_c: [3], protocol: "groth16" }). */
export function isSnarkjsGroth16Proof(p) {
  if (!p || typeof p !== "object") return false;
  if (p.protocol !== undefined && p.protocol !== "groth16") return false;
  const g1 = (v) => Array.isArray(v) && v.length === 3 && v.every(isFieldString);
  const g2 = (v) => Array.isArray(v) && v.length === 3 && v.every((row) => Array.isArray(row) && row.length === 2 && row.every(isFieldString));
  return g1(p.pi_a) && g2(p.pi_b) && g1(p.pi_c);
}

function big(x) {
  try {
    return BigInt(x);
  } catch {
    return null;
  }
}

/**
 * Compares the proof's public signals with what the ballot declares. `expected` fields are optional; each
 * one given is checked. Returns a list of mismatch descriptions (empty when everything matches).
 *   panelMerkleRoot, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract: bigint-able values
 *   voterPkLimbs: [xHi, xLo, yHi, yLo]
 *   dkimKeyIds: iterable of allowed DKIM key identifiers (key-set roots for anonymous, key hashes for named)
 */
export function checkPublicSignals(publicSignals, expected = {}) {
  const errors = [];
  if (!Array.isArray(publicSignals) || publicSignals.length !== N_PUBLIC_SIGNALS || !publicSignals.every(isFieldString)) {
    return [`expected ${N_PUBLIC_SIGNALS} decimal public signals`];
  }
  const at = (i) => BigInt(publicSignals[i]);
  const eq = (name, index, want) => {
    if (want === undefined || want === null) return;
    const w = big(want);
    if (w === null || at(index) !== w) errors.push(`${name} does not match the ballot`);
  };
  eq("panel Merkle root", SIGNAL.PANEL_MERKLE_ROOT, expected.panelMerkleRoot);
  eq("public seat id", SIGNAL.PUBLIC_SEAT_ID, expected.publicSeatId);
  eq("lane (coiFlag)", SIGNAL.COI_FLAG, expected.coiFlag);
  eq("election epoch", SIGNAL.ELECTION_EPOCH, expected.electionEpoch);
  eq("chain id", SIGNAL.CHAIN_ID, expected.chainId);
  eq("verifying contract", SIGNAL.VERIFYING_CONTRACT, expected.verifyingContract);
  if (expected.voterPkLimbs) {
    const want = expected.voterPkLimbs.map(big);
    const got = [SIGNAL.VOTER_PK_X_HI, SIGNAL.VOTER_PK_X_LO, SIGNAL.VOTER_PK_Y_HI, SIGNAL.VOTER_PK_Y_LO].map(at);
    if (want.length !== 4 || want.some((w, i) => w === null || w !== got[i])) errors.push("voter key does not match the ballot");
  }
  if (expected.dkimKeyIds) {
    const allowed = new Set([...expected.dkimKeyIds].map((x) => String(big(x))));
    if (!allowed.has(String(at(SIGNAL.DKIM_KEY_ID)))) errors.push("DKIM key id is not in the published allow-list");
  }
  return errors;
}

/**
 * Expectations a proof must be checked against before it may seal a ballot. A demo or draft panel
 * manifest leaves some of them null (no deployed registry, no frozen root): such a panel cannot accept
 * any proof, because nothing would tie the proof to this panel, lane, voter key and seat disclosure.
 */
export const REQUIRED_EXPECTATIONS = Object.freeze([
  "panelMerkleRoot", "publicSeatId", "coiFlag", "electionEpoch", "chainId", "verifyingContract", "voterPkLimbs", "dkimKeyIds",
]);

/**
 * Evaluates a prover result. `verify(publicSignals, proof)` must run snarkjs.groth16.verify with the
 * panel's verification key in this browser and resolve to true or false. Without it nothing is accepted.
 * `required` (default REQUIRED_EXPECTATIONS) lists the `expected` fields that must be present; a missing
 * one rejects the proof (fail closed). Never throws: failures become { accepted: false, proof_status: "rejected", reason }.
 */
export async function evaluateProverResult(result, { verify, expected, required = REQUIRED_EXPECTATIONS } = {}) {
  const verdict = (proof_status, reason, extra = {}) => ({ accepted: proof_status === PROOF_STATUS.VERIFIED_LOCALLY, proof_status, reason, ...extra });
  if (!result || result.simulated !== false) {
    return verdict(PROOF_STATUS.SIMULATED, "simulated prover output (demo build): no zero-knowledge proof was generated");
  }
  const missing = required.filter((k) => !expected || expected[k] === undefined || expected[k] === null);
  if (missing.length > 0) {
    return verdict(PROOF_STATUS.REJECTED, `the panel configuration does not define ${missing.join(", ")}, so no proof can be checked against this panel (demo or draft manifest)`);
  }
  if (!isSnarkjsGroth16Proof(result.proof)) return verdict(PROOF_STATUS.REJECTED, "the prover returned no complete Groth16 proof");
  const mismatches = checkPublicSignals(result.publicSignals, expected);
  if (mismatches.length > 0) return verdict(PROOF_STATUS.REJECTED, mismatches.join("; "));
  if (typeof verify !== "function") return verdict(PROOF_STATUS.REJECTED, "no local verifier (verification key) is configured");
  let ok = false;
  try {
    ok = (await verify(result.publicSignals, result.proof)) === true;
  } catch (err) {
    return verdict(PROOF_STATUS.REJECTED, `local verification failed: ${(err && err.message) || err}`);
  }
  if (!ok) return verdict(PROOF_STATUS.REJECTED, "snarkjs.groth16.verify rejected the proof");
  return verdict(PROOF_STATUS.VERIFIED_LOCALLY, "Groth16 proof verified in this browser", {
    proof: result.proof,
    publicSignals: [...result.publicSignals],
    nullifier: "0x" + BigInt(result.publicSignals[SIGNAL.NULLIFIER]).toString(16).padStart(64, "0"),
  });
}

/** The only condition under which the seal step may run. */
export function canSeal(verdict) {
  return Boolean(verdict && verdict.accepted === true && verdict.proof_status === PROOF_STATUS.VERIFIED_LOCALLY);
}

/** snarkjs proof -> PanelRegistry.claimAndCastBallot calldata order (B coordinates swapped per Fp2 element). */
export function toSolidityProof(proof) {
  if (!isSnarkjsGroth16Proof(proof)) throw new Error("not a snarkjs Groth16 proof");
  const h = (x) => "0x" + BigInt(x).toString(16).padStart(64, "0");
  return {
    a: [h(proof.pi_a[0]), h(proof.pi_a[1])],
    b: [
      [h(proof.pi_b[0][1]), h(proof.pi_b[0][0])],
      [h(proof.pi_b[1][1]), h(proof.pi_b[1][0])],
    ],
    c: [h(proof.pi_c[0]), h(proof.pi_c[1])],
  };
}
