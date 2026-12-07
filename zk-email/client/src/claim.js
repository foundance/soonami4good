/**
 * The claim a ballot's verification email commits to, built in the browser (no bundler).
 *
 * The claim email's Subject is `SV-AI-2026-CLAIM:<64 hex>`, the hex of
 * Poseidon(voter key limbs, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract, blinding)
 * (circuits/scripts/inputs.js claimCommitment). The circuit checks it, so the email can only prove this one
 * ballot binding: this lane's voter key, this seat disclosure (0 when anonymous), this election, chain and
 * PanelRegistry. The blinding is a fresh random field element that never leaves the browser: without it nobody
 * who sees the Subject (the mail operator) can test which seat or key it commits to.
 *
 * A ClaimBook keeps, for this page session only, the claims whose Subjects were shown, so the claim matching an
 * arriving email can be found again by its Subject. Nothing here is stored or sent anywhere.
 */

import { claimSubject, newClaimBlinding, SUBJECT_PREFIX } from "../../circuits/scripts/inputs.js";
import { poseidon } from "./poseidon-wide.js";

export { SUBJECT_PREFIX };

/** [X hi, X lo, Y hi, Y lo] 128-bit limbs of an uncompressed P-256 key given as hex (04 || X || Y). */
export function voterKeyLimbs(pubkeyHex) {
  const hex = String(pubkeyHex || "").replace(/^0x/, "");
  if (!/^04[0-9a-fA-F]{128}$/.test(hex)) throw new Error("voter key must be a 65-byte uncompressed P-256 key");
  const x = BigInt("0x" + hex.slice(2, 66));
  const y = BigInt("0x" + hex.slice(66, 130));
  const m = (1n << 128n) - 1n;
  return [x >> 128n, x & m, y >> 128n, y & m];
}

/**
 * A claim with every field the commitment needs. chainId and verifyingContract come from the panel's deployed
 * PanelRegistry; without them there is nothing to bind to, and this throws.
 */
export function buildClaim({ pubkeyHex, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract, blinding = newClaimBlinding() }) {
  if (chainId === null || chainId === undefined || !verifyingContract) {
    throw new Error("the panel has no deployed PanelRegistry yet (chain id and registry address), so no claim can be bound");
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(verifyingContract))) throw new Error("registry address must be a 0x address");
  const lane = BigInt(coiFlag);
  if (lane !== 0n && lane !== 1n) throw new Error("coiFlag must be 0 or 1");
  return {
    voterPubkey: voterKeyLimbs(pubkeyHex),
    publicSeatId: BigInt(publicSeatId),
    coiFlag: lane,
    electionEpoch: BigInt(electionEpoch),
    chainId: BigInt(chainId),
    verifyingContract: BigInt(verifyingContract),
    blinding: BigInt(blinding),
  };
}

/** `SV-AI-2026-CLAIM:<64 hex>` for a claim (client Poseidon; equal to inputs.js with circomlibjs, tested). */
export function subjectFor(claim) {
  return claimSubject(poseidon, claim);
}

/**
 * Claims of this page session, by Subject. claimFor() returns the same claim (same blinding) for the same
 * binding, and a new one with a fresh blinding when the key, lane or seat disclosure changes.
 */
export class ClaimBook {
  constructor() {
    this.byBinding = new Map();
    this.bySubjectMap = new Map();
  }

  claimFor(fields) {
    const key = [fields.pubkeyHex, fields.publicSeatId, fields.coiFlag, fields.electionEpoch, fields.chainId, String(fields.verifyingContract).toLowerCase()].join("|");
    let entry = this.byBinding.get(key);
    if (!entry) {
      const claim = buildClaim(fields);
      entry = { claim, subject: subjectFor(claim) };
      this.byBinding.set(key, entry);
      this.bySubjectMap.set(entry.subject, entry);
    }
    return entry;
  }

  /** The claim whose Subject an email carries (the Subject as signed, surrounding whitespace ignored). */
  bySubject(subject) {
    return this.bySubjectMap.get(String(subject || "").trim()) || null;
  }

  get size() {
    return this.bySubjectMap.size;
  }
}
