// Circuit input helpers for circom/email_ballot_verifier.circom.
// Pure functions over BigInt/bytes; Poseidon is injected (circomlibjs buildPoseidon()).
// No Node-only API (no Node buffers, no node: imports), so the browser prover can import this module as it is;
// the signed header block comes from zk-email/client/src/dkim-canonical.js (one character per byte).
// Design and threat model: zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md.

export const PARAMS = Object.freeze({
  maxHeadersLength: 1024,
  n: 121,
  k: 17,
  merkleDepth: 10, // panel tree: leaf index = coiFlag * 512 + seatId (seat numbers are per lane)
  // Largest seat number per lane = PanelRegistry.MAX_PANEL_SEATS = 2^(merkleDepth - 1) - 1 = 511, the
  // capacity of one lane of the depth-10 panel tree. Lists may hold more than 300 invitees. More than
  // 511 seats in one lane needs a deeper tree: a circuit change and a new trusted setup.
  maxSeatId: 511,
  dkimDepth: 12, // DKIM key-set tree: up to 4096 allow-listed RSA keys
  maxEmailLength: 64,
  maxSubjectLength: 128,
});
export const SUBJECT_PREFIX = "SV-AI-2026-CLAIM:";
export const ENROLL_PREFIX = "SV-AI-2026-ENROLL:";

/** Poseidon domain-separation tags. MUST match the constants in circom/email_ballot_verifier.circom. */
export const TAGS = Object.freeze({ IDENTITY: 1n, NULLIFIER_ENROLLED: 2n, NULLIFIER_UNENROLLED: 3n });

/** BN254 scalar field order (circuit field). */
export const FIELD_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Bytes of entropy for voter secrets and claim blindings (248 bits, always < FIELD_R). */
export const SECRET_BYTES = 31;

/** SHA-256 message padding, then zero-fill to maxLen. Returns { padded: number[], paddedLen }. */
export function sha256Pad(bytes, maxLen) {
  const bitLen = BigInt(bytes.length) * 8n;
  const out = [...bytes, 0x80];
  while ((out.length + 8) % 64 !== 0) out.push(0);
  for (let i = 7; i >= 0; i--) out.push(Number((bitLen >> BigInt(8 * i)) & 0xffn));
  const paddedLen = out.length;
  if (paddedLen > maxLen) throw new Error(`header too long: ${paddedLen} > ${maxLen} after padding`);
  while (out.length < maxLen) out.push(0);
  return { padded: out, paddedLen };
}

/** Little-endian limbs of `bits` bits. */
export function toChunks(x, bits, count) {
  const mask = (1n << BigInt(bits)) - 1n;
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push((x >> BigInt(bits * i)) & mask);
  }
  if (x >> BigInt(bits * count) !== 0n) throw new Error("value does not fit in chunks");
  return out;
}

/** Big-endian bytes (a Uint8Array, a Node buffer or an array of 0..255) to a bigint. */
export function bytesToBigInt(buf) {
  let hex = "";
  for (const b of buf) hex += b.toString(16).padStart(2, "0");
  return BigInt("0x" + (hex || "0"));
}

/**
 * Bytes of a string. "latin1": one byte per character (the signed header block is such a binary string; a
 * character above 0xff is refused instead of being truncated). "utf8": UTF-8 (an address).
 */
export function stringBytes(s, encoding) {
  if (encoding === "utf8") return [...new TextEncoder().encode(s)];
  if (encoding !== "latin1") throw new Error("encoding must be latin1 or utf8");
  const out = new Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff) throw new Error("the signed header block must be one byte per character");
    out[i] = c;
  }
  return out;
}

/** Matches PoseidonLarge(n, k) in @zk-email/circuits/utils/hash.circom. */
export function pubkeyHash(poseidon, modulusChunks, n = PARAMS.n) {
  const k = modulusChunks.length;
  const half = Math.ceil(k / 2);
  const ins = [];
  for (let i = 0; i < half; i++) {
    if (i === half - 1 && k % 2 === 1) ins.push(modulusChunks[2 * i]);
    else ins.push(modulusChunks[2 * i] + (modulusChunks[2 * i + 1] << BigInt(n)));
  }
  return F(poseidon, ins);
}

/** DKIM key-set leaf for an RSA modulus (bigint): the same PoseidonLarge hash the circuit computes. */
export function dkimKeyHash(poseidon, modulus) {
  return pubkeyHash(poseidon, toChunks(BigInt(modulus), PARAMS.n, PARAMS.k));
}

/** Matches PackBytes: 31 bytes per field element, little-endian, zero padded to maxLen. */
export function packBytes(bytes, maxLen) {
  if (bytes.length > maxLen) throw new Error("too many bytes");
  const ints = Math.ceil(maxLen / 31);
  const out = [];
  for (let i = 0; i < ints; i++) {
    let acc = 0n;
    for (let j = 0; j < 31; j++) {
      const idx = i * 31 + j;
      if (idx < bytes.length) acc += BigInt(bytes[idx]) << BigInt(8 * j);
    }
    out.push(acc);
  }
  return out;
}

export function F(poseidon, inputs) {
  return poseidon.F.toObject(poseidon(inputs.map(BigInt)));
}

export function fieldToHex64(x) {
  return BigInt(x).toString(16).padStart(64, "0");
}

/** Uniform random field element of SECRET_BYTES bytes from a CSPRNG (WebCrypto in browsers and Node >= 19). */
export function randomFieldElement() {
  const bytes = new Uint8Array(SECRET_BYTES);
  globalThis.crypto.getRandomValues(bytes);
  const x = bytesToBigInt(bytes);
  if (x === 0n) throw new Error("CSPRNG returned zero"); // probability 2^-248
  return x;
}

/** Voter secret, generated in the voter's browser at enrolment. It must never leave the device. */
export function newVoterSecret() {
  return randomFieldElement();
}

/** Fresh blinding for one claim email's Subject commitment. */
export function newClaimBlinding() {
  return randomFieldElement();
}

function assertSecret(voterSecret) {
  const s = BigInt(voterSecret);
  if (s <= 0n || s >= FIELD_R) throw new Error("voter secret must be a non-zero field element");
  return s;
}

/** Public identity commitment that the panel list records for an enrolled seat. */
export function identityCommitment(poseidon, voterSecret) {
  return F(poseidon, [TAGS.IDENTITY, assertSecret(voterSecret)]);
}

/** Subject of the enrolment email: `SV-AI-2026-ENROLL:<64 hex identity commitment>`. */
export function enrollSubject(idCommitment) {
  const c = BigInt(idCommitment);
  if (c <= 0n || c >= FIELD_R) throw new Error("identity commitment must be a non-zero field element");
  return ENROLL_PREFIX + fieldToHex64(c);
}

/** Nullifier of an enrolled seat. Needs the voter secret: it cannot be computed from public data. */
export function enrolledNullifier(poseidon, { voterSecret, coiFlag, electionEpoch, chainId, verifyingContract }) {
  return F(poseidon, [TAGS.NULLIFIER_ENROLLED, assertSecret(voterSecret), coiFlag, electionEpoch, chainId, verifyingContract]);
}

/** Nullifier of a seat that did not enrol. Public by construction, so such seats may only vote named. */
export function unenrolledNullifier(poseidon, { seatId, coiFlag, electionEpoch, chainId, verifyingContract }) {
  return F(poseidon, [TAGS.NULLIFIER_UNENROLLED, seatId, coiFlag, electionEpoch, chainId, verifyingContract]);
}

export function fromAddrHash(poseidon, address) {
  return F(poseidon, packBytes(stringBytes(address, "utf8"), PARAMS.maxEmailLength));
}

/** Panel leaf. idCommitment = 0 marks a seat that did not enrol (named ballots only). */
export function leafHash(poseidon, { seatId, coiFlag, address, idCommitment = 0n }) {
  return F(poseidon, [seatId, coiFlag, fromAddrHash(poseidon, address), idCommitment]);
}

/**
 * Commitment the voter puts in the claim email Subject (as 64 lower-case hex chars).
 * `blinding` is a fresh random field element per claim and stays private; without it the commitment
 * is a function of the ballot's public signals and would let anyone who sees the email link it.
 */
export function claimCommitment(poseidon, { voterPubkey, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract, blinding }) {
  if (blinding === undefined || blinding === null) throw new Error("claim commitment needs a blinding (newClaimBlinding())");
  return F(poseidon, [...voterPubkey, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract, blinding]);
}

export function claimSubject(poseidon, claim) {
  return SUBJECT_PREFIX + fieldToHex64(claimCommitment(poseidon, claim));
}

/**
 * Panel leaf position. Seat numbers are per lane (as PanelRegistry.isCohortSeatClaimed), and the circuit
 * takes the Merkle path directions from the bits of seatId followed by the lane bit.
 */
export function panelLeafIndex(seatId, coiFlag, depth = PARAMS.merkleDepth) {
  const half = 2 ** (depth - 1);
  const seat = Number(seatId);
  const lane = Number(coiFlag);
  if (!Number.isInteger(seat) || seat < 1 || seat >= half) throw new Error(`seatId ${seatId} outside 1..${half - 1}`);
  if (lane !== 0 && lane !== 1) throw new Error("coiFlag must be 0 or 1");
  return lane * half + seat;
}

/** Dense binary Poseidon Merkle tree; empty leaves are 0. leaves: bigint[] indexed by position. */
export function buildMerkleTree(poseidon, leaves, depth = PARAMS.merkleDepth) {
  const size = 1 << depth;
  if (leaves.length > size) throw new Error("too many leaves");
  let level = [...leaves.map(BigInt), ...Array(size - leaves.length).fill(0n)];
  const levels = [level];
  for (let d = 0; d < depth; d++) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(F(poseidon, [level[i], level[i + 1]]));
    level = next;
    levels.push(level);
  }
  return {
    root: level[0],
    depth,
    leaves: levels[0],
    proof(index) {
      const elements = [];
      const indices = [];
      let idx = index;
      for (let d = 0; d < depth; d++) {
        const isRight = idx & 1;
        elements.push(levels[d][isRight ? idx - 1 : idx + 1]);
        indices.push(isRight);
        idx >>= 1;
      }
      return { elements, indices };
    },
  };
}

/**
 * Panel tree. seats: [{ seatId, coiFlag, address, idCommitment }] where idCommitment is 0n (or absent)
 * for a seat that did not enrol. Seat numbers are per lane (PanelRegistry.isCohortSeatClaimed); the
 * leaf sits at panelLeafIndex(seatId, coiFlag) because the circuit derives the Merkle path directions
 * from seatId and the lane.
 *
 * Refuses inputs that would weaken double-vote prevention or anonymity:
 *   - seatId outside 1..maxSeatId, or the same seat twice in a lane (one leaf per lane and seat),
 *   - coiFlag other than 0/1,
 *   - the same address twice in one lane, compared case-insensitively (one mailbox, two seats; mail
 *     systems treat Alice@ and alice@ as one mailbox even though the circuit hashes the exact form),
 *   - a non-zero identity commitment shared by two different addresses (two people sharing a secret).
 *     One address may reuse its commitment for its seat in each lane: the nullifier includes the lane,
 *   - a commitment outside the field.
 * Returns the tree plus `publicList`, the audit view to publish with the root.
 */
export function buildPanelTree(poseidon, seats, depth = PARAMS.merkleDepth, maxSeatId = PARAMS.maxSeatId) {
  const size = 1 << depth;
  if (!(maxSeatId >= 1 && maxSeatId < size / 2)) throw new Error(`maxSeatId ${maxSeatId} does not fit a depth-${depth} panel tree`);
  const leaves = Array(size).fill(0n);
  const seen = new Set();
  const addrByLane = new Set();
  const commitmentOwner = new Map();
  const publicList = [];
  for (const s of seats) {
    const seatId = BigInt(s.seatId);
    const coiFlag = BigInt(s.coiFlag);
    const idCommitment = BigInt(s.idCommitment ?? 0n);
    if (seatId < 1n || seatId > BigInt(maxSeatId)) throw new Error(`seatId ${seatId} outside 1..${maxSeatId}`);
    if (coiFlag !== 0n && coiFlag !== 1n) throw new Error(`seat ${seatId}: coiFlag must be 0 or 1`);
    const slot = `${coiFlag}:${seatId}`;
    if (seen.has(slot)) throw new Error(`duplicate seat ${seatId} in lane ${coiFlag}`);
    seen.add(slot);
    if (typeof s.address !== "string" || !/^[^\s@<>]+@[^\s@<>]+$/.test(s.address)) {
      throw new Error(`seat ${seatId}: invalid address`);
    }
    const mailbox = s.address.toLowerCase();
    const laneAddr = `${coiFlag}:${mailbox}`;
    if (addrByLane.has(laneAddr)) throw new Error(`seat ${seatId}: address already holds a seat in lane ${coiFlag}`);
    addrByLane.add(laneAddr);
    if (idCommitment < 0n || idCommitment >= FIELD_R) throw new Error(`seat ${seatId}: identity commitment outside the field`);
    if (idCommitment !== 0n) {
      const owner = commitmentOwner.get(idCommitment);
      if (owner !== undefined && owner !== mailbox) {
        throw new Error(`seat ${seatId}: identity commitment already used by another address`);
      }
      commitmentOwner.set(idCommitment, mailbox);
    }
    const addrHash = fromAddrHash(poseidon, s.address);
    const leaf = F(poseidon, [seatId, coiFlag, addrHash, idCommitment]);
    leaves[panelLeafIndex(seatId, coiFlag, depth)] = leaf;
    publicList.push({ seatId, coiFlag, addrHash, idCommitment, enrolled: idCommitment !== 0n, leaf });
  }
  publicList.sort((a, b) => (a.coiFlag !== b.coiFlag ? (a.coiFlag < b.coiFlag ? -1 : 1) : a.seatId < b.seatId ? -1 : 1));
  const tree = buildMerkleTree(poseidon, leaves, depth);
  return { ...tree, publicList };
}

/**
 * DKIM key-set tree over allow-listed key hashes (dkimKeyHash()). Leaves are sorted ascending so
 * anyone can recompute the root from the published list. Returns the tree plus proofFor(keyHash).
 */
export function buildDkimKeyTree(poseidon, keyHashes, depth = PARAMS.dkimDepth) {
  const hashes = [...new Set(keyHashes.map(BigInt))];
  if (hashes.length !== keyHashes.length) throw new Error("duplicate DKIM key hash");
  if (hashes.length === 0) throw new Error("empty DKIM key set");
  for (const h of hashes) if (h <= 0n || h >= FIELD_R) throw new Error("DKIM key hash outside the field");
  hashes.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const tree = buildMerkleTree(poseidon, hashes, depth);
  return {
    ...tree,
    keyHashes: hashes,
    proofFor(keyHash) {
      const i = hashes.indexOf(BigInt(keyHash));
      if (i < 0) throw new Error("DKIM key not in the allow-listed key set");
      return tree.proof(i);
    },
  };
}

/** Split an uncompressed P-256 public key (65 bytes, 0x04||X||Y) into 4 x 128-bit limbs (hi, lo). */
export function voterPubkeyLimbs(uncompressed) {
  const b = uncompressed instanceof Uint8Array ? uncompressed : Uint8Array.from(uncompressed);
  if (b.length !== 65 || b[0] !== 4) throw new Error("expected 65-byte uncompressed P-256 key");
  const x = bytesToBigInt(b.subarray(1, 33));
  const y = bytesToBigInt(b.subarray(33, 65));
  const m = (1n << 128n) - 1n;
  return [x >> 128n, x & m, y >> 128n, y & m];
}

/**
 * Build the full circuit input.
 * signedHeaders: the exact DKIM-canonicalised signed header block (string), as hashed by the signer.
 * signature, modulus: RSA signature and public modulus as bigint.
 * seatId: the voter's seat number in the lane claim.coiFlag (private; the lane is public).
 * voterSecret: the enrolled voter secret, or null for a seat that did not enrol (named ballots only).
 * panelTree: buildPanelTree() result; dkimTree: buildDkimKeyTree() result. Build both in the browser
 *        from the full published lists, and take the modulus from the full key snapshot. Asking a
 *        server for one seat's path or one institution's key would tell it who is about to vote.
 * claim: { voterPubkey, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract, blinding },
 *        the public inputs plus the Subject blinding.
 * The returned object contains the voter secret: keep it in the browser, never send it to a server.
 */
export function buildCircuitInput(poseidon, { signedHeaders, signature, modulus, fromAddress, seatId, voterSecret = null, panelTree, dkimTree, claim }) {
  const bytes = stringBytes(signedHeaders, "latin1");
  const { padded, paddedLen } = sha256Pad(bytes, PARAMS.maxHeadersLength);
  const pubkey = toChunks(modulus, PARAMS.n, PARAMS.k);

  const fromLine = signedHeaders.search(/(^|\r\n)from:/);
  if (fromLine < 0) throw new Error("no from: header");
  const fromEmailIndex = signedHeaders.indexOf(fromAddress, fromLine);
  const subjLine = signedHeaders.search(/(^|\r\n)subject:/);
  if (subjLine < 0) throw new Error("no subject: header");
  const subjectIndex = signedHeaders.indexOf("subject:", subjLine) + "subject:".length;

  const keyHash = pubkeyHash(poseidon, pubkey);
  let dkimPath;
  try {
    dkimPath = dkimTree.proofFor(keyHash);
  } catch {
    dkimPath = dkimTree.proof(0); // key not allow-listed: the circuit will reject this input
  }
  const panelPath = panelTree.proof(panelLeafIndex(seatId, claim.coiFlag));

  return {
    panelMerkleRoot: panelTree.root,
    // Anonymous ballot: the key-set root (the key stays private). Named ballot: the key hash.
    dkimKeyId: BigInt(claim.publicSeatId) === 0n ? dkimTree.root : keyHash,
    voterPubkey: claim.voterPubkey,
    publicSeatId: claim.publicSeatId,
    coiFlag: claim.coiFlag,
    electionEpoch: claim.electionEpoch,
    chainId: claim.chainId,
    verifyingContract: claim.verifyingContract,
    emailHeader: padded,
    emailHeaderLength: paddedLen,
    pubkey,
    signature: toChunks(signature, PARAMS.n, PARAMS.k),
    dkimPathElements: dkimPath.elements,
    dkimPathIndices: dkimPath.indices,
    fromEmailIndex,
    subjectIndex,
    claimBlinding: claim.blinding,
    seatId,
    enrolled: voterSecret === null ? 0 : 1,
    voterSecret: voterSecret === null ? 0n : BigInt(voterSecret),
    panelPathElements: panelPath.elements,
  };
}

/** JSON-safe (BigInt -> decimal string), as snarkjs expects. */
export function toJsonInput(obj) {
  return JSON.parse(JSON.stringify(obj, (_, v) => (typeof v === "bigint" ? v.toString() : v)));
}
