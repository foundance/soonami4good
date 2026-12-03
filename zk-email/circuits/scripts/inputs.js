// Circuit input helpers for circom/email_ballot_verifier.circom.
// Pure functions over BigInt/bytes; Poseidon is injected (circomlibjs buildPoseidon()).

export const PARAMS = Object.freeze({
  maxHeadersLength: 1024,
  n: 121,
  k: 17,
  merkleDepth: 10,
  maxEmailLength: 64,
  maxSubjectLength: 128,
});
export const SUBJECT_PREFIX = "SV-AI-2026-CLAIM:";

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

export function bytesToBigInt(buf) {
  return BigInt("0x" + Buffer.from(buf).toString("hex"));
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

export function fromAddrHash(poseidon, address) {
  return F(poseidon, packBytes([...Buffer.from(address, "utf8")], PARAMS.maxEmailLength));
}

export function leafHash(poseidon, seatId, coiFlag, address) {
  return F(poseidon, [seatId, coiFlag, fromAddrHash(poseidon, address)]);
}

/** Commitment the voter puts in the email Subject (as 64 lower-case hex chars). */
export function claimCommitment(poseidon, { voterPubkey, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract }) {
  return F(poseidon, [...voterPubkey, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract]);
}

export function claimSubject(poseidon, claim) {
  return SUBJECT_PREFIX + fieldToHex64(claimCommitment(poseidon, claim));
}

export function seatNullifier(poseidon, { seatId, coiFlag, electionEpoch, chainId, verifyingContract }) {
  return F(poseidon, [seatId, coiFlag, electionEpoch, chainId, verifyingContract]);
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

/** Split an uncompressed P-256 public key (65 bytes, 0x04||X||Y) into 4 x 128-bit limbs (hi, lo). */
export function voterPubkeyLimbs(uncompressed) {
  const b = Buffer.from(uncompressed);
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
 */
export function buildCircuitInput(poseidon, { signedHeaders, signature, modulus, fromAddress, seatId, coiFlag, publicSeatId, merkleProof, root, claim }) {
  const bytes = [...Buffer.from(signedHeaders, "latin1")];
  const { padded, paddedLen } = sha256Pad(bytes, PARAMS.maxHeadersLength);
  const pubkey = toChunks(modulus, PARAMS.n, PARAMS.k);

  const fromLine = signedHeaders.search(/(^|\r\n)from:/);
  if (fromLine < 0) throw new Error("no from: header");
  const fromEmailIndex = signedHeaders.indexOf(fromAddress, fromLine);
  const subjLine = signedHeaders.search(/(^|\r\n)subject:/);
  if (subjLine < 0) throw new Error("no subject: header");
  const subjectIndex = signedHeaders.indexOf("subject:", subjLine) + "subject:".length;

  return {
    panelMerkleRoot: root,
    dkimPubkeyHash: pubkeyHash(poseidon, pubkey),
    voterPubkey: claim.voterPubkey,
    publicSeatId,
    coiFlag,
    electionEpoch: claim.electionEpoch,
    chainId: claim.chainId,
    verifyingContract: claim.verifyingContract,
    emailHeader: padded,
    emailHeaderLength: paddedLen,
    pubkey,
    signature: toChunks(signature, PARAMS.n, PARAMS.k),
    fromEmailIndex,
    subjectIndex,
    seatId,
    merklePathElements: merkleProof.elements,
    merklePathIndices: merkleProof.indices,
  };
}

/** JSON-safe (BigInt -> decimal string), as snarkjs expects. */
export function toJsonInput(obj) {
  return JSON.parse(JSON.stringify(obj, (_, v) => (typeof v === "bigint" ? v.toString() : v)));
}
