pragma circom 2.1.6;

// Compile from zk-email/circuits with the project-local toolchain:
//   npm ci && npm run compile          (see circuits/README.md)
// Include paths are resolved with `-l node_modules`.

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "@zk-email/circuits/email-verifier.circom";
include "@zk-email/circuits/utils/regex.circom";
include "@zk-email/zk-regex-circom/circuits/common/from_addr_regex.circom";
include "@zk-email/zk-regex-circom/circuits/common/subject_all_regex.circom";

/// Lower-case hex encoding (64 ASCII chars, big-endian, zero-padded) of a field element.
/// Uses Num2Bits_strict, so the encoding of a given field element is unique.
template FieldToHex64() {
    signal input in;
    signal output out[64];

    signal bits[254] <== Num2Bits_strict()(in);
    signal nibble[64];
    component isDigit[64];
    for (var j = 0; j < 64; j++) {
        // nibble j counts from the most significant end; bits >= 254 are zero
        var lo = (63 - j) * 4;
        var acc = 0;
        for (var t = 0; t < 4; t++) {
            if (lo + t < 254) {
                acc += bits[lo + t] * (1 << t);
            }
        }
        nibble[j] <== acc;
        isDigit[j] = LessThan(5);
        isDigit[j].in[0] <== nibble[j];
        isDigit[j].in[1] <== 10;
        // '0'..'9' = 48..57, 'a'..'f' = 97..102
        out[j] <== nibble[j] + 48 + 39 * (1 - isDigit[j].out);
    }
}

/// Root of a binary Poseidon(2) Merkle tree.
/// pathIndices[i] = 1 means the running node is the right child at level i (bit i of the leaf index).
template MerkleRoot(depth) {
    signal input leaf;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal output root;

    signal level[depth + 1];
    signal left[depth];
    signal right[depth];
    level[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (1 - pathIndices[i]) === 0;
        left[i] <== level[i] + pathIndices[i] * (pathElements[i] - level[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (level[i] - pathElements[i]);
        level[i + 1] <== Poseidon(2)([left[i], right[i]]);
    }
    root <== level[depth];
}

/**
 * @title ScientificVoteEmailBallot
 * @notice Proves, without revealing the email or the voter's address (and, for anonymous ballots,
 *         without revealing the seat or the institution's DKIM key), that:
 *   1. DKIM: an RSA-2048/SHA-256 signature over the (canonicalised) signed header block verifies
 *      under an RSA key with PoseidonLarge hash keyHash. The public signal dkimKeyId is
 *        anonymous ballot (publicSeatId = 0): the root of a DKIM key-set tree that has keyHash as a
 *          leaf, so the key (and the institution) stays private;
 *        named ballot: keyHash itself, as before the anonymity fix. The seat is public anyway, and a
 *          public key hash lets anyone check that the key belongs to the seat's institution.
 *      The contract checks dkimKeyId against its Safe-governed allow-list of key-set roots
 *      (anonymous) or key hashes (named).
 *   2. Membership: the panel tree has, at leaf index coiFlag * 2^(merkleDepth-1) + seatId, the leaf
 *      Poseidon(seatId, coiFlag, Poseidon(packed From address), idCommitment).
 *      Seat numbers are per lane, as in PanelRegistry.isCohortSeatClaimed. The Merkle path directions
 *      are the bits of seatId followed by the lane bit, so each (lane, seat) has exactly one leaf.
 *   3. Authorisation: the signed `Subject:` is exactly `SV-AI-2026-CLAIM:<64 hex>` (an optional
 *      tail is allowed inside the reveal window) where the hex is the canonical encoding of
 *      Poseidon(voterPubkey[0..3], publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract,
 *      claimBlinding). The mailbox owner authorised THIS ephemeral voter key, lane, epoch, chain and
 *      contract. The private random blinding stops anyone who sees the email from recomputing the
 *      commitment out of a published ballot's public signals.
 *   4. Seat disclosure: publicSeatId is either seatId (named ballot) or 0 (anonymous ballot).
 *   5. Voter secret: an enrolled seat (idCommitment != 0) requires knowledge of voterSecret with
 *      idCommitment = Poseidon(TAG_IDENTITY, voterSecret). A seat that did not enrol
 *      (idCommitment = 0) can only cast a named ballot.
 *   6. Nullifier:
 *        enrolled:      Poseidon(TAG_NULLIFIER_ENROLLED,   voterSecret, coiFlag, electionEpoch, chainId, verifyingContract)
 *        not enrolled:  Poseidon(TAG_NULLIFIER_UNENROLLED, seatId,      coiFlag, electionEpoch, chainId, verifyingContract)
 *      Without voterSecret nobody (including the panel operator) can link an anonymous ballot's
 *      nullifier to a seat. The same voter always gets the same nullifier for a given lane,
 *      election, chain and contract, so PanelRegistry rejects a second ballot.
 *
 * Public signals in snarkjs order (MUST match contracts/IGroth16Verifier.sol PublicSignals):
 *   [0] nullifier (output)  [1] panelMerkleRoot  [2] dkimKeyId  [3..6] voterPubkey
 *   [7] publicSeatId  [8] coiFlag  [9] electionEpoch  [10] chainId  [11] verifyingContract
 *
 * Design notes and residual risks: zk-email/docs/10_ANONYMITY_AND_ENROLLMENT.md.
 * Known limitations (circuits/README.md):
 *   - The From address is hashed as signed (case-sensitive); the panel tree must use the exact form.
 *   - The circuit does not bind the DKIM signing domain to the From domain beyond the allow-list.
 *     Enrolment checks that alignment off-chain, and an enrolled seat also needs the voter secret,
 *     so a foreign allow-listed key alone cannot vote for an enrolled seat. A seat that did not enrol
 *     votes named, and its ballot publishes the key hash, so a foreign key stays publicly auditable
 *     there, as before the anonymity fix.
 */
template ScientificVoteEmailBallot(maxHeadersLength, n, k, merkleDepth, dkimDepth, maxEmailLength, maxSubjectLength) {
    // Poseidon domain-separation tags. MUST match TAGS in scripts/inputs.js.
    var TAG_IDENTITY = 1;
    var TAG_NULLIFIER_ENROLLED = 2;
    var TAG_NULLIFIER_UNENROLLED = 3;

    // ---------------- public inputs (declaration order defines snarkjs order) ----------------
    signal input panelMerkleRoot;
    signal input dkimKeyId; // key-set root (anonymous ballot) or key hash (named ballot)
    signal input voterPubkey[4];
    signal input publicSeatId;
    signal input coiFlag;
    signal input electionEpoch;
    signal input chainId;
    signal input verifyingContract;

    // ---------------- public output ----------------
    signal output nullifier;

    // ---------------- private inputs ----------------
    signal input emailHeader[maxHeadersLength];
    signal input emailHeaderLength;
    signal input pubkey[k];
    signal input signature[k];
    signal input dkimPathElements[dkimDepth];
    signal input dkimPathIndices[dkimDepth];
    signal input fromEmailIndex;
    signal input subjectIndex;
    signal input claimBlinding;
    signal input seatId;
    signal input enrolled;
    signal input voterSecret;
    signal input panelPathElements[merkleDepth];

    // 1. DKIM: RSA(SHA256(header)) under pubkey; body hash check disabled (worker strips bodies).
    //    Anonymous ballot: the key hash stays private and is proven to be in the key set whose root
    //    is dkimKeyId. Named ballot: dkimKeyId is the key hash itself (the seat is public anyway).
    component ev = EmailVerifier(maxHeadersLength, 0, n, k, 1, 0, 0, 0);
    ev.emailHeader <== emailHeader;
    ev.emailHeaderLength <== emailHeaderLength;
    ev.pubkey <== pubkey;
    ev.signature <== signature;
    signal dkimRoot <== MerkleRoot(dkimDepth)(ev.pubkeyHash, dkimPathElements, dkimPathIndices);
    signal isAnonymous <== IsZero()(publicSeatId);
    dkimKeyId === ev.pubkeyHash + isAnonymous * (dkimRoot - ev.pubkeyHash);

    // 2. From address -> hash
    signal (fromOk, fromReveal[maxHeadersLength]) <== FromAddrRegex(maxHeadersLength)(emailHeader);
    fromOk === 1;
    var emailInts = computeIntChunkLength(maxEmailLength);
    signal fromPacked[emailInts] <== PackRegexReveal(maxHeadersLength, maxEmailLength)(fromReveal, fromEmailIndex);
    signal fromAddrHash <== Poseidon(emailInts)(fromPacked);

    // 3. Subject commitment (hiding: includes the private claimBlinding)
    signal (subjOk, subjReveal[maxHeadersLength]) <== SubjectAllRegex(maxHeadersLength)(emailHeader);
    subjOk === 1;
    signal subject[maxSubjectLength] <== SelectRegexReveal(maxHeadersLength, maxSubjectLength)(subjReveal, subjectIndex);

    var PREFIX_LEN = 17;
    var prefix[PREFIX_LEN] = [83, 86, 45, 65, 73, 45, 50, 48, 50, 54, 45, 67, 76, 65, 73, 77, 58]; // "SV-AI-2026-CLAIM:"
    assert(maxSubjectLength >= PREFIX_LEN + 64);
    for (var i = 0; i < PREFIX_LEN; i++) {
        subject[i] === prefix[i];
    }

    coiFlag * (1 - coiFlag) === 0;

    signal commitment <== Poseidon(10)([
        voterPubkey[0], voterPubkey[1], voterPubkey[2], voterPubkey[3],
        publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract, claimBlinding
    ]);
    signal commitmentHex[64] <== FieldToHex64()(commitment);
    for (var i = 0; i < 64; i++) {
        subject[PREFIX_LEN + i] === commitmentHex[i];
    }

    // 4. Seat, numbered per lane: 1 <= seatId < 2^(merkleDepth-1); publicSeatId in {0, seatId}
    signal seatBits[merkleDepth - 1] <== Num2Bits(merkleDepth - 1)(seatId);
    signal seatIsZero <== IsZero()(seatId);
    seatIsZero === 0;
    publicSeatId * (publicSeatId - seatId) === 0;

    // 5. Voter secret. enrolled is fixed by the leaf: with enrolled = 0 the leaf must hold 0, and
    //    with enrolled = 1 it must hold Poseidon(TAG_IDENTITY, voterSecret), which is never 0.
    enrolled * (1 - enrolled) === 0;
    signal identityHash <== Poseidon(2)([TAG_IDENTITY, voterSecret]);
    signal idCommitment <== enrolled * identityHash;
    // A seat without a voter secret has a publicly computable nullifier, so it may only vote named.
    (1 - enrolled) * (publicSeatId - seatId) === 0;

    // 6. Panel membership. The path directions are the bits of seatId, then the lane bit, so the leaf
    //    must sit at index coiFlag * 2^(merkleDepth-1) + seatId. A second leaf for the same
    //    (lane, seat) elsewhere in the tree never reaches the root, so it cannot yield a second
    //    voter secret (and so a second nullifier) for that seat.
    signal panelPathIndices[merkleDepth];
    for (var i = 0; i < merkleDepth - 1; i++) {
        panelPathIndices[i] <== seatBits[i];
    }
    panelPathIndices[merkleDepth - 1] <== coiFlag;
    signal leaf <== Poseidon(4)([seatId, coiFlag, fromAddrHash, idCommitment]);
    signal panelRoot <== MerkleRoot(merkleDepth)(leaf, panelPathElements, panelPathIndices);
    panelRoot === panelMerkleRoot;

    // 7. Nullifier
    signal nullifierEnrolled <== Poseidon(6)([TAG_NULLIFIER_ENROLLED, voterSecret, coiFlag, electionEpoch, chainId, verifyingContract]);
    signal nullifierUnenrolled <== Poseidon(6)([TAG_NULLIFIER_UNENROLLED, seatId, coiFlag, electionEpoch, chainId, verifyingContract]);
    nullifier <== nullifierUnenrolled + enrolled * (nullifierEnrolled - nullifierUnenrolled);
}

component main {public [panelMerkleRoot, dkimKeyId, voterPubkey, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract]} =
    ScientificVoteEmailBallot(1024, 121, 17, 10, 12, 64, 128);
