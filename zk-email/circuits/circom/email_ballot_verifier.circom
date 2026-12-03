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

/**
 * @title ScientificVoteEmailBallot
 * @notice Proves, without revealing the email or the voter's address, that:
 *   1. a DKIM RSA-2048/SHA-256 signature over the (canonicalised) signed header block verifies
 *      under an RSA key whose PoseidonLarge hash is the public `dkimPubkeyHash`
 *      (the contract checks that hash against its DNSSEC-snapshotted allow-list);
 *   2. the signed `From:` address, hashed, is in the panel Merkle tree at leaf
 *      Poseidon(seatId, coiFlag, Poseidon(packed from address));
 *   3. the signed `Subject:` is exactly `SV-AI-2026-CLAIM:<64 hex>` (an optional tail is allowed
 *      inside the reveal window) where the hex is the canonical encoding of
 *      Poseidon(voterPubkey[0..3], publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract),
 *      i.e. the mailbox owner authorised THIS ephemeral voter key, lane, epoch, chain and contract;
 *   4. publicSeatId is either seatId (named ballot) or 0 (anonymous ballot);
 *   5. seatNullifier = Poseidon(seatId, coiFlag, electionEpoch, chainId, verifyingContract).
 *
 * Public signals in snarkjs order (MUST match contracts/IGroth16Verifier.sol PublicSignals):
 *   [0] seatNullifier (output)  [1] panelMerkleRoot  [2] dkimPubkeyHash  [3..6] voterPubkey
 *   [7] publicSeatId  [8] coiFlag  [9] electionEpoch  [10] chainId  [11] verifyingContract
 *
 * Known limitations (documented in circuits/README.md, need an owner decision):
 *   - The nullifier is derived from public data, so an "anonymous" ballot (publicSeatId = 0) can be
 *     linked to its seat by anyone enumerating the <= 2^merkleDepth seats. Unlinkable anonymity
 *     needs a voter-held secret committed in the leaf (Semaphore-style).
 *   - The From address is hashed as signed (case-sensitive); the panel tree must use the exact form.
 *   - No binding between the DKIM signing domain and the From domain beyond the allow-list.
 */
template ScientificVoteEmailBallot(maxHeadersLength, n, k, merkleDepth, maxEmailLength, maxSubjectLength) {
    // ---------------- public inputs (declaration order defines snarkjs order) ----------------
    signal input panelMerkleRoot;
    signal input dkimPubkeyHash;
    signal input voterPubkey[4];
    signal input publicSeatId;
    signal input coiFlag;
    signal input electionEpoch;
    signal input chainId;
    signal input verifyingContract;

    // ---------------- public output ----------------
    signal output seatNullifier;

    // ---------------- private inputs ----------------
    signal input emailHeader[maxHeadersLength];
    signal input emailHeaderLength;
    signal input pubkey[k];
    signal input signature[k];
    signal input fromEmailIndex;
    signal input subjectIndex;
    signal input seatId;
    signal input merklePathElements[merkleDepth];
    signal input merklePathIndices[merkleDepth];

    // 1. DKIM: RSA(SHA256(header)) under pubkey; body hash check disabled (worker strips bodies)
    component ev = EmailVerifier(maxHeadersLength, 0, n, k, 1, 0, 0, 0);
    ev.emailHeader <== emailHeader;
    ev.emailHeaderLength <== emailHeaderLength;
    ev.pubkey <== pubkey;
    ev.signature <== signature;
    ev.pubkeyHash === dkimPubkeyHash;

    // 2. From address -> hash
    signal (fromOk, fromReveal[maxHeadersLength]) <== FromAddrRegex(maxHeadersLength)(emailHeader);
    fromOk === 1;
    var emailInts = computeIntChunkLength(maxEmailLength);
    signal fromPacked[emailInts] <== PackRegexReveal(maxHeadersLength, maxEmailLength)(fromReveal, fromEmailIndex);
    signal fromAddrHash <== Poseidon(emailInts)(fromPacked);

    // 3. Subject commitment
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

    signal commitment <== Poseidon(9)([
        voterPubkey[0], voterPubkey[1], voterPubkey[2], voterPubkey[3],
        publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract
    ]);
    signal commitmentHex[64] <== FieldToHex64()(commitment);
    for (var i = 0; i < 64; i++) {
        subject[PREFIX_LEN + i] === commitmentHex[i];
    }

    // 4. Seat: 1 <= seatId < 2^merkleDepth; publicSeatId in {0, seatId}
    component seatBits = Num2Bits(merkleDepth);
    seatBits.in <== seatId;
    signal seatIsZero <== IsZero()(seatId);
    seatIsZero === 0;
    publicSeatId * (publicSeatId - seatId) === 0;

    // 5. Merkle membership of Poseidon(seatId, coiFlag, fromAddrHash)
    signal level[merkleDepth + 1];
    level[0] <== Poseidon(3)([seatId, coiFlag, fromAddrHash]);
    signal left[merkleDepth];
    signal right[merkleDepth];
    for (var i = 0; i < merkleDepth; i++) {
        merklePathIndices[i] * (1 - merklePathIndices[i]) === 0;
        left[i] <== level[i] + merklePathIndices[i] * (merklePathElements[i] - level[i]);
        right[i] <== merklePathElements[i] + merklePathIndices[i] * (level[i] - merklePathElements[i]);
        level[i + 1] <== Poseidon(2)([left[i], right[i]]);
    }
    level[merkleDepth] === panelMerkleRoot;

    // 6. Nullifier
    seatNullifier <== Poseidon(5)([seatId, coiFlag, electionEpoch, chainId, verifyingContract]);
}

component main {public [panelMerkleRoot, dkimPubkeyHash, voterPubkey, publicSeatId, coiFlag, electionEpoch, chainId, verifyingContract]} =
    ScientificVoteEmailBallot(1024, 121, 17, 10, 64, 128);
