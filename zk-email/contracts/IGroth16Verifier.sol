// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Number of Groth16 public signals of circuits/circom/email_ballot_verifier.circom.
uint256 constant N_PUBLIC_SIGNALS = 12;

/**
 * @title IGroth16Verifier
 * @notice ABI-compatible with the verifier emitted by
 *         `snarkjs zkey export solidityverifier email_ballot_verifier_final.zkey Groth16Verifier.sol`
 *         for a circuit with 12 public signals.
 */
interface IGroth16Verifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[N_PUBLIC_SIGNALS] calldata input
    ) external view returns (bool);
}

/**
 * @title PublicSignals
 * @notice Index map of the circuit's public signals in snarkjs order:
 *         outputs first, then public inputs in template declaration order.
 *         MUST stay in sync with `ScientificVoteEmailBallotVerifier` in
 *         circuits/circom/email_ballot_verifier.circom and with the browser prover.
 */
library PublicSignals {
    /// output. Enrolled seat: Poseidon(2, voterSecret, coiFlag, epoch, chainId, contract), unlinkable
    /// to the seat without the voter secret. Seat that did not enrol (named ballots only):
    /// Poseidon(3, seatId, coiFlag, epoch, chainId, contract). One per voter, lane and election.
    uint256 internal constant NULLIFIER = 0;
    uint256 internal constant PANEL_MERKLE_ROOT = 1;
    /// DKIM key identifier. Anonymous ballot (PUBLIC_SEAT_ID == 0): root of the allow-listed key set
    /// (Poseidon tree of PoseidonLarge(modulus limbs)), so the key and the institution stay private.
    /// Named ballot: the key's PoseidonLarge hash itself (the seat is public anyway; the key stays
    /// auditable against the seat's institution).
    uint256 internal constant DKIM_KEY_ID = 2;
    uint256 internal constant VOTER_PK_X_HI = 3;       // P-256 pubkey X >> 128
    uint256 internal constant VOTER_PK_X_LO = 4;       // P-256 pubkey X & (2^128-1)
    uint256 internal constant VOTER_PK_Y_HI = 5;
    uint256 internal constant VOTER_PK_Y_LO = 6;
    uint256 internal constant PUBLIC_SEAT_ID = 7;      // seat number within its lane (1..300) if named, 0 if anonymous
    uint256 internal constant COI_FLAG = 8;            // 0 = Vote 1 (scientific), 1 = Vote 2 (stakeholder)
    uint256 internal constant ELECTION_EPOCH = 9;
    uint256 internal constant CHAIN_ID = 10;
    uint256 internal constant VERIFYING_CONTRACT = 11; // uint160(address(PanelRegistry))
}

/// @notice Optional marker so deployment code can refuse non-production verifiers.
interface IPlaceholderMarker {
    function isPlaceholderVerifier() external pure returns (bool);
}
