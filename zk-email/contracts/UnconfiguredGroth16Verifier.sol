// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./IGroth16Verifier.sol";

/**
 * @title UnconfiguredGroth16Verifier
 * @notice Fail-closed stand-in used until a real verifying key exists.
 *
 *         There is NO production Groth16 verifier in this repository yet. A real one can only be
 *         produced after the circuit compiles and a phase-2 trusted setup has been run:
 *
 *           snarkjs groth16 setup email_ballot_verifier.r1cs pot_final.ptau 0000.zkey
 *           snarkjs zkey contribute ...            # >= 2 independent contributors
 *           snarkjs zkey beacon ...                # public randomness beacon
 *           snarkjs zkey export solidityverifier email_ballot_verifier_final.zkey contracts/Groth16Verifier.sol
 *
 *         (see circuits/README.md). This contract rejects every proof, and PanelRegistry refuses
 *         to be constructed with it, so it can never back a live election by accident.
 */
contract UnconfiguredGroth16Verifier is IGroth16Verifier, IPlaceholderMarker {
    function verifyProof(
        uint256[2] calldata,
        uint256[2][2] calldata,
        uint256[2] calldata,
        uint256[N_PUBLIC_SIGNALS] calldata
    ) external pure override returns (bool) {
        return false;
    }

    function isPlaceholderVerifier() external pure override returns (bool) {
        return true;
    }
}
