// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./legacy/ForgeablePlaceholderVerifier.sol";
import "../contracts/UnconfiguredGroth16Verifier.sol";

/**
 * Regression evidence for removing the old placeholder verifier.
 *
 * The old "verifying key" used alpha = 2*G1, beta = gamma = G2, delta = -G2, IC_i = (i+1)*G1.
 * With gamma = -delta, the pairing check e(-A,B) e(alpha,beta) e(vk_x,gamma) e(C,delta) == 1
 * holds for A = alpha, B = beta, C = vk_x, for ANY public inputs. No witness is needed.
 */
contract VerifierForgeryTest {
    uint256 constant ALPHA_X = 1368015179489954701390400359078579693043519447331113978918064868415326638035;
    uint256 constant ALPHA_Y = 9918110051302171585080402603319702774565515993150576347155970296011118125764;
    uint256 constant G2_X1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant G2_X2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant G2_Y1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant G2_Y2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    function _ecMulG1(uint256 k) internal view returns (uint256[2] memory p) {
        uint256[3] memory inp = [uint256(1), uint256(2), k];
        bool ok;
        assembly { ok := staticcall(gas(), 0x07, inp, 0x60, p, 0x40) }
        require(ok, "ecMul failed");
    }

    function _forge(uint256[10] memory input) internal view returns (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) {
        a = [ALPHA_X, ALPHA_Y];
        // legacy contract feeds (b[0][1], b[0][0], b[1][1], b[1][0]) into the precompile
        b = [[G2_X2, G2_X1], [G2_Y2, G2_Y1]];
        // vk_x = IC0 + sum(input[i] * IC_{i+1}) = (1 + sum(input[i] * (i+2))) * G1
        uint256 k = 1;
        for (uint256 i = 0; i < 10; i++) k += input[i] * (i + 2);
        c = _ecMulG1(k);
    }

    function test_LegacyVerifierAcceptsForgedProofForArbitraryNullifier() public {
        ForgeablePlaceholderVerifier legacy = new ForgeablePlaceholderVerifier();
        uint256[10] memory input;
        input[0] = 0x1d8f4a92;   // panel root
        input[1] = 0x28ab7104;   // dkim hash
        input[6] = 7;            // seat
        input[8] = 202610;       // epoch
        input[9] = 424242;       // attacker-chosen nullifier
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _forge(input);
        require(legacy.verifyProof(a, b, c, input), "expected the legacy verifier to accept a forged proof");

        input[9] = 424243; // a second, different nullifier: forgeable too
        (a, b, c) = _forge(input);
        require(legacy.verifyProof(a, b, c, input), "second forgery should also pass");
    }

    function test_UnconfiguredVerifierRejectsForgedProof() public {
        UnconfiguredGroth16Verifier v = new UnconfiguredGroth16Verifier();
        uint256[10] memory legacyInput;
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _forge(legacyInput);
        uint256[12] memory input;
        require(!v.verifyProof(a, b, c, input), "unconfigured verifier must reject everything");
        require(v.isPlaceholderVerifier(), "must self-identify as placeholder");
    }
}
