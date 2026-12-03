// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../contracts/IGroth16Verifier.sol";
import "../contracts/UnconfiguredGroth16Verifier.sol";
import "../contracts/PanelRegistry.sol";
import "./legacy/ForgeablePlaceholderVerifier.sol";

/// Minimal Foundry cheatcode interface (avoids vendoring forge-std).
interface Vm {
    function warp(uint256) external;
    function chainId(uint256) external;
    function etch(address, bytes calldata) external;
    function prank(address) external;
}

/// Test double: accepts or rejects every proof. NEVER deploy outside tests.
contract MockVerifier is IGroth16Verifier {
    bool public result = true;
    function set(bool r) external { result = r; }
    function verifyProof(uint256[2] calldata pa, uint256[2][2] calldata, uint256[2] calldata, uint256[N_PUBLIC_SIGNALS] calldata)
        external view override returns (bool) { return result && pa[0] != 0; } // like a real verifier, reject zero A
}

contract AcceptAll is IGroth16Verifier {
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[N_PUBLIC_SIGNALS] calldata)
        external pure override returns (bool) { return true; }
}

/// Stand-in for the RIP-7212 P-256 precompile: returns 1 for any input.
contract MockP256Ok {
    fallback(bytes calldata) external returns (bytes memory) { return abi.encode(uint256(1)); }
}

contract PanelRegistryUnitTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    MockVerifier verifier;
    PanelRegistry registry;

    uint256 constant PANEL_ROOT = 0x1d8f4a92c3e084b17f99102a45b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e;
    uint256 constant EPOCH = 202610;
    uint256 constant VOTING_CLOSES = 1794355199; // 2026-11-10
    address constant TREASURY = address(0xCAFE);
    uint256 constant DKIM_HASH = 0x0028ab7104e931fa02c5e8011244e8bd7198c21a4f;

    uint256 constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 constant P256_HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;

    uint256[2] a = [uint256(1), uint256(2)];
    uint256[2][2] b;
    uint256[2] c;

    function setUp() public {
        vm.warp(1_700_000_000);
        verifier = new MockVerifier();
        uint256[] memory dkimHashes = new uint256[](1);
        dkimHashes[0] = DKIM_HASH;
        registry = new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(verifier), TREASURY, dkimHashes);
    }

    // ---------------------------------------------------------------- helpers

    function _pubkey() internal pure returns (bytes memory pk) {
        pk = new bytes(65);
        pk[0] = 0x04;
        for (uint256 i = 1; i <= 64; i++) pk[i] = bytes1(uint8(i));
    }

    function _inputs(uint256 seat, uint256 coi, uint256 nullifier) internal view returns (uint256[12] memory s) {
        bytes memory pk = _pubkey();
        uint256 x; uint256 y;
        assembly { x := mload(add(pk, 33)) y := mload(add(pk, 65)) }
        s[PublicSignals.SEAT_NULLIFIER] = nullifier;
        s[PublicSignals.PANEL_MERKLE_ROOT] = PANEL_ROOT;
        s[PublicSignals.DKIM_PUBKEY_HASH] = DKIM_HASH;
        s[PublicSignals.VOTER_PK_X_HI] = x >> 128;
        s[PublicSignals.VOTER_PK_X_LO] = x & type(uint128).max;
        s[PublicSignals.VOTER_PK_Y_HI] = y >> 128;
        s[PublicSignals.VOTER_PK_Y_LO] = y & type(uint128).max;
        s[PublicSignals.PUBLIC_SEAT_ID] = seat;
        s[PublicSignals.COI_FLAG] = coi;
        s[PublicSignals.ELECTION_EPOCH] = EPOCH;
        s[PublicSignals.CHAIN_ID] = block.chainid;
        s[PublicSignals.VERIFYING_CONTRACT] = uint256(uint160(address(registry)));
    }

    function _cast(uint256[12] memory s, bytes32 r, bytes32 sg) internal returns (bool ok, bytes4 sel) {
        try registry.claimAndCastBallot(a, b, c, s, _pubkey(), keccak256("ballot"), r, sg) {
            return (true, bytes4(0));
        } catch (bytes memory reason) {
            assembly { sel := mload(add(reason, 0x20)) }
            return (false, sel);
        }
    }

    function _expectRevert(uint256[12] memory s, bytes4 want) internal {
        (bool ok, bytes4 sel) = _cast(s, bytes32(uint256(1)), bytes32(uint256(1)));
        require(!ok, "expected revert");
        require(sel == want, "unexpected revert selector");
    }

    function _enableP256() internal {
        vm.etch(address(0x0100), address(new MockP256Ok()).code);
    }

    // ---------------------------------------------------------------- setup / constructor

    function test_ConstantsAndSetup() public view {
        require(registry.panelMerkleRoot() == PANEL_ROOT, "root");
        require(registry.electionEpoch() == EPOCH, "epoch");
        require(registry.isValidDkimKeyHash(DKIM_HASH), "dkim");
        require(registry.MAX_PANEL_SEATS() == 300, "seats");
        require(N_PUBLIC_SIGNALS == 12, "signal count");
    }

    function test_ConstructorRefusesPlaceholderVerifier() public {
        UnconfiguredGroth16Verifier ph = new UnconfiguredGroth16Verifier();
        uint256[] memory none = new uint256[](0);
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(ph), TREASURY, none) {
            revert("must refuse placeholder verifier");
        } catch (bytes memory reason) {
            bytes4 sel; assembly { sel := mload(add(reason, 0x20)) }
            require(sel == PanelRegistry.PlaceholderVerifier.selector, "wrong error");
        }
    }

    function test_ConstructorRefusesLegacy10InputAndAcceptAllVerifiers() public {
        uint256[] memory none = new uint256[](0);
        ForgeablePlaceholderVerifier legacy = new ForgeablePlaceholderVerifier();
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(legacy), TREASURY, none) {
            revert("must refuse 10-input verifier");
        } catch (bytes memory reason) {
            bytes4 sel; assembly { sel := mload(add(reason, 0x20)) }
            require(sel == PanelRegistry.VerifierAbiMismatch.selector, "wrong error (legacy)");
        }
        AcceptAll acceptAll = new AcceptAll();
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(acceptAll), TREASURY, none) {
            revert("must refuse accept-all verifier");
        } catch (bytes memory reason) {
            bytes4 sel; assembly { sel := mload(add(reason, 0x20)) }
            require(sel == PanelRegistry.VerifierAbiMismatch.selector, "wrong error (accept-all)");
        }
    }

    function test_ConstructorRefusesEoaVerifierAndPastDeadline() public {
        uint256[] memory none = new uint256[](0);
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(0xBEEF), TREASURY, none) {
            revert("must refuse code-less verifier");
        } catch {}
        try new PanelRegistry(PANEL_ROOT, EPOCH, block.timestamp, address(verifier), TREASURY, none) {
            revert("must refuse closed voting window");
        } catch (bytes memory reason) {
            bytes4 sel; assembly { sel := mload(add(reason, 0x20)) }
            require(sel == PanelRegistry.InvalidVotingWindow.selector, "wrong error");
        }
    }

    // ---------------------------------------------------------------- public-input checks

    function test_RevertOnInvalidMerkleRoot() public {
        uint256[12] memory s = _inputs(42, 0, 1);
        s[PublicSignals.PANEL_MERKLE_ROOT] = 0xBAD;
        _expectRevert(s, PanelRegistry.InvalidMerkleRoot.selector);
    }

    function test_RevertOnInvalidEpoch() public {
        uint256[12] memory s = _inputs(42, 0, 1);
        s[PublicSignals.ELECTION_EPOCH] = 999999;
        _expectRevert(s, PanelRegistry.InvalidElectionEpoch.selector);
    }

    function test_RevertOnWrongChainOrContractBinding() public {
        uint256[12] memory s = _inputs(42, 0, 1);
        s[PublicSignals.CHAIN_ID] = block.chainid + 1;
        _expectRevert(s, PanelRegistry.InvalidChainBinding.selector);
        s = _inputs(42, 0, 1);
        s[PublicSignals.VERIFYING_CONTRACT] = uint256(uint160(address(0xDEAD)));
        _expectRevert(s, PanelRegistry.InvalidContractBinding.selector);
    }

    function test_RevertOnUnregisteredDkim() public {
        uint256[12] memory s = _inputs(42, 0, 1);
        s[PublicSignals.DKIM_PUBKEY_HASH] = 777;
        _expectRevert(s, PanelRegistry.UnregisteredDkimKeyHash.selector);
    }

    function test_RevertOnInvalidSeatIdBounds() public {
        _expectRevert(_inputs(301, 0, 1), PanelRegistry.InvalidSeatIdBounds.selector);
    }

    function test_RevertOnInvalidCoiFlag() public {
        _expectRevert(_inputs(42, 2, 1), PanelRegistry.InvalidCoiFlag.selector);
    }

    function test_RevertOnPubkeyLimbMismatch() public {
        uint256[12] memory s = _inputs(42, 0, 1);
        s[PublicSignals.VOTER_PK_Y_LO] ^= 1;
        _expectRevert(s, PanelRegistry.VoterPubkeyLimbMismatch.selector);
    }

    function test_RevertOnHighSOrZeroBoundsSignature() public {
        uint256[12] memory s = _inputs(42, 0, 12345);
        (bool ok, bytes4 sel) = _cast(s, bytes32(uint256(1)), bytes32(0));
        require(!ok && sel == PanelRegistry.EcdsaInvalidOrMalleableSig.selector, "s == 0");
        (ok, sel) = _cast(s, bytes32(0), bytes32(uint256(1)));
        require(!ok && sel == PanelRegistry.EcdsaInvalidOrMalleableSig.selector, "r == 0");
        (ok, sel) = _cast(s, bytes32(uint256(1)), bytes32(P256_HALF_N + 1));
        require(!ok && sel == PanelRegistry.EcdsaInvalidOrMalleableSig.selector, "high s");
        (ok, sel) = _cast(s, bytes32(P256_N), bytes32(uint256(1)));
        require(!ok && sel == PanelRegistry.EcdsaInvalidOrMalleableSig.selector, "r >= n");
    }

    function test_RevertWhenP256Unavailable() public {
        // No precompile at 0x100 on this EVM and no fallback configured: signature check fails closed.
        _expectRevert(_inputs(42, 0, 1), PanelRegistry.InvalidP256BallotSignature.selector);
    }

    function test_RevertWhenProofRejected() public {
        _enableP256();
        verifier.set(false);
        _expectRevert(_inputs(42, 0, 1), PanelRegistry.InvalidGroth16Proof.selector);
    }

    // ---------------------------------------------------------------- state transitions

    function test_HappyPathAndReplayProtection() public {
        _enableP256();
        (bool ok,) = _cast(_inputs(42, 0, 1001), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "first claim should succeed");
        require(registry.isNullifierSpent(1001), "nullifier spent");
        require(registry.isCohortSeatClaimed(0, 42), "seat claimed");
        require(registry.totalScientificBallots() == 1 && registry.totalBallotsCast() == 1, "counters");

        _expectRevert(_inputs(43, 0, 1001), PanelRegistry.NullifierAlreadySpent.selector);
        _expectRevert(_inputs(42, 0, 1002), PanelRegistry.SeatAlreadyClaimed.selector);

        // SV-17: the same seat number in the stakeholder cohort is independent
        (ok,) = _cast(_inputs(42, 1, 1003), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "stakeholder claim on seat 42 should succeed");
        require(registry.totalStakeholderBallots() == 1, "stakeholder counter");

        // anonymous ballots (seat 0) do not claim a seat
        (ok,) = _cast(_inputs(0, 0, 1004), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "anonymous claim should succeed");
        require(!registry.isCohortSeatClaimed(0, 0), "seat 0 never claimed");
    }

    function test_VotingWindowAndPause() public {
        _enableP256();
        vm.prank(TREASURY);
        registry.pause();
        _expectRevert(_inputs(42, 0, 1), PanelRegistry.ContractPaused.selector);
        vm.prank(TREASURY);
        registry.unpause();

        try registry.pause() { revert("non-safe pause must fail"); } catch {}

        vm.warp(VOTING_CLOSES + 1);
        _expectRevert(_inputs(42, 0, 1), PanelRegistry.VotingWindowClosed.selector);
    }

    function test_CohortSeatSeparation() public view {
        require(!registry.isCohortSeatClaimed(0, 42), "sci 42 unclaimed");
        require(!registry.isCohortSeatClaimed(1, 42), "stk 42 unclaimed");
    }
}
