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
    uint256 constant DKIM_HASH = 0x0028ab7104e931fa02c5e8011244e8bd7198c21a4f; // allow-listed key hash (named ballots)
    uint256 constant DKIM_ROOT = 0x1d1c0ffee5e7; // DKIM key-set root (anonymous ballots)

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
        uint256[] memory dkimRoots = new uint256[](1);
        dkimRoots[0] = DKIM_ROOT;
        registry = new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(verifier), TREASURY, dkimHashes, dkimRoots);
    }

    // ---------------------------------------------------------------- helpers

    function _pubkey() internal pure returns (bytes memory pk) {
        return _pubkey(0);
    }

    /// Distinct 65-byte uncompressed keys per seed (format only; P-256 is mocked in these tests).
    function _pubkey(uint8 seed) internal pure returns (bytes memory pk) {
        pk = new bytes(65);
        pk[0] = 0x04;
        for (uint256 i = 1; i <= 64; i++) pk[i] = bytes1(uint8(i) ^ seed);
    }

    function _inputs(uint256 seat, uint256 coi, uint256 nullifier) internal view returns (uint256[12] memory s) {
        return _inputs(seat, coi, nullifier, _pubkey());
    }

    function _inputs(uint256 seat, uint256 coi, uint256 nullifier, bytes memory pk) internal view returns (uint256[12] memory s) {
        uint256 x; uint256 y;
        assembly { x := mload(add(pk, 33)) y := mload(add(pk, 65)) }
        s[PublicSignals.NULLIFIER] = nullifier;
        s[PublicSignals.PANEL_MERKLE_ROOT] = PANEL_ROOT;
        // The circuit publishes the key-set root for an anonymous ballot and the key hash for a named one.
        s[PublicSignals.DKIM_KEY_ID] = seat == 0 ? DKIM_ROOT : DKIM_HASH;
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
        return _cast(s, _pubkey(), r, sg);
    }

    function _cast(uint256[12] memory s, bytes memory pk, bytes32 r, bytes32 sg) internal returns (bool ok, bytes4 sel) {
        try registry.claimAndCastBallot(a, b, c, s, pk, keccak256("ballot"), r, sg) {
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
        require(registry.isValidDkimKeyRoot(DKIM_ROOT), "dkim root");
        require(registry.isValidDkimKeyHash(DKIM_HASH), "dkim hash");
        require(!registry.isValidDkimKeyHash(DKIM_ROOT) && !registry.isValidDkimKeyRoot(DKIM_HASH), "lists are separate");
        require(registry.MAX_PANEL_SEATS() == 511, "seats = lane capacity of the depth-10 panel tree");
        require(N_PUBLIC_SIGNALS == 12, "signal count");
    }

    function test_ConstructorRefusesPlaceholderVerifier() public {
        UnconfiguredGroth16Verifier ph = new UnconfiguredGroth16Verifier();
        uint256[] memory none = new uint256[](0);
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(ph), TREASURY, none, none) {
            revert("must refuse placeholder verifier");
        } catch (bytes memory reason) {
            bytes4 sel; assembly { sel := mload(add(reason, 0x20)) }
            require(sel == PanelRegistry.PlaceholderVerifier.selector, "wrong error");
        }
    }

    function test_ConstructorRefusesLegacy10InputAndAcceptAllVerifiers() public {
        uint256[] memory none = new uint256[](0);
        ForgeablePlaceholderVerifier legacy = new ForgeablePlaceholderVerifier();
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(legacy), TREASURY, none, none) {
            revert("must refuse 10-input verifier");
        } catch (bytes memory reason) {
            bytes4 sel; assembly { sel := mload(add(reason, 0x20)) }
            require(sel == PanelRegistry.VerifierAbiMismatch.selector, "wrong error (legacy)");
        }
        AcceptAll acceptAll = new AcceptAll();
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(acceptAll), TREASURY, none, none) {
            revert("must refuse accept-all verifier");
        } catch (bytes memory reason) {
            bytes4 sel; assembly { sel := mload(add(reason, 0x20)) }
            require(sel == PanelRegistry.VerifierAbiMismatch.selector, "wrong error (accept-all)");
        }
    }

    function test_ConstructorRefusesEoaVerifierAndPastDeadline() public {
        uint256[] memory none = new uint256[](0);
        try new PanelRegistry(PANEL_ROOT, EPOCH, VOTING_CLOSES, address(0xBEEF), TREASURY, none, none) {
            revert("must refuse code-less verifier");
        } catch {}
        try new PanelRegistry(PANEL_ROOT, EPOCH, block.timestamp, address(verifier), TREASURY, none, none) {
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

    function test_RevertOnUnregisteredDkimKeyRoot() public {
        uint256[12] memory s = _inputs(0, 0, 1); // anonymous
        s[PublicSignals.DKIM_KEY_ID] = 777;
        _expectRevert(s, PanelRegistry.UnregisteredDkimKeyRoot.selector);
        // An anonymous ballot that carries a key hash instead of a root is refused too.
        s[PublicSignals.DKIM_KEY_ID] = DKIM_HASH;
        _expectRevert(s, PanelRegistry.UnregisteredDkimKeyRoot.selector);
    }

    /// Named ballots publish the key hash and are checked against the key-hash allow-list, as before
    /// SV-20, so a key that does not belong to the seat's institution stays visible and refusable.
    function test_RevertOnUnregisteredDkimKeyHash() public {
        uint256[12] memory s = _inputs(42, 0, 1); // named
        s[PublicSignals.DKIM_KEY_ID] = 777;
        _expectRevert(s, PanelRegistry.UnregisteredDkimKeyHash.selector);
        // A named ballot cannot hide its key behind the key-set root.
        s[PublicSignals.DKIM_KEY_ID] = DKIM_ROOT;
        _expectRevert(s, PanelRegistry.UnregisteredDkimKeyHash.selector);
    }

    function test_DkimKeyHashRevocationBySafe() public {
        _enableP256();
        uint256[] memory hashes = new uint256[](1);
        hashes[0] = DKIM_HASH;
        try registry.setDkimKeyHashes(hashes, false) { revert("non-safe must not set key hashes"); } catch {}
        vm.prank(TREASURY);
        registry.setDkimKeyHashes(hashes, false); // e.g. a compromised institutional key
        _expectRevert(_inputs(42, 0, 3001), PanelRegistry.UnregisteredDkimKeyHash.selector);
        // Anonymous ballots depend on the key-set root, which the Safe revokes separately.
        (bool ok,) = _cast(_inputs(0, 0, 3002), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "anonymous ballot under the still-approved root");
    }

    function test_DkimKeyRootRotationBySafe() public {
        _enableP256();
        uint256 newRoot = 0xD1C;
        uint256[] memory roots = new uint256[](1);
        roots[0] = newRoot;

        try registry.setDkimKeyRoots(roots, true) { revert("non-safe must not set roots"); } catch {}

        uint256[12] memory s = _inputs(0, 0, 2001);
        s[PublicSignals.DKIM_KEY_ID] = newRoot;
        _expectRevert(s, PanelRegistry.UnregisteredDkimKeyRoot.selector);

        vm.prank(TREASURY);
        registry.setDkimKeyRoots(roots, true);
        (bool ok,) = _cast(s, bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "ballot under the newly approved key-set root should succeed");

        // Revoking the old root (e.g. a compromised key) stops ballots proven against it.
        roots[0] = DKIM_ROOT;
        vm.prank(TREASURY);
        registry.setDkimKeyRoots(roots, false);
        _expectRevert(_inputs(0, 0, 2002), PanelRegistry.UnregisteredDkimKeyRoot.selector);
    }

    function test_RevertOnInvalidSeatIdBounds() public {
        // 512 is outside the depth-10 panel tree (leaf index coiFlag * 512 + seatId).
        _expectRevert(_inputs(512, 0, 1), PanelRegistry.InvalidSeatIdBounds.selector);
        _expectRevert(_inputs(512, 1, 2), PanelRegistry.InvalidSeatIdBounds.selector);
        _expectRevert(_inputs(type(uint256).max, 0, 3), PanelRegistry.InvalidSeatIdBounds.selector);
    }

    /// Invitee lists may exceed 300 (owner decision, 2026-12-04): named ballots for seats 301..511 are
    /// accepted in both lanes. No circuit change: the circuit already allows 1 <= seatId < 512.
    function test_NamedSeatsAbove300UpToLaneCapacity() public {
        _enableP256();
        (bool ok,) = _cast(_inputs(301, 0, 5001), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "seat 301 (lane 0) should be accepted");
        (ok,) = _cast(_inputs(511, 0, 5002), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "seat 511 (lane 0) should be accepted");
        (ok,) = _cast(_inputs(511, 1, 5003), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "seat 511 (lane 1) should be accepted");
        require(registry.isCohortSeatClaimed(0, 511) && registry.isCohortSeatClaimed(1, 511), "seats claimed per lane");
        _expectRevert(_inputs(511, 0, 5004), PanelRegistry.SeatAlreadyClaimed.selector);
    }

    /// The scientific ballot count is capped at the lane capacity (511), not at 300.
    function test_ScientificBallotCapIsLaneCapacity() public {
        _enableP256();
        uint256 cap = registry.MAX_PANEL_SEATS();
        for (uint256 i = 0; i < cap; i++) {
            (bool ok,) = _cast(_inputs(0, 0, 100_000 + i), bytes32(uint256(1)), bytes32(uint256(1)));
            require(ok, "anonymous lane-0 ballot within the cap should succeed");
        }
        require(registry.totalScientificBallots() == cap, "scientific counter at cap");
        _expectRevert(_inputs(0, 0, 100_000 + cap), PanelRegistry.ScientificSeatCapReached.selector);
        // The stakeholder lane is not affected by the scientific cap.
        (bool ok2,) = _cast(_inputs(0, 1, 200_000), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok2, "stakeholder ballot after the scientific cap should succeed");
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

    /// SV-20 double-vote check, contract side. The circuit gives an enrolled voter the same nullifier
    /// for a named and an anonymous claim, whatever voter key they use
    /// (circuits/test/circuit.test.js "(b) one voter always gets the same nullifier"). The registry
    /// must then reject the second ballot, in either order.
    function test_SameVoterCannotVoteTwiceAcrossNamedAndAnonymous() public {
        _enableP256();
        uint256 voterNullifier = 0xA11CE;
        (bool ok,) = _cast(_inputs(0, 0, voterNullifier, _pubkey(1)), _pubkey(1), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "anonymous ballot should succeed");

        bytes4 sel;
        (ok, sel) = _cast(_inputs(42, 0, voterNullifier, _pubkey(2)), _pubkey(2), bytes32(uint256(1)), bytes32(uint256(1)));
        require(!ok && sel == PanelRegistry.NullifierAlreadySpent.selector, "named ballot by the same voter must fail");
        require(!registry.isCohortSeatClaimed(0, 42), "rejected ballot must not claim the seat");

        (ok, sel) = _cast(_inputs(0, 0, voterNullifier, _pubkey(3)), _pubkey(3), bytes32(uint256(1)), bytes32(uint256(1)));
        require(!ok && sel == PanelRegistry.NullifierAlreadySpent.selector, "second anonymous ballot must fail");

        // Named first, then anonymous, for another voter.
        uint256 otherNullifier = 0xB0B;
        (ok,) = _cast(_inputs(43, 0, otherNullifier, _pubkey(4)), _pubkey(4), bytes32(uint256(1)), bytes32(uint256(1)));
        require(ok, "named ballot should succeed");
        (ok, sel) = _cast(_inputs(0, 0, otherNullifier, _pubkey(5)), _pubkey(5), bytes32(uint256(1)), bytes32(uint256(1)));
        require(!ok && sel == PanelRegistry.NullifierAlreadySpent.selector, "anonymous ballot after a named one must fail");
        require(registry.totalBallotsCast() == 2 && registry.totalScientificBallots() == 2, "exactly two ballots counted");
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

    // ---------------------------------------------------------------- calldata built outside Solidity

    /// The app (self-paid casts) and the vault submitter (sponsored batches) encode claimAndCastBallot in
    /// JavaScript (zk-email/client/src/cast-submission.js). Pins their selectors and, for fixed arguments,
    /// SHA-256 of the exact bytes abi.encodeCall produces; zk-email/tests/cast_submission_test.js pins the
    /// same values for the JavaScript encoder.
    function test_SelectorsAndCalldataUsedByTheAppAndTheVault() public view {
        require(registry.claimAndCastBallot.selector == bytes4(0xe8824778), "claimAndCastBallot selector");
        require(registry.nullifierToBallotHash.selector == bytes4(0x77bb20b7), "nullifierToBallotHash selector (public getter)");

        uint256[2] memory pa = [uint256(1), uint256(2)];
        uint256[2][2] memory pb = [[uint256(3), uint256(4)], [uint256(5), uint256(6)]];
        uint256[2] memory pc = [uint256(7), uint256(8)];
        uint256[12] memory inputs;
        for (uint256 i = 0; i < 12; i++) inputs[i] = 11 + i;
        bytes memory pubkey = new bytes(65);
        pubkey[0] = 0x04;
        for (uint256 i = 1; i < 65; i++) pubkey[i] = 0xaa;
        bytes memory data = abi.encodeCall(
            PanelRegistry.claimAndCastBallot,
            (pa, pb, pc, inputs, pubkey, bytes32(uint256(0xbb) * (type(uint256).max / 0xff)), bytes32(uint256(0xcc) * (type(uint256).max / 0xff)), bytes32(uint256(0xdd) * (type(uint256).max / 0xff)))
        );
        require(data.length == 900, "4 + 24 head words + length + 3 words of key");
        require(sha256(data) == 0x729d4e2dbc965a76ad0c93c674bed7271945b37dcfc1ac15475104704d981432, "calldata bytes");
        bytes memory read = abi.encodeWithSelector(registry.nullifierToBallotHash.selector, uint256(0x1212121212121212121212121212121212121212121212121212121212121212));
        require(sha256(read) == 0xf29c93bda0c935e2d1ea58d79b12ff3c9619df79813d95728e688353108c6129, "nullifierToBallotHash calldata");
    }
}
