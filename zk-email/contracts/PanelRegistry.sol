// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./IGroth16Verifier.sol";

/**
 * @title IP256Verifier
 * @notice Optional 4-byte selector interface if a non-raw P-256 verifier contract is used
 */
interface IP256Verifier {
    function verify(bytes32 messageHash, bytes32 r, bytes32 s, uint256 qx, uint256 qy) external view returns (bool);
}

/**
 * @title PanelRegistry (Audited & Hardened v2.2)
 * @notice On-chain registry for the 2026 AI Scientific Vote (soonami4good / zk-cirket).
 *
 * Audit Fixes Applied:
 *   SV-15 – Uses sha256() for domainSeparatedHash (matching WebCrypto ECDSA SHA-256) and binds nullifier, publicSeatId, and coiFlag
 *   SV-16 – Enforces non-zero & upper bounds on r and s; supports raw 160-byte EIP-7212 fallback (Daimo/OZ) plus 4-byte selector
 *   SV-17 – Separates Vote 1 (coiFlag == 0) named seat claims from Vote 2 (coiFlag == 1) so Stakeholders cannot lock out Scientists
 *   SV-19 – Public-signal layout aligned with the circuit (12 signals, snarkjs order, see PublicSignals);
 *           chainId and verifyingContract are now checked on-chain; placeholder verifiers are refused.
 *   SV-20 - Anonymous ballots were linkable to their seat (public-data nullifier, public DKIM key hash).
 *           The nullifier now derives from an enrolled voter secret. An anonymous ballot proves its
 *           DKIM key is in a Safe-approved key set whose root (not the key) is public; a named ballot
 *           still publishes the key hash, checked against the key-hash allow-list as before. See
 *           docs/10_ANONYMITY_AND_ENROLLMENT.md.
 */
contract PanelRegistry {
    // -------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------
    string public constant PANEL_ID = "ai-2026-q4";
    /// @notice Largest seat number per lane = 2^(panel tree depth - 1) - 1. The circuit's depth-10 panel tree
    ///         puts a seat at leaf index coiFlag * 512 + seatId and constrains 1 <= seatId < 512, so 511 is the
    ///         full lane capacity. Invitee lists may exceed 300; more than 511 seats per lane needs a deeper tree,
    ///         which is a circuit change and a new trusted setup. Also caps the scientific ballot count.
    uint256 public constant MAX_PANEL_SEATS = 511;

    /// @notice RIP-7212 secp256r1 (P-256) precompile address
    address internal constant P256_PRECOMPILE = address(0x0100);

    /// @notice P-256 curve order n and n/2 for strict range & low-s malleability checks (SV-10, SV-16)
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant P256_HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;

    /// @notice Domain separator prefix for ballot hash binding (SV-11, SV-15)
    bytes32 internal constant BALLOT_DOMAIN_PREFIX = keccak256("PanelRegistry.BallotVote.v1");

    uint256 public immutable electionEpoch;   // e.g., 202610
    uint256 public immutable panelMerkleRoot; // final panel list after enrolment: leaf at coiFlag * 512 + seatId = Poseidon(seatId, coiFlag, addrHash, idCommitment)
    uint256 public immutable votingClosesAt;  // e.g., 2026-11-10 23:59:59 UTC (1794355199)
    IGroth16Verifier public immutable verifier;
    address public immutable safeTreasury;

    // -------------------------------------------------------------
    // State Variables
    // -------------------------------------------------------------
    bool public paused;
    uint256 public totalBallotsCast;

    /// @notice Cohort-separated ballot counters (SV-12)
    uint256 public totalScientificBallots;   // coiFlag == 0 (Vote 1)
    uint256 public totalStakeholderBallots;  // coiFlag == 1 (Vote 2)

    /// @notice Optional software-based P-256 fallback verifier for L1 Mainnet (SV-10, SV-16)
    address public p256FallbackVerifier;

    /// @notice Allow-listed PoseidonLarge hashes of DNSSEC-verified institutional DKIM RSA moduli
    ///         (SV-07). Checked for named ballots, which publish the key hash.
    mapping(uint256 => bool) public isValidDkimKeyHash;

    /// @notice Allow-listed DKIM key-set roots (SV-20). Each root commits to a sorted Poseidon tree of
    ///         the allow-listed key hashes. Checked for anonymous ballots, whose proof shows the signing
    ///         key is in the set without revealing which key (institution) it is.
    mapping(uint256 => bool) public isValidDkimKeyRoot;

    /// @notice Nullifier double-claim tracking: nullifier => isSpent (SV-03)
    mapping(uint256 => bool) public isNullifierSpent;

    /// @notice Cohort-separated seat claim tracking: coiFlag (0 or 1) => publicSeatId (1..MAX_PANEL_SEATS) => isClaimed (SV-04, SV-17)
    mapping(uint8 => mapping(uint256 => bool)) public isCohortSeatClaimed;

    /// @notice Recorded ballot hashes indexed by nullifier (preserves anonymity when publicSeatId == 0, SV-06)
    mapping(uint256 => bytes32) public nullifierToBallotHash;

    /// @notice Recorded voter P-256 public keys indexed by nullifier
    mapping(uint256 => bytes) public nullifierToVoterPubkey;

    // -------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------
    error ContractPaused();
    error OnlySafeTreasury();
    error InvalidAddress();
    error VotingWindowClosed();
    error InvalidMerkleRoot();
    error InvalidElectionEpoch();
    error UnregisteredDkimKeyHash(uint256 dkimKeyHash);
    error UnregisteredDkimKeyRoot(uint256 dkimKeyRoot);
    error InvalidSeatIdBounds(uint256 publicSeatId);
    error InvalidCoiFlag(uint256 coiFlag);
    error NullifierAlreadySpent(uint256 nullifier);
    error SeatAlreadyClaimed(uint8 coiFlag, uint256 publicSeatId);
    error InvalidVoterPubkeyLength();
    error VoterPubkeyLimbMismatch();
    error InvalidP256BallotSignature();
    error InvalidGroth16Proof();
    error ScientificSeatCapReached();
    error EcdsaInvalidOrMalleableSig();
    error InvalidChainBinding(uint256 chainId);
    error InvalidContractBinding(uint256 verifyingContract);
    error PlaceholderVerifier();
    error InvalidVotingWindow();
    error VerifierAbiMismatch();

    // -------------------------------------------------------------
    // Events
    // -------------------------------------------------------------
    event DkimKeyHashUpdated(uint256 indexed dkimKeyHash, bool allowed);
    event DkimKeyRootUpdated(uint256 indexed dkimKeyRoot, bool allowed);
    event P256FallbackVerifierUpdated(address indexed newVerifier);

    event SeatClaimedAndBallotCast(
        uint256 indexed nullifier,
        uint256 indexed publicSeatId, // 1..MAX_PANEL_SEATS if named, 0 if anonymous (#anon toggle)
        uint8 coiFlag,
        bytes32 indexed ballotHash,
        bytes voterPubkey,
        uint256 timestamp
    );

    event EmergencyPaused(address indexed trigger);
    event EmergencyUnpaused(address indexed trigger);

    // -------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------
    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    modifier onlySafe() {
        if (msg.sender != safeTreasury) revert OnlySafeTreasury();
        _;
    }

    constructor(
        uint256 _panelMerkleRoot,
        uint256 _electionEpoch,
        uint256 _votingClosesAt,
        address _verifierAddress,
        address _safeTreasury,
        uint256[] memory _initialDkimKeyHashes,
        uint256[] memory _initialDkimKeyRoots
    ) {
        if (_verifierAddress == address(0) || _safeTreasury == address(0) || _verifierAddress.code.length == 0) {
            revert InvalidAddress();
        }
        if (_votingClosesAt <= block.timestamp) revert InvalidVotingWindow();
        // SV-19: refuse verifiers that self-identify as placeholders (snarkjs verifiers lack this getter).
        (bool ok, bytes memory ret) =
            _verifierAddress.staticcall(abi.encodeWithSelector(IPlaceholderMarker.isPlaceholderVerifier.selector));
        if (ok && ret.length == 32 && abi.decode(ret, (bool))) revert PlaceholderVerifier();
        _probeVerifier(_verifierAddress);

        panelMerkleRoot = _panelMerkleRoot;
        electionEpoch = _electionEpoch;
        votingClosesAt = _votingClosesAt;
        verifier = IGroth16Verifier(_verifierAddress);
        safeTreasury = _safeTreasury;

        for (uint256 i = 0; i < _initialDkimKeyHashes.length; i++) {
            isValidDkimKeyHash[_initialDkimKeyHashes[i]] = true;
            emit DkimKeyHashUpdated(_initialDkimKeyHashes[i], true);
        }
        for (uint256 i = 0; i < _initialDkimKeyRoots.length; i++) {
            isValidDkimKeyRoot[_initialDkimKeyRoots[i]] = true;
            emit DkimKeyRootUpdated(_initialDkimKeyRoots[i], true);
        }
    }

    /**
     * @notice Atomically verifies the ZK-Email Groth16 proof, checks voter key binding,
     *         verifies the WebCrypto ECDSA P-256 signature over a domain-separated `ballotHash`,
     *         and seals the vote.
     */
    function claimAndCastBallot(
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC,
        uint256[N_PUBLIC_SIGNALS] calldata publicInputs,
        bytes calldata voterPubkey,
        bytes32 ballotHash,
        bytes32 ballotSigR,
        bytes32 ballotSigS
    ) external whenNotPaused {
        if (block.timestamp > votingClosesAt) revert VotingWindowClosed();

        // 1. Validate Public Input Invariants (SV-07)
        if (publicInputs[PublicSignals.PANEL_MERKLE_ROOT] != panelMerkleRoot) revert InvalidMerkleRoot();
        if (publicInputs[PublicSignals.ELECTION_EPOCH] != electionEpoch) revert InvalidElectionEpoch();
        // SV-19: the email commitment and nullifier are bound to this chain and this contract.
        if (publicInputs[PublicSignals.CHAIN_ID] != block.chainid) {
            revert InvalidChainBinding(publicInputs[PublicSignals.CHAIN_ID]);
        }
        if (publicInputs[PublicSignals.VERIFYING_CONTRACT] != uint256(uint160(address(this)))) {
            revert InvalidContractBinding(publicInputs[PublicSignals.VERIFYING_CONTRACT]);
        }
        uint256 publicSeatId = publicInputs[PublicSignals.PUBLIC_SEAT_ID];
        if (publicSeatId > MAX_PANEL_SEATS) revert InvalidSeatIdBounds(publicSeatId);

        // SV-07 / SV-20: an anonymous ballot carries the key-set root (the key stays private); a named
        // ballot carries the key hash, as before, so the key stays auditable against the seat.
        uint256 dkimKeyId = publicInputs[PublicSignals.DKIM_KEY_ID];
        if (publicSeatId == 0) {
            if (!isValidDkimKeyRoot[dkimKeyId]) revert UnregisteredDkimKeyRoot(dkimKeyId);
        } else if (!isValidDkimKeyHash[dkimKeyId]) {
            revert UnregisteredDkimKeyHash(dkimKeyId);
        }

        // Strict range check on coiFlag bits (SV-05)
        if (publicInputs[PublicSignals.COI_FLAG] > 1) revert InvalidCoiFlag(publicInputs[PublicSignals.COI_FLAG]);
        // casting to uint8 is safe because the flag is <= 1
        uint8 coiFlag = uint8(publicInputs[PublicSignals.COI_FLAG]);

        // SV-12: cap the Vote 1 scientific ballot count at the lane capacity (MAX_PANEL_SEATS)
        if (coiFlag == 0 && totalScientificBallots >= MAX_PANEL_SEATS) {
            revert ScientificSeatCapReached();
        }

        // Enforce nullifier has not been spent (SV-03). The circuit gives each voter exactly one
        // nullifier per lane and election, named or anonymous, whatever voter key is used (SV-20).
        uint256 nullifier = publicInputs[PublicSignals.NULLIFIER];
        if (isNullifierSpent[nullifier]) revert NullifierAlreadySpent(nullifier);

        // SV-04 & SV-17: Enforce cohort-separated seat claim so Vote 2 cannot lock out Vote 1
        if (publicSeatId != 0 && isCohortSeatClaimed[coiFlag][publicSeatId]) {
            revert SeatAlreadyClaimed(coiFlag, publicSeatId);
        }

        // 2. Cryptographically Bind & Extract `voterPubkey` (SV-03)
        (uint256 pubX, uint256 pubY) = _validateAndExtractPubkey(voterPubkey, publicInputs);

        // 3. SV-10 & SV-16: Enforce non-zero r, s and low-s ECDSA malleability bound (s <= P256_N / 2)
        if (
            uint256(ballotSigR) == 0 ||
            uint256(ballotSigR) >= P256_N ||
            uint256(ballotSigS) == 0 ||
            uint256(ballotSigS) > P256_HALF_N
        ) {
            revert EcdsaInvalidOrMalleableSig();
        }

        // 4. SV-11 & SV-15: Domain-separated SHA-256 ballot hash binding (matches browser WebCrypto ECDSA SHA-256)
        bytes32 domainSeparatedHash = sha256(
            abi.encodePacked(
                BALLOT_DOMAIN_PREFIX,
                block.chainid,
                address(this),
                electionEpoch,
                nullifier,
                publicSeatId,
                coiFlag,
                ballotHash
            )
        );

        // 5. Verify Browser WebCrypto ECDSA P-256 Signature over domain-separated hash
        if (!_verifyP256Signature(domainSeparatedHash, ballotSigR, ballotSigS, pubX, pubY)) {
            revert InvalidP256BallotSignature();
        }

        // 6. Verify Groth16 ZK-Email Proof
        if (!verifier.verifyProof(proofA, proofB, proofC, publicInputs)) {
            revert InvalidGroth16Proof();
        }

        // 7. Commit State Effects
        isNullifierSpent[nullifier] = true;
        if (publicSeatId != 0) {
            isCohortSeatClaimed[coiFlag][publicSeatId] = true;
        }
        nullifierToVoterPubkey[nullifier] = voterPubkey;
        nullifierToBallotHash[nullifier] = ballotHash;

        if (coiFlag == 0) {
            unchecked { totalScientificBallots += 1; }
        } else {
            unchecked { totalStakeholderBallots += 1; }
        }
        unchecked {
            totalBallotsCast += 1;
        }

        emit SeatClaimedAndBallotCast(
            nullifier,
            publicSeatId,
            coiFlag,
            ballotHash,
            voterPubkey,
            block.timestamp
        );
    }

    /**
     * @dev SV-19: the verifier must implement the 12-signal ABI and must reject an all-zero proof.
     *      Catches stale 10-input verifiers (selector mismatch -> revert) and accept-all stubs.
     */
    function _probeVerifier(address v) internal view {
        uint256[2] memory a;
        uint256[2][2] memory b;
        uint256[2] memory c;
        uint256[N_PUBLIC_SIGNALS] memory input;
        (bool ok, bytes memory ret) = v.staticcall(abi.encodeCall(IGroth16Verifier.verifyProof, (a, b, c, input)));
        if (!ok || ret.length != 32 || abi.decode(ret, (bool))) revert VerifierAbiMismatch();
    }

    /**
     * @dev Validates voterPubkey format (65 bytes: 0x04 || X || Y) and ensures limb decomposition
     *      matches the VOTER_PK_* public signals (SV-03).
     */
    function _validateAndExtractPubkey(
        bytes calldata voterPubkey,
        uint256[N_PUBLIC_SIGNALS] calldata publicInputs
    ) internal pure returns (uint256 pubX, uint256 pubY) {
        if (voterPubkey.length != 65 || voterPubkey[0] != 0x04) {
            revert InvalidVoterPubkeyLength();
        }
        assembly {
            pubX := calldataload(add(voterPubkey.offset, 1))
            pubY := calldataload(add(voterPubkey.offset, 33))
        }
        if (
            (pubX >> 128) != publicInputs[PublicSignals.VOTER_PK_X_HI] ||
            (pubX & type(uint128).max) != publicInputs[PublicSignals.VOTER_PK_X_LO] ||
            (pubY >> 128) != publicInputs[PublicSignals.VOTER_PK_Y_HI] ||
            (pubY & type(uint128).max) != publicInputs[PublicSignals.VOTER_PK_Y_LO]
        ) {
            revert VoterPubkeyLimbMismatch();
        }
    }

    /**
     * @dev Calls the RIP-7212 secp256r1 precompile at 0x0100, falling back to either a raw
     *      EIP-7212 fallback contract (Daimo/OZ) or the IP256Verifier.verify selector on L1 Mainnet (SV-16).
     */
    function _verifyP256Signature(
        bytes32 messageHash,
        bytes32 r,
        bytes32 s,
        uint256 qx,
        uint256 qy
    ) internal view returns (bool) {
        bytes memory args = abi.encode(messageHash, r, s, qx, qy);

        // 1. Try native RIP-7212 precompile at 0x0100
        (bool ok, bytes memory ret) = P256_PRECOMPILE.staticcall(args);
        if (ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1) {
            return true;
        }

        // 2. Fallback to software P-256 verifier on L1 Mainnet (SV-10, SV-16)
        address fallbackAddr = p256FallbackVerifier;
        if (fallbackAddr != address(0)) {
            // Try standard raw 160-byte EIP-7212 fallback call first (e.g., Daimo P256Verifier)
            (bool okRaw, bytes memory retRaw) = fallbackAddr.staticcall(args);
            if (okRaw && retRaw.length == 32 && abi.decode(retRaw, (uint256)) == 1) {
                return true;
            }
            // Fallback to explicit 4-byte IP256Verifier.verify(...) selector
            (bool okSel, bytes memory retSel) = fallbackAddr.staticcall(
                abi.encodeWithSelector(IP256Verifier.verify.selector, messageHash, r, s, qx, qy)
            );
            if (okSel && retSel.length == 32 && abi.decode(retSel, (bool))) {
                return true;
            }
        }

        return false;
    }

    // -------------------------------------------------------------
    // Safe / Zodiac Governance Administration
    // -------------------------------------------------------------
    /// @notice Add or revoke DKIM key hashes (named ballots). Keep this list and the key-set root in
    ///         step: approve the hashes and the root of the same sorted list together.
    function setDkimKeyHashes(uint256[] calldata hashes, bool allowed) external onlySafe {
        for (uint256 i = 0; i < hashes.length; i++) {
            isValidDkimKeyHash[hashes[i]] = allowed;
            emit DkimKeyHashUpdated(hashes[i], allowed);
        }
    }

    /// @notice Add or revoke DKIM key-set roots (anonymous ballots; key rotation, compromised keys).
    ///         Before approving a root, Safe signers recompute it from the published key list
    ///         (circuits/scripts/inputs.js buildDkimKeyTree), and only approve a root of the full set.
    ///         Revoke superseded roots once clients have moved to the new one: each extra valid root
    ///         splits the anonymity set by the root a ballot used.
    function setDkimKeyRoots(uint256[] calldata roots, bool allowed) external onlySafe {
        for (uint256 i = 0; i < roots.length; i++) {
            isValidDkimKeyRoot[roots[i]] = allowed;
            emit DkimKeyRootUpdated(roots[i], allowed);
        }
    }

    function setP256FallbackVerifier(address _fallback) external onlySafe {
        p256FallbackVerifier = _fallback;
        emit P256FallbackVerifierUpdated(_fallback);
    }

    function pause() external onlySafe {
        paused = true;
        emit EmergencyPaused(msg.sender);
    }

    function unpause() external onlySafe {
        paused = false;
        emit EmergencyUnpaused(msg.sender);
    }
}
