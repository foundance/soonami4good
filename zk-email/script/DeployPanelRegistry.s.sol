// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../contracts/IGroth16Verifier.sol";
import "../contracts/PanelRegistry.sol";

interface VmScript {
    function envUint(string calldata) external view returns (uint256);
    function envAddress(string calldata) external view returns (address);
    function envOr(string calldata, address) external view returns (address);
    function envOr(string calldata, bool) external view returns (bool);
    function envUint(string calldata, string calldata) external view returns (uint256[] memory);
    function getCode(string calldata) external view returns (bytes memory);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/**
 * @title DeployPanelRegistry
 * @notice Deploys the (real, snarkjs-generated) Groth16 verifier and PanelRegistry.
 *
 * Preconditions, all enforced here or in the PanelRegistry constructor:
 *   - contracts/Groth16Verifier.sol exists and was exported from the FINAL phase-2 zkey
 *     (it does not exist yet; this script fails until it does), or VERIFIER_ADDRESS points
 *     at an already-deployed real verifier.
 *   - the verifier is not a placeholder; voting window is in the future.
 *   - chain is anvil (31337) or Sepolia (11155111); mainnet needs ALLOW_MAINNET=true.
 *
 * Env: PANEL_MERKLE_ROOT (root of the FINAL panel list, after enrolment closed),
 *      ELECTION_EPOCH, VOTING_CLOSES_AT, SAFE_ADDRESS,
 *      DKIM_KEY_HASHES (comma-separated uints: allow-listed key hashes, checked for named ballots),
 *      DKIM_KEY_ROOTS (comma-separated uints: root of that same list from buildDkimKeyTree,
 *                      checked for anonymous ballots),
 *      optional VERIFIER_ADDRESS, ALLOW_MAINNET.
 *
 * Usage (owner's go required before any broadcast):
 *   # 1. simulate against a Sepolia fork, no broadcast:
 *   forge script script/DeployPanelRegistry.s.sol --fork-url $SEPOLIA_RPC_URL
 *   # 2. local anvil rehearsal:
 *   anvil --fork-url $SEPOLIA_RPC_URL &
 *   forge script script/DeployPanelRegistry.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key <anvil key>
 *   # 3. real Sepolia broadcast: same with --rpc-url $SEPOLIA_RPC_URL --broadcast --account <keystore>
 * Keys come from the CLI/keystore only; this script never reads a private key from env.
 */
contract DeployPanelRegistry {
    VmScript constant vm = VmScript(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (address verifierAddr, address registryAddr) {
        uint256 chainId = block.chainid;
        require(
            chainId == 31337 || chainId == 11155111 || (chainId == 1 && vm.envOr("ALLOW_MAINNET", false)),
            "DeployPanelRegistry: chain not allowed"
        );

        uint256 root = vm.envUint("PANEL_MERKLE_ROOT");
        uint256 epoch = vm.envUint("ELECTION_EPOCH");
        uint256 closesAt = vm.envUint("VOTING_CLOSES_AT");
        address safe = vm.envAddress("SAFE_ADDRESS");
        uint256[] memory dkimHashes = vm.envUint("DKIM_KEY_HASHES", ",");
        uint256[] memory dkimRoots = vm.envUint("DKIM_KEY_ROOTS", ",");

        require(root != 0, "PANEL_MERKLE_ROOT is zero");
        require(dkimHashes.length > 0, "DKIM_KEY_HASHES empty");
        require(dkimRoots.length > 0, "DKIM_KEY_ROOTS empty");
        require(closesAt > block.timestamp, "VOTING_CLOSES_AT not in the future");
        if (chainId != 31337) require(safe.code.length > 0, "SAFE_ADDRESS has no code (expected a Safe)");

        verifierAddr = vm.envOr("VERIFIER_ADDRESS", address(0));

        vm.startBroadcast();
        if (verifierAddr == address(0)) {
            // Reverts if contracts/Groth16Verifier.sol (snarkjs export) is not present.
            bytes memory code = vm.getCode("Groth16Verifier.sol:Groth16Verifier");
            assembly { verifierAddr := create(0, add(code, 0x20), mload(code)) }
            require(verifierAddr != address(0), "verifier deployment failed");
        }
        registryAddr = address(new PanelRegistry(root, epoch, closesAt, verifierAddr, safe, dkimHashes, dkimRoots));
        vm.stopBroadcast();
    }
}
