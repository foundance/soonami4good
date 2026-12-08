// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../contracts/DemoSafeTreasury.sol";
import "../contracts/DemoGroth16Verifier.sol";
import "../contracts/PanelRegistry.sol";

interface VmDemo {
    function envUint(string calldata) external view returns (uint256);
    function envOr(string calldata, uint256) external view returns (uint256);
    function envUint(string calldata, string calldata) external view returns (uint256[] memory);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/**
 * @title DeployDemoSepolia
 * @notice DEMO-ONLY Sepolia broadcast: DemoSafeTreasury + DemoGroth16Verifier + PanelRegistry.
 *         Verifier is the single-contributor DevSetup key. NOT production.
 *
 * Env: PANEL_MERKLE_ROOT, ELECTION_EPOCH, VOTING_CLOSES_AT,
 *      DKIM_KEY_HASHES, DKIM_KEY_ROOTS (comma-separated uints)
 */
contract DeployDemoSepolia {
    VmDemo constant vm = VmDemo(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run()
        external
        returns (address safeAddr, address verifierAddr, address registryAddr)
    {
        require(block.chainid == 11155111, "DeployDemoSepolia: Sepolia only");

        uint256 root = vm.envUint("PANEL_MERKLE_ROOT");
        uint256 epoch = vm.envUint("ELECTION_EPOCH");
        uint256 closesAt = vm.envUint("VOTING_CLOSES_AT");
        uint256[] memory dkimHashes = vm.envUint("DKIM_KEY_HASHES", ",");
        uint256[] memory dkimRoots = vm.envUint("DKIM_KEY_ROOTS", ",");

        require(root != 0, "PANEL_MERKLE_ROOT is zero");
        require(dkimHashes.length > 0, "DKIM_KEY_HASHES empty");
        require(dkimRoots.length > 0, "DKIM_KEY_ROOTS empty");
        require(closesAt > block.timestamp, "VOTING_CLOSES_AT not in the future");

        vm.startBroadcast();
        DemoSafeTreasury safe = new DemoSafeTreasury();
        DemoGroth16Verifier verifier = new DemoGroth16Verifier();
        PanelRegistry registry = new PanelRegistry(
            root, epoch, closesAt, address(verifier), address(safe), dkimHashes, dkimRoots
        );
        vm.stopBroadcast();

        safeAddr = address(safe);
        verifierAddr = address(verifier);
        registryAddr = address(registry);
    }
}
