// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title DemoSafeTreasury
 * @notice DEMO / TESTNET ONLY. Not a Gnosis Safe and not production governance.
 *         Deployed so PanelRegistry's SAFE_ADDRESS has code on Sepolia for a labeled demo.
 *         Owner can forward calls to the registry's onlySafe admin entrypoints.
 */
contract DemoSafeTreasury {
    address public owner;

    error NotOwner();
    error CallFailed(bytes data);

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    function exec(address target, bytes calldata data) external onlyOwner returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call(data);
        if (!ok) revert CallFailed(ret);
        return ret;
    }

    function transferOwnership(address next) external onlyOwner {
        require(next != address(0), "zero");
        owner = next;
    }
}
