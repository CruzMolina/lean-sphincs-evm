// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IERC1271
/// @notice Standard smart contract signature validation interface (ERC-1271).
interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
}
