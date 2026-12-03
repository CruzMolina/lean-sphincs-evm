// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SlhDsaKeccak256sVerifier} from "./SlhDsaKeccak256sVerifier.sol";

/// @title SlhDsaKeccak256sVerifierContract
/// @notice Stateless external verifier contract for `SLH-DSA-Keccak-256s` (`n = 32`).
contract SlhDsaKeccak256sVerifierContract {
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig) external pure returns (bool) {
        return SlhDsaKeccak256sVerifier.verify(pkSeed, pkRoot, message, sig);
    }
}
