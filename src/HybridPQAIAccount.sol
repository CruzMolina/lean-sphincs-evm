// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanSphincsVerifier} from "./LeanSphincsVerifier.sol";
import {IERC1271} from "./interfaces/IERC1271.sol";

/// @title HybridPQAIAccount
/// @notice Drop-in ERC-1271 / Safe-compatible hybrid ECDSA + `leanSPHINCS` signer stopgap.
/// @dev Designed for custodians, multisigs (e.g., as a Safe contract owner with v=0), and
///      ERC-1271 consumers migrating to post-quantum / classical-ECDLP-resistant ("PQAI") security:
///      - `isValidSignature` requires BOTH a valid secp256k1 ECDSA signature (with strict low-s
///        malleability check) AND a valid Keccak-256 `leanSPHINCS` signature over `hash`.
///        Neither breaking ECDSA alone nor breaking the PQ key alone suffices to forge a signature.
///      - `rotateEcdsaOwner` enables "bunker-mode" ECDSA key rotation authorized solely by the
///        stateless `leanSPHINCS` key, so an exposed or compromised ECDSA key can be replaced
///        safely without trusting the old ECDSA key.
///      - `rotatePqPubKey` rotates the `leanSPHINCS` public key (requiring BOTH ECDSA and the
///        current `leanSPHINCS` key).
contract HybridPQAIAccount is IERC1271 {
    /// @notice ERC-1271 magic value returned for valid signatures (`bytes4(keccak256("isValidSignature(bytes32,bytes)"))`).
    bytes4 public constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    /// @notice Legacy ERC-1271 magic value (`bytes4(keccak256("isValidSignature(bytes,bytes)"))`) expected by
    ///         Safe v1.3.0 / v1.4.1 from `v = 0` contract owners.
    bytes4 public constant LEGACY_ERC1271_MAGIC_VALUE = 0x20c13b0b;

    /// @notice ERC-1271 failure sentinel.
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Exact byte length of a packed dual signature: `ecdsaSig (65B) || pqSig (7,740B)`.
    uint256 public constant DUAL_SIG_SIZE = 65 + LeanSphincsVerifier.SIG_SIZE;

    /// @dev Half of secp256k1 curve order `n / 2` for EIP-2 low-s malleability protection.
    uint256 internal constant SECP256K1_N_DIV_2 =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Domain-separation typehash for `isValidSignature` (prevents cross-domain
    ///         confusion with `rotateEcdsaOwner` / `rotatePqPubKey` and cross-chain/account replay).
    bytes32 public constant ERC1271_TYPEHASH =
        keccak256("HybridPQAIAccount.ERC1271(uint256 chainId,address account,bytes32 hash)");

    /// @notice Domain-separation typehash for `rotateEcdsaOwner`.
    bytes32 public constant ROTATE_ECDSA_TYPEHASH =
        keccak256("HybridPQAIAccount.RotateEcdsaOwner(uint256 chainId,address account,uint256 nonce,address newOwner)");

    /// @notice Domain-separation typehash for `rotatePqPubKey`.
    bytes32 public constant ROTATE_PQ_TYPEHASH =
        keccak256("HybridPQAIAccount.RotatePqPubKey(uint256 chainId,address account,uint256 nonce,bytes32 newPqPubKey)");

    /// @notice Current classical secp256k1 ECDSA owner address.
    address public ecdsaOwner;

    /// @notice Current 32-byte `leanSPHINCS` public key (`PK.seed (16B) || PK.root (16B)`), 1 storage slot.
    bytes32 public pqPubKey;

    /// @notice Monotonic replay-protection nonce incremented on every key rotation.
    uint256 public rotationNonce;

    event EcdsaOwnerRotated(address indexed previousOwner, address indexed newOwner, uint256 indexed nonce);
    event PqPubKeyRotated(bytes32 indexed previousPqPubKey, bytes32 indexed newPqPubKey, uint256 indexed nonce);

    error ZeroEcdsaOwner();
    error ZeroPqPubKey();
    error InvalidPqSignature();
    error InvalidDualSignature();

    constructor(address _ecdsaOwner, bytes32 _pqPubKey) {
        if (_ecdsaOwner == address(0)) revert ZeroEcdsaOwner();
        if (_pqPubKey == bytes32(0)) revert ZeroPqPubKey();
        ecdsaOwner = _ecdsaOwner;
        pqPubKey = _pqPubKey;
    }

    /// @inheritdoc IERC1271
    /// @dev Expects `signature` to be 7,805 bytes: `r (32B) || s (32B) || v (1B) || leanSphincsSig (7,740B)`.
    ///      Both ECDSA and `leanSPHINCS` sign `erc1271Digest(hash)` (bound to `block.chainid`,
    ///      `address(this)`, and `ERC1271_TYPEHASH`), preventing cross-domain signature confusion
    ///      with `rotateEcdsaOwner` / `rotatePqPubKey` as well as cross-chain/cross-account replay.
    ///      Checks ECDSA first (fail-fast ~3k gas) before verifying `leanSPHINCS` (~123k gas).
    ///      Never reverts on malformed or invalid signatures; returns `0xffffffff` instead.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        return _isValidDualSignature(hash, signature) ? ERC1271_MAGIC_VALUE : ERC1271_INVALID;
    }

    /// @notice Legacy ERC-1271 entry point called by Safe v1.3.0 / v1.4.1 on `v = 0` contract owners.
    /// @dev Safe passes the EIP-712 encoded transaction data, so the dual signature is checked over
    ///      `erc1271Digest(keccak256(data))`, the same digest `isValidSignature(bytes32,bytes)` checks for the
    ///      Safe transaction hash. Never reverts on malformed or invalid signatures; returns `0xffffffff` instead.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        return _isValidDualSignature(keccak256(data), signature) ? LEGACY_ERC1271_MAGIC_VALUE : ERC1271_INVALID;
    }

    /// @notice Computes the domain-separated 32-byte digest signed for ERC-1271 `isValidSignature`.
    function erc1271Digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(ERC1271_TYPEHASH, block.chainid, address(this), hash));
    }

    /// @notice Computes the domain-separated 32-byte digest signed for `rotateEcdsaOwner`.
    function rotateEcdsaDigest(address newOwner, uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATE_ECDSA_TYPEHASH, block.chainid, address(this), nonce, newOwner));
    }

    /// @notice Computes the domain-separated 32-byte digest signed for `rotatePqPubKey`.
    function rotatePqDigest(bytes32 newPqPubKey, uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATE_PQ_TYPEHASH, block.chainid, address(this), nonce, newPqPubKey));
    }

    /// @notice Rotates `ecdsaOwner` to a fresh address using ONLY the `leanSPHINCS` key.
    /// @dev Enables "bunker mode" ECDSA key rotation or recovery even if `ecdsaOwner` is
    ///      exposed or compromised. Replay-protected by `block.chainid`, `address(this)`, and `rotationNonce`.
    /// @param newOwner Fresh ECDSA owner address (must be non-zero).
    /// @param pqSig    7,740-byte `leanSPHINCS` signature over `rotateEcdsaDigest(newOwner, rotationNonce)`.
    function rotateEcdsaOwner(address newOwner, bytes calldata pqSig) external {
        if (newOwner == address(0)) revert ZeroEcdsaOwner();

        uint256 nonce = rotationNonce;
        bytes32 digest = rotateEcdsaDigest(newOwner, nonce);
        if (!_verifyPq(digest, pqSig)) revert InvalidPqSignature();

        address previousOwner = ecdsaOwner;
        rotationNonce = nonce + 1;
        ecdsaOwner = newOwner;
        emit EcdsaOwnerRotated(previousOwner, newOwner, nonce);
    }

    /// @notice Rotates `pqPubKey` to a new `leanSPHINCS` public key (e.g., before approaching 2^30 signatures).
    /// @dev Requires a valid dual signature (`ECDSA || leanSPHINCS`) over `rotatePqDigest(newPqPubKey, rotationNonce)`.
    /// @param newPqPubKey New 32-byte `leanSPHINCS` public key (must be non-zero).
    /// @param dualSig     7,805-byte dual signature (`ecdsaSig (65B) || pqSig (7,740B)`).
    function rotatePqPubKey(bytes32 newPqPubKey, bytes calldata dualSig) external {
        if (newPqPubKey == bytes32(0)) revert ZeroPqPubKey();
        if (dualSig.length != DUAL_SIG_SIZE) revert InvalidDualSignature();

        uint256 nonce = rotationNonce;
        bytes32 digest = rotatePqDigest(newPqPubKey, nonce);
        if (!_verifyEcdsa(digest, dualSig) || !_verifyPq(digest, dualSig[65:])) {
            revert InvalidDualSignature();
        }

        bytes32 previousKey = pqPubKey;
        rotationNonce = nonce + 1;
        pqPubKey = newPqPubKey;
        emit PqPubKeyRotated(previousKey, newPqPubKey, nonce);
    }

    function _isValidDualSignature(bytes32 hash, bytes calldata signature) internal view returns (bool) {
        if (signature.length != DUAL_SIG_SIZE) return false;
        bytes32 digest = erc1271Digest(hash);
        return _verifyEcdsa(digest, signature) && _verifyPq(digest, signature[65:]);
    }

    /// @dev Verifies the leading 65-byte secp256k1 ECDSA signature (`r || s || v`) with EIP-2 low-s check.
    function _verifyEcdsa(bytes32 hash, bytes calldata sig) internal view returns (bool) {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            let off := sig.offset
            r := calldataload(off)
            s := calldataload(add(off, 32))
            v := byte(0, calldataload(add(off, 64)))
        }
        if (uint256(s) > SECP256K1_N_DIV_2) return false;
        if (v != 27 && v != 28) return false;
        address recovered = ecrecover(hash, v, r, s);
        return recovered != address(0) && recovered == ecdsaOwner;
    }

    /// @dev Single internal wrapper so `LeanSphincsVerifier.verify` is emitted once in runtime bytecode.
    function _verifyPq(bytes32 digest, bytes calldata pqSig) internal view returns (bool) {
        return LeanSphincsVerifier.verify(pqPubKey, digest, pqSig);
    }
}
