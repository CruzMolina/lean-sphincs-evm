// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanSphincsVerifier} from "./LeanSphincsVerifier.sol";
import {IERC1271} from "./interfaces/IERC1271.sol";

/// @title HybridPQAI7702
/// @notice Minimal EIP-7702 delegation target adding `leanSPHINCS` relayed batch execution and
///         hybrid ECDSA + `leanSPHINCS` ERC-1271 signatures to an EOA using ERC-7201 storage.
/// @dev SECURITY MODEL & PROTOCOL CAVEAT:
///      - Uses ERC-7201 namespaced storage (`lean-sphincs-evm.HybridPQAI7702.v1`) to avoid slot
///        collisions with other EIP-7702 delegation contracts.
///      - Once delegated and initialized (atomically in the Type-4 tx calling `initialize`),
///        the EOA can execute batched calls via any relayer (`execute`) using ONLY `leanSPHINCS`
///        — avoiding additional on-chain ECDSA tx signatures — and requires BOTH ECDSA and
///        `leanSPHINCS` for ERC-1271 `isValidSignature` (Permit2, CoW Swap, Safe owner, etc.).
///      - IMPORTANT PROTOCOL LIMITATION: Under EIP-7702, an EOA's secp256k1 private key retains
///        protocol-level authority to send a new Type-4 authorization clearing/replacing delegation
///        or transferring native ETH directly. Therefore, EIP-7702 CANNOT protect an EOA whose
///        secp256k1 private key is already compromised. For funds that must survive a full ECDSA
///        key break, migrate assets into a Safe guarded by `HybridPQAISafeGuard` (`setGuard` +
///        `setModuleGuard`) or a Safe owned by `HybridPQAIAccount`.
contract HybridPQAI7702 is IERC1271 {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    /// @custom:storage-location erc7201:lean-sphincs-evm.HybridPQAI7702.v1
    struct Layout {
        bytes32 pqPubKey;
        uint256 nonce;
    }

    /// @notice ERC-7201 storage slot:
    ///         `keccak256(abi.encode(uint256(keccak256("lean-sphincs-evm.HybridPQAI7702.v1")) - 1)) & ~bytes32(uint256(0xff))`.
    bytes32 internal constant STORAGE_SLOT =
        0x720288e5014878b97ec75c577e400d5bdd8570ec0983bd009300349870489d00;

    /// @notice ERC-1271 magic value (`bytes4(keccak256("isValidSignature(bytes32,bytes)"))`).
    bytes4 public constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    /// @notice Legacy ERC-1271 magic value (`bytes4(keccak256("isValidSignature(bytes,bytes)"))`) expected by
    ///         Safe v1.3.0 / v1.4.1 from `v = 0` contract owners.
    bytes4 public constant LEGACY_ERC1271_MAGIC_VALUE = 0x20c13b0b;

    /// @notice ERC-1271 failure sentinel.
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Packed dual signature length: `ecdsaSig (65B) || pqSig (7,740B)`.
    uint256 public constant DUAL_SIG_SIZE = 65 + LeanSphincsVerifier.SIG_SIZE;

    /// @dev Half of secp256k1 curve order `n / 2` for EIP-2 low-s malleability protection.
    uint256 internal constant SECP256K1_N_DIV_2 =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Domain-separation typehash for `isValidSignature`.
    bytes32 public constant ERC1271_TYPEHASH =
        keccak256("HybridPQAI7702.ERC1271(uint256 chainId,address account,bytes32 hash)");

    /// @notice Domain-separation typehash for individual `Call` items inside `execute`.
    bytes32 public constant CALL_TYPEHASH =
        keccak256("HybridPQAI7702.Call(address to,uint256 value,bytes32 dataHash)");

    /// @notice Domain-separation typehash for `execute`.
    bytes32 public constant EXECUTE_TYPEHASH =
        keccak256("HybridPQAI7702.Execute(uint256 chainId,address account,uint256 nonce,uint256 deadline,bytes32 callsHash)");

    /// @notice Domain-separation typehash for `rotatePqPubKey`.
    bytes32 public constant ROTATE_PQ_TYPEHASH =
        keccak256("HybridPQAI7702.RotatePqPubKey(uint256 chainId,address account,uint256 nonce,uint256 deadline,bytes32 newPqPubKey)");

    event Initialized(bytes32 indexed pqPubKey);
    event Executed(uint256 indexed nonce, uint256 callCount);
    event PqPubKeyRotated(bytes32 indexed previousPqPubKey, bytes32 indexed newPqPubKey, uint256 indexed nonce);

    error OnlySelf();
    error AlreadyInitialized();
    error NotInitialized();
    error ZeroPqPubKey();
    error Expired(uint256 deadline, uint256 currentTimestamp);
    error InvalidPqSignature();
    error SelfCallNotAllowed();

    receive() external payable {}

    /// @notice Returns the EOA's configured 32-byte `leanSPHINCS` public key (`bytes32(0)` if uninitialized).
    function pqPubKey() external view returns (bytes32) {
        return _layout().pqPubKey;
    }

    /// @notice Returns the monotonic replay-protection nonce for `execute` and `rotatePqPubKey`.
    function executionNonce() external view returns (uint256) {
        return _layout().nonce;
    }

    /// @notice One-time initialization of the EOA's `leanSPHINCS` public key.
    /// @dev Must be called by `address(this)` (e.g., as the call inside the EIP-7702 Type-4 tx)
    ///      to prevent front-running.
    function initialize(bytes32 _pqPubKey) external {
        if (msg.sender != address(this)) revert OnlySelf();
        if (_pqPubKey == bytes32(0)) revert ZeroPqPubKey();
        Layout storage l = _layout();
        if (l.pqPubKey != bytes32(0)) revert AlreadyInitialized();
        l.pqPubKey = _pqPubKey;
        emit Initialized(_pqPubKey);
    }

    /// @notice Computes the domain-separated 32-byte digest signed for ERC-1271 `isValidSignature`.
    function erc1271Digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(ERC1271_TYPEHASH, block.chainid, address(this), hash));
    }

    /// @notice Computes the deterministic hash over an ordered batch of `Call` structs.
    function hashCalls(Call[] calldata calls) public pure returns (bytes32) {
        uint256 len = calls.length;
        bytes32[] memory itemHashes = new bytes32[](len);
        for (uint256 i = 0; i < len; i++) {
            itemHashes[i] = keccak256(abi.encode(CALL_TYPEHASH, calls[i].to, calls[i].value, keccak256(calls[i].data)));
        }
        return keccak256(abi.encodePacked(itemHashes));
    }

    /// @notice Computes the domain-separated 32-byte digest signed by `leanSPHINCS` for `execute`.
    function executeDigest(Call[] calldata calls, uint256 nonce, uint256 deadline) public view returns (bytes32) {
        return keccak256(abi.encode(EXECUTE_TYPEHASH, block.chainid, address(this), nonce, deadline, hashCalls(calls)));
    }

    /// @notice Computes the domain-separated 32-byte digest signed by `leanSPHINCS` for `rotatePqPubKey`.
    function rotatePqDigest(bytes32 newPqPubKey, uint256 nonce, uint256 deadline) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATE_PQ_TYPEHASH, block.chainid, address(this), nonce, deadline, newPqPubKey));
    }

    /// @inheritdoc IERC1271
    /// @dev Enforces BOTH valid EIP-2 low-`s` ECDSA from `address(this)` AND valid `leanSPHINCS`
    ///      over `erc1271Digest(hash)`. Fails fast on uninitialized accounts or invalid ECDSA.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        return _isValidDualSignature(hash, signature) ? ERC1271_MAGIC_VALUE : ERC1271_INVALID;
    }

    /// @notice Legacy ERC-1271 entry point called by Safe v1.3.0 / v1.4.1 on `v = 0` contract owners.
    /// @dev Verifies the same dual signature over `erc1271Digest(keccak256(data))`.
    ///      Never reverts on uninitialized accounts or malformed/invalid signatures; returns `0xffffffff`.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        return _isValidDualSignature(keccak256(data), signature) ? LEGACY_ERC1271_MAGIC_VALUE : ERC1271_INVALID;
    }

    /// @notice Executes a batch of calls authorized by a valid `leanSPHINCS` signature.
    /// @dev Permissionless relayer friendly (anyone can pay gas) so an unexposed EOA can transact
    ///      without broadcasting new ECDSA signatures on-chain. Follows checks-effects-interactions
    ///      (increments `nonce` before making external calls).
    function execute(Call[] calldata calls, uint256 deadline, bytes calldata pqSig) external {
        if (block.timestamp > deadline) revert Expired(deadline, block.timestamp);
        Layout storage l = _layout();
        bytes32 key = l.pqPubKey;
        if (key == bytes32(0)) revert NotInitialized();

        uint256 nonce = l.nonce;
        bytes32 digest = executeDigest(calls, nonce, deadline);
        if (!_verifyPq(key, digest, pqSig)) revert InvalidPqSignature();

        l.nonce = nonce + 1;

        uint256 len = calls.length;
        for (uint256 i = 0; i < len; i++) {
            // Disallow self-calls so relayed PQ-only `execute` cannot bypass `OnlySelf`
            // on dual-authorized methods such as `rotatePqPubKey`.
            if (calls[i].to == address(this)) revert SelfCallNotAllowed();
            (bool ok, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }

        emit Executed(nonce, len);
    }

    /// @notice Rotates `pqPubKey` when authorized by BOTH the EOA itself (`msg.sender == address(this)`)
    ///         AND a valid `leanSPHINCS` signature over `rotatePqDigest(newPqPubKey, executionNonce, deadline)`.
    function rotatePqPubKey(bytes32 newPqPubKey, uint256 deadline, bytes calldata pqSig) external {
        if (msg.sender != address(this)) revert OnlySelf();
        if (newPqPubKey == bytes32(0)) revert ZeroPqPubKey();
        if (block.timestamp > deadline) revert Expired(deadline, block.timestamp);

        Layout storage l = _layout();
        bytes32 previousKey = l.pqPubKey;
        if (previousKey == bytes32(0)) revert NotInitialized();

        uint256 nonce = l.nonce;
        bytes32 digest = rotatePqDigest(newPqPubKey, nonce, deadline);
        if (!_verifyPq(previousKey, digest, pqSig)) revert InvalidPqSignature();

        l.nonce = nonce + 1;
        l.pqPubKey = newPqPubKey;
        emit PqPubKeyRotated(previousKey, newPqPubKey, nonce);
    }

    function _isValidDualSignature(bytes32 hash, bytes calldata signature) internal view returns (bool) {
        bytes32 key = _layout().pqPubKey;
        if (key == bytes32(0) || signature.length != DUAL_SIG_SIZE) return false;
        bytes32 digest = erc1271Digest(hash);
        return _verifySelfEcdsa(digest, signature) && _verifyPq(key, digest, signature[65:]);
    }

    function _layout() internal pure returns (Layout storage l) {
        assembly ("memory-safe") {
            l.slot := STORAGE_SLOT
        }
    }

    function _verifySelfEcdsa(bytes32 digest, bytes calldata sig) internal view returns (bool) {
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
        return ecrecover(digest, v, r, s) == address(this);
    }

    function _verifyPq(bytes32 key, bytes32 digest, bytes calldata pqSig) internal pure returns (bool) {
        return LeanSphincsVerifier.verify(key, digest, pqSig);
    }
}
