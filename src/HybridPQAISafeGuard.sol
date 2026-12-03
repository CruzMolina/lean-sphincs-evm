// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LeanSphincsVerifier} from "./LeanSphincsVerifier.sol";

/// @title ISafeMinimal
/// @notice Minimal Gnosis Safe v1.3 / v1.4 interface used by `HybridPQAISafeGuard`.
interface ISafeMinimal {
    enum Operation {
        Call,
        DelegateCall
    }

    function nonce() external view returns (uint256);

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);
}

/// @title IBaseTransactionGuard
/// @notice Exact Gnosis Safe v1.3 / v1.4 TransactionGuard interface (ERC-165 ID `0xe6d7a83a`).
interface IBaseTransactionGuard {
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        ISafeMinimal.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 hash, bool success) external;
}

/// @title HybridPQAISafeGuard
/// @notice Drop-in Gnosis Safe v1.3 / v1.4 TransactionGuard that mandates a valid `leanSPHINCS`
///         co-signature on EVERY Safe `execTransaction`, enabled via a single `setGuard()` call.
/// @dev Threat model ("bunker mode" for custodians & security councils):
///      - Even if ALL M-of-N classical ECDSA owners on a Safe are compromised simultaneously,
///        no transaction can execute without an explicit `leanSPHINCS` approval of its exact
///        Safe EIP-712 `safeTxHash`.
///      - Compatible with all existing Safe UIs and hardware wallets because Safe's `signatures`
///        parameter stays untouched: the `leanSPHINCS` co-signature is submitted via
///        `approveSafeTx(safeTxHash, pqSig)` either beforehand or atomically in the same
///        Multicall3 bundle right before `Safe.execTransaction(...)`.
///      - Note on Safe nonce ordering: in Safe v1.3.0 and v1.4.1, `execTransaction` increments
///        `safe.nonce` BEFORE calling `guard.checkTransaction(...)`, so `checkTransaction`
///        recomputes `safeTxHash` using `ISafeMinimal(safe).nonce() - 1`.
///      - SECURITY WARNING (Safe Modules): Gnosis Safe's `TransactionGuard` (`setGuard`) ONLY
///        intercepts `execTransaction` — it does NOT intercept `execTransactionFromModule`.
///        If the Safe has any enabled module controlled by ECDSA keys, that module bypasses this
///        guard unless disabled or paired with a Safe v1.4.1 `ModuleGuard` (`setModuleGuard`).
contract HybridPQAISafeGuard is IBaseTransactionGuard {
    /// @notice ERC-165 interface ID for `IERC165`.
    bytes4 public constant IERC165_INTERFACE_ID = 0x01ffc9a7;

    /// @notice ERC-165 interface ID for Safe v1.4.1 `ITransactionGuard` (`BaseTransactionGuard`).
    bytes4 public constant SAFE_GUARD_INTERFACE_ID = 0xe6d7a83a;

    /// @notice Domain-separation typehash for `approveSafeTx`.
    bytes32 public constant APPROVE_TX_TYPEHASH =
        keccak256("HybridPQAISafeGuard.ApproveSafeTx(uint256 chainId,address guard,address safe,bytes32 safeTxHash)");

    /// @notice Domain-separation typehash for `rotatePqPubKey`.
    bytes32 public constant ROTATE_PQ_TYPEHASH =
        keccak256("HybridPQAISafeGuard.RotatePqPubKey(uint256 chainId,address guard,address safe,uint256 nonce,bytes32 newPqPubKey)");

    /// @notice The Gnosis Safe protected by this guard.
    address public immutable safe;

    /// @notice 32-byte `leanSPHINCS` public key (`PK.seed || PK.root`) required to co-sign every Safe tx.
    bytes32 public pqPubKey;

    /// @notice Monotonic replay-protection nonce for PQ key rotations.
    uint256 public rotationNonce;

    /// @notice One-time PQ approvals keyed by Safe EIP-712 `safeTxHash`.
    mapping(bytes32 => bool) public approvedSafeTx;

    event SafeTxPqApproved(bytes32 indexed safeTxHash);
    event SafeTxPqConsumed(bytes32 indexed safeTxHash);
    event PqPubKeyRotated(bytes32 indexed previousPqPubKey, bytes32 indexed newPqPubKey, uint256 indexed nonce);

    error ZeroSafe();
    error ZeroPqPubKey();
    error OnlySafe();
    error InvalidPqSignature();
    error SafeTxNotPqApproved(bytes32 safeTxHash);
    error InvalidSafeNonce();

    constructor(address _safe, bytes32 _pqPubKey) {
        if (_safe == address(0)) revert ZeroSafe();
        if (_pqPubKey == bytes32(0)) revert ZeroPqPubKey();
        safe = _safe;
        pqPubKey = _pqPubKey;
    }

    /// @notice ERC-165 support required by Safe v1.4.1 `setGuard`.
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == SAFE_GUARD_INTERFACE_ID || interfaceId == IERC165_INTERFACE_ID;
    }

    /// @notice Computes the domain-separated 32-byte digest signed by `leanSPHINCS` for `approveSafeTx`.
    function approveSafeTxDigest(bytes32 safeTxHash) public view returns (bytes32) {
        return keccak256(abi.encode(APPROVE_TX_TYPEHASH, block.chainid, address(this), safe, safeTxHash));
    }

    /// @notice Computes the domain-separated 32-byte digest signed by `leanSPHINCS` for `rotatePqPubKey`.
    function rotatePqDigest(bytes32 newPqPubKey, uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATE_PQ_TYPEHASH, block.chainid, address(this), safe, nonce, newPqPubKey));
    }

    /// @notice Pre-approves a specific Safe EIP-712 `safeTxHash` using a valid `leanSPHINCS` signature.
    /// @dev Permissionless relayer friendly: anyone can submit the signed `pqSig` (either ahead of time
    ///      or atomically in a Multicall3 bundle immediately before `Safe.execTransaction`).
    function approveSafeTx(bytes32 safeTxHash, bytes calldata pqSig) external {
        bytes32 digest = approveSafeTxDigest(safeTxHash);
        if (!_verifyPq(digest, pqSig)) revert InvalidPqSignature();
        approvedSafeTx[safeTxHash] = true;
        emit SafeTxPqApproved(safeTxHash);
    }

    /// @notice Rotates `pqPubKey` when authorized by BOTH the Safe itself (`msg.sender == safe`,
    ///         meaning Safe ECDSA owners + current PQ guard approved the Safe tx!) AND a fresh
    ///         `leanSPHINCS` signature over `rotatePqDigest(newPqPubKey, rotationNonce)`.
    function rotatePqPubKey(bytes32 newPqPubKey, bytes calldata pqSig) external {
        if (msg.sender != safe) revert OnlySafe();
        if (newPqPubKey == bytes32(0)) revert ZeroPqPubKey();

        uint256 nonce = rotationNonce;
        bytes32 digest = rotatePqDigest(newPqPubKey, nonce);
        if (!_verifyPq(digest, pqSig)) revert InvalidPqSignature();

        bytes32 previousKey = pqPubKey;
        rotationNonce = nonce + 1;
        pqPubKey = newPqPubKey;
        emit PqPubKeyRotated(previousKey, newPqPubKey, nonce);
    }

    /// @inheritdoc IBaseTransactionGuard
    /// @dev Called by `safe` during `execTransaction` AFTER `safe.nonce` has been incremented.
    ///      Recomputes the exact EIP-712 `safeTxHash` at `safe.nonce() - 1` and consumes its PQ approval.
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        ISafeMinimal.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory,
        address
    ) external override {
        if (msg.sender != safe) revert OnlySafe();

        uint256 currentNonce = ISafeMinimal(safe).nonce();
        if (currentNonce == 0) revert InvalidSafeNonce();

        bytes32 safeTxHash = ISafeMinimal(safe).getTransactionHash(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, currentNonce - 1
        );

        if (!approvedSafeTx[safeTxHash]) revert SafeTxNotPqApproved(safeTxHash);
        delete approvedSafeTx[safeTxHash];
        emit SafeTxPqConsumed(safeTxHash);
    }

    /// @inheritdoc IBaseTransactionGuard
    function checkAfterExecution(bytes32, bool) external view override {
        if (msg.sender != safe) revert OnlySafe();
    }

    function _verifyPq(bytes32 digest, bytes calldata pqSig) internal view returns (bool) {
        return LeanSphincsVerifier.verify(pqPubKey, digest, pqSig);
    }
}
