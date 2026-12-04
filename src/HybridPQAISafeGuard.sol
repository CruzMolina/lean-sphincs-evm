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

/// @title IModuleGuard
/// @notice Exact Gnosis Safe v1.5.0 ModuleGuard interface (ERC-165 ID `0x58401ed8`).
interface IModuleGuard {
    function checkModuleTransaction(
        address to,
        uint256 value,
        bytes memory data,
        ISafeMinimal.Operation operation,
        address module
    ) external returns (bytes32 moduleTxHash);

    function checkAfterModuleExecution(bytes32 txHash, bool success) external;
}

/// @title HybridPQAISafeGuard
/// @notice Drop-in Gnosis Safe v1.3 / v1.4.1 / v1.5.0 TransactionGuard AND Safe v1.5.0 ModuleGuard
///         that mandates a valid `leanSPHINCS` co-signature on EVERY Safe `execTransaction` AND
///         (when attached via `setModuleGuard` on Safe v1.5.0+) EVERY `execTransactionFromModule`.
/// @dev Threat model ("bunker mode" for custodians & security councils):
///      - Attach via `Safe.setGuard(guard)` AND (on Safe v1.5.0+) `Safe.setModuleGuard(guard)`.
///        On Safe v1.3.0 / v1.4.1 (which lack `setModuleGuard`), disable all ECDSA-controlled Safe modules.
///      - Even if ALL M-of-N classical ECDSA owners (and enabled module signers) on a Safe are
///        compromised simultaneously, no transaction can execute without an explicit `leanSPHINCS`
///        approval of its exact domain-separated hash.
///      - Compatible with all existing Safe UIs and hardware wallets because Safe's `signatures`
///        parameter stays untouched: `approveSafeTx` / `approveModuleTx` can be submitted beforehand
///        or atomically in the same Multicall3 bundle right before Safe execution.
///      - Safe nonce ordering: in Safe v1.3.0–v1.5.0, `execTransaction` increments `safe.nonce`
///        BEFORE calling `guard.checkTransaction(...)`, so `checkTransaction` recomputes `safeTxHash`
///        using `ISafeMinimal(safe).nonce() - 1`. Module executions do not increment `safe.nonce`, so
///        this guard tracks a dedicated monotonic `moduleNonce`.
contract HybridPQAISafeGuard is IBaseTransactionGuard, IModuleGuard {
    /// @notice ERC-165 interface ID for `IERC165`.
    bytes4 public constant IERC165_INTERFACE_ID = 0x01ffc9a7;

    /// @notice ERC-165 interface ID for Safe v1.4.1 `ITransactionGuard` (`BaseTransactionGuard`).
    bytes4 public constant SAFE_GUARD_INTERFACE_ID = 0xe6d7a83a;

    /// @notice ERC-165 interface ID for Safe v1.5.0 `IModuleGuard` (`BaseModuleGuard`).
    bytes4 public constant SAFE_MODULE_GUARD_INTERFACE_ID = 0x58401ed8;

    /// @notice Domain-separation typehash for `approveSafeTx`.
    bytes32 public constant APPROVE_TX_TYPEHASH =
        keccak256("HybridPQAISafeGuard.ApproveSafeTx(uint256 chainId,address guard,address safe,bytes32 safeTxHash)");

    /// @notice Domain-separation typehash for computing a module transaction hash.
    bytes32 public constant MODULE_TX_TYPEHASH = keccak256(
        "HybridPQAISafeGuard.ModuleTx(uint256 chainId,address guard,address safe,address to,uint256 value,bytes32 dataHash,uint8 operation,address module,uint256 moduleNonce)"
    );

    /// @notice Domain-separation typehash for `approveModuleTx`.
    bytes32 public constant APPROVE_MODULE_TX_TYPEHASH = keccak256(
        "HybridPQAISafeGuard.ApproveModuleTx(uint256 chainId,address guard,address safe,bytes32 moduleTxHash)"
    );

    /// @notice Domain-separation typehash for `rotatePqPubKey`.
    bytes32 public constant ROTATE_PQ_TYPEHASH = keccak256(
        "HybridPQAISafeGuard.RotatePqPubKey(uint256 chainId,address guard,address safe,uint256 nonce,bytes32 newPqPubKey)"
    );

    /// @notice The Gnosis Safe protected by this guard.
    address public immutable safe;

    /// @notice 32-byte `leanSPHINCS` public key (`PK.seed || PK.root`) required to co-sign every Safe tx.
    bytes32 public pqPubKey;

    /// @notice Monotonic replay-protection nonce for PQ key rotations.
    uint256 public rotationNonce;

    /// @notice Monotonic replay-protection nonce for `execTransactionFromModule` calls.
    uint256 public moduleNonce;

    /// @dev One-time PQ approvals keyed by Safe EIP-712 `safeTxHash`, storing `rotationNonce + 1`
    ///      so rotating `pqPubKey` instantaneously revokes all unconsumed pre-approvals in O(1).
    mapping(bytes32 => uint256) internal _approvedSafeTxEpoch;

    /// @dev One-time PQ approvals keyed by `computeModuleTxHash(...)`, storing `rotationNonce + 1`.
    mapping(bytes32 => uint256) internal _approvedModuleTxEpoch;

    event SafeTxPqApproved(bytes32 indexed safeTxHash);
    event SafeTxPqConsumed(bytes32 indexed safeTxHash);
    event ModuleTxPqApproved(bytes32 indexed moduleTxHash);
    event ModuleTxPqConsumed(bytes32 indexed moduleTxHash, address indexed module);
    event PqPubKeyRotated(bytes32 indexed previousPqPubKey, bytes32 indexed newPqPubKey, uint256 indexed nonce);

    error ZeroSafe();
    error ZeroPqPubKey();
    error OnlySafe();
    error InvalidPqSignature();
    error SafeTxNotPqApproved(bytes32 safeTxHash);
    error ModuleTxNotPqApproved(bytes32 moduleTxHash);
    error InvalidSafeNonce();

    constructor(address _safe, bytes32 _pqPubKey) {
        if (_safe == address(0)) revert ZeroSafe();
        if (_pqPubKey == bytes32(0)) revert ZeroPqPubKey();
        safe = _safe;
        pqPubKey = _pqPubKey;
    }

    /// @notice ERC-165 support required by Safe v1.4.1 `setGuard` and `setModuleGuard`.
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == SAFE_GUARD_INTERFACE_ID || interfaceId == SAFE_MODULE_GUARD_INTERFACE_ID
            || interfaceId == IERC165_INTERFACE_ID;
    }

    /// @notice Computes the domain-separated 32-byte digest signed by `leanSPHINCS` for `approveSafeTx`.
    function approveSafeTxDigest(bytes32 safeTxHash) public view returns (bytes32) {
        return keccak256(abi.encode(APPROVE_TX_TYPEHASH, block.chainid, address(this), safe, safeTxHash));
    }

    /// @notice Computes the deterministic hash identifying one Safe module transaction at `_moduleNonce`.
    function computeModuleTxHash(
        address to,
        uint256 value,
        bytes memory data,
        ISafeMinimal.Operation operation,
        address module,
        uint256 _moduleNonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                MODULE_TX_TYPEHASH,
                block.chainid,
                address(this),
                safe,
                to,
                value,
                keccak256(data),
                uint8(operation),
                module,
                _moduleNonce
            )
        );
    }

    /// @notice Computes the domain-separated 32-byte digest signed by `leanSPHINCS` for `approveModuleTx`.
    function approveModuleTxDigest(bytes32 moduleTxHash) public view returns (bytes32) {
        return keccak256(abi.encode(APPROVE_MODULE_TX_TYPEHASH, block.chainid, address(this), safe, moduleTxHash));
    }

    /// @notice Computes the domain-separated 32-byte digest signed by `leanSPHINCS` for `rotatePqPubKey`.
    function rotatePqDigest(bytes32 newPqPubKey, uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATE_PQ_TYPEHASH, block.chainid, address(this), safe, nonce, newPqPubKey));
    }

    /// @notice Returns true iff `safeTxHash` is currently approved under the active `pqPubKey` epoch.
    function approvedSafeTx(bytes32 safeTxHash) external view returns (bool) {
        return _approvedSafeTxEpoch[safeTxHash] == rotationNonce + 1;
    }

    /// @notice Returns true iff `moduleTxHash` is currently approved under the active `pqPubKey` epoch.
    function approvedModuleTx(bytes32 moduleTxHash) external view returns (bool) {
        return _approvedModuleTxEpoch[moduleTxHash] == rotationNonce + 1;
    }

    /// @notice Pre-approves a specific Safe EIP-712 `safeTxHash` using a valid `leanSPHINCS` signature.
    function approveSafeTx(bytes32 safeTxHash, bytes calldata pqSig) external {
        bytes32 digest = approveSafeTxDigest(safeTxHash);
        if (!_verifyPq(digest, pqSig)) revert InvalidPqSignature();
        _approvedSafeTxEpoch[safeTxHash] = rotationNonce + 1;
        emit SafeTxPqApproved(safeTxHash);
    }

    /// @notice Pre-approves a specific Safe module transaction hash using a valid `leanSPHINCS` signature.
    /// @dev If never called, 100% of `execTransactionFromModule` calls are blocked when attached via `setModuleGuard`.
    function approveModuleTx(bytes32 moduleTxHash, bytes calldata pqSig) external {
        bytes32 digest = approveModuleTxDigest(moduleTxHash);
        if (!_verifyPq(digest, pqSig)) revert InvalidPqSignature();
        _approvedModuleTxEpoch[moduleTxHash] = rotationNonce + 1;
        emit ModuleTxPqApproved(moduleTxHash);
    }

    /// @notice Rotates `pqPubKey` when authorized by BOTH the Safe itself (`msg.sender == safe`)
    ///         AND a fresh `leanSPHINCS` signature over `rotatePqDigest(newPqPubKey, rotationNonce)`.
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

        if (_approvedSafeTxEpoch[safeTxHash] != rotationNonce + 1) revert SafeTxNotPqApproved(safeTxHash);
        delete _approvedSafeTxEpoch[safeTxHash];
        emit SafeTxPqConsumed(safeTxHash);
    }

    /// @inheritdoc IBaseTransactionGuard
    function checkAfterExecution(bytes32, bool) external view override {
        if (msg.sender != safe) revert OnlySafe();
    }

    /// @inheritdoc IModuleGuard
    /// @dev Called by `safe` during `execTransactionFromModule` (Safe v1.4.1+).
    ///      Requires a one-time `leanSPHINCS` approval for the exact `(to, value, data, operation, module, moduleNonce)`.
    function checkModuleTransaction(
        address to,
        uint256 value,
        bytes memory data,
        ISafeMinimal.Operation operation,
        address module
    ) external override returns (bytes32 moduleTxHash) {
        if (msg.sender != safe) revert OnlySafe();

        uint256 currentModuleNonce = moduleNonce;
        moduleTxHash = computeModuleTxHash(to, value, data, operation, module, currentModuleNonce);
        if (_approvedModuleTxEpoch[moduleTxHash] != rotationNonce + 1) revert ModuleTxNotPqApproved(moduleTxHash);

        delete _approvedModuleTxEpoch[moduleTxHash];
        moduleNonce = currentModuleNonce + 1;
        emit ModuleTxPqConsumed(moduleTxHash, module);
    }

    /// @inheritdoc IModuleGuard
    function checkAfterModuleExecution(bytes32, bool) external view override {
        if (msg.sender != safe) revert OnlySafe();
    }

    function _verifyPq(bytes32 digest, bytes calldata pqSig) internal view returns (bool) {
        return LeanSphincsVerifier.verify(pqPubKey, digest, pqSig);
    }
}
