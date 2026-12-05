// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {HybridPQAIAccount} from "../src/HybridPQAIAccount.sol";
import {IERC1271} from "../src/interfaces/IERC1271.sol";
import {
    HybridPQAISafeGuard,
    IBaseTransactionGuard,
    IModuleGuard,
    ISafeMinimal
} from "../src/HybridPQAISafeGuard.sol";

/// @notice Legacy ERC-1271 interface that Safe v1.3.0 / v1.4.1 call on `v = 0` contract owners.
interface ISafeSignatureValidatorV141 {
    function isValidSignature(bytes memory _data, bytes memory _signature) external view returns (bytes4);
}

/// @notice Minimal Gnosis Safe v1.4.1 harness reproducing exact EIP-712 hashing,
///         nonce increment before `guard.checkTransaction`, ERC-165 guard validation,
///         and `v = 0` ERC-1271 contract-signature verification.
contract MockSafeV141 is ISafeMinimal {
    bytes32 private constant DOMAIN_SEPARATOR_TYPEHASH =
        keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 private constant SAFE_TX_TYPEHASH = keccak256(
        "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
    );

    address public owner;
    address public guard;
    address public moduleGuard;
    mapping(address => bool) public modules;
    uint256 public override nonce;

    constructor(address _owner) {
        owner = _owner;
    }

    receive() external payable {}

    function enableModule(address module) external {
        require(msg.sender == address(this), "GS031");
        modules[module] = true;
    }

    function setGuard(address _guard) external {
        require(msg.sender == address(this), "GS031");
        if (_guard != address(0)) {
            require(
                HybridPQAISafeGuard(_guard).supportsInterface(type(IBaseTransactionGuard).interfaceId),
                "GS300"
            );
        }
        guard = _guard;
    }

    function setModuleGuard(address _moduleGuard) external {
        require(msg.sender == address(this), "GS031");
        if (_moduleGuard != address(0)) {
            require(
                HybridPQAISafeGuard(_moduleGuard).supportsInterface(type(IModuleGuard).interfaceId),
                "GS301"
            );
        }
        moduleGuard = _moduleGuard;
    }

    function execTransactionFromModule(address to, uint256 value, bytes memory data, Operation operation)
        external
        returns (bool success)
    {
        require(modules[msg.sender], "GS104");
        bytes32 moduleTxHash;
        if (moduleGuard != address(0)) {
            moduleTxHash = IModuleGuard(moduleGuard).checkModuleTransaction(to, value, data, operation, msg.sender);
        }
        require(operation == Operation.Call, "only call in harness");
        (success,) = to.call{value: value}(data);
        require(success, "module exec failed");
        if (moduleGuard != address(0)) {
            IModuleGuard(moduleGuard).checkAfterModuleExecution(moduleTxHash, success);
        }
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, block.chainid, address(this)));
    }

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
    ) public view override returns (bytes32) {
        return keccak256(
            encodeTransactionData(
                to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, _nonce
            )
        );
    }

    function encodeTransactionData(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) public view returns (bytes memory) {
        bytes32 safeTxHash = keccak256(
            abi.encode(
                SAFE_TX_TYPEHASH,
                to,
                value,
                keccak256(data),
                uint8(operation),
                safeTxGas,
                baseGas,
                gasPrice,
                gasToken,
                refundReceiver,
                _nonce
            )
        );
        return abi.encodePacked(bytes1(0x19), bytes1(0x01), domainSeparator(), safeTxHash);
    }

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external returns (bool success) {
        // Exact Safe v1.4.1 order: compute txHash with current nonce, THEN increment nonce
        bytes memory txHashData = encodeTransactionData(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, nonce++
        );
        bytes32 txHash = keccak256(txHashData);
        _checkSignature(txHash, txHashData, signatures);

        if (guard != address(0)) {
            IBaseTransactionGuard(guard).checkTransaction(
                to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signatures, msg.sender
            );
        }

        require(operation == Operation.Call, "only call in harness");
        (success,) = to.call{value: value}(data);
        require(success, "GS013");

        if (guard != address(0)) {
            IBaseTransactionGuard(guard).checkAfterExecution(txHash, success);
        }
    }

    function _checkSignature(bytes32 dataHash, bytes memory data, bytes memory signatures) internal view {
        require(signatures.length >= 65, "GS020");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signatures, 0x20))
            s := mload(add(signatures, 0x40))
            v := byte(0, mload(add(signatures, 0x60)))
        }
        address signer;
        if (v == 0) {
            // Exact Safe v1.4.1 contract signature (ERC-1271) decoding
            signer = address(uint160(uint256(r)));
            uint256 offset = uint256(s);
            require(offset + 32 <= signatures.length, "GS022");
            uint256 sigLen;
            assembly {
                sigLen := mload(add(add(signatures, 0x20), offset))
            }
            require(offset + 32 + sigLen <= signatures.length, "GS023");
            bytes memory contractSig;
            assembly {
                // Safe v1.4.1 passes a slice pointer directly into staticcall without byte-by-byte copying
                contractSig := add(add(signatures, 0x20), offset)
            }
            // Safe v1.4.1 calls the legacy `isValidSignature(bytes,bytes)` with the EIP-712 encoded tx data
            require(ISafeSignatureValidatorV141(signer).isValidSignature(data, contractSig) == 0x20c13b0b, "GS024");
        } else {
            signer = ecrecover(dataHash, v, r, s);
        }
        require(signer != address(0) && signer == owner, "GS026");
    }
}

contract SafeIntegrationTest is Test {
    using stdJson for string;

    uint256 internal constant ECDSA_PK1 = 0xA11CE;

    address internal safeDeployer;
    address internal guardDeployer;
    address internal hybridDeployer;
    address internal safeAddr;
    address internal guardAddr;
    address internal hybridOwnerAddr;
    address internal moduleAddr;
    address internal recipient;
    address internal ecdsaOwner1;
    bytes32 internal pqPubKey1;
    bytes32 internal pqPubKey2;
    bytes32 internal tx0Hash;
    bytes32 internal moduleTx0Hash;
    bytes internal pqSigGuardTx0;
    bytes internal pqSigModuleTx0;
    bytes internal pqSigErc1271Tx0;
    bytes internal pqSigRotateGuard0;

    function setUp() public {
        string memory json = vm.readFile("test/vectors/safe_integration.json");
        safeDeployer = json.readAddress(".safeDeployer");
        guardDeployer = json.readAddress(".guardDeployer");
        hybridDeployer = json.readAddress(".hybridDeployer");
        safeAddr = json.readAddress(".safe");
        guardAddr = json.readAddress(".guard");
        hybridOwnerAddr = json.readAddress(".hybridOwner");
        moduleAddr = json.readAddress(".module");
        recipient = json.readAddress(".recipient");
        ecdsaOwner1 = json.readAddress(".ecdsaOwner1");
        pqPubKey1 = json.readBytes32(".pqPubKey1");
        pqPubKey2 = json.readBytes32(".pqPubKey2");
        tx0Hash = json.readBytes32(".tx0Hash");
        moduleTx0Hash = json.readBytes32(".moduleTx0Hash");
        pqSigGuardTx0 = json.readBytes(".pqSigGuardTx0");
        pqSigModuleTx0 = json.readBytes(".pqSigModuleTx0");
        pqSigErc1271Tx0 = json.readBytes(".pqSigErc1271Tx0");
        pqSigRotateGuard0 = json.readBytes(".pqSigRotateGuard0");
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_safeGuardErc165MatchesSafeV141() public {
        vm.prank(guardDeployer);
        HybridPQAISafeGuard guard = new HybridPQAISafeGuard(safeAddr, pqPubKey1);
        assertEq(address(guard), guardAddr);

        assertEq(type(IBaseTransactionGuard).interfaceId, bytes4(0xe6d7a83a));
        assertEq(type(IModuleGuard).interfaceId, bytes4(0x58401ed8));
        assertTrue(guard.supportsInterface(0xe6d7a83a));
        assertTrue(guard.supportsInterface(0x58401ed8));
        assertTrue(guard.supportsInterface(0x01ffc9a7));
        assertFalse(guard.supportsInterface(0xffffffff));
    }

    function test_safeModuleGuardBlocksUnauthorizedModuleAndAllowsPqApproved() public {
        vm.prank(safeDeployer);
        MockSafeV141 safe = new MockSafeV141(ecdsaOwner1);
        assertEq(address(safe), safeAddr);
        vm.deal(safeAddr, 2 ether);

        vm.prank(guardDeployer);
        HybridPQAISafeGuard guard = new HybridPQAISafeGuard(safeAddr, pqPubKey1);
        assertEq(address(guard), guardAddr);

        // Enable module and attach guard as BOTH TransactionGuard and ModuleGuard
        vm.startPrank(safeAddr);
        safe.enableModule(moduleAddr);
        safe.setGuard(guardAddr);
        safe.setModuleGuard(guardAddr);
        vm.stopPrank();

        bytes32 computedModHash =
            guard.computeModuleTxHash(recipient, 0.5 ether, "", ISafeMinimal.Operation.Call, moduleAddr, 0);
        assertEq(computedModHash, moduleTx0Hash);

        // 1. Compromised module tries execTransactionFromModule WITHOUT leanSPHINCS approval -> REVERTS!
        vm.prank(moduleAddr);
        vm.expectRevert(abi.encodeWithSelector(HybridPQAISafeGuard.ModuleTxNotPqApproved.selector, moduleTx0Hash));
        safe.execTransactionFromModule(recipient, 0.5 ether, "", ISafeMinimal.Operation.Call);

        // 2. Operator submits leanSPHINCS approval via approveModuleTx -> SUCCEEDS!
        bytes memory modSig = pqSigModuleTx0;
        guard.approveModuleTx(moduleTx0Hash, modSig);
        assertTrue(guard.approvedModuleTx(moduleTx0Hash));

        uint256 balBefore = recipient.balance;
        vm.prank(moduleAddr);
        assertTrue(safe.execTransactionFromModule(recipient, 0.5 ether, "", ISafeMinimal.Operation.Call));
        assertEq(recipient.balance - balBefore, 0.5 ether);
        assertEq(guard.moduleNonce(), 1);
        assertFalse(guard.approvedModuleTx(moduleTx0Hash));

        // 3. Replaying the same module call now fails because moduleNonce advanced to 1!
        bytes32 nextModHash =
            guard.computeModuleTxHash(recipient, 0.5 ether, "", ISafeMinimal.Operation.Call, moduleAddr, 1);
        vm.prank(moduleAddr);
        vm.expectRevert(abi.encodeWithSelector(HybridPQAISafeGuard.ModuleTxNotPqApproved.selector, nextModHash));
        safe.execTransactionFromModule(recipient, 0.5 ether, "", ISafeMinimal.Operation.Call);
    }

    function test_safeGuardBlocksCompromisedEcdsaAndAllowsPqApprovedTx() public {
        // Deploy MockSafeV141 owned by classical ECDSA owner1, funded with 2 ETH
        vm.prank(safeDeployer);
        MockSafeV141 safe = new MockSafeV141(ecdsaOwner1);
        assertEq(address(safe), safeAddr);
        vm.deal(safeAddr, 2 ether);

        // Deploy & attach HybridPQAISafeGuard via Safe.setGuard
        vm.prank(guardDeployer);
        HybridPQAISafeGuard guard = new HybridPQAISafeGuard(safeAddr, pqPubKey1);
        assertEq(address(guard), guardAddr);
        vm.prank(safeAddr);
        safe.setGuard(guardAddr);

        // Verify Safe EIP-712 tx0Hash matches off-chain precomputed hash
        bytes32 computedHash = safe.getTransactionHash(
            recipient, 1 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), 0
        );
        assertEq(computedHash, tx0Hash);

        // 1. Compromised ECDSA owner tries to execute WITHOUT leanSPHINCS approval -> REVERTS!
        bytes memory ecdsaSig = _signEcdsa(ECDSA_PK1, tx0Hash);
        vm.expectRevert(abi.encodeWithSelector(HybridPQAISafeGuard.SafeTxNotPqApproved.selector, tx0Hash));
        safe.execTransaction(
            recipient, 1 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ecdsaSig
        );

        // 2. Compromised ECDSA owner tries to remove the guard (setGuard(0)) -> ALSO BLOCKED!
        bytes memory removeGuardCall = abi.encodeCall(MockSafeV141.setGuard, (address(0)));
        bytes32 removeHash = safe.getTransactionHash(
            safeAddr, 0, removeGuardCall, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), 0
        );
        vm.expectRevert(abi.encodeWithSelector(HybridPQAISafeGuard.SafeTxNotPqApproved.selector, removeHash));
        safe.execTransaction(
            safeAddr,
            0,
            removeGuardCall,
            ISafeMinimal.Operation.Call,
            0,
            0,
            0,
            address(0),
            payable(address(0)),
            _signEcdsa(ECDSA_PK1, removeHash)
        );

        // 3. Operator submits leanSPHINCS approval for tx0Hash, then executes Safe tx -> SUCCEEDS!
        {
            bytes memory pqSigLocal = pqSigGuardTx0;
            uint256 g0 = gasleft();
            guard.approveSafeTx(tx0Hash, pqSigLocal);
            console2.log("HybridPQAISafeGuard.approveSafeTx gas:", g0 - gasleft());
        }

        assertTrue(guard.approvedSafeTx(tx0Hash));

        uint256 balBefore = recipient.balance;
        safe.execTransaction(
            recipient, 1 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ecdsaSig
        );
        assertEq(recipient.balance - balBefore, 1 ether);
        assertEq(safe.nonce(), 1);
        // Approval is consumed immediately on execution
        assertFalse(guard.approvedSafeTx(tx0Hash));
    }

    function test_safeErc1271V0ContractSignatureWithHybridPQAIAccount() public {
        // Deploy HybridPQAIAccount as the Safe's contract owner
        vm.prank(hybridDeployer);
        HybridPQAIAccount hybridOwner = new HybridPQAIAccount(ecdsaOwner1, pqPubKey1);
        assertEq(address(hybridOwner), hybridOwnerAddr);

        vm.prank(safeDeployer);
        MockSafeV141 safe = new MockSafeV141(hybridOwnerAddr);
        assertEq(address(safe), safeAddr);
        vm.deal(safeAddr, 2 ether);

        // Encode Safe v1.4.1 v=0 contract signature (ECDSA + leanSPHINCS over domain-separated erc1271Digest):
        bytes32 erc1271Digest = hybridOwner.erc1271Digest(tx0Hash);
        bytes memory dualSig = bytes.concat(_signEcdsa(ECDSA_PK1, erc1271Digest), pqSigErc1271Tx0);
        bytes memory safeV0Sig = abi.encodePacked(
            bytes32(uint256(uint160(hybridOwnerAddr))),
            bytes32(uint256(65)),
            uint8(0),
            bytes32(dualSig.length),
            dualSig
        );

        uint256 balBefore = recipient.balance;
        uint256 g0 = gasleft();
        safe.execTransaction(
            recipient, 1 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safeV0Sig
        );
        uint256 execGas = g0 - gasleft();
        console2.log("Safe v1.4.1 execTransaction (v=0 HybridPQAIAccount ECDSA+leanSPHINCS) gas:", execGas);

        assertEq(recipient.balance - balBefore, 1 ether);
        assertEq(safe.nonce(), 1);
    }

    function test_rotatePqPubKeyInstantlyRevokesStalePreApprovals() public {
        vm.prank(safeDeployer);
        MockSafeV141 safe = new MockSafeV141(ecdsaOwner1);
        vm.deal(safeAddr, 2 ether);

        vm.prank(guardDeployer);
        HybridPQAISafeGuard guard = new HybridPQAISafeGuard(safeAddr, pqPubKey1);

        vm.startPrank(safeAddr);
        safe.enableModule(moduleAddr);
        safe.setGuard(guardAddr);
        safe.setModuleGuard(guardAddr);
        vm.stopPrank();

        // Pre-approve BOTH a Safe tx and a Module tx under old pqPubKey1
        guard.approveSafeTx(tx0Hash, pqSigGuardTx0);
        guard.approveModuleTx(moduleTx0Hash, pqSigModuleTx0);
        assertTrue(guard.approvedSafeTx(tx0Hash));
        assertTrue(guard.approvedModuleTx(moduleTx0Hash));

        // Rotate pqPubKey1 -> pqPubKey2 (called by Safe + signed by pqPubKey1)
        vm.prank(safeAddr);
        guard.rotatePqPubKey(pqPubKey2, pqSigRotateGuard0);
        assertEq(guard.pqPubKey(), pqPubKey2);
        assertEq(guard.rotationNonce(), 1);

        // Both stale pre-approvals are IMMEDIATELY revoked in O(1) via epoch bump!
        assertFalse(guard.approvedSafeTx(tx0Hash));
        assertFalse(guard.approvedModuleTx(moduleTx0Hash));

        bytes memory ecdsaSig = _signEcdsa(ECDSA_PK1, tx0Hash);
        vm.expectRevert(abi.encodeWithSelector(HybridPQAISafeGuard.SafeTxNotPqApproved.selector, tx0Hash));
        safe.execTransaction(
            recipient, 1 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ecdsaSig
        );

        vm.prank(moduleAddr);
        vm.expectRevert(abi.encodeWithSelector(HybridPQAISafeGuard.ModuleTxNotPqApproved.selector, moduleTx0Hash));
        safe.execTransactionFromModule(recipient, 0.5 ether, "", ISafeMinimal.Operation.Call);
    }
}
