// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {HybridPQAI7702} from "../src/HybridPQAI7702.sol";

contract HybridPQAI7702Test is Test {
    using stdJson for string;

    uint256 internal constant EOA_PK = 0x77027702;
    bytes32 internal constant EXPECTED_ERC7201_SLOT =
        0x720288e5014878b97ec75c577e400d5bdd8570ec0983bd009300349870489d00;

    HybridPQAI7702 internal impl;
    address payable internal eoa;
    address internal recipient;
    uint256 internal deadline;
    bytes32 internal pqPubKey1;
    bytes32 internal pqPubKey2;
    bytes32 internal erc1271Hash;
    bytes internal pqSigExecute0;
    bytes internal pqSigRotate1;
    bytes internal pqSigErc1271;
    bytes internal pqSigConfusedErc1271;
    bytes internal pqSigSelfCall;

    function setUp() public {
        string memory json = vm.readFile("test/vectors/eip7702.json");
        eoa = payable(json.readAddress(".eoa"));
        recipient = json.readAddress(".recipient");
        deadline = json.readUint(".deadline");
        pqPubKey1 = json.readBytes32(".pqPubKey1");
        pqPubKey2 = json.readBytes32(".pqPubKey2");
        erc1271Hash = json.readBytes32(".erc1271Hash");
        pqSigExecute0 = json.readBytes(".pqSigExecute0");
        pqSigRotate1 = json.readBytes(".pqSigRotate1");
        pqSigErc1271 = json.readBytes(".pqSigErc1271");
        pqSigConfusedErc1271 = json.readBytes(".pqSigConfusedErc1271");
        pqSigSelfCall = json.readBytes(".pqSigSelfCall");

        assertEq(vm.addr(EOA_PK), eoa);
        impl = new HybridPQAI7702();

        // Attach real EIP-7702 delegation designator to `eoa`
        vm.signAndAttachDelegation(address(impl), EOA_PK);
        vm.deal(eoa, 5 ether);
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _sampleBatch() internal view returns (HybridPQAI7702.Call[] memory calls) {
        calls = new HybridPQAI7702.Call[](2);
        calls[0] = HybridPQAI7702.Call({to: recipient, value: 0.25 ether, data: ""});
        calls[1] = HybridPQAI7702.Call({to: recipient, value: 0.75 ether, data: ""});
    }

    function test_erc7201SlotAndFrontRunProofInitialize() public {
        // Verify ERC-7201 formula matches constant slot
        bytes32 computed =
            keccak256(abi.encode(uint256(keccak256("lean-sphincs-evm.HybridPQAI7702.v1")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(computed, EXPECTED_ERC7201_SLOT);

        // Attacker cannot front-run initialize() on the delegated EOA
        vm.prank(address(0xBAD));
        vm.expectRevert(HybridPQAI7702.OnlySelf.selector);
        HybridPQAI7702(eoa).initialize(pqPubKey1);

        // EOA initializes itself (as in the EIP-7702 Type-4 tx)
        vm.prank(eoa);
        HybridPQAI7702(eoa).initialize(pqPubKey1);
        assertEq(HybridPQAI7702(eoa).pqPubKey(), pqPubKey1);
        assertEq(vm.load(eoa, EXPECTED_ERC7201_SLOT), pqPubKey1);

        // Re-initialization reverts
        vm.prank(eoa);
        vm.expectRevert(HybridPQAI7702.AlreadyInitialized.selector);
        HybridPQAI7702(eoa).initialize(pqPubKey2);
    }

    function test_relayedPqBatchExecuteAndRotateEndToEnd() public {
        vm.prank(eoa);
        HybridPQAI7702(eoa).initialize(pqPubKey1);

        HybridPQAI7702.Call[] memory calls = _sampleBatch();
        uint256 balBefore = recipient.balance;

        // Permissionless relayer executes batch using ONLY leanSPHINCS (no new EOA ECDSA tx!)
        address relayer = address(0x123456);
        vm.prank(relayer);
        HybridPQAI7702(eoa).execute(calls, deadline, pqSigExecute0);

        assertEq(recipient.balance - balBefore, 1 ether);
        assertEq(HybridPQAI7702(eoa).executionNonce(), 1);

        // Replay of the exact same PQ execute signature reverts (nonce advanced!)
        vm.prank(relayer);
        vm.expectRevert(HybridPQAI7702.InvalidPqSignature.selector);
        HybridPQAI7702(eoa).execute(calls, deadline, pqSigExecute0);

        // Expired deadline reverts before verification
        vm.warp(deadline + 1);
        vm.expectRevert(abi.encodeWithSelector(HybridPQAI7702.Expired.selector, deadline, deadline + 1));
        HybridPQAI7702(eoa).execute(calls, deadline, pqSigExecute0);
        vm.warp(1);

        // Rotate PQ pubkey: relayer blocked (requires msg.sender == eoa AND leanSPHINCS)
        vm.prank(relayer);
        vm.expectRevert(HybridPQAI7702.OnlySelf.selector);
        HybridPQAI7702(eoa).rotatePqPubKey(pqPubKey2, deadline, pqSigRotate1);

        // EOA + valid leanSPHINCS rotates PQ pubkey
        vm.prank(eoa);
        HybridPQAI7702(eoa).rotatePqPubKey(pqPubKey2, deadline, pqSigRotate1);
        assertEq(HybridPQAI7702(eoa).pqPubKey(), pqPubKey2);
        assertEq(HybridPQAI7702(eoa).executionNonce(), 2);
    }

    function test_erc1271DualSignatureAndCrossDomainProtection() public {
        // Uninitialized delegated EOA rejects ERC-1271
        bytes memory dummySig = new bytes(HybridPQAI7702(eoa).DUAL_SIG_SIZE());
        assertEq(HybridPQAI7702(eoa).isValidSignature(erc1271Hash, dummySig), bytes4(0xffffffff));

        vm.prank(eoa);
        HybridPQAI7702(eoa).initialize(pqPubKey1);

        // Valid dual ECDSA (from EOA) + leanSPHINCS over domain-separated erc1271Digest succeeds
        bytes32 digest = HybridPQAI7702(eoa).erc1271Digest(erc1271Hash);
        bytes memory dualSig = bytes.concat(_signEcdsa(EOA_PK, digest), pqSigErc1271);

        uint256 g0 = gasleft();
        bytes4 magic = HybridPQAI7702(eoa).isValidSignature(erc1271Hash, dualSig);
        console2.log("HybridPQAI7702.isValidSignature (ECDSA + leanSPHINCS) gas:", g0 - gasleft());
        assertEq(magic, HybridPQAI7702(eoa).ERC1271_MAGIC_VALUE());

        // Cross-domain confusion: ERC-1271 signing `executeDigest` CANNOT invoke `execute`!
        HybridPQAI7702.Call[] memory calls = _sampleBatch();
        bytes32 execDigest = HybridPQAI7702(eoa).executeDigest(calls, 0, deadline);
        bytes32 wrapped = HybridPQAI7702(eoa).erc1271Digest(execDigest);
        bytes memory confusedDual = bytes.concat(_signEcdsa(EOA_PK, wrapped), pqSigConfusedErc1271);
        assertEq(HybridPQAI7702(eoa).isValidSignature(execDigest, confusedDual), HybridPQAI7702(eoa).ERC1271_MAGIC_VALUE());

        vm.expectRevert(HybridPQAI7702.InvalidPqSignature.selector);
        HybridPQAI7702(eoa).execute(calls, deadline, pqSigConfusedErc1271);

        // Cross-chain replay of ERC-1271 rejected
        vm.chainId(1);
        assertEq(HybridPQAI7702(eoa).isValidSignature(erc1271Hash, dualSig), bytes4(0xffffffff));
    }

    function test_legacyIsValidSignatureForSafeV141() public {
        HybridPQAI7702.Call[] memory calls = _sampleBatch();
        bytes memory data = abi.encode(
            HybridPQAI7702(eoa).EXECUTE_TYPEHASH(),
            block.chainid,
            eoa,
            uint256(0),
            deadline,
            HybridPQAI7702(eoa).hashCalls(calls)
        );
        bytes32 dataHash = keccak256(data);
        assertEq(dataHash, HybridPQAI7702(eoa).executeDigest(calls, 0, deadline));
        bytes memory dualSig =
            bytes.concat(_signEcdsa(EOA_PK, HybridPQAI7702(eoa).erc1271Digest(dataHash)), pqSigConfusedErc1271);

        // Uninitialized delegated EOA rejects legacy ERC-1271
        assertEq(HybridPQAI7702(eoa).isValidSignature(data, dualSig), bytes4(0xffffffff));

        vm.prank(eoa);
        HybridPQAI7702(eoa).initialize(pqPubKey1);

        assertEq(HybridPQAI7702(eoa).isValidSignature(data, dualSig), HybridPQAI7702(eoa).LEGACY_ERC1271_MAGIC_VALUE());
        assertEq(HybridPQAI7702(eoa).isValidSignature(dataHash, dualSig), HybridPQAI7702(eoa).ERC1271_MAGIC_VALUE());

        bytes memory otherData = bytes.concat(data);
        otherData[0] = bytes1(uint8(otherData[0]) ^ 0x01);
        assertEq(HybridPQAI7702(eoa).isValidSignature(otherData, dualSig), bytes4(0xffffffff));
        assertEq(HybridPQAI7702(eoa).isValidSignature(data, pqSigConfusedErc1271), bytes4(0xffffffff));
    }

    function test_executeRejectsSelfCall() public {
        vm.prank(eoa);
        HybridPQAI7702(eoa).initialize(pqPubKey1);

        HybridPQAI7702.Call[] memory selfCalls = new HybridPQAI7702.Call[](1);
        selfCalls[0] = HybridPQAI7702.Call({to: eoa, value: 0, data: ""});

        // Even with a valid leanSPHINCS signature, execute MUST reject self-calls so a
        // PQ-only relayer cannot satisfy `msg.sender == address(this)` on dual-auth methods.
        vm.expectRevert(HybridPQAI7702.SelfCallNotAllowed.selector);
        HybridPQAI7702(eoa).execute(selfCalls, deadline, pqSigSelfCall);
        assertEq(HybridPQAI7702(eoa).executionNonce(), 0);
    }
}
