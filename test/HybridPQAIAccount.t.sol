// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {HybridPQAIAccount} from "../src/HybridPQAIAccount.sol";

contract HybridPQAIAccountTest is Test {
    using stdJson for string;

    uint256 internal constant ECDSA_PK1 = 0xA11CE;
    uint256 internal constant ECDSA_PK2 = 0xB0B;
    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    HybridPQAIAccount internal account;
    address internal deployer;
    address internal expectedAccountAddr;
    address internal attacker;
    address internal owner1;
    address internal owner2;
    bytes32 internal pqPubKey1;
    bytes32 internal pqPubKey2;
    bytes32 internal txHash1;
    bytes32 internal txHash2;
    bytes internal pqSigMsg1;
    bytes internal pqSigRotateEcdsa;
    bytes internal pqSigRotatePq;
    bytes internal pqSigMsg2;
    bytes internal pqSigConfusedErc1271;

    function setUp() public {
        string memory json = vm.readFile("test/vectors/hybrid_account.json");
        deployer = json.readAddress(".deployer");
        expectedAccountAddr = json.readAddress(".account");
        attacker = json.readAddress(".attacker");
        owner1 = json.readAddress(".ecdsaOwner1");
        owner2 = json.readAddress(".ecdsaOwner2");
        pqPubKey1 = json.readBytes32(".pqPubKey1");
        pqPubKey2 = json.readBytes32(".pqPubKey2");
        txHash1 = json.readBytes32(".txHash1");
        txHash2 = json.readBytes32(".txHash2");
        pqSigMsg1 = json.readBytes(".pqSigMsg1");
        pqSigRotateEcdsa = json.readBytes(".pqSigRotateEcdsa");
        pqSigRotatePq = json.readBytes(".pqSigRotatePq");
        pqSigMsg2 = json.readBytes(".pqSigMsg2");
        pqSigConfusedErc1271 = json.readBytes(".pqSigConfusedErc1271");

        assertEq(vm.addr(ECDSA_PK1), owner1, "owner1 mismatch");
        assertEq(vm.addr(ECDSA_PK2), owner2, "owner2 mismatch");
        assertEq(block.chainid, 31337, "expected default Foundry chainid 31337");

        vm.prank(deployer);
        account = new HybridPQAIAccount(owner1, pqPubKey1);
        assertEq(address(account), expectedAccountAddr, "CREATE address mismatch");
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_constructorRejectsZeroKeys() public {
        vm.expectRevert(HybridPQAIAccount.ZeroEcdsaOwner.selector);
        new HybridPQAIAccount(address(0), pqPubKey1);

        vm.expectRevert(HybridPQAIAccount.ZeroPqPubKey.selector);
        new HybridPQAIAccount(owner1, bytes32(0));
    }

    function test_isValidSignatureDualSuccess() public view {
        bytes32 digest = account.erc1271Digest(txHash1);
        bytes memory dualSig = bytes.concat(_signEcdsa(ECDSA_PK1, digest), pqSigMsg1);

        uint256 g0 = gasleft();
        bytes4 magic = account.isValidSignature(txHash1, dualSig);
        uint256 gasUsed = g0 - gasleft();

        assertEq(magic, account.ERC1271_MAGIC_VALUE());
        console2.log("HybridPQAIAccount.isValidSignature (ECDSA + leanSPHINCS) gas:", gasUsed);
    }

    function test_crossDomainConfusionErc1271CannotRotateEcdsa() public {
        // Suppose a malicious dApp tricks the signer into ERC-1271-signing a raw hash
        // that equals `account.rotateEcdsaDigest(attacker, 0)`.
        bytes32 maliciousHash = account.rotateEcdsaDigest(attacker, 0);
        bytes32 erc1271Wrapped = account.erc1271Digest(maliciousHash);
        bytes memory dualSig = bytes.concat(_signEcdsa(ECDSA_PK1, erc1271Wrapped), pqSigConfusedErc1271);

        // The ERC-1271 signature itself is valid for `maliciousHash`...
        assertEq(account.isValidSignature(maliciousHash, dualSig), account.ERC1271_MAGIC_VALUE());

        // ...but extracting `pqSigConfusedErc1271` and passing it to `rotateEcdsaOwner` MUST REVERT
        // because `isValidSignature` domain-separates with `ERC1271_TYPEHASH`!
        vm.expectRevert(HybridPQAIAccount.InvalidPqSignature.selector);
        account.rotateEcdsaOwner(attacker, pqSigConfusedErc1271);
        assertEq(account.ecdsaOwner(), owner1);
    }

    function test_legacyIsValidSignatureForSafeV141() public view {
        // Safe v1.3.0 / v1.4.1 pass the hash preimage to `isValidSignature(bytes,bytes)`;
        // reuse the vector signed over `erc1271Digest(keccak256(data))`.
        bytes memory data =
            abi.encode(account.ROTATE_ECDSA_TYPEHASH(), block.chainid, address(account), uint256(0), attacker);
        bytes32 dataHash = keccak256(data);
        assertEq(dataHash, account.rotateEcdsaDigest(attacker, 0));
        bytes memory dualSig =
            bytes.concat(_signEcdsa(ECDSA_PK1, account.erc1271Digest(dataHash)), pqSigConfusedErc1271);

        assertEq(account.isValidSignature(data, dualSig), account.LEGACY_ERC1271_MAGIC_VALUE());
        assertEq(account.isValidSignature(dataHash, dualSig), account.ERC1271_MAGIC_VALUE());

        bytes memory otherData = bytes.concat(data);
        otherData[0] = bytes1(uint8(otherData[0]) ^ 0x01);
        assertEq(account.isValidSignature(otherData, dualSig), bytes4(0xffffffff));
        assertEq(account.isValidSignature(data, pqSigConfusedErc1271), bytes4(0xffffffff));
    }

    function test_isValidSignatureRejectsCrossChainReplay() public {
        bytes32 digestOn31337 = account.erc1271Digest(txHash1);
        bytes memory dualSig = bytes.concat(_signEcdsa(ECDSA_PK1, digestOn31337), pqSigMsg1);
        assertEq(account.isValidSignature(txHash1, dualSig), account.ERC1271_MAGIC_VALUE());

        vm.chainId(1);
        assertEq(account.isValidSignature(txHash1, dualSig), bytes4(0xffffffff));
    }

    function test_isValidSignatureRejectsValidEcdsaWithBadPq() public view {
        bytes32 digest = account.erc1271Digest(txHash1);
        bytes memory badPq = bytes.concat(pqSigMsg1);
        badPq[42] = bytes1(uint8(badPq[42]) ^ 0x01);
        bytes memory dualSig = bytes.concat(_signEcdsa(ECDSA_PK1, digest), badPq);

        assertEq(account.isValidSignature(txHash1, dualSig), bytes4(0xffffffff));
    }

    function test_isValidSignatureRejectsValidPqWithWrongEcdsaFailFast() public view {
        bytes32 digest = account.erc1271Digest(txHash1);
        bytes memory dualSig = bytes.concat(_signEcdsa(ECDSA_PK2, digest), pqSigMsg1);

        uint256 g0 = gasleft();
        bytes4 magic = account.isValidSignature(txHash1, dualSig);
        uint256 gasUsed = g0 - gasleft();

        assertEq(magic, bytes4(0xffffffff));
        assertLt(gasUsed, 25_000, "ECDSA failure should fail fast before running leanSPHINCS");
        console2.log("HybridPQAIAccount.isValidSignature fail-fast bad ECDSA gas:", gasUsed);
    }

    function test_isValidSignatureRejectsHighSEcdsaMalleability() public view {
        bytes32 digest = account.erc1271Digest(txHash1);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_PK1, digest);
        uint8 malleableV = v == 27 ? 28 : 27;
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        bytes memory malleableDualSig = bytes.concat(abi.encodePacked(r, highS, malleableV), pqSigMsg1);

        assertEq(account.isValidSignature(txHash1, malleableDualSig), bytes4(0xffffffff));
    }

    function test_isValidSignatureRejectsEcdsaOnlyOrPqOnly() public view {
        bytes32 digest = account.erc1271Digest(txHash1);
        assertEq(account.isValidSignature(txHash1, _signEcdsa(ECDSA_PK1, digest)), bytes4(0xffffffff));
        assertEq(account.isValidSignature(txHash1, pqSigMsg1), bytes4(0xffffffff));
    }

    function test_bunkerModeRotateEcdsaAndThenRotatePqEndToEnd() public {
        // Step 1: Rotate ECDSA owner from owner1 -> owner2 using ONLY leanSPHINCS (bunker mode!)
        vm.expectEmit(true, true, true, true);
        emit HybridPQAIAccount.EcdsaOwnerRotated(owner1, owner2, 0);
        account.rotateEcdsaOwner(owner2, pqSigRotateEcdsa);

        assertEq(account.ecdsaOwner(), owner2);
        assertEq(account.rotationNonce(), 1);

        // Replay of the exact same PQ rotation signature MUST revert (nonce advanced!)
        vm.expectRevert(HybridPQAIAccount.InvalidPqSignature.selector);
        account.rotateEcdsaOwner(owner2, pqSigRotateEcdsa);

        bytes32 digest1 = account.erc1271Digest(txHash1);
        // Old ECDSA owner1 is now rejected even with valid PQ sig
        bytes memory oldDual = bytes.concat(_signEcdsa(ECDSA_PK1, digest1), pqSigMsg1);
        assertEq(account.isValidSignature(txHash1, oldDual), bytes4(0xffffffff));

        // New ECDSA owner2 + existing PQ key1 succeeds!
        bytes memory rotatedDual = bytes.concat(_signEcdsa(ECDSA_PK2, digest1), pqSigMsg1);
        assertEq(account.isValidSignature(txHash1, rotatedDual), account.ERC1271_MAGIC_VALUE());

        // Step 2: Rotate PQ pubkey from pqPubKey1 -> pqPubKey2 (requires BOTH owner2 ECDSA + pqPubKey1)
        bytes32 rotPqDigest = account.rotatePqDigest(pqPubKey2, 1);

        // ECDSA from wrong owner1 fails
        bytes memory badRotPqDual = bytes.concat(_signEcdsa(ECDSA_PK1, rotPqDigest), pqSigRotatePq);
        vm.expectRevert(HybridPQAIAccount.InvalidDualSignature.selector);
        account.rotatePqPubKey(pqPubKey2, badRotPqDual);

        // Valid owner2 ECDSA + valid pqPubKey1 succeeds!
        bytes memory goodRotPqDual = bytes.concat(_signEcdsa(ECDSA_PK2, rotPqDigest), pqSigRotatePq);
        vm.expectEmit(true, true, true, true);
        emit HybridPQAIAccount.PqPubKeyRotated(pqPubKey1, pqPubKey2, 1);
        account.rotatePqPubKey(pqPubKey2, goodRotPqDual);

        assertEq(account.pqPubKey(), pqPubKey2);
        assertEq(account.rotationNonce(), 2);

        // Step 3: Old PQ key1 is now rejected; new owner2 + new pqPubKey2 verifies fresh txHash2!
        assertEq(account.isValidSignature(txHash1, rotatedDual), bytes4(0xffffffff));

        bytes32 digest2 = account.erc1271Digest(txHash2);
        bytes memory freshDual = bytes.concat(_signEcdsa(ECDSA_PK2, digest2), pqSigMsg2);
        assertEq(account.isValidSignature(txHash2, freshDual), account.ERC1271_MAGIC_VALUE());
    }

    function test_rotateRejectsZeroTarget() public {
        vm.expectRevert(HybridPQAIAccount.ZeroEcdsaOwner.selector);
        account.rotateEcdsaOwner(address(0), pqSigRotateEcdsa);

        vm.expectRevert(HybridPQAIAccount.ZeroPqPubKey.selector);
        account.rotatePqPubKey(bytes32(0), bytes.concat(_signEcdsa(ECDSA_PK1, txHash1), pqSigMsg1));
    }

    function test_rotateEcdsaRejectsWrongChainId() public {
        vm.chainId(1);
        vm.expectRevert(HybridPQAIAccount.InvalidPqSignature.selector);
        account.rotateEcdsaOwner(owner2, pqSigRotateEcdsa);
    }
}
