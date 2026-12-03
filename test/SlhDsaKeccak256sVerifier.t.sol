// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SlhDsaKeccak256sVerifier} from "../src/SlhDsaKeccak256sVerifier.sol";
import {SlhDsaKeccak256sVerifierContract} from "../src/SlhDsaKeccak256sVerifierContract.sol";

contract SlhDsaKeccak256sVerifierTest is Test {
    using stdJson for string;

    SlhDsaKeccak256sVerifierContract internal verifier;
    bytes32 internal pkSeed;
    bytes32 internal pkRoot;
    bytes32 internal message;
    bytes internal signature;

    function setUp() public {
        verifier = new SlhDsaKeccak256sVerifierContract();
        string memory json = vm.readFile("test/vectors/slh_dsa_256s.json");
        pkSeed = json.readBytes32(".pkSeed");
        pkRoot = json.readBytes32(".pkRoot");
        message = json.readBytes32(".message");
        signature = json.readBytes(".signature");
        assertEq(signature.length, SlhDsaKeccak256sVerifier.SIG_SIZE);
    }

    function test_validSlhDsaKeccak256sAndGas() public view {
        bytes memory sigLocal = signature;
        uint256 g0 = gasleft();
        bool ok = verifier.verify(pkSeed, pkRoot, message, sigLocal);
        uint256 gasUsed = g0 - gasleft();

        assertTrue(ok);
        console2.log("SLH-DSA-Keccak-256s (n=32, 29,792B) external verify gas:", gasUsed);
    }

    function test_rejectsWrongMessageAndWrongKey() public view {
        bytes memory sigLocal = signature;
        assertFalse(verifier.verify(pkSeed, pkRoot, message ^ bytes32(uint256(1)), sigLocal));
        assertFalse(verifier.verify(pkSeed ^ bytes32(uint256(1)), pkRoot, message, sigLocal));
        assertFalse(verifier.verify(pkSeed, pkRoot ^ bytes32(uint256(1)), message, sigLocal));
    }

    function test_rejectsBadLength() public view {
        bytes memory shortSig = new bytes(SlhDsaKeccak256sVerifier.SIG_SIZE - 1);
        assertFalse(verifier.verify(pkSeed, pkRoot, message, shortSig));
    }

    function testFuzz_singleBitFlipInSignatureFails(uint256 byteIdx, uint8 bitIdx) public view {
        byteIdx = bound(byteIdx, 0, SlhDsaKeccak256sVerifier.SIG_SIZE - 1);
        bitIdx = uint8(bound(bitIdx, 0, 7));

        bytes memory mutated = bytes.concat(signature);
        mutated[byteIdx] = bytes1(uint8(mutated[byteIdx]) ^ uint8(1 << bitIdx));

        assertFalse(verifier.verify(pkSeed, pkRoot, message, mutated));
    }
}
