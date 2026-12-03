// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {LeanSphincsVerifier} from "../src/LeanSphincsVerifier.sol";
import {LeanSphincsVerifierContract} from "../src/LeanSphincsVerifierContract.sol";

contract LeanSphincsVerifierTest is Test {
    using stdJson for string;

    struct EthLibVector {
        string name;
        bytes publicKey;
        bytes message;
        bytes signature;
        bool expectedValid;
        bool expectedNull;
    }

    LeanSphincsVerifierContract internal verifier;
    EthLibVector[] internal vectors;

    function setUp() public {
        verifier = new LeanSphincsVerifierContract();
        string memory json = vm.readFile("test/vectors/ethlib_verify.json");
        uint256 count = 26;
        for (uint256 i = 0; i < count; i++) {
            string memory prefix = string.concat(".cases[", vm.toString(i), "]");
            vectors.push(
                EthLibVector({
                    name: json.readString(string.concat(prefix, ".name")),
                    publicKey: json.readBytes(string.concat(prefix, ".publicKey")),
                    message: json.readBytes(string.concat(prefix, ".message")),
                    signature: json.readBytes(string.concat(prefix, ".signature")),
                    expectedValid: json.readBool(string.concat(prefix, ".expectedValid")),
                    expectedNull: json.readBool(string.concat(prefix, ".expectedNull"))
                })
            );
        }
        assertEq(vectors.length, 26, "Expected all 26 EthLib verify vectors");
    }

    function test_allEthLibVerifyVectors() public view {
        uint256 validCount;
        uint256 invalidCount;
        uint256 nullCount;

        for (uint256 i = 0; i < vectors.length; i++) {
            EthLibVector memory v = vectors[i];
            uint256 gasBefore = gasleft();
            bool rawResult = verifier.verifyRaw(v.publicKey, v.message, v.signature);
            uint256 gasUsed = gasBefore - gasleft();

            assertEq(rawResult, v.expectedValid, string.concat("verifyRaw mismatch on ", v.name));

            if (v.expectedValid) {
                validCount++;
                console2.log(string.concat("[VALID] ", v.name, " verifyRaw gas:"), gasUsed);
            } else if (v.expectedNull) {
                nullCount++;
            } else {
                invalidCount++;
            }

            // For well-formed 32B pk / 32B msg inputs, also verify the typed `verify(bytes32,bytes32,bytes)` entrypoint.
            if (v.publicKey.length == 32 && v.message.length == 32) {
                bytes32 pk = bytes32(v.publicKey);
                bytes32 msgHash = bytes32(v.message);
                uint256 typedBefore = gasleft();
                bool typedResult = verifier.verify(pk, msgHash, v.signature);
                uint256 typedGas = typedBefore - gasleft();
                assertEq(typedResult, v.expectedValid, string.concat("verify mismatch on ", v.name));
                if (v.expectedValid) {
                    console2.log(string.concat("[VALID] ", v.name, " verify(bytes32) gas:"), typedGas);
                }
            }
        }

        assertEq(validCount, 3, "Expected 3 valid KAT vectors");
        assertEq(invalidCount, 19, "Expected 19 invalid-sig KAT vectors");
        assertEq(nullCount, 4, "Expected 4 bad-length KAT vectors");
    }

    function test_gasKnownAnswerValid() public view {
        EthLibVector memory v = _findVector("verify_valid_known_answer");
        bytes32 pk = bytes32(v.publicKey);
        bytes32 msgHash = bytes32(v.message);

        uint256 g0 = gasleft();
        bool ok = verifier.verify(pk, msgHash, v.signature);
        uint256 gasUsed = g0 - gasleft();

        assertTrue(ok);
        console2.log("External verify(bytes32,bytes32,bytes) gas (known_answer):", gasUsed);
    }

    function test_gasZeroMessageValid() public view {
        EthLibVector memory v = _findVector("verify_valid_zero_message");
        bytes32 pk = bytes32(v.publicKey);
        bytes32 msgHash = bytes32(v.message);

        uint256 g0 = gasleft();
        bool ok = verifier.verify(pk, msgHash, v.signature);
        uint256 gasUsed = g0 - gasleft();

        assertTrue(ok);
        console2.log("External verify(bytes32,bytes32,bytes) gas (zero_message):", gasUsed);
    }

    function test_gasZeroSeedValid() public view {
        EthLibVector memory v = _findVector("verify_valid_zero_seed");
        bytes32 pk = bytes32(v.publicKey);
        bytes32 msgHash = bytes32(v.message);

        uint256 g0 = gasleft();
        bool ok = verifier.verify(pk, msgHash, v.signature);
        uint256 gasUsed = g0 - gasleft();

        assertTrue(ok);
        console2.log("External verify(bytes32,bytes32,bytes) gas (zero_seed):", gasUsed);
    }

    function testFuzz_singleBitFlipInSignatureFails(uint256 byteIdx, uint8 bitIdx) public view {
        EthLibVector memory v = _findVector("verify_valid_known_answer");
        byteIdx = bound(byteIdx, 0, LeanSphincsVerifier.SIG_SIZE - 1);
        bitIdx = uint8(bound(bitIdx, 0, 7));

        bytes memory mutated = bytes.concat(v.signature);
        mutated[byteIdx] = bytes1(uint8(mutated[byteIdx]) ^ uint8(1 << bitIdx));

        assertFalse(verifier.verify(bytes32(v.publicKey), bytes32(v.message), mutated));
    }

    function testFuzz_singleBitFlipInMessageFails(uint8 bitIdx) public view {
        EthLibVector memory v = _findVector("verify_valid_known_answer");
        bytes32 msgHash = bytes32(v.message) ^ bytes32(uint256(1) << bitIdx);
        assertFalse(verifier.verify(bytes32(v.publicKey), msgHash, v.signature));
    }

    function testFuzz_singleBitFlipInPubKeyFails(uint8 bitIdx) public view {
        EthLibVector memory v = _findVector("verify_valid_known_answer");
        bytes32 pk = bytes32(v.publicKey) ^ bytes32(uint256(1) << bitIdx);
        assertFalse(verifier.verify(pk, bytes32(v.message), v.signature));
    }

    function testFuzz_wrongSignatureLengthReturnsFalse(uint16 len) public view {
        vm.assume(len != LeanSphincsVerifier.SIG_SIZE);
        bytes memory badSig = new bytes(len);
        assertFalse(verifier.verify(bytes32(uint256(1)), bytes32(uint256(2)), badSig));
    }

    function _findVector(string memory target) internal view returns (EthLibVector memory) {
        bytes32 targetHash = keccak256(bytes(target));
        for (uint256 i = 0; i < vectors.length; i++) {
            if (keccak256(bytes(vectors[i].name)) == targetHash) {
                return vectors[i];
            }
        }
        revert("Vector not found");
    }
}
