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

    // Independent external vectors from 0age/slh-dsa-keccak-256s (MIT): Go signer + Rust/OpenCL signer
    bytes32 internal goPkSeed;
    bytes32 internal goPkRoot;
    bytes32 internal goHash;
    bytes internal goSig;

    bytes32 internal rustPkSeed;
    bytes32 internal rustPkRoot;
    bytes32 internal rustHash;
    bytes internal rustSig;

    function setUp() public {
        verifier = new SlhDsaKeccak256sVerifierContract();
        string memory json = vm.readFile("test/vectors/slh_dsa_256s.json");
        pkSeed = json.readBytes32(".pkSeed");
        pkRoot = json.readBytes32(".pkRoot");
        message = json.readBytes32(".message");
        signature = json.readBytes(".signature");
        assertEq(signature.length, SlhDsaKeccak256sVerifier.SIG_SIZE);

        string memory goJson = vm.readFile("test/vectors/zeroage_go_vector.json");
        goPkSeed = goJson.readBytes32(".publicSeed");
        goPkRoot = goJson.readBytes32(".publicRoot");
        goHash = goJson.readBytes32(".hash");
        goSig = goJson.readBytes(".signature");
        assertEq(goSig.length, SlhDsaKeccak256sVerifier.SIG_SIZE);

        string memory rustJson = vm.readFile("test/vectors/zeroage_rust_vector.json");
        rustPkSeed = rustJson.readBytes32(".publicSeed");
        rustPkRoot = rustJson.readBytes32(".publicRoot");
        rustHash = rustJson.readBytes32(".hash");
        rustSig = rustJson.readBytes(".signature");
        assertEq(rustSig.length, SlhDsaKeccak256sVerifier.SIG_SIZE);
    }

    function test_validSlhDsaKeccak256sAndGas() public view {
        bytes memory sigLocal = signature;
        uint256 g0 = gasleft();
        bool ok = verifier.verify(pkSeed, pkRoot, message, sigLocal);
        uint256 gasUsed = g0 - gasleft();

        assertTrue(ok);
        console2.log("SLH-DSA-Keccak-256s (C99 vector) external verify gas:", gasUsed);
    }

    function test_crossVerifyZeroAgeGoAndRustVectors() public view {
        bytes memory goSigLocal = goSig;
        uint256 g0 = gasleft();
        bool okGo = verifier.verify(goPkSeed, goPkRoot, goHash, goSigLocal);
        uint256 gasGo = g0 - gasleft();
        assertTrue(okGo, "0age Go signer vector failed");
        console2.log("SLH-DSA-Keccak-256s (0age Go vector) external verify gas:", gasGo);

        bytes memory rustSigLocal = rustSig;
        uint256 g1 = gasleft();
        bool okRust = verifier.verify(rustPkSeed, rustPkRoot, rustHash, rustSigLocal);
        uint256 gasRust = g1 - gasleft();
        assertTrue(okRust, "0age Rust/OpenCL signer vector failed");
        console2.log("SLH-DSA-Keccak-256s (0age Rust vector) external verify gas:", gasRust);

        // Cross-key / tampered checks on independent vectors
        assertFalse(verifier.verify(goPkSeed, goPkRoot, rustHash, goSigLocal));
        assertFalse(verifier.verify(rustPkSeed, rustPkRoot, goHash, goSigLocal));
        assertFalse(verifier.verify(rustPkSeed, rustPkRoot, goHash, rustSigLocal));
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
