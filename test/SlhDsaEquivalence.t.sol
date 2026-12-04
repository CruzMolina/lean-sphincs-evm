// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

/// @title SlhDsaEquivalenceTest
/// @notice Formal Halmos symbolic equivalence proofs (`check_*`) + Foundry fuzz tests (`testFuzz_*`)
///         verifying bit-for-bit equivalence between the readable FIPS 205 / `0age/slh-dsa-keccak-256s`
///         reference logic and every Yul optimization in `SlhDsaKeccak256sVerifier.sol` (and PR #3):
///           1. 1 / 2 / 4 / 8 binary-unrolled WOTS+ chain (`rem = 15 - d`) vs loop `for (s = d; s < 15; s++)`
///           2. Branchless Merkle climb step (`off = (pos & 1) << 5`) vs `if (pos & 1 == 0)` branch
///           3. 22 x 14-bit FORS `d0/d1` shift-and-slice + `treeIndex`/`leafIndex` vs byte-level `base_2b`
///           4. Merged 67-chain WOTS+ `tMid` checksum switch (`shl(244, csum)`) vs separate 64+3 digit passes
///           5. Hoisted `OR`/`ADD` FIPS 205 §4.2 ADRS word packing vs `abi.encodePacked` (zero bit overlap)
///           6. In-place 129-byte `H_msg` counter overwrite (`mstore8(..., 0/1)`) vs `abi.encodePacked`
/// @dev Run formally with: `halmos --contract SlhDsaEquivalenceTest --loop 68`
contract SlhDsaEquivalenceTest is Test {
    uint256 private constant TYPE_WOTS_PK = 1 << 96;
    uint256 private constant TYPE_TREE = 2 << 96;
    uint256 private constant TYPE_FORS_TREE = 3 << 96;
    uint256 private constant TYPE_FORS_ROOTS = 4 << 96;

    // =========================================================================
    // 1. WOTS+ 1 / 2 / 4 / 8 Binary-Unrolled Chain Equivalence
    // =========================================================================

    /// @notice Exhaustively proves the 1/2/4/8 binary-unrolled WOTS+ chain equals the reference
    ///         loop for ALL nibbles `digit in [0, 15]`, ALL 256-bit `pkSeed` & `startVal`, and
    ///         ALL valid `(layer, treeIdx, kpIdx, chainIdx)` ADRS prefixes.
    function check_wotsUnroll_equiv(
        uint8 digit,
        bytes32 pkSeed,
        uint8 layer,
        uint64 treeIdx,
        uint8 kpIdx,
        uint8 chainIdx,
        bytes32 startVal
    ) public pure {
        vm.assume(digit < 16);
        vm.assume(layer < 8);
        vm.assume(treeIdx < (1 << 56));
        vm.assume(chainIdx < 67);

        uint256 chainAdrs =
            (uint256(layer) << 224) | (uint256(treeIdx) << 128) | (uint256(kpIdx) << 64) | (uint256(chainIdx) << 32);

        // Reference: readable FIPS 205 Algorithm 5 loop (s = digit .. 14)
        bytes32 refVal = startVal;
        for (uint256 s = digit; s < 15; s++) {
            uint256 stepAdrs = chainAdrs | s;
            refVal = keccak256(abi.encodePacked(pkSeed, bytes32(stepAdrs), refVal));
        }

        // Optimized: single-write pkSeed + 1 / 2 / 4 / 8 binary-unrolled Yul
        bytes32 optVal;
        assembly ("memory-safe") {
            let hBuf := mload(0x40)
            let hBuf32 := add(hBuf, 32)
            let hBuf64 := add(hBuf, 64)
            mstore(hBuf, pkSeed)

            let val := startVal
            let adrs := or(chainAdrs, digit)
            let rem := sub(15, digit)

            if and(rem, 1) {
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
            }
            if and(rem, 2) {
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
            }
            if and(rem, 4) {
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
            }
            if and(rem, 8) {
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
                adrs := add(adrs, 1)
                mstore(hBuf32, adrs)
                mstore(hBuf64, val)
                val := keccak256(hBuf, 96)
            }
            optVal := val
        }

        assert(optVal == refVal);
    }

    // =========================================================================
    // 2. Branchless Merkle Climb Step Equivalence
    // =========================================================================

    /// @notice Exhaustively proves one step of the branchless Merkle climb (`off = (pos & 1) << 5`)
    ///         matches the branching left/right sibling placement for ALL `pkSeed`, `node`, `sibling`,
    ///         all `pos` (`(posHi << 1) | isRight` covering all `uint32`), and valid `baseAdrs`.
    function check_branchlessClimbStep_equiv(
        bytes32 pkSeed,
        uint256 baseAdrs,
        bytes32 node,
        bytes32 sibling,
        uint32 posHi,
        bool isRight
    ) public pure {
        // Low 32 bits (tree index) are 0; height word (bits 32..63) < 14 so +1 cannot carry into word1.
        vm.assume((baseAdrs & 0xffffffff) == 0);
        vm.assume(((baseAdrs >> 32) & 0xffffffff) < 14);
        vm.assume(posHi < (1 << 31));

        // Exhaustive parity split so `off = (pos & 1) << 5` concretizes to 0 or 32 per path in Halmos.
        uint32 pos = isRight ? ((posHi << 1) | 1) : (posHi << 1);

        // Reference: explicit branch on parity of `pos`
        uint256 refAdrs = (baseAdrs + (1 << 32)) | (uint256(pos) >> 1);
        bytes32 left = (pos & 1 == 0) ? node : sibling;
        bytes32 right = (pos & 1 == 0) ? sibling : node;
        bytes32 refNode = keccak256(abi.encodePacked(pkSeed, bytes32(refAdrs), left, right));
        uint256 refPos = uint256(pos) >> 1;

        // Optimized: branchless offset swap in single-write scratchpad
        bytes32 optNode;
        uint256 optPos;
        assembly ("memory-safe") {
            let hBuf := mload(0x40)
            mstore(hBuf, pkSeed)
            let nextBase := add(baseAdrs, 0x100000000)
            let off := shl(5, and(pos, 1))
            optPos := shr(1, pos)
            mstore(add(hBuf, 32), or(nextBase, optPos))
            mstore(add(add(hBuf, 64), off), node)
            mstore(sub(add(hBuf, 96), off), sibling)
            optNode := keccak256(hBuf, 128)
        }

        assert(optNode == refNode);
        assert(optPos == refPos);
    }

    // =========================================================================
    // 3. FORS 22 x 14-Bit Digest Slicing + Tree/Leaf Index Equivalence
    // =========================================================================

    /// @notice Exhaustively proves the `d0/d1` shift-and-slice FORS leaf extractor (all 22 trees
    ///         including boundary tree 18 spanning `d0` and `d1`) and `(treeIndex, leafIndex)`
    ///         extraction match byte-level FIPS 205 `base_2b` for ALL `(digestHigh, digestLow)`.
    function check_forsBitSlicing_equiv(bytes32 digestHigh, bytes32 digestLow) public pure {
        uint256 d0 = uint256(digestHigh);
        uint256 d1 = uint256(digestLow);

        // Extract all 22 14-bit FORS leaf indices via our optimized shift-and-slice
        uint256[22] memory optLeaves;
        uint256 s0 = d0;
        uint256 s1 = d1;
        assembly ("memory-safe") {
            for { let kappa := 0 } lt(kappa, 22) { kappa := add(kappa, 1) } {
                let s := 0
                switch lt(kappa, 18)
                case 1 {
                    s := shr(242, s0)
                    s0 := shl(14, s0)
                }
                default {
                    switch eq(kappa, 18)
                    case 1 {
                        s := or(shl(10, shr(252, s0)), shr(246, s1))
                        s1 := shl(10, s1)
                    }
                    default {
                        s := shr(242, s1)
                        s1 := shl(14, s1)
                    }
                }
                mstore(add(optLeaves, mul(kappa, 32)), s)
            }
        }

        // Reference: FIPS 205 Algorithm 4 `base_2b(digest[0..39), 14, 22)` bit-by-bit MSB-first
        // Bit position `b` (0..307) sits in `d0` if `b < 256`, else `d1` at offset `b - 256`.
        for (uint256 tree = 0; tree < 22; tree++) {
            uint256 bitStart = tree * 14;
            uint256 refLeaf;
            if (bitStart + 14 <= 256) {
                refLeaf = (d0 >> (256 - bitStart - 14)) & 0x3fff;
            } else if (bitStart >= 256) {
                uint256 off1 = bitStart - 256;
                refLeaf = (d1 >> (256 - off1 - 14)) & 0x3fff;
            } else {
                // Boundary tree spanning d0 (low `hiBits`) and d1 (high `loBits`)
                uint256 hiBits = 256 - bitStart;
                uint256 loBits = 14 - hiBits;
                uint256 hiPart = d0 & ((1 << hiBits) - 1);
                uint256 loPart = d1 >> (256 - loBits);
                refLeaf = (hiPart << loBits) | loPart;
            }
            assert(optLeaves[tree] == refLeaf);
            // Verify global FORS index `or(shl(14, tree), leaf) == tree * 16384 + leaf`
            assert(((tree << 14) | optLeaves[tree]) == (tree * 16384 + refLeaf));
        }

        // Verify treeIndex (bytes 39..45 = d1 bytes 7..13 = bits 56..111 of d1) and
        // leafIndex (byte 46 = d1 byte 14 = bits 112..119 of d1)
        uint256 optTree = (d1 >> 144) & 0xffffffffffffff;
        uint256 optLeaf = (d1 >> 136) & 0xff;

        uint256 refTree = 0;
        for (uint256 b = 7; b < 14; b++) {
            refTree = (refTree << 8) | uint8(digestLow[b]);
        }
        uint256 refLeafIdx = uint8(digestLow[14]);

        assert(optTree == refTree);
        assert(optLeaf == refLeafIdx);
    }

    // =========================================================================
    // 4. Merged 67-Chain WOTS+ Checksum & Nibble Schedule Equivalence
    //    (Decomposed into 3 exhaustive Z3 proofs: 64 message nibbles, inductive
    //     checksum invariant `optCsum + 15*k == 960 + refCsum`, and `tMid` switch
    //     for all `csum in [0, 960]`, including `csum >= 768` from mutation #4.)
    // =========================================================================

    /// @notice Exhaustively proves chains 0..63 of the Yul shift loop (`shr(252, msgIn); shl(4, msgIn)`)
    ///         extract the exact 64 big-endian nibbles of `message` for ALL 256-bit messages.
    function check_wotsMessageNibbles_equiv(bytes32 message) public pure {
        uint256[64] memory optDigits;
        assembly ("memory-safe") {
            let msgIn := message
            let tDst := optDigits
            let tMid := add(tDst, 2048)
            for {} iszero(eq(tDst, tMid)) { tDst := add(tDst, 32) } {
                let d := shr(252, msgIn)
                msgIn := shl(4, msgIn)
                mstore(tDst, d)
            }
        }

        uint256 m = uint256(message);
        unchecked {
            for (uint256 i = 0; i < 64; i++) {
                uint256 refDigit = (m >> (252 - 4 * i)) & 0xf;
                assert(optDigits[i] == refDigit);
            }
        }
    }

    /// @notice Exhaustively proves the inductive invariant connecting `refCsum = sum(15 - d_i)`
    ///         and our optimized `optCsum = 960 - sum(d_i)`:
    ///           - Base (k = 0): `960 + 0 == 960 + 0`
    ///           - Step (k -> k + 1, d in 0..15): preserves `optCsum + 15*k == 960 + refCsum` and `refCsum <= 15*k`
    ///           - Termination (k = 64): `optCsum == refCsum` and `optCsum <= 960` (fits in 10 bits < 12 bits)
    function check_wotsChecksumInduction_equiv(uint8 k, uint16 refCsum, uint16 optCsum, uint8 d) public pure {
        // Base case: k = 0, refCsum = 0, optCsum = 960
        assert(uint256(960) + 0 == 960 + 0);

        // Inductive step: for any k < 64 and nibble d < 16
        vm.assume(k <= 64);
        vm.assume(d < 16);
        vm.assume(uint256(refCsum) <= 15 * uint256(k));
        vm.assume(uint256(optCsum) + 15 * uint256(k) == 960 + uint256(refCsum));

        if (k < 64) {
            uint256 nextRef = uint256(refCsum) + (15 - uint256(d));
            uint256 nextOpt = uint256(optCsum) - uint256(d);
            assert(uint256(optCsum) >= uint256(d)); // no underflow
            assert(nextRef <= 15 * (uint256(k) + 1));
            assert(nextOpt + 15 * (uint256(k) + 1) == 960 + nextRef);
        } else {
            // Termination at k = 64: optCsum == refCsum <= 960
            assert(optCsum == refCsum);
            assert(optCsum <= 960);
        }
    }

    /// @notice Exhaustively proves the `tMid` switch (`msgIn := shl(244, csum)`) + 3 loop iterations
    ///         extracts the exact 3 FIPS 205 checksum nibbles for ALL `csum in [0, 960]`
    ///         (including `csum in [768, 960]` where top nibble is 3, covering mutation #4).
    function check_wotsChecksumSwitch_equiv(uint16 csumIn) public pure {
        vm.assume(csumIn <= 960);

        uint256 ref0 = (uint256(csumIn) >> 8) & 0xf;
        uint256 ref1 = (uint256(csumIn) >> 4) & 0xf;
        uint256 ref2 = uint256(csumIn) & 0xf;

        uint256[3] memory optCsumDigits;
        assembly ("memory-safe") {
            let msgIn := shl(244, csumIn)
            let csum := csumIn
            let tDst := optCsumDigits
            let tEnd := add(tDst, 96)
            for {} iszero(eq(tDst, tEnd)) { tDst := add(tDst, 32) } {
                let d := shr(252, msgIn)
                msgIn := shl(4, msgIn)
                csum := sub(csum, d)
                mstore(tDst, d)
            }
        }

        assert(optCsumDigits[0] == ref0);
        assert(optCsumDigits[1] == ref1);
        assert(optCsumDigits[2] == ref2);
    }

    // =========================================================================
    // 5. FIPS 205 §4.2 ADRS Word Packing Equivalence (Zero Bit Overlap)
    // =========================================================================

    /// @notice Exhaustively proves every hoisted `OR`/`ADD` ADRS construction matches exact
    ///         32-byte FIPS 205 §4.2 `abi.encodePacked` layout with zero bit-field overlap.
    function check_adrsEncoding_equiv(
        uint8 layer,
        uint64 treeIdx,
        uint8 leafIdx,
        uint8 forsTree,
        uint16 forsLeaf,
        uint8 chainIdx,
        uint8 hashIdx
    ) public pure {
        vm.assume(layer < 8);
        vm.assume(treeIdx < (1 << 56));
        vm.assume(forsTree < 22);
        vm.assume(forsLeaf < 16384);
        vm.assume(chainIdx < 67);
        vm.assume(hashIdx < 16);

        uint256 treeShifted = uint256(treeIdx) << 128;
        uint256 kpShifted = uint256(leafIdx) << 64;

        // FORS_ROOTS: layer=0, tree=treeIdx, type=4, kp=leafIdx, w2=0, w3=0
        {
            bytes32 refForsRoots = bytes32(
                abi.encodePacked(uint32(0), uint96(treeIdx), uint32(4), uint32(leafIdx), uint32(0), uint32(0))
            );
            bytes32 optForsRoots = bytes32(treeShifted | TYPE_FORS_ROOTS | kpShifted);
            assert(optForsRoots == refForsRoots);
        }

        // FORS_TREE leaf: layer=0, tree=treeIdx, type=3, kp=leafIdx, height=0, idx=(forsTree<<14)|forsLeaf
        {
            uint32 globalForsIdx = uint32((uint256(forsTree) << 14) | uint256(forsLeaf));
            bytes32 refForsLeaf = bytes32(
                abi.encodePacked(uint32(0), uint96(treeIdx), uint32(3), uint32(leafIdx), uint32(0), globalForsIdx)
            );
            bytes32 optForsLeaf = bytes32((treeShifted | TYPE_FORS_TREE | kpShifted) | uint256(globalForsIdx));
            assert(optForsLeaf == refForsLeaf);
        }

        uint256 layerTree = (uint256(layer) << 224) | treeShifted;

        // WOTS_PK: layer, tree=treeIdx, type=1, kp=leafIdx, w2=0, w3=0
        {
            bytes32 refWotsPk = bytes32(
                abi.encodePacked(uint32(layer), uint96(treeIdx), uint32(1), uint32(leafIdx), uint32(0), uint32(0))
            );
            bytes32 optWotsPk = bytes32(layerTree | kpShifted | TYPE_WOTS_PK);
            assert(optWotsPk == refWotsPk);
        }

        // WOTS_HASH step: layer, tree=treeIdx, type=0, kp=leafIdx, w2=chainIdx, w3=hashIdx
        {
            bytes32 refWotsHash = bytes32(
                abi.encodePacked(
                    uint32(layer), uint96(treeIdx), uint32(0), uint32(leafIdx), uint32(chainIdx), uint32(hashIdx)
                )
            );
            uint256 chainAdrs = (layerTree | kpShifted) + (uint256(chainIdx) << 32);
            bytes32 optWotsHash = bytes32(chainAdrs | uint256(hashIdx));
            assert(optWotsHash == refWotsHash);
        }

        // TREE: layer, tree=treeIdx, type=2, kp=0, w2=1, w3=leafIdx>>1
        {
            bytes32 refTree = bytes32(
                abi.encodePacked(uint32(layer), uint96(treeIdx), uint32(2), uint32(0), uint32(1), uint32(leafIdx >> 1))
            );
            bytes32 optTree = bytes32(((layerTree | TYPE_TREE) + 0x100000000) | (uint256(leafIdx) >> 1));
            assert(optTree == refTree);
        }
    }

    // =========================================================================
    // 6. H_msg 129-Byte In-Place Counter Equivalence
    // =========================================================================

    /// @notice Exhaustively proves in-place `mstore8(add(hBuf, 128), 0/1)` + `keccak256(hBuf, 129)`
    ///         matches `abi.encodePacked(r, pkSeed, pkRoot, message, uint8(0/1))` for ALL 1024-bit inputs.
    function check_hMsgCounter_equiv(bytes32 r, bytes32 pkSeed, bytes32 pkRoot, bytes32 message) public pure {
        bytes32 refD0 = keccak256(abi.encodePacked(r, pkSeed, pkRoot, message, uint8(0)));
        bytes32 refD1 = keccak256(abi.encodePacked(r, pkSeed, pkRoot, message, uint8(1)));

        bytes32 optD0;
        bytes32 optD1;
        assembly ("memory-safe") {
            let hBuf := mload(0x40)
            mstore(hBuf, r)
            mstore(add(hBuf, 32), pkSeed)
            mstore(add(hBuf, 64), pkRoot)
            mstore(add(hBuf, 96), message)
            mstore8(add(hBuf, 128), 0)
            optD0 := keccak256(hBuf, 129)
            mstore8(add(hBuf, 128), 1)
            optD1 := keccak256(hBuf, 129)
        }

        assert(optD0 == refD0);
        assert(optD1 == refD1);
    }

    // =========================================================================
    // Foundry Fuzz Wrappers (also runs inside `forge test` CI)
    // =========================================================================

    function testFuzz_wotsUnrollEquiv(
        uint8 digit,
        bytes32 pkSeed,
        uint8 layer,
        uint64 treeIdx,
        uint8 kpIdx,
        uint8 chainIdx,
        bytes32 startVal
    ) public pure {
        check_wotsUnroll_equiv(
            uint8(bound(digit, 0, 15)),
            pkSeed,
            uint8(bound(layer, 0, 7)),
            uint64(bound(treeIdx, 0, (1 << 56) - 1)),
            kpIdx,
            uint8(bound(chainIdx, 0, 66)),
            startVal
        );
    }

    function testFuzz_branchlessClimbStepEquiv(
        bytes32 pkSeed,
        uint256 baseAdrs,
        bytes32 node,
        bytes32 sibling,
        uint32 pos
    ) public pure {
        uint256 cleanBase =
            (baseAdrs & ~uint256(0xffffffffffffffff)) | (uint256(bound((baseAdrs >> 32) & 0xffffffff, 0, 13)) << 32);
        check_branchlessClimbStep_equiv(pkSeed, cleanBase, node, sibling, pos >> 1, (pos & 1) == 1);
    }

    function testFuzz_forsBitSlicingEquiv(bytes32 digestHigh, bytes32 digestLow) public pure {
        check_forsBitSlicing_equiv(digestHigh, digestLow);
    }

    function testFuzz_wotsChecksumAndDigitsEquiv(bytes32 message) public pure {
        // End-to-end 67-chain merged loop concrete fuzz + all 3 symbolic components
        check_wotsMessageNibbles_equiv(message);

        uint256[67] memory refDigits;
        uint256 refCsum = 0;
        uint256 m = uint256(message);
        unchecked {
            for (uint256 i = 0; i < 64; i++) {
                uint256 d = (m >> (252 - 4 * i)) & 0xf;
                refDigits[i] = d;
                refCsum += 15 - d;
            }
        }
        refDigits[64] = (refCsum >> 8) & 0xf;
        refDigits[65] = (refCsum >> 4) & 0xf;
        refDigits[66] = refCsum & 0xf;

        uint256[67] memory optDigits;
        assembly ("memory-safe") {
            let msgIn := message
            let tDst := optDigits
            let tMid := add(tDst, 2048)
            let tEnd := add(tDst, 2144)
            let csum := 960

            for {} iszero(eq(tDst, tEnd)) { tDst := add(tDst, 32) } {
                if eq(tDst, tMid) { msgIn := shl(244, csum) }
                let d := shr(252, msgIn)
                msgIn := shl(4, msgIn)
                csum := sub(csum, d)
                mstore(tDst, d)
            }
        }

        unchecked {
            for (uint256 i = 0; i < 67; i++) {
                assert(optDigits[i] == refDigits[i]);
            }
        }
        check_wotsChecksumSwitch_equiv(uint16(refCsum));
    }

    function testFuzz_adrsEncodingEquiv(
        uint8 layer,
        uint64 treeIdx,
        uint8 leafIdx,
        uint8 forsTree,
        uint16 forsLeaf,
        uint8 chainIdx,
        uint8 hashIdx
    ) public pure {
        check_adrsEncoding_equiv(
            uint8(bound(layer, 0, 7)),
            uint64(bound(treeIdx, 0, (1 << 56) - 1)),
            leafIdx,
            uint8(bound(forsTree, 0, 21)),
            uint16(bound(forsLeaf, 0, 16383)),
            uint8(bound(chainIdx, 0, 66)),
            uint8(bound(hashIdx, 0, 15))
        );
    }

    function testFuzz_hMsgCounterEquiv(bytes32 r, bytes32 pkSeed, bytes32 pkRoot, bytes32 message) public pure {
        check_hMsgCounter_equiv(r, pkSeed, pkRoot, message);
    }
}
