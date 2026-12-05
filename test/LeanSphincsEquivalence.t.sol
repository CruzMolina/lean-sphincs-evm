// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

/// @title LeanSphincsEquivalenceTest
/// @notice Formal Halmos symbolic equivalence proofs (`check_*`) + Foundry fuzz tests (`testFuzz_*`)
///         verifying bit-for-bit equivalence between the readable `ethereum/EthLib` `leanSPHINCS`
///         specification and the 7 extracted Yul kernels in `LeanSphincsVerifier.sol`:
///           1. 3-line SWAR 64 x 2-bit WOTS+C digit-sum check (`sum == 128`) vs explicit 64-digit loop
///           2. `switch mu` WOTS+C chain (0..3 steps, left-aligned 16B digests) vs loop `for (s = mu; s < 3; s++)`
///           3. 2x-unrolled branchless 16-byte Merkle climb (`mstore` + `calldatacopy`) vs 2 branching steps
///           4. 24 x 10-bit FORS digest slicing + 18-bit cross-word `tree0` & 8-bit `leaf0` vs byte-level `base_2b`
///           5. Branchless hypertree layer split (heights 8, 8, 10 across 26-bit index) vs explicit layer cases
///           6. Split 48-byte `PK.seed(16B) || FIPS-205 BE ADRS(32B)` packing vs `abi.encodePacked`
///           7. In-place 84-byte `H_msg` buffer (`R(16) || pubKey(32) || msg(32) || BE_32(0/1)`) vs `abi.encodePacked`
/// @dev Run formally with: `halmos --contract LeanSphincsEquivalenceTest --loop 68`
contract LeanSphincsEquivalenceTest is Test {
    // =========================================================================
    // 1. SWAR 64 x 2-Bit WOTS+C Digit-Sum Check (`sum == 128`) Equivalence
    //    (Decomposed into 2 exhaustive Z3 proofs: per-byte 4-digit lane sum
    //     `swarByte[k] == sum of its 4 2-bit digits <= 12`, and `0x0101...`
    //     multiply-shift fold `((swar * 0x0101...) >> 120) & 0xff == sum(bytes)`.)
    // =========================================================================

    /// @notice Exhaustively proves the first two SWAR steps reduce each of the 16 bytes of
    ///         `encDigest` to the exact sum of its four 2-bit digits (each `<= 12`) for ALL `2^128` inputs.
    function check_swarByteSums_equiv(bytes16 encDigest) public pure {
        uint256 d = uint128(encDigest);

        uint256 swar;
        assembly ("memory-safe") {
            swar := add(
                and(d, 0x33333333333333333333333333333333),
                and(shr(2, d), 0x33333333333333333333333333333333)
            )
            swar := add(
                and(swar, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f),
                and(shr(4, swar), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
            )
        }

        unchecked {
            for (uint256 byteIdx = 0; byteIdx < 16; byteIdx++) {
                uint256 rawByte = (d >> (8 * byteIdx)) & 0xff;
                uint256 refByteSum = (rawByte & 3) + ((rawByte >> 2) & 3) + ((rawByte >> 4) & 3) + ((rawByte >> 6) & 3);
                uint256 optByteSum = (swar >> (8 * byteIdx)) & 0xff;
                assert(optByteSum == refByteSum);
                assert(optByteSum <= 12);
            }
        }
    }

    /// @notice Exhaustively proves the final SWAR multiply-shift fold
    ///         `((swar * 0x0101...01) >> 120) & 0xff` equals the exact sum of all 16 byte lanes
    ///         for ALL 16-byte inputs whose byte lanes are `<= 12` (so total sum `<= 192 < 256`).
    /// @dev Splits `swar = lo + (hi << 64)` via exact `uint256` ring distributivity
    ///      `mul(lo + (hi << 64), C) == mul(lo, C) + mul(hi << 64, C)` so Z3 verifies both
    ///      8-byte folds AND their carry-free 128-bit sum into byte 15 deterministically in <1s.
    function check_swarByteFoldMul_equiv(uint64 lo, uint64 hi) public pure {
        uint256 refLo = 0;
        uint256 refHi = 0;
        unchecked {
            for (uint256 k = 0; k < 8; k++) {
                uint256 bLo = (uint256(lo) >> (8 * k)) & 0xff;
                uint256 bHi = (uint256(hi) >> (8 * k)) & 0xff;
                vm.assume(bLo <= 12);
                vm.assume(bHi <= 12);
                refLo += bLo;
                refHi += bHi;
            }
        }

        uint256 loWord = lo;
        uint256 hiWord = hi;
        uint256 pLo;
        uint256 pHi;
        assembly ("memory-safe") {
            pLo := mul(loWord, 0x01010101010101010101010101010101)
            pHi := mul(shl(64, hiWord), 0x01010101010101010101010101010101)
        }

        // Each 8-byte half folds into byte 15 with zero overflow; their sum has zero carry into bit 120.
        assert(((pLo >> 120) & 0xff) == refLo);
        assert(((pHi >> 120) & 0xff) == refHi);
        uint256 optSum = ((pLo + pHi) >> 120) & 0xff;
        assert(optSum == refLo + refHi);
        assert((optSum == 128) == (refLo + refHi == 128));
    }

    // =========================================================================
    // 2. WOTS+C `switch mu` Chain (Left-Aligned 16B Digests) Equivalence
    // =========================================================================

    /// @notice Exhaustively proves `switch mu` (0..3 Keccak-256 chain steps with left-aligned 16B
    ///         digests) equals the readable FIPS 205 loop `for (s = mu; s < 3; s++)` for ALL
    ///         `mu in {0, 1, 2, 3}`, ALL 128-bit `pkSeed`/`startVal`, and ALL valid EthLib ADRS.
    function check_wotsSwitchMu_equiv(
        uint8 mu,
        bytes16 pkSeed,
        uint8 layer,
        uint32 treeIdx,
        uint16 leafIdx,
        uint8 chainIdx,
        bytes16 startVal
    ) public pure {
        vm.assume(mu < 4);
        vm.assume(layer < 3);
        vm.assume(treeIdx < (1 << 18));
        vm.assume(leafIdx < 1024);
        vm.assume(chainIdx < 64);

        // Reference: readable loop with explicit 64-byte `abi.encodePacked`
        bytes16 refVal = startVal;
        for (uint256 s = mu; s < 3; s++) {
            bytes32 h = keccak256(
                abi.encodePacked(
                    pkSeed,
                    uint32(layer),
                    uint96(treeIdx),
                    uint32(0), // WOTS_HASH
                    uint32(leafIdx),
                    uint32(chainIdx),
                    uint32(s),
                    refVal
                )
            );
            refVal = bytes16(h);
        }

        // Optimized: exact `LeanSphincsVerifier.sol` left-aligned `switch mu` Yul
        bytes16 optVal;
        assembly ("memory-safe") {
            let hBuf := mload(0x40)
            let hBuf32 := add(hBuf, 32)
            let hBuf48 := add(hBuf, 48)
            // prefix0 / layerPrefix: pkSeed (high 128b) | layer (bits 96..127) | treeIdx (bits 0..95)
            mstore(hBuf, or(pkSeed, or(shl(96, layer), treeIdx)))

            let leafShifted := or(shl(192, leafIdx), shl(160, chainIdx))
            let val := startVal // already left-aligned in high 128 bits

            switch mu
            case 0 {
                mstore(hBuf32, leafShifted)
                mstore(hBuf48, val)
                val := keccak256(hBuf, 64)
                mstore(hBuf32, or(leafShifted, 0x0000000000000000000000000000000100000000000000000000000000000000))
                mstore(hBuf48, val)
                val := keccak256(hBuf, 64)
                mstore(hBuf32, or(leafShifted, 0x0000000000000000000000000000000200000000000000000000000000000000))
                mstore(hBuf48, val)
                val := keccak256(hBuf, 64)
            }
            case 1 {
                mstore(hBuf32, or(leafShifted, 0x0000000000000000000000000000000100000000000000000000000000000000))
                mstore(hBuf48, val)
                val := keccak256(hBuf, 64)
                mstore(hBuf32, or(leafShifted, 0x0000000000000000000000000000000200000000000000000000000000000000))
                mstore(hBuf48, val)
                val := keccak256(hBuf, 64)
            }
            case 2 {
                mstore(hBuf32, or(leafShifted, 0x0000000000000000000000000000000200000000000000000000000000000000))
                mstore(hBuf48, val)
                val := keccak256(hBuf, 64)
            }
            // High 128 bits carry the 16-byte digest
            optVal := val
        }

        assert(optVal == refVal);
    }

    // =========================================================================
    // 3. 2x-Unrolled Branchless 16-Byte Merkle Climb Equivalence
    // =========================================================================

    function _refClimbStep(
        bytes32 prefix,
        uint256 baseAdrs,
        uint8 zDelta,
        uint256 pos,
        bytes16 node,
        bytes16 sib
    ) private pure returns (bytes16 nextNode, uint256 nextPos) {
        nextPos = pos >> 1;
        bytes16 left = (pos & 1 == 0) ? node : sib;
        bytes16 right = (pos & 1 == 0) ? sib : node;
        nextNode = bytes16(
            keccak256(
                abi.encodePacked(
                    prefix,
                    uint32(uint8(baseAdrs >> 224)),
                    uint32(uint16(baseAdrs >> 192)),
                    uint32(uint8(baseAdrs >> 160) + zDelta),
                    uint32(nextPos),
                    left,
                    right
                )
            )
        );
    }

    function _refClimb2x(
        bytes32 prefix,
        uint256 baseAdrs,
        uint256 pos0,
        bytes16 startNode,
        bytes32 sibPair
    ) private pure returns (bytes16 refNode, uint256 refPos) {
        (bytes16 mid, uint256 p1) = _refClimbStep(prefix, baseAdrs, 1, pos0, startNode, bytes16(sibPair));
        (refNode, refPos) = _refClimbStep(prefix, baseAdrs, 2, p1, mid, bytes16(uint128(uint256(sibPair))));
    }

    function _optClimb2x(
        bytes32 prefix,
        uint256 baseAdrs,
        uint256 pos0,
        bytes16 startNode,
        uint256 sibCdOffset
    ) private pure returns (bytes16 optNode, uint256 optPos) {
        assembly ("memory-safe") {
            let hBuf := mload(0x40)
            let hBuf32 := add(hBuf, 32)
            let hBuf48 := add(hBuf, 48)
            mstore(hBuf, prefix)

            let cdPtr := sibCdOffset
            let node := startNode
            let pos := pos0

            // Step 1
            baseAdrs := add(baseAdrs, 0x0000000000000000000000010000000000000000000000000000000000000000)
            let off := shl(4, and(pos, 1))
            pos := shr(1, pos)
            mstore(hBuf32, or(baseAdrs, shl(128, pos)))
            mstore(add(hBuf48, off), node)
            calldatacopy(sub(add(hBuf, 64), off), cdPtr, 16)
            node := keccak256(hBuf, 80)

            // Step 2
            baseAdrs := add(baseAdrs, 0x0000000000000000000000010000000000000000000000000000000000000000)
            off := shl(4, and(pos, 1))
            pos := shr(1, pos)
            mstore(hBuf32, or(baseAdrs, shl(128, pos)))
            mstore(add(hBuf48, off), node)
            calldatacopy(sub(add(hBuf, 64), off), add(cdPtr, 16), 16)
            node := keccak256(hBuf, 80)

            optNode := node
            optPos := pos
        }
    }

    /// @notice Exhaustively proves one 2x-unrolled iteration of `LeanSphincsVerifier.climb`
    ///         (`mstore(hBuf48 + off, node)` + `calldatacopy(hBuf64 - off, cdPtr, 16)`) equals
    ///         two readable branching 16-byte Merkle climb steps for ALL 4 parity pairs (`low2 in 0..3`),
    ///         ALL `posHi`, ALL 128-bit nodes & siblings, and ALL valid `(prefix, baseAdrs)`.
    function check_branchlessClimb2x_equiv(
        bytes32 prefix,
        uint256 baseAdrs,
        bytes16 startNode,
        bytes32 sibPair,
        uint16 posHi,
        uint8 low2
    ) external pure {
        {
            uint8 adrsType = uint8(baseAdrs >> 224);
            uint16 kpIdx = uint16(baseAdrs >> 192);
            uint8 startZ = uint8(baseAdrs >> 160);
            // baseAdrs carries only (adrsType, kpIdx, startZ) in bits 160..255 with low 160 bits zero.
            vm.assume(baseAdrs == ((uint256(adrsType) << 224) | (uint256(kpIdx) << 192) | (uint256(startZ) << 160)));
            vm.assume(adrsType == 2 || adrsType == 3);
            vm.assume(kpIdx < 1024);
            vm.assume(startZ <= 8); // z+1 <= 9, z+2 <= 10
        }
        vm.assume(posHi < 6144); // max FORS leaf index 24*1024 = 24576 -> posHi < 6144
        vm.assume(low2 < 4);

        // Exhaustive 2-bit parity split so `off = (pos & 1) << 4` concretizes to 0 or 16 per path.
        uint256 pos0;
        if (low2 == 0) pos0 = uint256(posHi) << 2;
        else if (low2 == 1) pos0 = (uint256(posHi) << 2) | 1;
        else if (low2 == 2) pos0 = (uint256(posHi) << 2) | 2;
        else pos0 = (uint256(posHi) << 2) | 3;

        // `sibPair` is ABI param #3, starting at byte offset 4 + 3 * 32 = 100 in calldata.
        (bytes16 refNode, uint256 refPos) = _refClimb2x(prefix, baseAdrs, pos0, startNode, sibPair);
        (bytes16 optNode, uint256 optPos) = _optClimb2x(prefix, baseAdrs, pos0, startNode, 100);

        assert(optNode == refNode);
        assert(optPos == refPos);
    }

    // =========================================================================
    // 4. FORS 24 x 10-Bit Digest Slicing + Cross-Word (tree0, leaf0) Equivalence
    // =========================================================================

    /// @notice Exhaustively proves the 24 x 10-bit FORS index extractor (`shr(246, d0); shl(10, d0)`)
    ///         and the cross-word 18-bit `tree0` + 8-bit `leaf0` extraction match byte-level
    ///         big-endian bit slicing over `d0 || d1` for ALL 512-bit `(d0, d1)`.
    function check_fors10BitSlicing_equiv(bytes32 d0, bytes32 d1) public pure {
        uint256[24] memory optIdx;
        assembly ("memory-safe") {
            let s0 := d0
            let kappaBase := 0
            let dst := optIdx
            let end := add(dst, 768)
            for {} iszero(eq(dst, end)) {
                dst := add(dst, 32)
                kappaBase := add(kappaBase, 1024)
            } {
                let tIdx := or(kappaBase, shr(246, s0))
                s0 := shl(10, s0)
                mstore(dst, tIdx)
            }
        }

        uint256 u0 = uint256(d0);
        unchecked {
            for (uint256 kappa = 0; kappa < 24; kappa++) {
                uint256 refLeaf = (u0 >> (256 - 10 * (kappa + 1))) & 0x3ff;
                assert(optIdx[kappa] == kappa * 1024 + refLeaf);
            }
        }

        // Cross-word tree0 (18 bits: bits 246..255 of d0 [low 10 bits] || bits 0..7 of d1 [top byte])
        // and leaf0 (8 bits: bits 8..15 of d1 [second byte])
        uint256 optTree0;
        uint256 optLeaf0;
        uint256 optRemIdx;
        assembly ("memory-safe") {
            optTree0 := and(or(shl(8, and(d0, 0xffff)), shr(248, d1)), 0x3ffff)
            optLeaf0 := and(shr(240, d1), 0xff)
            optRemIdx := or(shl(8, optTree0), optLeaf0)
        }

        uint256 refTree0 = ((u0 & 0x3ff) << 8) | uint8(d1[0]);
        uint256 refLeaf0 = uint8(d1[1]);
        uint256 refRemIdx = (refTree0 << 8) | refLeaf0;

        assert(optTree0 == refTree0);
        assert(optLeaf0 == refLeaf0);
        assert(optRemIdx == refRemIdx);
    }

    // =========================================================================
    // 5. Branchless Hypertree Layer Split (Heights 8, 8, 10) Equivalence
    // =========================================================================

    /// @notice Exhaustively proves the branchless `(height, leaf, tree)` decomposition across
    ///         all 3 hypertree layers (heights 8, 8, 10) equals exact bit-slicing of the 26-bit
    ///         index `idx26` for ALL `idx26 < 2^26`.
    function check_hypertreeLayerSplit_equiv(uint32 idx26) public pure {
        vm.assume(idx26 < (1 << 26));

        uint256[3] memory optHeight;
        uint256[3] memory optLeaf;
        uint256[3] memory optTree;
        assembly ("memory-safe") {
            let remIdx := idx26
            for { let layer := 0 } lt(layer, 3) { layer := add(layer, 1) } {
                let height := add(8, shl(1, eq(layer, 2)))
                let leaf := and(remIdx, add(0xff, mul(0x300, eq(layer, 2))))
                remIdx := shr(height, remIdx)
                mstore(add(optHeight, mul(layer, 32)), height)
                mstore(add(optLeaf, mul(layer, 32)), leaf)
                mstore(add(optTree, mul(layer, 32)), remIdx)
            }
        }

        // Layer 0: height = 8, leaf = idx[0..7], tree = idx[8..25]
        assert(optHeight[0] == 8);
        assert(optLeaf[0] == (uint256(idx26) & 0xff));
        assert(optTree[0] == (uint256(idx26) >> 8));

        // Layer 1: height = 8, leaf = idx[8..15], tree = idx[16..25]
        assert(optHeight[1] == 8);
        assert(optLeaf[1] == ((uint256(idx26) >> 8) & 0xff));
        assert(optTree[1] == (uint256(idx26) >> 16));

        // Layer 2: height = 10, leaf = idx[16..25], tree = 0
        assert(optHeight[2] == 10);
        assert(optLeaf[2] == ((uint256(idx26) >> 16) & 0x3ff));
        assert(optTree[2] == 0);
    }

    // =========================================================================
    // 6. Split 48-Byte PK.seed(16B) || FIPS-205 BE ADRS(32B) Packing Equivalence
    // =========================================================================

    /// @notice Exhaustively proves the split `(hBuf[0..32), hBuf[32..48))` packing matches exact
    ///         48-byte `PK.seed(16B) || ADRS(32B)` FIPS 205 big-endian layout with zero bit overlap.
    function check_adrsBePacking_equiv(
        bytes16 pkSeed,
        uint8 layer,
        uint32 treeIdx,
        uint8 adrsType,
        uint16 kpIdx,
        uint8 w2,
        uint16 w3
    ) public pure {
        vm.assume(layer < 3);
        vm.assume(treeIdx < (1 << 18));
        vm.assume(adrsType <= 7);
        vm.assume(kpIdx < 1024);
        vm.assume(w2 < 64);
        vm.assume(w3 < 24576);

        bytes32 refHash = keccak256(
            abi.encodePacked(
                pkSeed, uint32(layer), uint96(treeIdx), uint32(adrsType), uint32(kpIdx), uint32(w2), uint32(w3)
            )
        );

        bytes32 optHash;
        assembly ("memory-safe") {
            let hBuf := mload(0x40)
            // First 32 bytes: pkSeed(16B) || BE_32(layer) || BE_96(treeIdx)
            mstore(hBuf, or(pkSeed, or(shl(96, layer), treeIdx)))
            // Next 16 bytes (high 128 bits of hBuf+32): BE_32(type) || BE_32(kp) || BE_32(w2) || BE_32(w3)
            let adrsLo := or(shl(224, adrsType), or(shl(192, kpIdx), or(shl(160, w2), shl(128, w3))))
            mstore(add(hBuf, 32), adrsLo)
            optHash := keccak256(hBuf, 48)
        }

        assert(optHash == refHash);
    }

    // =========================================================================
    // 7. In-Place 84-Byte H_msg Counter Equivalence
    // =========================================================================

    /// @notice Exhaustively proves in-place `mstore(add(hBuf, 80), 0 / shl(224, 1))` + `keccak256(hBuf, 84)`
    ///         matches `abi.encodePacked(r, pubKey, message, uint32(0/1))` for ALL inputs.
    function check_hMsg84Byte_equiv(bytes16 r, bytes32 pubKey, bytes32 message) public pure {
        bytes32 refD0 = keccak256(abi.encodePacked(r, pubKey, message, uint32(0)));
        bytes32 refD1 = keccak256(abi.encodePacked(r, pubKey, message, uint32(1)));

        bytes32 optD0;
        bytes32 optD1;
        assembly ("memory-safe") {
            let hBuf := mload(0x40)
            mstore(hBuf, r)
            mstore(add(hBuf, 16), pubKey)
            mstore(add(hBuf, 48), message)
            mstore(add(hBuf, 80), 0)
            optD0 := keccak256(hBuf, 84)
            mstore(add(hBuf, 80), shl(224, 1))
            optD1 := keccak256(hBuf, 84)
        }

        assert(optD0 == refD0);
        assert(optD1 == refD1);
    }

    // =========================================================================
    // Foundry Fuzz Wrappers (also runs inside `forge test` CI)
    // =========================================================================

    function testFuzz_swarDigitSumEquiv(bytes16 encDigest) public pure {
        check_swarByteSums_equiv(encDigest);
        uint256 d = uint128(encDigest);
        uint256 swar;
        assembly ("memory-safe") {
            swar := add(
                and(d, 0x33333333333333333333333333333333),
                and(shr(2, d), 0x33333333333333333333333333333333)
            )
            swar := add(
                and(swar, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f),
                and(shr(4, swar), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
            )
        }
        check_swarByteFoldMul_equiv(uint64(swar), uint64(swar >> 64));
        // Also check the unsplit single-instruction SWAR fold directly in Foundry fuzzing.
        uint256 refTotal = 0;
        unchecked {
            for (uint256 i = 0; i < 64; i++) {
                refTotal += (d >> (2 * i)) & 3;
            }
        }
        uint256 optTotal;
        assembly ("memory-safe") {
            optTotal := and(shr(120, mul(swar, 0x01010101010101010101010101010101)), 0xff)
        }
        assertEq(optTotal, refTotal);
    }

    function testFuzz_wotsSwitchMuEquiv(
        uint8 mu,
        bytes16 pkSeed,
        uint8 layer,
        uint32 treeIdx,
        uint16 leafIdx,
        uint8 chainIdx,
        bytes16 startVal
    ) public pure {
        check_wotsSwitchMu_equiv(
            uint8(bound(mu, 0, 3)),
            pkSeed,
            uint8(bound(layer, 0, 2)),
            uint32(bound(treeIdx, 0, (1 << 18) - 1)),
            uint16(bound(leafIdx, 0, 1023)),
            uint8(bound(chainIdx, 0, 63)),
            startVal
        );
    }

    function testFuzz_branchlessClimb2xEquiv(
        bytes32 prefix,
        bool isFors,
        uint16 kpIdx,
        uint8 startZ,
        bytes16 startNode,
        bytes16 sib0,
        bytes16 sib1,
        uint16 pos
    ) public view {
        uint256 p = bound(pos, 0, 24575);
        uint256 baseAdrs = (uint256(isFors ? 3 : 2) << 224) | (bound(kpIdx, 0, 1023) << 192) | (bound(startZ, 0, 8) << 160);
        bytes32 sibPair = bytes32(abi.encodePacked(sib0, sib1));
        this.check_branchlessClimb2x_equiv(prefix, baseAdrs, startNode, sibPair, uint16(p >> 2), uint8(p & 3));
    }

    function testFuzz_fors10BitSlicingEquiv(bytes32 d0, bytes32 d1) public pure {
        check_fors10BitSlicing_equiv(d0, d1);
    }

    function testFuzz_hypertreeLayerSplitEquiv(uint32 idx26) public pure {
        check_hypertreeLayerSplit_equiv(uint32(bound(idx26, 0, (1 << 26) - 1)));
    }

    function testFuzz_adrsBePackingEquiv(
        bytes16 pkSeed,
        uint8 layer,
        uint32 treeIdx,
        uint8 adrsType,
        uint16 kpIdx,
        uint8 w2,
        uint16 w3
    ) public pure {
        check_adrsBePacking_equiv(
            pkSeed,
            uint8(bound(layer, 0, 2)),
            uint32(bound(treeIdx, 0, (1 << 18) - 1)),
            uint8(bound(adrsType, 0, 7)),
            uint16(bound(kpIdx, 0, 1023)),
            uint8(bound(w2, 0, 63)),
            uint16(bound(w3, 0, 24575))
        );
    }

    function testFuzz_hMsg84ByteEquiv(bytes16 r, bytes32 pubKey, bytes32 message) public pure {
        check_hMsg84Byte_equiv(r, pubKey, message);
    }
}
