// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SlhDsaKeccak256sVerifier
/// @notice Gas-optimized EVM/Yul verifier for FIPS 205 `SLH-DSA-256s` instantiated with
///         Ethereum-native Keccak-256 (`n = 32`, 256-bit classical / 128-bit quantum security).
/// @dev Provided alongside `LeanSphincsVerifier` (`n = 16`, formally verified in `ethereum/EthLib`)
///      for apples-to-apples EVM gas & calldata benchmarking between:
///        - `leanSPHINCS` (n=16, 7,740 B sig, ~123.6k gas, 128-bit classical / 64-bit Grover)
///        - `SLH-DSA-Keccak-256s` (n=32, 29,792 B sig, 256-bit classical / 128-bit Grover)
///      Parameters (FIPS 205 Table 2, `SLH-DSA-256s` with Keccak-256):
///        - Hash: Ethereum native Keccak-256 (full 32-byte output, no truncation)
///        - Public key: 64 bytes (`PK.seed (32B) || PK.root (32B)`)
///        - Message: 32 bytes (`bytes32` digest)
///        - Signature: 29,792 bytes (`R (32) || FORS (10,560) || 8 Hypertree layers (19,200)`)
///        - FORS: k = 22 trees of height a = 14
///        - Hypertree: d = 8 layers of height h' = 8 (total height H = 64)
///        - WOTS+: w = 16 (4-bit nibbles), len1 = 64, len2 = 3, len = 67 chains
///      Note: Keccak-256 instantiation of FIPS 205 `SLH-DSA-256s` is unstandardized (FIPS 205
///      specifies SHAKE256 and SHA-256); this implementation matches `scripts/slh_dsa_256s_cli.c`.
///      Compiles cleanly with both legacy solc codegen and `--via-ir`.
library SlhDsaKeccak256sVerifier {
    /// @notice Exact byte length of a serialized SLH-DSA-256s signature (FIPS 205 Table 2).
    uint256 internal constant SIG_SIZE = 29792;

    /// @notice Verifies an `SLH-DSA-Keccak-256s` signature over a 32-byte message hash.
    /// @dev Returns `false` (never reverts) on invalid signature length or root mismatch.
    function verify(bytes32 pkSeed, bytes32 pkRoot, bytes32 message, bytes calldata sig)
        internal
        pure
        returns (bool ok)
    {
        if (sig.length != SIG_SIZE) return false;

        assembly ("memory-safe") {
            // Memory layout (single reusable allocation, 2,272 bytes = 0x8e0):
            //   hBuf [0x000..0x09f]: 132-byte H_msg scratchpad / 96-128 byte F,H scratchpad
            //     hBuf + 0:   PK.seed (32B, written once after H_msg)
            //     hBuf + 32:  ADRS (32B: layer[4] | tree[12] | type[4] | kp[4] | w2[4] | w3[4])
            //     hBuf + 64:  digest0 (32B)
            //     hBuf + 96:  digest1 (32B)
            //   tBuf [0x0a0..0x93f]: 64-byte prefix + up to 67*32 = 2,144B payload (2,208B total)

            // Shared branchless Merkle climb for FORS (height=14, type=3) and Hypertree (height=8, type=2).
            function climb(hBuf, baseAdrs, cdPtr, node, pos, height) -> nextCd, root {
                let hBuf32 := add(hBuf, 32)
                let hBuf64 := add(hBuf, 64)
                let hBuf96 := add(hBuf, 96)
                for {} height { height := sub(height, 1) } {
                    // Increment word2 (bits 63..32) by 1
                    baseAdrs := add(baseAdrs, 0x100000000)
                    let mask := sub(0, and(pos, 1))
                    pos := shr(1, pos)
                    mstore(hBuf32, or(baseAdrs, pos))
                    let sib := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 32)
                    let diff := and(xor(node, sib), mask)
                    mstore(hBuf64, xor(node, diff))
                    mstore(hBuf96, xor(sib, diff))
                    node := keccak256(hBuf, 128)
                }
                nextCd := cdPtr
                root := node
            }

            // Recover FORS public key from 22 trees of height 14 -> T_k (768 bytes)
            function recoverFors(hBuf, cdPtr, tree0, leaf0, d0, d1) -> nextCd, forsPk {
                let forsBase := 0
                {
                    let treeShifted := shl(128, tree0)
                    let kpShifted := shl(64, leaf0)
                    // ADRS_roots: layer=0, tree=tree0, type=4 (FORS_ROOTS), kp=leaf0, w2=0, w3=0
                    mstore(add(hBuf, 0xc0), or(treeShifted, or(shl(96, 4), kpShifted)))
                    // ADRS_fors base: layer=0, tree=tree0, type=3 (FORS_TREE), kp=leaf0
                    forsBase := or(treeShifted, or(shl(96, 3), kpShifted))
                }

                let tDst := add(hBuf, 0xe0)
                for { let kappa := 0 } lt(kappa, 22) { kappa := add(kappa, 1) } {
                    // Extract 14-bit leaf index s_kappa from d0 (256b) || d1 (52b)
                    let s := 0
                    switch lt(kappa, 18)
                    case 1 {
                        s := shr(242, d0)
                        d0 := shl(14, d0)
                    }
                    default {
                        switch eq(kappa, 18)
                        case 1 {
                            // Boundary leaf 18: top 4 bits = remaining top 4 bits of shifted d0,
                            // low 10 bits = top 10 bits of d1
                            s := or(shl(10, shr(252, d0)), shr(246, d1))
                            d1 := shl(10, d1)
                        }
                        default {
                            s := shr(242, d1)
                            d1 := shl(14, d1)
                        }
                    }

                    let tIdx := or(shl(14, kappa), s)
                    // z = 0: FORS leaf hash F(PK.seed, ADRS_fors(0, tree0, leaf0, 0, tIdx), secret)
                    mstore(add(hBuf, 32), or(forsBase, tIdx))
                    mstore(add(hBuf, 64), calldataload(cdPtr))
                    cdPtr := add(cdPtr, 32)
                    let node := keccak256(hBuf, 96)

                    // z = 1..14: climb FORS Merkle path
                    cdPtr, node := climb(hBuf, forsBase, cdPtr, node, tIdx, 14)
                    mstore(tDst, node)
                    tDst := add(tDst, 32)
                }

                nextCd := cdPtr
                forsPk := keccak256(add(hBuf, 0xa0), 768)
            }

            // Recover WOTS+ public leaf (67 chains, w=16) -> T_len (2,208 bytes)
            function wotsPlusLeaf(hBuf, cdPtr, layerTree, leaf, msgIn) -> nextCd, leafOut {
                let baseAdrs := or(layerTree, shl(64, leaf))
                // ADRS_pk: type=1 (WOTS_PK), kp=leaf, w2=0, w3=0
                mstore(add(hBuf, 0xc0), or(baseAdrs, shl(96, 1)))

                let hBuf32 := add(hBuf, 32)
                let hBuf64 := add(hBuf, 64)
                let tDst := add(hBuf, 0xe0)
                let csum := 960

                // First 64 chains from 4-bit nibbles of msgIn (MSB first)
                for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                    let d := shr(252, msgIn)
                    msgIn := shl(4, msgIn)
                    csum := sub(csum, d)

                    let val := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 32)
                    if lt(d, 15) {
                        let chainAdrs := or(baseAdrs, shl(32, i))
                        for {} lt(d, 15) { d := add(d, 1) } {
                            mstore(hBuf32, or(chainAdrs, d))
                            mstore(hBuf64, val)
                            val := keccak256(hBuf, 96)
                        }
                    }
                    mstore(tDst, val)
                    tDst := add(tDst, 32)
                }

                // Final 3 checksum chains (chains 64, 65, 66) from 12-bit csum (MSB nibble first)
                csum := shl(244, csum)
                for { let i := 64 } lt(i, 67) { i := add(i, 1) } {
                    let d := shr(252, csum)
                    csum := shl(4, csum)

                    let val := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 32)
                    if lt(d, 15) {
                        let chainAdrs := or(baseAdrs, shl(32, i))
                        for {} lt(d, 15) { d := add(d, 1) } {
                            mstore(hBuf32, or(chainAdrs, d))
                            mstore(hBuf64, val)
                            val := keccak256(hBuf, 96)
                        }
                    }
                    mstore(tDst, val)
                    tDst := add(tDst, 32)
                }

                nextCd := cdPtr
                leafOut := keccak256(add(hBuf, 0xa0), 2208)
            }

            // Single reusable scratch allocation
            let hBuf := mload(0x40)
            mstore(0x40, add(hBuf, 0x940))

            let cdPtr := sig.offset
            let tree := 0
            let leaf := 0
            let curMsg := 0

            // Step 1 & 2: H_msg(R, PK.seed, PK.root, M) + FORS recovery
            {
                mstore(hBuf, calldataload(cdPtr))
                mstore(add(hBuf, 32), pkSeed)
                mstore(add(hBuf, 64), pkRoot)
                mstore(add(hBuf, 96), message)
                mstore(add(hBuf, 128), 0)
                let d0 := keccak256(hBuf, 132)
                mstore(add(hBuf, 128), shl(224, 1))
                let d1 := keccak256(hBuf, 132)

                tree := and(shr(144, d1), 0xffffffffffffff)
                leaf := and(shr(136, d1), 0xff)

                // Write PK.seed ONCE into both hBuf+0 and tBuf+0 (hBuf+0xa0)
                mstore(hBuf, pkSeed)
                mstore(add(hBuf, 0xa0), pkSeed)

                cdPtr, curMsg := recoverFors(hBuf, add(cdPtr, 32), tree, leaf, d0, d1)
            }

            // Step 3: 8 Hypertree layers (height 8 each, total height 64)
            for { let layer := 0 } lt(layer, 8) { layer := add(layer, 1) } {
                let layerTree := or(shl(224, layer), shl(128, tree))
                cdPtr, curMsg := wotsPlusLeaf(hBuf, cdPtr, layerTree, leaf, curMsg)
                cdPtr, curMsg := climb(hBuf, or(layerTree, shl(96, 2)), cdPtr, curMsg, leaf, 8)

                leaf := and(tree, 0xff)
                tree := shr(8, tree)
            }

            // Step 4: Compare computed top root against pkRoot
            ok := eq(curMsg, pkRoot)
        }
    }
}
