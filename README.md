# `lean-sphincs-evm`

Gas-optimized EVM/Yul verifier and ERC-1271 / Safe-compatible hybrid ECDSA + `leanSPHINCS` stopgap account implementing [`ethereum/EthLib`](https://github.com/ethereum/EthLib)'s formally verified Keccak-256 stateless hash-based signature scheme **`leanSPHINCS`**.

> **Status:** Unaudited research / emergency stopgap implementation. Differentially verified bit-for-bit against all 26 SHA-256-pinned `ethereum/EthLib` verification vectors (`dce7a2de2`), plus 1,024 Foundry fuzz mutation runs and end-to-end key-rotation tests. Do not deploy to mainnet holding material funds without an independent audit.

## Why `leanSPHINCS` on the EVM?

- **Pure Ethereum-native Keccak-256:** Uses the exact `KECCAK256` opcode already built into the EVM (FIPS 202 with original `0x01` padding) — no precompiles, no SHA-256 / SHAKE256 overhead, no elliptic curves, no pairings.
- **Formally verified specification:** `ethereum/EthLib`'s Lean 4 specification (`EthLib/Cryptography/Sphincs/`, commit `dce7a2de2`) proves strong unforgeability in the Random Permutation Model with adversary advantage at most `(q + 264,685) / 2^127` for up to `2^30` signatures per key.
- **Stateless signing:** Unlike stateful XMSS/LMS, signing is deterministic and stateless (`SK.seed` is 32 bytes) — no catastrophic state-reuse footgun across hardware signers or backups.
- **Single-slot public key:** Public key is **32 bytes** (`PK.seed (16B) || PK.root (16B)` = 1 EVM `bytes32` storage slot).
- **Compact & cheap on EVM:** Verification takes **123,592 execution gas** (`1,700` bytes runtime bytecode) across at most 515 Keccak-f[1600] permutations.

## Benchmarks (Solc `0.8.36`, `optimizer_runs = 1_000_000`, Cancun EVM)

| Target | Execution Gas | Runtime Size | Notes |
| --- | ---: | ---: | --- |
| `LeanSphincsVerifierContract.verify(bytes32,bytes32,bytes)` | **123,592 gas** (max valid) | **1,700 B** | Pure Yul verifier, compiles on both legacy solc & `--via-ir` |
| `LeanSphincsVerifierContract.verifyRaw(bytes,bytes,bytes)` | **124,175 gas** (max valid) | **1,700 B** | Byte-slice API matching EthLib length checks |
| `HybridPQAIAccount.isValidSignature` (ECDSA + `leanSPHINCS`) | **138,535 gas** | **3,539 B** | Dual secp256k1 low-`s` ECDSA + `leanSPHINCS` ERC-1271 check |
| `HybridPQAIAccount.isValidSignature` (invalid ECDSA, fail-fast) | **13,535 gas** | **3,539 B** | Rejects bad ECDSA before running `leanSPHINCS` |
| Reference C99 signer (`scripts/lean_sphincs_cli.c`) | **~165 ms / sig** | — | Zero-dependency C99, bit-for-bit identical to EthLib `sign_known_answer` |

### L1 Calldata & EIP-7623 Accounting

A `leanSPHINCS` signature is **7,740 bytes** (`7,805` bytes with a 65-byte ECDSA signature in `HybridPQAIAccount`):

- **Standard calldata gas** (assuming ~99.6% non-zero bytes): `7,740 × ~15.95 ≈ 123,500` gas (`~124,500` gas for dual sig).
- **EIP-7623 calldata floor** (Pectra, `40 gas / non-zero byte`): `21,000 + 7,740 × 39.9 ≈ 330,000` gas floor for a standalone verification transaction with minimal other execution; when bundled inside a Safe / AA execution whose own execution gas exceeds ~185k, only the ~123.6k verification + ~123.5k standard calldata applies.
- Total end-to-end L1 verification cost is **~270k–330k gas** (a fraction of a standard L1 block, and cents on L2s).

## Architecture

- [`src/LeanSphincsVerifier.sol`](src/LeanSphincsVerifier.sol) — Yul-optimized library (`verify` and `verifyRaw`).
  - Carries 16-byte digests left-aligned in the high 128 bits of 256-bit EVM words (raw `keccak256` / `calldataload` outputs) to eliminate shift/mask round-trips across all 515 hashes.
  - Uses a single reusable 1,200-byte scratch allocation (`hBuf` + `tBuf`), branchless XOR-swap Merkle climbing shared by FORS and all 3 hypertree layers, and a 6-op SWAR 64-digit sum check for WOTS+C (`TARGET_SUM = 128`).
  - Never reverts on invalid signatures or wrong lengths; returns `false`.
- [`src/LeanSphincsVerifierContract.sol`](src/LeanSphincsVerifierContract.sol) — Stateless singleton external wrapper (`1,700` bytes runtime).
- [`src/HybridPQAIAccount.sol`](src/HybridPQAIAccount.sol) — Drop-in **ERC-1271** hybrid ECDSA + `leanSPHINCS` stopgap contract:
  - Can be added directly as a contract owner (`v = 0` ERC-1271 signature) of an existing Gnosis Safe multisig with zero Safe contract changes.
  - `isValidSignature(hash, ecdsaSig || pqSig)` requires **both** a valid EIP-2 low-`s` ECDSA signature and a valid `leanSPHINCS` signature over `hash`.
  - `rotateEcdsaOwner(newOwner, pqSig)` enables **bunker-mode ECDSA key rotation** authorized solely by the stateless `leanSPHINCS` key (domain-separated by `block.chainid`, `address(this)`, and `rotationNonce`) — allowing recovery even if the ECDSA key is exposed or compromised.
  - `rotatePqPubKey(newPqPubKey, dualSig)` rotates the `leanSPHINCS` root when authorized by **both** current keys.
- [`scripts/lean_sphincs_cli.c`](scripts/lean_sphincs_cli.c) — Zero-dependency C99 keygen & signer verified bit-for-bit against `ethereum/EthLib`'s `sign_known_answer` test vector.
- [`scripts/sync_ethlib_vectors.py`](scripts/sync_ethlib_vectors.py) — Exports all 26 `verify` vectors from a local `ethereum/EthLib` checkout after verifying every file against `EthLib/tests/cryptography/sphincs/SHA256SUMS`.

## Parameters & Security Caveats

| Parameter | Value |
| --- | --- |
| Hash function | Ethereum `keccak256` (`n = 16` bytes truncated output) |
| Public key (`PK.seed \|\| PK.root`) | `32` bytes (1 EVM slot) |
| Message | `32` bytes (`bytes32` digest) |
| Signature size | `7,740` bytes |
| FORS | `k = 24` trees, height `a = 10` (`4,224` bytes) |
| Hypertree | `d = 3` layers, heights `(8, 8, 10)`, total height `H = 26` |
| WOTS+C | `w = 4` (2-bit digits), `v = 64` chains, target sum `T = 128` (`64` chain steps/layer) |
| Signature lifetime | At most **`2^30` signatures** per key (FORS reuse bound) |
| Proven security | `(q + 264,685) / 2^127` in RPM (~128-bit classical / ~64-bit Grover quantum) |

**Important security notes:**
1. **128-bit classical / 64-bit Grover parameter set:** `leanSPHINCS` uses `n = 16` bytes (`128`-bit digests), giving ~128-bit classical security against classical ECDLP/AI breaks (PQAI threat model) and ~64-bit quantum preimage security under idealized Grover. For full 128-bit post-quantum NIST Level 5, a 32-byte (`n = 32`) parameter set would be required at ~2x signature size.
2. **Signature cap:** Never sign more than `2^30` messages under one `leanSPHINCS` key; rotate via `rotatePqPubKey` well before that limit.
3. **Hybrid stopgap:** `HybridPQAIAccount` enforces `ECDSA AND leanSPHINCS` on `isValidSignature` so migrating to `leanSPHINCS` never weakens classical security relative to ECDSA alone.

## Quickstart & Verification

```bash
# Run all 17 test suites (all 26 EthLib KAT vectors + 1,024 fuzz runs + hybrid account E2E)
forge test -vv --gas-report

# Also verify under --via-ir
FOUNDRY_PROFILE=ir forge test

# Build & check bytecode sizes
forge build --sizes

# Compile & run the zero-dependency C99 reference keygen/signer
cc -O3 -std=c99 -Wall -Wextra scripts/lean_sphincs_cli.c -o /tmp/lean_sphincs_cli
/tmp/lean_sphincs_cli keygen 0x0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186
/tmp/lean_sphincs_cli sign   0x0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186 \
                             0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc
```

## License

MIT
