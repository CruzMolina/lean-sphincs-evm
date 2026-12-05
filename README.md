# `lean-sphincs-evm`

Gas-optimized EVM/Yul verifiers, Gnosis Safe v1.3 / v1.4.1 / v1.5.0 hybrid ECDSA stopgaps (TransactionGuard + Safe v1.5.0 ModuleGuard + ERC-1271 owner), EIP-7702 EOA delegation stopgap, and zero-dependency C99 reference signers for Keccak-256 stateless hash-based signatures on Ethereum:

1. **`leanSPHINCS` (`n = 16`)** — exact EVM implementation of [`ethereum/EthLib`](https://github.com/ethereum/EthLib)'s formally verified Keccak-256 scheme (`EthLib/Cryptography/Sphincs/`, commit `dce7a2de2`), differentially verified bit-for-bit against all **26 independent SHA-256-pinned EthLib verification vectors**.
2. **`SLH-DSA-Keccak-256s` (`n = 32`)** — FIPS 205 `SLH-DSA-256s` (NIST Level 5) instantiated with Ethereum-native Keccak-256 (matching [`0age/slh-dsa-keccak-256s`](https://github.com/0age/slh-dsa-keccak-256s)'s exact 1-byte `H_msg` counter over bare 32-byte hashes) for apples-to-apples EVM gas, calldata, and security comparison — **cross-verified bit-for-bit against three independent signers**: 0age's Go signer (`zeroage_go_vector.json`), 0age's Rust/OpenCL signer (`zeroage_rust_vector.json`), and our zero-dependency C99 signer ([`scripts/slh_dsa_256s_cli.c`](scripts/slh_dsa_256s_cli.c)).
3. **Drop-in Stopgap Contracts** —
   - [`HybridPQAISafeGuard.sol`](src/HybridPQAISafeGuard.sol): Safe v1.3 / v1.4.1 / v1.5.0 **`ITransactionGuard` (`0xe6d7a83a`) + Safe v1.5.0 `IModuleGuard` (`0x58401ed8`)** mandating `leanSPHINCS` co-signatures on both `execTransaction` and `execTransactionFromModule`.
   - [`HybridPQAIAccount.sol`](src/HybridPQAIAccount.sol): ERC-1271 `v = 0` Safe contract owner enforcing `ECDSA AND leanSPHINCS` with domain-separated digests and bunker-mode ECDSA rotation.
   - [`HybridPQAI7702.sol`](src/HybridPQAI7702.sol): ERC-7201 EIP-7702 delegation target for EOAs adding permissionless `leanSPHINCS` relayed batch execution and hybrid ECDSA + `leanSPHINCS` ERC-1271 signatures.

> **Status:** Unaudited emergency stopgap / research implementation. Verified across **48 Foundry tests** (26 independent EthLib KAT vectors + 2 independent `0age/slh-dsa-keccak-256s` Go & Rust/OpenCL vectors + 4,608 fuzz runs + cross-domain confusion, self-call, epoch-revocation & cross-chain replay tests + Safe `execTransaction` & `execTransactionFromModule` + Safe v1.3.0/v1.4.1 legacy `0x20c13b0b` & v1.5.0 `0x1626ba7e` ERC-1271 + real EIP-7702 delegation tests) on both legacy `solc` and `--via-ir`, plus **16 Halmos SMT symbolic equivalence proofs** (~2.6s total, 0 truncated bounds, enforced in CI) proving the 7 extracted `leanSPHINCS` Yul kernels (`test/LeanSphincsEquivalence.t.sol`, 8 proofs) and the 6 extracted `SLH-DSA-Keccak-256s` Yul kernels (`test/SlhDsaEquivalence.t.sol`, 8 proofs) bit-for-bit equivalent to their readable specifications (with full end-to-end `verify` memory layout, `cdPtr` advancement, and `PK.seed` persistence covered by the Foundry KATs, cross-signer vectors, and fuzzers). Do not deploy to mainnet holding material funds without an independent audit.

## Side-by-Side EVM Benchmarks (`solc 0.8.38`, `optimizer_runs = 1_000_000`, Prague / Pectra)

| Metric | `leanSPHINCS` (`n = 16`) | `SLH-DSA-Keccak-256s` (`n = 32`) |
| --- | ---: | ---: |
| **Execution gas (`verify`, `pure`)** | **114,556 gas** (max valid) | **559,395 gas** median / **585,672** max |
| **Verifier runtime bytecode** | **1,867 B** (`1,895` initcode) | **1,266 B** (`1,294` initcode) |
| **Public key size** | **32 B** (1 EVM slot) | **64 B** (2 EVM slots) |
| **Signature size** | **7,740 B** | **29,792 B** |
| **Std L1 calldata gas (~15.95/B)** | **~123,500 gas** | **~475,200 gas** |
| **EIP-7623 L1 floor (~39.9/B + 21k)** | **~330,000 gas** | **~1,210,000 gas** |
| **Total L1 tx cost (approx)** | **~270k – 330k gas** | **~1.21M gas** *(calldata-floor bound)* |
| **C99 sign time (Apple Silicon)** | **~165 ms / sig** | **~1,108 ms / sig** |
| **Stateless signature cap** | `2^30` signatures / key | `2^64` signatures / key |
| **Classical security (PQAI)** | **128-bit** (RPM proven `(q+264685)/2^127`) | **256-bit** |
| **Quantum security (Grover)** | **64-bit** | **128-bit** (NIST Level 5) |
| **Test vector provenance** | **26 independent `ethereum/EthLib` KATs** (`SHA256SUMS`-verified) | **3 independent signers**: `0age` Go & Rust/OpenCL vectors (MIT) + C99 CLI |

*Note on `SLH-DSA-Keccak-256s` optimization:* Using binary-decomposed (`1/2/4/8`) straight-line WOTS+ chain stepping, single-write `PK.seed` scratchpads, hoisted buffer pointers, and branchless Merkle climbs reduces `SLH-DSA-Keccak-256s` execution gas to **557,661 avg** in an apples-to-apples EIP-1271 wrapper (`solc 0.8.38`, `osaka`) vs. **826,044 avg** for `0age/SlhDsaKeccakSigner.sol` (**-268,383 gas / -32.5%** at smaller runtime size, `1,907 B` vs `1,950 B`). On post-Pectra L1, 29,792 B of calldata still hits the ~1.21M EIP-7623 floor for standalone transactions, whereas on rollups or inside batched calls the execution savings apply directly.

### Stopgap Contract Benchmarks (Exact `forge test --gas-report`)

| Contract / Method | Gas (`--gas-report`) | Runtime Size | Notes |
| --- | ---: | ---: | --- |
| `HybridPQAIAccount.isValidSignature` (ECDSA + `leanSPHINCS`) | **123,037 gas** (view exec) | **4,250 B** | Domain-separated `erc1271Digest(hash)` + EIP-2 low-`s` ECDSA + `leanSPHINCS` (`0x1626ba7e` + Safe v1.3/v1.4.1 `0x20c13b0b`; `15,738` fail-fast on bad ECDSA) |
| `HybridPQAIAccount.rotateEcdsaOwner` | **331k gas** (tx, EIP-7623 floor) | **4,250 B** | Bunker-mode ECDSA rotation authorized by `leanSPHINCS` alone (7,740B calldata hits Pectra EIP-7623 floor) |
| `HybridPQAIAccount.rotatePqPubKey` | **334k gas** (tx, EIP-7623 floor) | **4,250 B** | Dual-authorized PQ rotation (7,805B calldata hits Pectra EIP-7623 floor) |
| `HybridPQAISafeGuard.approveSafeTx` | **331,550 gas** (tx, EIP-7623 floor) | **6,826 B** | Verifies `leanSPHINCS` + writes approval slot for `execTransaction` (Prague/Pectra EIP-7623 floor) |
| `HybridPQAISafeGuard.approveModuleTx` | **331,760 gas** (tx, EIP-7623 floor) | **6,826 B** | Verifies `leanSPHINCS` + writes approval slot for `execTransactionFromModule` (monotonic `moduleNonce`) |
| `HybridPQAI7702.isValidSignature` (delegated EOA) | **132,792 gas** (view call) | **6,543 B** | ERC-7201 storage, dual EOA ECDSA + `leanSPHINCS` over `erc1271Digest(hash)` (`0x1626ba7e` + Safe v1.3/v1.4.1 `0x20c13b0b`) |

*Note: Foundry's `--gas-report` reports execution-only gas for `view`/`pure` functions (`verify`, `isValidSignature`) and full transaction gas (21,000 intrinsic + standard calldata gas + execution) for state-changing calls (`approveSafeTx`, `approveModuleTx`, `rotateEcdsaOwner`, `rotatePqPubKey`). On post-Pectra L1, EIP-7623 imposes a ~330k calldata floor on standalone 7,740B transactions.*

## Three Drop-In Deployment Patterns

1. **Existing Gnosis Safe Guard (`HybridPQAISafeGuard.sol`) — Zero owner changes:**
   - Deploy `HybridPQAISafeGuard(safe, pqPubKey)` and attach it via **`Safe.setGuard(guard)`** (Safe v1.3 / v1.4.1 / v1.5.0, ERC-165 `0xe6d7a83a`) AND, on Safe v1.5.0+, **`Safe.setModuleGuard(guard)`** (ERC-165 `0x58401ed8`).
   - Safe's existing ECDSA owners and UIs keep working unchanged, while **every** `execTransaction` (including `setGuard(0)` / `setModuleGuard(0)`) and (on Safe v1.5.0+) **every** `execTransactionFromModule` is blocked unless explicitly pre-approved via `approveSafeTx` / `approveModuleTx` (ahead of time or atomically in a Multicall3 bundle). Approvals are epoch-keyed to `rotationNonce + 1`, so rotating `pqPubKey` instantaneously revokes all unconsumed pre-approvals in O(1).
   - **Safe v1.3.0 / v1.4.1 caveat:** `setModuleGuard` was added in Safe v1.5.0; on Safe v1.3.0 and v1.4.1, disable all ECDSA-controlled Safe modules when relying on `TransactionGuard`.
2. **Gnosis Safe Contract Owner (`HybridPQAIAccount.sol`) — Native Safe `v = 0` ERC-1271 owner:**
   - Deploy `HybridPQAIAccount(ecdsaOwner, pqPubKey)` and add it as a Safe owner (`addOwnerWithThreshold` / `swapOwner`).
   - Requires **both** valid low-`s` ECDSA and valid `leanSPHINCS` over `erc1271Digest(hash) = keccak256(abi.encode(ERC1271_TYPEHASH, block.chainid, address(this), hash))`, preventing cross-domain signature confusion with `rotateEcdsaOwner` / `rotatePqPubKey` and cross-chain / cross-account replay.
   - Includes `rotateEcdsaOwner(newOwner, pqSig)` so an exposed or compromised ECDSA key can be rotated in "bunker mode" using only the stateless `leanSPHINCS` key.
3. **EOA EIP-7702 Delegation (`HybridPQAI7702.sol`) — Relayed PQ execution & hybrid ERC-1271:**
   - Delegate an EOA to `HybridPQAI7702` and atomically call `initialize(pqPubKey)` in the Type-4 tx (`msg.sender == address(this)` prevents front-running; uses ERC-7201 namespaced storage slot `0x720288e5014878b97ec75c577e400d5bdd8570ec0983bd009300349870489d00`).
   - Supports permissionless relayed batch execution (`execute(calls, deadline, pqSig)` — single-factor `leanSPHINCS` so unexposed EOAs can transact via relayers without broadcasting new on-chain ECDSA signatures, with self-calls disallowed so `execute` cannot bypass `OnlySelf` on `rotatePqPubKey`), plus dual-factor `ECDSA AND leanSPHINCS` on `isValidSignature` and `rotatePqPubKey`.
   - **Important EIP-7702 Protocol Caveat:** At the Ethereum protocol level, an EIP-7702 EOA's secp256k1 private key can always sign a new Type-4 authorization clearing/replacing delegation or send native ETH directly. EIP-7702 therefore **cannot** defend an EOA whose secp256k1 private key is already compromised — for funds that must survive a full ECDSA key break, migrate assets into a **Safe guarded by `HybridPQAISafeGuard`** or a **`HybridPQAIAccount`-owned Safe**.

## Repository Layout

- [`src/LeanSphincsVerifier.sol`](src/LeanSphincsVerifier.sol) & [`src/LeanSphincsVerifierContract.sol`](src/LeanSphincsVerifierContract.sol) — Yul verifier for `ethereum/EthLib`'s `leanSPHINCS` (`n = 16`).
- [`src/SlhDsaKeccak256sVerifier.sol`](src/SlhDsaKeccak256sVerifier.sol) & [`src/SlhDsaKeccak256sVerifierContract.sol`](src/SlhDsaKeccak256sVerifierContract.sol) — Yul verifier for `SLH-DSA-Keccak-256s` (`n = 32`).
- [`src/HybridPQAIAccount.sol`](src/HybridPQAIAccount.sol) & [`src/interfaces/IERC1271.sol`](src/interfaces/IERC1271.sol) — ERC-1271 dual ECDSA + `leanSPHINCS` account with domain-separated digests and bunker-mode rotation.
- [`src/HybridPQAISafeGuard.sol`](src/HybridPQAISafeGuard.sol) — Safe v1.3 / v1.4.1 / v1.5.0 `TransactionGuard` + Safe v1.5.0 `ModuleGuard` enforcing `leanSPHINCS` co-signatures.
- [`src/HybridPQAI7702.sol`](src/HybridPQAI7702.sol) — ERC-7201 EIP-7702 EOA delegation target.
- [`scripts/lean_sphincs_cli.c`](scripts/lean_sphincs_cli.c) — Zero-dependency C99 `leanSPHINCS` keygen/signer (verified bit-for-bit against EthLib `sign_known_answer`).
- [`scripts/slh_dsa_256s_cli.c`](scripts/slh_dsa_256s_cli.c) — Zero-dependency C99 `SLH-DSA-Keccak-256s` keygen/signer.
- [`scripts/sync_ethlib_vectors.py`](scripts/sync_ethlib_vectors.py) — SHA-256-verifies and exports all 26 `ethereum/EthLib` KAT verify vectors into [`test/vectors/ethlib_verify.json`](test/vectors/ethlib_verify.json).
- [`test/`](test/) — 48 Foundry tests + 16 Halmos SMT symbolic equivalence proofs (`test/LeanSphincsEquivalence.t.sol` covering SWAR digit-sum, `switch mu` WOTS+C chains, 2× branchless climb, 24×10-bit FORS slicing, hypertree layer split, split 48B ADRS packing, and 84B `H_msg`; `test/SlhDsaEquivalence.t.sol` covering 1/2/4/8 WOTS+ unroll, branchless climb, 22×14-bit FORS slicing, merged 67-chain checksum, ADRS packing, and 129B `H_msg`).

## Quickstart

```bash
# Run all 48 tests with gas report (legacy solc)
forge test -vv --gas-report

# Also verify under --via-ir
FOUNDRY_PROFILE=ir forge test

# Run all 16 formal Halmos symbolic equivalence proofs (~2.6s total)
halmos --contract "(SlhDsaEquivalenceTest|LeanSphincsEquivalenceTest)" --loop 68

# Inspect exact contract bytecode sizes
forge build --sizes

# Compile zero-dependency C99 signers
cc -O3 -std=c99 -Wall -Wextra -Werror scripts/lean_sphincs_cli.c -o /tmp/lean_sphincs_cli
cc -O3 -std=c99 -Wall -Wextra -Werror scripts/slh_dsa_256s_cli.c -o /tmp/slh_dsa_256s_cli
```

## License

MIT
