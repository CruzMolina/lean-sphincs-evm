# `lean-sphincs-evm`

Gas-optimized EVM/Yul verifiers, Gnosis Safe v1.3 / v1.4.1 hybrid ECDSA stopgaps, and zero-dependency C99 reference signers for Keccak-256 stateless hash-based signatures on Ethereum:

1. **`leanSPHINCS` (`n = 16`)** — exact EVM implementation of [`ethereum/EthLib`](https://github.com/ethereum/EthLib)'s formally verified Keccak-256 scheme (`EthLib/Cryptography/Sphincs/`, commit `dce7a2de2`), verified bit-for-bit against all 26 SHA-256-pinned EthLib verification vectors.
2. **`SLH-DSA-Keccak-256s` (`n = 32`)** — FIPS 205 `SLH-DSA-256s` (NIST Level 5) instantiated with Ethereum-native Keccak-256 for apples-to-apples EVM gas, calldata, and security comparison.
3. **Drop-in Safe v1.3 / v1.4.1 & ERC-1271 Hybrid Stopgaps** — [`HybridPQAIAccount.sol`](src/HybridPQAIAccount.sol) (ERC-1271 `v = 0` Safe owner with bunker-mode ECDSA rotation) and [`HybridPQAISafeGuard.sol`](src/HybridPQAISafeGuard.sol) (one-transaction `setGuard()` mandatory `leanSPHINCS` co-signer for any existing Safe multisig).

> **Status:** Unaudited emergency stopgap / research implementation. Verified across 24 Foundry tests (26 EthLib KAT vectors + 1,280 fuzz runs + Safe v1.4.1 `execTransaction` integration tests) on both legacy `solc` and `--via-ir`. Do not deploy to mainnet holding material funds without an independent audit.

## Side-by-Side EVM Benchmarks (`solc 0.8.36`, `optimizer_runs = 1_000_000`, Cancun)

| Metric | `leanSPHINCS` (`n = 16`) | `SLH-DSA-Keccak-256s` (`n = 32`) |
| --- | ---: | ---: |
| **Execution gas (`verify`)** | **123,592 gas** (max valid) | **742,086 gas** median / **787,927** max |
| **Verifier runtime bytecode** | **1,700 B** (`1,728` initcode) | **1,165 B** (`1,193` initcode) |
| **Public key size** | **32 B** (1 EVM slot) | **64 B** (2 EVM slots) |
| **Signature size** | **7,740 B** | **29,792 B** |
| **Std L1 calldata gas (~15.95/B)** | **~123,500 gas** | **~475,200 gas** |
| **EIP-7623 L1 floor (~39.9/B + 21k)** | **~330,000 gas** | **~1,210,000 gas** |
| **Total L1 tx cost (approx)** | **~270k – 330k gas** | **~1.22M – 1.26M gas** |
| **C99 sign time (Apple Silicon)** | **~165 ms / sig** | **~1,108 ms / sig** |
| **Stateless signature cap** | `2^30` signatures / key | `2^64` signatures / key |
| **Classical security (PQAI)** | **128-bit** (RPM proven `(q+264685)/2^127`) | **256-bit** |
| **Quantum security (Grover)** | **64-bit** | **128-bit** (NIST Level 5) |
| **Formal verification** | Lean 4 spec + RPM proof in `ethereum/EthLib` | Unstandardized Keccak-256 FIPS 205 instantiation |

### Stopgap Contract Benchmarks

| Contract / Method | Execution Gas | Runtime Size | Notes |
| --- | ---: | ---: | --- |
| `HybridPQAIAccount.isValidSignature` (ECDSA + `leanSPHINCS`) | **138,604 gas** | **3,539 B** | Dual EIP-2 low-`s` ECDSA + `leanSPHINCS` ERC-1271 check |
| `HybridPQAIAccount.isValidSignature` (bad ECDSA, fail-fast) | **13,535 gas** | **3,539 B** | Aborts before running `leanSPHINCS` |
| `HybridPQAISafeGuard` (`ERC-165 0xe6d7a83a`) | ~150k gas (`approveSafeTx`) | **5,147 B** | Blocks compromised M-of-N ECDSA drains & unauthorized `setGuard(0)` |

**Takeaway:** For an immediate classical-ECDLP ("PQAI") emergency stopgap, `leanSPHINCS` (`n = 16`) is **~6x cheaper in execution gas**, **~4x smaller in calldata**, **1 storage slot**, **~7x faster to sign**, and **already formally verified in `ethereum/EthLib`**. For long-term full 128-bit quantum security (Grover), `SLH-DSA-Keccak-256s` (`n = 32`) is completely viable on the EVM today at ~742k execution gas (~1.22M total L1 gas with EIP-7623 calldata).

## Two Drop-In Ways to Protect a Gnosis Safe Today

1. **One-Transaction Guard (`HybridPQAISafeGuard.sol`) — Zero owner changes:**
   - Deploy `HybridPQAISafeGuard(safe, pqPubKey)` and attach it via `Safe.setGuard(guard)` (implements Safe v1.4.1 ERC-165 `0xe6d7a83a`).
   - Safe's existing ECDSA owners and UIs keep working unchanged, while **every** `execTransaction` (including `setGuard(0)`) is blocked unless `guard.approveSafeTx(safeTxHash, pqSig)` was submitted beforehand or atomically in a Multicall3 bundle.
   - Accounts for Safe v1.3/v1.4 incrementing `safe.nonce` before invoking `guard.checkTransaction`.
2. **Contract Owner (`HybridPQAIAccount.sol`) — Native Safe `v = 0` ERC-1271 owner:**
   - Deploy `HybridPQAIAccount(ecdsaOwner, pqPubKey)` and add it as a Safe owner (`addOwnerWithThreshold` / `swapOwner`).
   - Requires **both** valid low-`s` ECDSA and valid `leanSPHINCS` on `isValidSignature`.
   - Includes `rotateEcdsaOwner(newOwner, pqSig)` so an exposed or compromised ECDSA key can be rotated in "bunker mode" using only the stateless `leanSPHINCS` key.

## Repository Layout

- [`src/LeanSphincsVerifier.sol`](src/LeanSphincsVerifier.sol) & [`src/LeanSphincsVerifierContract.sol`](src/LeanSphincsVerifierContract.sol) — Yul verifier for `ethereum/EthLib`'s `leanSPHINCS` (`n = 16`).
- [`src/SlhDsaKeccak256sVerifier.sol`](src/SlhDsaKeccak256sVerifier.sol) & [`src/SlhDsaKeccak256sVerifierContract.sol`](src/SlhDsaKeccak256sVerifierContract.sol) — Yul verifier for `SLH-DSA-Keccak-256s` (`n = 32`).
- [`src/HybridPQAIAccount.sol`](src/HybridPQAIAccount.sol) & [`src/interfaces/IERC1271.sol`](src/interfaces/IERC1271.sol) — ERC-1271 dual ECDSA + `leanSPHINCS` account with bunker-mode rotation.
- [`src/HybridPQAISafeGuard.sol`](src/HybridPQAISafeGuard.sol) — Safe v1.3 / v1.4.1 `TransactionGuard` enforcing `leanSPHINCS` co-signatures.
- [`scripts/lean_sphincs_cli.c`](scripts/lean_sphincs_cli.c) — Zero-dependency C99 `leanSPHINCS` keygen/signer (verified bit-for-bit against EthLib `sign_known_answer`).
- [`scripts/slh_dsa_256s_cli.c`](scripts/slh_dsa_256s_cli.c) — Zero-dependency C99 `SLH-DSA-Keccak-256s` keygen/signer.
- [`scripts/sync_ethlib_vectors.py`](scripts/sync_ethlib_vectors.py) — SHA-256-verifies and exports all 26 `ethereum/EthLib` KAT verify vectors into [`test/vectors/ethlib_verify.json`](test/vectors/ethlib_verify.json).
- [`test/`](test/) — 24 Foundry tests (KATs, 1,280 fuzz runs, end-to-end key rotation, Safe v1.4.1 guard & `v = 0` harness).

## Quickstart

```bash
# Run all 24 tests with gas report (legacy solc)
forge test -vv --gas-report

# Also verify under --via-ir
FOUNDRY_PROFILE=ir forge test

# Inspect exact contract bytecode sizes
forge build --sizes

# Compile zero-dependency C99 signers
cc -O3 -std=c99 -Wall -Wextra scripts/lean_sphincs_cli.c -o /tmp/lean_sphincs_cli
cc -O3 -std=c99 -Wall -Wextra scripts/slh_dsa_256s_cli.c -o /tmp/slh_dsa_256s_cli
```

## License

MIT
