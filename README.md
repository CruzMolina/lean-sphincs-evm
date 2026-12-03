# `lean-sphincs-evm`

Gas-optimized EVM/Yul verifiers, Gnosis Safe v1.3 / v1.4.1 hybrid ECDSA stopgaps, and zero-dependency C99 reference signers for Keccak-256 stateless hash-based signatures on Ethereum:

1. **`leanSPHINCS` (`n = 16`)** — exact EVM implementation of [`ethereum/EthLib`](https://github.com/ethereum/EthLib)'s formally verified Keccak-256 scheme (`EthLib/Cryptography/Sphincs/`, commit `dce7a2de2`), differentially verified bit-for-bit against all **26 independent SHA-256-pinned EthLib verification vectors**.
2. **`SLH-DSA-Keccak-256s` (`n = 32`)** — FIPS 205 `SLH-DSA-256s` (NIST Level 5) instantiated with Ethereum-native Keccak-256 for apples-to-apples EVM gas, calldata, and security comparison (**self-tested** against our own [`scripts/slh_dsa_256s_cli.c`](scripts/slh_dsa_256s_cli.c), not an external reference implementation, since FIPS 205 standardizes SHAKE256/SHA-256 rather than Keccak-256).
3. **Drop-in Safe v1.3 / v1.4.1 & ERC-1271 Hybrid Stopgaps** — [`HybridPQAIAccount.sol`](src/HybridPQAIAccount.sol) (ERC-1271 `v = 0` Safe owner with domain-separated digests and bunker-mode ECDSA rotation) and [`HybridPQAISafeGuard.sol`](src/HybridPQAISafeGuard.sol) (one-transaction `setGuard()` mandatory `leanSPHINCS` co-signer for any existing Safe multisig).

> **Status:** Unaudited emergency stopgap / research implementation. Verified across 26 Foundry tests (26 independent EthLib KAT vectors + 1,280 fuzz runs + cross-domain confusion & cross-chain replay tests + Safe v1.4.1 `execTransaction` integration tests) on both legacy `solc` and `--via-ir`. Do not deploy to mainnet holding material funds without an independent audit.

## Side-by-Side EVM Benchmarks (`solc 0.8.36`, `optimizer_runs = 1_000_000`, Cancun)

| Metric | `leanSPHINCS` (`n = 16`) | `SLH-DSA-Keccak-256s` (`n = 32`) |
| --- | ---: | ---: |
| **Execution gas (`verify`, `pure`)** | **123,592 gas** (max valid) | **739,475 gas** median / **777,688** max |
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
| **Test vector provenance** | **26 independent `ethereum/EthLib` KATs** (`SHA256SUMS`-verified) | **Self-tested** against [`scripts/slh_dsa_256s_cli.c`](scripts/slh_dsa_256s_cli.c) |

### Stopgap Contract Benchmarks (Exact `forge test --gas-report`)

| Contract / Method | Gas (`--gas-report`) | Runtime Size | Notes |
| --- | ---: | ---: | --- |
| `HybridPQAIAccount.isValidSignature` (ECDSA + `leanSPHINCS`) | **132,295 gas** (view exec) | **3,823 B** | Domain-separated `erc1271Digest(hash)` + EIP-2 low-`s` ECDSA + `leanSPHINCS` (`15,738` fail-fast on bad ECDSA) |
| `HybridPQAIAccount.rotateEcdsaOwner` | **300,549 gas** (tx incl. calldata) | **3,823 B** | Bunker-mode ECDSA rotation authorized by `leanSPHINCS` alone (includes 21k base + 7,740B std calldata) |
| `HybridPQAIAccount.rotatePqPubKey` | **288,649 gas** (tx incl. calldata) | **3,823 B** | Dual-authorized PQ rotation (includes 21k base + 7,805B std calldata) |
| `HybridPQAISafeGuard.approveSafeTx` | **294,531 gas** (tx incl. calldata) | **5,147 B** | Verifies `leanSPHINCS` + writes approval slot (includes 21k base + 7,740B std calldata + cold `SSTORE`) |

*Note: Foundry's `--gas-report` reports execution-only gas for `view`/`pure` functions (`verify`, `isValidSignature`) and full transaction gas (21,000 intrinsic + standard calldata gas + execution) for state-changing calls (`approveSafeTx`, `rotateEcdsaOwner`, `rotatePqPubKey`). On post-Pectra L1, EIP-7623 imposes a ~330k calldata floor on standalone 7,740B transactions.*

**Takeaway:** For an immediate classical-ECDLP ("PQAI") emergency stopgap, `leanSPHINCS` (`n = 16`) is **~6x cheaper in execution gas**, **~4x smaller in calldata**, **1 storage slot**, **~7x faster to sign**, and **already formally verified in `ethereum/EthLib`**. For long-term full 128-bit quantum security (Grover), `SLH-DSA-Keccak-256s` (`n = 32`) is completely viable on the EVM today at ~739k execution gas (~1.22M total L1 gas with EIP-7623 calldata).

## Two Drop-In Ways to Protect a Gnosis Safe Today

1. **One-Transaction Guard (`HybridPQAISafeGuard.sol`) — Zero owner changes:**
   - Deploy `HybridPQAISafeGuard(safe, pqPubKey)` and attach it via `Safe.setGuard(guard)` (implements Safe v1.4.1 ERC-165 `0xe6d7a83a`).
   - Safe's existing ECDSA owners and UIs keep working unchanged, while **every** `execTransaction` (including `setGuard(0)`) is blocked unless `guard.approveSafeTx(safeTxHash, pqSig)` was submitted beforehand or atomically in a Multicall3 bundle.
   - Accounts for Safe v1.3/v1.4 incrementing `safe.nonce` before invoking `guard.checkTransaction`.
   - **Security Warning (Safe Modules):** Gnosis Safe's `TransactionGuard` (`setGuard`) **only intercepts `execTransaction` — it does NOT intercept `execTransactionFromModule`**. If a Safe has any enabled modules controlled by ECDSA keys (recovery modules, allowance modules, Zodiac/delay modules, etc.), those modules bypass a `TransactionGuard` unless disabled or paired with a Safe v1.4.1 `ModuleGuard` (`setModuleGuard`).
2. **Contract Owner (`HybridPQAIAccount.sol`) — Native Safe `v = 0` ERC-1271 owner:**
   - Deploy `HybridPQAIAccount(ecdsaOwner, pqPubKey)` and add it as a Safe owner (`addOwnerWithThreshold` / `swapOwner`).
   - Requires **both** valid low-`s` ECDSA and valid `leanSPHINCS` over `erc1271Digest(hash) = keccak256(abi.encode(ERC1271_TYPEHASH, block.chainid, address(this), hash))`. Domain-separating ERC-1271 digests prevents both cross-domain signature confusion with `rotateEcdsaOwner` / `rotatePqPubKey` and cross-chain / cross-account replay.
   - Includes `rotateEcdsaOwner(newOwner, pqSig)` so an exposed or compromised ECDSA key can be rotated in "bunker mode" using only the stateless `leanSPHINCS` key.

## Repository Layout

- [`src/LeanSphincsVerifier.sol`](src/LeanSphincsVerifier.sol) & [`src/LeanSphincsVerifierContract.sol`](src/LeanSphincsVerifierContract.sol) — Yul verifier for `ethereum/EthLib`'s `leanSPHINCS` (`n = 16`).
- [`src/SlhDsaKeccak256sVerifier.sol`](src/SlhDsaKeccak256sVerifier.sol) & [`src/SlhDsaKeccak256sVerifierContract.sol`](src/SlhDsaKeccak256sVerifierContract.sol) — Yul verifier for `SLH-DSA-Keccak-256s` (`n = 32`).
- [`src/HybridPQAIAccount.sol`](src/HybridPQAIAccount.sol) & [`src/interfaces/IERC1271.sol`](src/interfaces/IERC1271.sol) — ERC-1271 dual ECDSA + `leanSPHINCS` account with domain-separated digests and bunker-mode rotation.
- [`src/HybridPQAISafeGuard.sol`](src/HybridPQAISafeGuard.sol) — Safe v1.3 / v1.4.1 `TransactionGuard` enforcing `leanSPHINCS` co-signatures.
- [`scripts/lean_sphincs_cli.c`](scripts/lean_sphincs_cli.c) — Zero-dependency C99 `leanSPHINCS` keygen/signer (verified bit-for-bit against EthLib `sign_known_answer`).
- [`scripts/slh_dsa_256s_cli.c`](scripts/slh_dsa_256s_cli.c) — Zero-dependency C99 `SLH-DSA-Keccak-256s` keygen/signer.
- [`scripts/sync_ethlib_vectors.py`](scripts/sync_ethlib_vectors.py) — SHA-256-verifies and exports all 26 `ethereum/EthLib` KAT verify vectors into [`test/vectors/ethlib_verify.json`](test/vectors/ethlib_verify.json).
- [`test/`](test/) — 26 Foundry tests (EthLib KATs, 1,280 fuzz runs, cross-domain confusion & replay protection, key rotation, Safe v1.4.1 guard & `v = 0` harness).

## Quickstart

```bash
# Run all 26 tests with gas report (legacy solc)
forge test -vv --gas-report

# Also verify under --via-ir
FOUNDRY_PROFILE=ir forge test

# Inspect exact contract bytecode sizes
forge build --sizes

# Compile zero-dependency C99 signers
cc -O3 -std=c99 -Wall -Wextra -Werror scripts/lean_sphincs_cli.c -o /tmp/lean_sphincs_cli
cc -O3 -std=c99 -Wall -Wextra -Werror scripts/slh_dsa_256s_cli.c -o /tmp/slh_dsa_256s_cli
```

## License

MIT
