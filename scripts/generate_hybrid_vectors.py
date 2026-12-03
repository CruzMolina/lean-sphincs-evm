#!/usr/bin/env python3
"""Generate deterministic leanSPHINCS signatures for HybridPQAIAccount Foundry tests.

Uses the C99 reference signer (scripts/lean_sphincs_cli.c) and Foundry's `cast`
to compute exact EIP-style domain-separated rotation digests and real leanSPHINCS
signatures, storing them in test/vectors/hybrid_account.json so `forge test` runs
with zero FFI flags.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
CAST = shutil.which("cast") or "cast"
CLI_BIN = "/tmp/lean_sphincs_cli"

CHAIN_ID = 31337
ACCOUNT = "0x2026120320261203202612032026120320261203"
# Deterministic ECDSA private keys for Foundry tests (never use in production!)
ECDSA_PK1 = 0xA11CE
ECDSA_PK2 = 0xB0B

SEED1 = "0x0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186"
SEED2 = "0x2222222222222222222222222222222222222222222222222222222222222222"

TX_HASH1 = "0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc"
TX_HASH2 = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"


def sh(*args: str) -> str:
    return subprocess.check_output(list(args), text=True).strip()


def keccak(text: str) -> str:
    return sh(CAST, "keccak", text)


def abi_encode(sig: str, *args: str) -> str:
    return sh(CAST, "abi-encode", sig, *args)


def main() -> None:
    subprocess.check_call(
        ["cc", "-O3", "-std=c99", "-Wall", "-Wextra", str(ROOT / "scripts" / "lean_sphincs_cli.c"), "-o", CLI_BIN]
    )

    owner1 = sh(CAST, "wallet", "address", "--private-key", f"0x{ECDSA_PK1:064x}")
    owner2 = sh(CAST, "wallet", "address", "--private-key", f"0x{ECDSA_PK2:064x}")

    pq_pk1 = sh(CLI_BIN, "keygen", SEED1)
    pq_pk2 = sh(CLI_BIN, "keygen", SEED2)

    rotate_ecdsa_typehash = keccak(
        "HybridPQAIAccount.RotateEcdsaOwner(uint256 chainId,address account,uint256 nonce,address newOwner)"
    )
    rotate_pq_typehash = keccak(
        "HybridPQAIAccount.RotatePqPubKey(uint256 chainId,address account,uint256 nonce,bytes32 newPqPubKey)"
    )

    rot_ecdsa_encoded = abi_encode(
        "f(bytes32,uint256,address,uint256,address)",
        rotate_ecdsa_typehash,
        str(CHAIN_ID),
        ACCOUNT,
        "0",
        owner2,
    )
    rot_ecdsa_digest = sh(CAST, "keccak", rot_ecdsa_encoded)

    rot_pq_encoded = abi_encode(
        "f(bytes32,uint256,address,uint256,bytes32)",
        rotate_pq_typehash,
        str(CHAIN_ID),
        ACCOUNT,
        "1",
        pq_pk2,
    )
    rot_pq_digest = sh(CAST, "keccak", rot_pq_encoded)

    sig_msg1 = sh(CLI_BIN, "sign", SEED1, TX_HASH1)
    sig_rot_ecdsa = sh(CLI_BIN, "sign", SEED1, rot_ecdsa_digest)
    sig_rot_pq = sh(CLI_BIN, "sign", SEED1, rot_pq_digest)
    sig_msg2 = sh(CLI_BIN, "sign", SEED2, TX_HASH2)

    out = {
        "chainId": CHAIN_ID,
        "account": ACCOUNT,
        "ecdsaOwner1": owner1,
        "ecdsaOwner2": owner2,
        "pqPubKey1": pq_pk1,
        "pqPubKey2": pq_pk2,
        "txHash1": TX_HASH1,
        "txHash2": TX_HASH2,
        "rotateEcdsaDigest": rot_ecdsa_digest,
        "rotatePqDigest": rot_pq_digest,
        "pqSigMsg1": sig_msg1,
        "pqSigRotateEcdsa": sig_rot_ecdsa,
        "pqSigRotatePq": sig_rot_pq,
        "pqSigMsg2": sig_msg2,
    }
    out_path = ROOT / "test" / "vectors" / "hybrid_account.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote real leanSPHINCS hybrid account fixtures to {out_path}")
    print(f"  owner1={owner1}  owner2={owner2}")
    print(f"  pqPubKey1={pq_pk1}")
    print(f"  pqPubKey2={pq_pk2}")


if __name__ == "__main__":
    main()
