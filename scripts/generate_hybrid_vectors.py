#!/usr/bin/env python3
"""Generate deterministic leanSPHINCS signatures for HybridPQAIAccount Foundry tests.

Uses the C99 reference signer (scripts/lean_sphincs_cli.c) and Foundry's `cast`
to compute exact domain-separated digests (ERC-1271, ECDSA rotation, PQ rotation)
at the exact bytecode-independent CREATE(deployer, nonce=0) address so Foundry's
`--gas-report` tracks every HybridPQAIAccount function directly with zero FFI.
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
DEPLOYER = "0xCAFE000000000000000000000000000000000001"
ATTACKER = "0xBAD0000000000000000000000000000000000BAD"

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

    # Bytecode-independent CREATE address for DEPLOYER at nonce 0
    addr_out = sh(CAST, "compute-address", DEPLOYER, "--nonce", "0")
    account = addr_out.split()[-1]

    owner1 = sh(CAST, "wallet", "address", "--private-key", f"0x{ECDSA_PK1:064x}")
    owner2 = sh(CAST, "wallet", "address", "--private-key", f"0x{ECDSA_PK2:064x}")

    pq_pk1 = sh(CLI_BIN, "keygen", SEED1)
    pq_pk2 = sh(CLI_BIN, "keygen", SEED2)

    erc1271_typehash = keccak("HybridPQAIAccount.ERC1271(uint256 chainId,address account,bytes32 hash)")
    rotate_ecdsa_typehash = keccak(
        "HybridPQAIAccount.RotateEcdsaOwner(uint256 chainId,address account,uint256 nonce,address newOwner)"
    )
    rotate_pq_typehash = keccak(
        "HybridPQAIAccount.RotatePqPubKey(uint256 chainId,address account,uint256 nonce,bytes32 newPqPubKey)"
    )

    def erc1271_digest(h: str) -> str:
        return sh(CAST, "keccak", abi_encode("f(bytes32,uint256,address,bytes32)", erc1271_typehash, str(CHAIN_ID), account, h))

    def rot_ecdsa_digest(new_owner: str, nonce: int) -> str:
        return sh(
            CAST,
            "keccak",
            abi_encode("f(bytes32,uint256,address,uint256,address)", rotate_ecdsa_typehash, str(CHAIN_ID), account, str(nonce), new_owner),
        )

    def rot_pq_digest(new_pq: str, nonce: int) -> str:
        return sh(
            CAST,
            "keccak",
            abi_encode("f(bytes32,uint256,address,uint256,bytes32)", rotate_pq_typehash, str(CHAIN_ID), account, str(nonce), new_pq),
        )

    d_msg1 = erc1271_digest(TX_HASH1)
    d_msg2 = erc1271_digest(TX_HASH2)
    d_rot_ecdsa = rot_ecdsa_digest(owner2, 0)
    d_rot_pq = rot_pq_digest(pq_pk2, 1)

    # Cross-domain confusion test: signer ERC-1271-signs raw hash == rotateEcdsaDigest(ATTACKER, 0)
    attacker_rot_digest = rot_ecdsa_digest(ATTACKER, 0)
    d_confused_erc1271 = erc1271_digest(attacker_rot_digest)

    out = {
        "chainId": CHAIN_ID,
        "deployer": DEPLOYER,
        "account": account,
        "attacker": ATTACKER,
        "ecdsaOwner1": owner1,
        "ecdsaOwner2": owner2,
        "pqPubKey1": pq_pk1,
        "pqPubKey2": pq_pk2,
        "txHash1": TX_HASH1,
        "txHash2": TX_HASH2,
        "pqSigMsg1": sh(CLI_BIN, "sign", SEED1, d_msg1),
        "pqSigRotateEcdsa": sh(CLI_BIN, "sign", SEED1, d_rot_ecdsa),
        "pqSigRotatePq": sh(CLI_BIN, "sign", SEED1, d_rot_pq),
        "pqSigMsg2": sh(CLI_BIN, "sign", SEED2, d_msg2),
        "pqSigConfusedErc1271": sh(CLI_BIN, "sign", SEED1, d_confused_erc1271),
    }
    out_path = ROOT / "test" / "vectors" / "hybrid_account.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote real leanSPHINCS hybrid account fixtures to {out_path}")
    print(f"  account={account}")


if __name__ == "__main__":
    main()
