#!/usr/bin/env python3
"""Generate deterministic leanSPHINCS signatures for Safe v1.4.1 integration tests."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
CAST = shutil.which("cast") or "cast"
CLI_BIN = "/tmp/lean_sphincs_cli"

CHAIN_ID = 31337
SAFE_ADDR = "0x5AFE000000000000000000000000000000000001"
GUARD_ADDR = "0x60A2D00000000000000000000000000000000002"
HYBRID_OWNER_ADDR = "0x2026120320261203202612032026120320261203"
RECIPIENT = "0x000000000000000000000000000000000000dEaD"

SEED1 = "0x0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186"
ECDSA_PK1 = 0xA11CE


def sh(*args: str) -> str:
    return subprocess.check_output(list(args), text=True).strip()


def keccak_hex(hexdata: str) -> str:
    return sh(CAST, "keccak", hexdata)


def safe_tx_hash(safe_addr: str, to: str, value: int, data_hex: str, nonce: int) -> str:
    # Exact Gnosis Safe v1.3 / v1.4 EIP-712 domain separator and SAFE_TX_TYPEHASH
    domain_typehash = sh(CAST, "keccak", "EIP712Domain(uint256 chainId,address verifyingContract)")
    safe_tx_typehash = sh(
        CAST,
        "keccak",
        "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)",
    )
    domain_sep = keccak_hex(
        sh(CAST, "abi-encode", "f(bytes32,uint256,address)", domain_typehash, str(CHAIN_ID), safe_addr)
    )
    data_hash = keccak_hex(data_hex)
    struct_hash = keccak_hex(
        sh(
            CAST,
            "abi-encode",
            "f(bytes32,address,uint256,bytes32,uint8,uint256,uint256,uint256,address,address,uint256)",
            safe_tx_typehash,
            to,
            str(value),
            data_hash,
            "0",
            "0",
            "0",
            "0",
            "0x0000000000000000000000000000000000000000",
            "0x0000000000000000000000000000000000000000",
            str(nonce),
        )
    )
    packed = "0x1901" + domain_sep[2:] + struct_hash[2:]
    return keccak_hex(packed)


def main() -> None:
    subprocess.check_call(
        ["cc", "-O3", "-std=c99", "-Wall", "-Wextra", str(ROOT / "scripts" / "lean_sphincs_cli.c"), "-o", CLI_BIN]
    )
    pq_pk1 = sh(CLI_BIN, "keygen", SEED1)
    owner1 = sh(CAST, "wallet", "address", "--private-key", f"0x{ECDSA_PK1:064x}")

    # Safe Tx 0: send 1 ether to RECIPIENT
    tx0_hash = safe_tx_hash(SAFE_ADDR, RECIPIENT, 10**18, "0x", 0)

    # Guard approval digest for tx0_hash
    approve_typehash = sh(
        CAST,
        "keccak",
        "HybridPQAISafeGuard.ApproveSafeTx(uint256 chainId,address guard,address safe,bytes32 safeTxHash)",
    )
    approve_digest = keccak_hex(
        sh(
            CAST,
            "abi-encode",
            "f(bytes32,uint256,address,address,bytes32)",
            approve_typehash,
            str(CHAIN_ID),
            GUARD_ADDR,
            SAFE_ADDR,
            tx0_hash,
        )
    )

    sig_guard_tx0 = sh(CLI_BIN, "sign", SEED1, approve_digest)
    # Also sign tx0_hash directly for HybridPQAIAccount acting as Safe v=0 ERC-1271 owner
    sig_erc1271_tx0 = sh(CLI_BIN, "sign", SEED1, tx0_hash)

    out = {
        "safe": SAFE_ADDR,
        "guard": GUARD_ADDR,
        "hybridOwner": HYBRID_OWNER_ADDR,
        "recipient": RECIPIENT,
        "ecdsaOwner1": owner1,
        "pqPubKey1": pq_pk1,
        "tx0Hash": tx0_hash,
        "guardApproveDigest": approve_digest,
        "pqSigGuardTx0": sig_guard_tx0,
        "pqSigErc1271Tx0": sig_erc1271_tx0,
    }
    out_path = ROOT / "test" / "vectors" / "safe_integration.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote Safe v1.4.1 integration fixtures to {out_path}")
    print(f"  tx0Hash={tx0_hash}")


if __name__ == "__main__":
    main()
