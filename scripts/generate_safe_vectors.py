#!/usr/bin/env python3
"""Generate deterministic leanSPHINCS signatures for Safe v1.4.1 integration tests.

Uses bytecode-independent CREATE(deployer, nonce=0) addresses so tests deploy with
`new` and Foundry's `--gas-report` directly measures HybridPQAISafeGuard and HybridPQAIAccount.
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
SAFE_DEPLOYER = "0x5AFE000000000000000000000000000000000010"
GUARD_DEPLOYER = "0x60A2D00000000000000000000000000000000020"
HYBRID_DEPLOYER = "0x2026000000000000000000000000000000000030"
MODULE_ADDR = "0x00000000000000000000000000000000000010D1"
RECIPIENT = "0x000000000000000000000000000000000000dEaD"

SEED1 = "0x0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186"
SEED2 = "0x2222222222222222222222222222222222222222222222222222222222222222"
ECDSA_PK1 = 0xA11CE


def sh(*args: str) -> str:
    return subprocess.check_output(list(args), text=True).strip()


def keccak_hex(hexdata: str) -> str:
    return sh(CAST, "keccak", hexdata)


def compute_addr(deployer: str, nonce: int) -> str:
    return sh(CAST, "compute-address", deployer, "--nonce", str(nonce)).split()[-1]


def safe_tx_hash(safe_addr: str, to: str, value: int, data_hex: str, nonce: int) -> str:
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
    return keccak_hex("0x1901" + domain_sep[2:] + struct_hash[2:])


def main() -> None:
    subprocess.check_call(
        ["cc", "-O3", "-std=c99", "-Wall", "-Wextra", str(ROOT / "scripts" / "lean_sphincs_cli.c"), "-o", CLI_BIN]
    )
    safe_addr = compute_addr(SAFE_DEPLOYER, 0)
    guard_addr = compute_addr(GUARD_DEPLOYER, 0)
    hybrid_owner_addr = compute_addr(HYBRID_DEPLOYER, 0)

    pq_pk1 = sh(CLI_BIN, "keygen", SEED1)
    pq_pk2 = sh(CLI_BIN, "keygen", SEED2)
    owner1 = sh(CAST, "wallet", "address", "--private-key", f"0x{ECDSA_PK1:064x}")

    tx0_hash = safe_tx_hash(safe_addr, RECIPIENT, 10**18, "0x", 0)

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
            guard_addr,
            safe_addr,
            tx0_hash,
        )
    )

    # HybridPQAIAccount domain-separated ERC-1271 digest for tx0_hash
    erc1271_typehash = sh(CAST, "keccak", "HybridPQAIAccount.ERC1271(uint256 chainId,address account,bytes32 hash)")
    erc1271_tx0_digest = keccak_hex(
        sh(
            CAST,
            "abi-encode",
            "f(bytes32,uint256,address,bytes32)",
            erc1271_typehash,
            str(CHAIN_ID),
            hybrid_owner_addr,
            tx0_hash,
        )
    )

    # Safe v1.4.1 ModuleGuard approval digest for module tx 0 (send 0.5 ether to RECIPIENT)
    module_tx_typehash = sh(
        CAST,
        "keccak",
        "HybridPQAISafeGuard.ModuleTx(uint256 chainId,address guard,address safe,address to,uint256 value,bytes32 dataHash,uint8 operation,address module,uint256 moduleNonce)",
    )
    approve_module_typehash = sh(
        CAST,
        "keccak",
        "HybridPQAISafeGuard.ApproveModuleTx(uint256 chainId,address guard,address safe,bytes32 moduleTxHash)",
    )
    empty_data_hash = keccak_hex("0x")
    module_tx0_hash = keccak_hex(
        sh(
            CAST,
            "abi-encode",
            "f(bytes32,uint256,address,address,address,uint256,bytes32,uint8,address,uint256)",
            module_tx_typehash,
            str(CHAIN_ID),
            guard_addr,
            safe_addr,
            RECIPIENT,
            str(5 * 10**17),
            empty_data_hash,
            "0",
            MODULE_ADDR,
            "0",
        )
    )
    approve_module_digest = keccak_hex(
        sh(
            CAST,
            "abi-encode",
            "f(bytes32,uint256,address,address,bytes32)",
            approve_module_typehash,
            str(CHAIN_ID),
            guard_addr,
            safe_addr,
            module_tx0_hash,
        )
    )

    # Guard PQ rotation digest at rotationNonce=0 (for stale pre-approval revocation test)
    rotate_pq_typehash = sh(
        CAST,
        "keccak",
        "HybridPQAISafeGuard.RotatePqPubKey(uint256 chainId,address guard,address safe,uint256 nonce,bytes32 newPqPubKey)",
    )
    rotate_guard_digest = keccak_hex(
        sh(
            CAST,
            "abi-encode",
            "f(bytes32,uint256,address,address,uint256,bytes32)",
            rotate_pq_typehash,
            str(CHAIN_ID),
            guard_addr,
            safe_addr,
            "0",
            pq_pk2,
        )
    )

    out = {
        "safeDeployer": SAFE_DEPLOYER,
        "guardDeployer": GUARD_DEPLOYER,
        "hybridDeployer": HYBRID_DEPLOYER,
        "safe": safe_addr,
        "guard": guard_addr,
        "hybridOwner": hybrid_owner_addr,
        "module": MODULE_ADDR,
        "recipient": RECIPIENT,
        "ecdsaOwner1": owner1,
        "pqPubKey1": pq_pk1,
        "pqPubKey2": pq_pk2,
        "tx0Hash": tx0_hash,
        "moduleTx0Hash": module_tx0_hash,
        "guardApproveDigest": approve_digest,
        "erc1271Tx0Digest": erc1271_tx0_digest,
        "pqSigGuardTx0": sh(CLI_BIN, "sign", SEED1, approve_digest),
        "pqSigModuleTx0": sh(CLI_BIN, "sign", SEED1, approve_module_digest),
        "pqSigErc1271Tx0": sh(CLI_BIN, "sign", SEED1, erc1271_tx0_digest),
        "pqSigRotateGuard0": sh(CLI_BIN, "sign", SEED1, rotate_guard_digest),
    }
    out_path = ROOT / "test" / "vectors" / "safe_integration.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote Safe v1.4.1 integration fixtures to {out_path}")
    print(f"  safe={safe_addr}  guard={guard_addr}  hybridOwner={hybrid_owner_addr}")


if __name__ == "__main__":
    main()
