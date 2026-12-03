#!/usr/bin/env python3
"""Generate deterministic leanSPHINCS signatures for HybridPQAI7702 Foundry tests."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
CAST = shutil.which("cast") or "cast"
CLI_BIN = "/tmp/lean_sphincs_cli"

CHAIN_ID = 31337
EOA_PK = 0x77027702
RECIPIENT = "0x000000000000000000000000000000000000dEaD"
DEADLINE = 2_000_000_000

SEED1 = "0x0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186"
SEED2 = "0x2222222222222222222222222222222222222222222222222222222222222222"
ERC1271_HASH = "0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc"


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

    eoa = sh(CAST, "wallet", "address", "--private-key", f"0x{EOA_PK:064x}")
    pq_pk1 = sh(CLI_BIN, "keygen", SEED1)
    pq_pk2 = sh(CLI_BIN, "keygen", SEED2)

    erc1271_typehash = keccak("HybridPQAI7702.ERC1271(uint256 chainId,address account,bytes32 hash)")
    call_typehash = keccak("HybridPQAI7702.Call(address to,uint256 value,bytes32 dataHash)")
    execute_typehash = keccak(
        "HybridPQAI7702.Execute(uint256 chainId,address account,uint256 nonce,uint256 deadline,bytes32 callsHash)"
    )
    rotate_typehash = keccak(
        "HybridPQAI7702.RotatePqPubKey(uint256 chainId,address account,uint256 nonce,uint256 deadline,bytes32 newPqPubKey)"
    )

    # Batch of 2 calls: send 0.25 ETH + 0.75 ETH to RECIPIENT
    empty_hash = keccak("0x")
    c0 = keccak(abi_encode("f(bytes32,address,uint256,bytes32)", call_typehash, RECIPIENT, str(25 * 10**16), empty_hash))
    c1 = keccak(abi_encode("f(bytes32,address,uint256,bytes32)", call_typehash, RECIPIENT, str(75 * 10**16), empty_hash))
    calls_hash = keccak("0x" + c0[2:] + c1[2:])

    exec_digest = keccak(
        abi_encode(
            "f(bytes32,uint256,address,uint256,uint256,bytes32)",
            execute_typehash,
            str(CHAIN_ID),
            eoa,
            "0",
            str(DEADLINE),
            calls_hash,
        )
    )

    rot_digest = keccak(
        abi_encode(
            "f(bytes32,uint256,address,uint256,uint256,bytes32)",
            rotate_typehash,
            str(CHAIN_ID),
            eoa,
            "1",
            str(DEADLINE),
            pq_pk2,
        )
    )

    erc1271_digest = keccak(
        abi_encode("f(bytes32,uint256,address,bytes32)", erc1271_typehash, str(CHAIN_ID), eoa, ERC1271_HASH)
    )

    # Cross-domain confusion test: ERC-1271 sign hash == exec_digest
    confused_erc1271_digest = keccak(
        abi_encode("f(bytes32,uint256,address,bytes32)", erc1271_typehash, str(CHAIN_ID), eoa, exec_digest)
    )

    # Self-call bypass regression test: valid PQ execute signature targeting `eoa` itself
    self_call = keccak(abi_encode("f(bytes32,address,uint256,bytes32)", call_typehash, eoa, "0", empty_hash))
    self_calls_hash = keccak(self_call)
    self_exec_digest = keccak(
        abi_encode(
            "f(bytes32,uint256,address,uint256,uint256,bytes32)",
            execute_typehash,
            str(CHAIN_ID),
            eoa,
            "0",
            str(DEADLINE),
            self_calls_hash,
        )
    )

    out = {
        "eoa": eoa,
        "recipient": RECIPIENT,
        "deadline": DEADLINE,
        "pqPubKey1": pq_pk1,
        "pqPubKey2": pq_pk2,
        "erc1271Hash": ERC1271_HASH,
        "pqSigExecute0": sh(CLI_BIN, "sign", SEED1, exec_digest),
        "pqSigRotate1": sh(CLI_BIN, "sign", SEED1, rot_digest),
        "pqSigErc1271": sh(CLI_BIN, "sign", SEED1, erc1271_digest),
        "pqSigConfusedErc1271": sh(CLI_BIN, "sign", SEED1, confused_erc1271_digest),
        "pqSigSelfCall": sh(CLI_BIN, "sign", SEED1, self_exec_digest),
    }
    out_path = ROOT / "test" / "vectors" / "eip7702.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote real leanSPHINCS EIP-7702 fixtures to {out_path}")
    print(f"  eoa={eoa}")


if __name__ == "__main__":
    main()
