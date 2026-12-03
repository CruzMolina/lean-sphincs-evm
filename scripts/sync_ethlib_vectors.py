#!/usr/bin/env python3
"""Export pinned leanSPHINCS verification test vectors from ethereum/EthLib.

Verifies SHA-256 digests against EthLib's tests/cryptography/sphincs/SHA256SUMS
before writing test/vectors/ethlib_verify.json for Foundry differential testing.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys


def parse_simple_yaml(text: str) -> dict:
    """Parse EthLib's flat 2-level verify data.yaml without external deps."""
    result: dict = {"input": {}}
    in_input = False
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if line == "input:":
            in_input = True
            continue
        if not line.startswith("  "):
            in_input = False
            key, _, val = line.partition(":")
            val = val.strip().strip("'\"")
            if val == "true":
                result[key.strip()] = True
            elif val == "false":
                result[key.strip()] = False
            elif val == "null":
                result[key.strip()] = None
            else:
                result[key.strip()] = val
        elif in_input:
            key, _, val = line.strip().partition(":")
            result["input"][key.strip()] = val.strip().strip("'\"")
    return result


def load_sha256sums(path: pathlib.Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        digest, rel = line.split(None, 1)
        sums[rel.strip()] = digest.strip()
    return sums


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: sync_ethlib_vectors.py <path-to-EthLib-checkout>")
    ethlib_root = pathlib.Path(sys.argv[1])
    sphincs_dir = ethlib_root / "tests" / "cryptography" / "sphincs"
    verify_dir = sphincs_dir / "verify"
    sums = load_sha256sums(sphincs_dir / "SHA256SUMS")

    cases = []
    for case_dir in sorted(p for p in verify_dir.iterdir() if p.is_dir()):
        yaml_path = case_dir / "data.yaml"
        rel = f"verify/{case_dir.name}/data.yaml"
        raw = yaml_path.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest()
        expected_sha = sums.get(rel)
        if expected_sha is None:
            raise RuntimeError(f"Missing SHA256SUMS entry for {rel}")
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA256 mismatch for {rel}: got {actual_sha}, expected {expected_sha}"
            )
        parsed = parse_simple_yaml(raw.decode("utf-8"))
        out = parsed["output"]
        cases.append(
            {
                "name": case_dir.name,
                "publicKey": parsed["input"]["public_key"],
                "message": parsed["input"]["message"],
                "signature": parsed["input"]["signature"],
                "expectedValid": bool(out is True),
                "expectedNull": bool(out is None),
                "sha256": actual_sha,
            }
        )

    out_dir = pathlib.Path(__file__).resolve().parent.parent / "test" / "vectors"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "ethlib_verify.json"
    out_path.write_text(json.dumps({"cases": cases}, indent=2) + "\n")
    valid_cnt = sum(1 for c in cases if c["expectedValid"])
    null_cnt = sum(1 for c in cases if c["expectedNull"])
    false_cnt = len(cases) - valid_cnt - null_cnt
    print(
        f"Exported {len(cases)} verified EthLib vectors to {out_path} "
        f"(valid={valid_cnt}, false={false_cnt}, null/bad-len={null_cnt})"
    )


if __name__ == "__main__":
    main()
