#!/usr/bin/env python3
"""Fail the Phase 1 zero-Groth16/EC-DLP dependency gate when prohibited crates resolve."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

FORBIDDEN = re.compile(
    r"(^risc0-groth16$|^ark-groth16$|^ark-bn254$|^ark-ec$|^ark-crypto-primitives$|"
    r"^ark-r1cs-std$|^ark-snark$|^ark-relations$|bn254|bls12|pairing|kzg|halo2|bellman|groth16)",
    re.IGNORECASE,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("lockfile", type=Path)
    args = parser.parse_args()
    data = tomllib.loads(args.lockfile.read_text(encoding="utf-8"))
    hits = sorted(
        (p["name"], p["version"])
        for p in data["package"]
        if FORBIDDEN.search(p["name"])
    )
    report = {
        "gate": "zero-groth16-ec-dlp-dependencies",
        "lockfile": str(args.lockfile),
        "passed": not hits,
        "forbidden_packages": [{"name": n, "version": v} for n, v in hits],
    }
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
