#!/usr/bin/env python3
"""Extract a small, lossless subset of official NIST ACVP FIPS vectors.

Usage: extract_fips_kats.py ACVP_JSON_FILES_DIR OUTPUT_JSON
The full source files are not committed; their hashes and upstream revision
are recorded in the output so the subset can be reproduced exactly.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def load(directory: Path, name: str):
    return json.loads((directory / name).read_text())


def find(group_list, tg_id: int, tc_id: int):
    group = next(g for g in group_list["testGroups"] if g["tgId"] == tg_id)
    test = next(t for t in group["tests"] if t["tcId"] == tc_id)
    return group, test


def main() -> None:
    source = Path(sys.argv[1])
    output = Path(sys.argv[2])
    names = [
        "ML-KEM-keyGen-FIPS203--internalProjection.json",
        "ML-KEM-keyGen-FIPS203--expectedResults.json",
        "ML-KEM-encapDecap-FIPS203--internalProjection.json",
        "ML-KEM-encapDecap-FIPS203--expectedResults.json",
        "ML-DSA-keyGen-FIPS204--internalProjection.json",
        "ML-DSA-keyGen-FIPS204--expectedResults.json",
        "ML-DSA-sigGen-FIPS204--prompt.json",
        "ML-DSA-sigGen-FIPS204--expectedResults.json",
        "ML-DSA-sigVer-FIPS204--prompt.json",
        "ML-DSA-sigVer-FIPS204--expectedResults.json",
    ]
    hashes = {name: hashlib.sha256((source / name).read_bytes()).hexdigest() for name in names}

    kg = load(source, names[0])
    kgr = load(source, names[1])
    _, kem_kg = find(kg, 3, 51)
    _, kem_kgr = find(kgr, 3, 51)

    ed = load(source, names[2])
    edr = load(source, names[3])
    _, kem_enc = find(ed, 3, 51)
    _, kem_encr = find(edr, 3, 51)
    _, kem_dec = find(ed, 6, 96)
    _, kem_decr = find(edr, 6, 96)

    dkg = load(source, names[4])
    dkgr = load(source, names[5])
    _, dsa_kg = find(dkg, 3, 51)
    _, dsa_kgr = find(dkgr, 3, 51)

    sg = load(source, names[6])
    sgr = load(source, names[7])
    _, dsa_sg = find(sg, 5, 61)
    _, dsa_sgr = find(sgr, 5, 61)

    sv = load(source, names[8])
    svr = load(source, names[9])
    positive = None
    negative = None
    for g in svr["testGroups"]:
        if g["tgId"] not in (5, 11, 12):
            continue
        group = next(x for x in sv["testGroups"] if x["tgId"] == g["tgId"])
        if group.get("parameterSet") != "ML-DSA-87":
            continue
        for result in g["tests"]:
            if positive is not None and negative is not None:
                break
            test = next(x for x in group["tests"] if x["tcId"] == result["tcId"])
            record = (g["tgId"], test, result["testPassed"])
            if result["testPassed"] and positive is None:
                positive = record
            if not result["testPassed"] and negative is None:
                negative = record

    def clean(d):
        return {k: v for k, v in d.items() if not isinstance(v, (dict, list))}

    result = {
        "schema": "gram-phase3-official-acvp-kats-v1",
        "upstream": {
            "repository": "https://github.com/usnistgov/ACVP-Server",
            "commit": "3adf0837732eab0f801b387692b2db2166687208",
            "retrieved": "2026-12-25",
            "source_sha256": hashes,
        },
        "ml_kem_1024": {
            "keygen_aft": {
                "tgId": 3,
                "tcId": 51,
                "d": kem_kg["d"],
                "z": kem_kg["z"],
                "ek": kem_kgr["ek"],
                "dk": kem_kgr["dk"],
            },
            "encapsulation_aft": {
                "tgId": 3,
                "tcId": 51,
                "ek": kem_enc["ek"],
                "m": kem_enc["m"],
                "c": kem_encr["c"],
                "k": kem_encr["k"],
            },
            "decapsulation_aft": {
                "tgId": 6,
                "tcId": 96,
                "dk": kem_dec["dk"],
                "c": kem_dec["c"],
                "k": kem_decr["k"],
            },
        },
        "ml_dsa_87": {
            "keygen_aft": {
                "tgId": 3,
                "tcId": 51,
                "seed": dsa_kg["seed"],
                "pk": dsa_kgr["pk"],
                "sk": dsa_kgr["sk"],
            },
            "siggen_external_pure_deterministic": {
                "tgId": 5,
                "tcId": 61,
                "sk": dsa_sg["sk"],
                "message": dsa_sg["message"],
                "context": dsa_sg["context"],
                "signature": dsa_sgr["signature"],
            },
            "sigver_external_pure_positive": {
                "tgId": positive[0],
                "tcId": positive[1]["tcId"],
                "pk": positive[1]["pk"],
                "message": positive[1]["message"],
                "context": positive[1]["context"],
                "signature": positive[1]["signature"],
            },
            "sigver_negative": {
                "tgId": negative[0],
                "tcId": negative[1]["tcId"],
                "pk": negative[1]["pk"],
                "message": negative[1].get("message"),
                "context": negative[1].get("context", ""),
                "mu": negative[1].get("mu"),
                "signature": negative[1]["signature"],
                "expected_valid": False,
            },
        },
    }
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(f"wrote {output} ({output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
