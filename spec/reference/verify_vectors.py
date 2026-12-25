#!/usr/bin/env python3
"""Independent Gram Phase 2 reference oracle.

This file deliberately imports no Rust module, generated binding, or production
encoder. It recomputes every value with Python's standard hashlib/hmac and
checks the committed JSON vectors byte for byte. It is a test oracle, not a
consensus implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path


FAILURES: list[str] = []


def require(condition: bool, message: str) -> None:
    if not condition:
        FAILURES.append(message)


def eq(actual, expected, message: str) -> None:
    require(actual == expected, f"{message}: got {actual!r}, expected {expected!r}")


def u16(value: int) -> bytes:
    return struct.pack("<H", value)


def u32(value: int) -> bytes:
    return struct.pack("<I", value)


def u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def hx(value: str) -> bytes:
    return bytes.fromhex(value)


def tagged(tag: str, *parts: bytes) -> bytes:
    return hashlib.sha512(tag.encode("ascii") + b"\0" + b"".join(parts)).digest()


def byte_len(value: bytes) -> bytes:
    return u32(len(value)) + value


def chain_id(config: dict) -> bytes:
    raw_keys = [hx(k) for k in config["validator_pubkeys"]]
    require(all(len(k) == 2592 for k in raw_keys), "validator public key length")
    ids = [tagged("gram/v0/validator-id", k) for k in raw_keys]
    body = (
        u32(config["protocol_version"])
        + byte_len(hx(config["network_label"]))
        + u32(len(ids))
        + b"".join(ids)
        + u64(config["genesis_nonce"])
    )
    return tagged("gram/v0/chainid", body)


def h_spend(g: bytes, sk: bytes) -> bytes:
    return tagged("gram/v0/spend", g, sk)


def h_nfpk(g: bytes, nk: bytes) -> bytes:
    return tagged("gram/v0/nfpk", g, nk)


def h_ek(g: bytes, ek: bytes) -> bytes:
    return tagged("gram/v0/ek", g, ek)


def address(g: bytes, sk: bytes, nk: bytes, ek: bytes, h_ek_value: bytes) -> bytes:
    return tagged("gram/v0/address", g, h_spend(g, sk), h_nfpk(g, nk), h_ek_value)


def note_commitment(
    g: bytes, version: int, asset: int, value: int, a: bytes, rho: bytes, rcm: bytes
) -> bytes:
    return tagged(
        "gram/v0/note",
        g,
        bytes([version]),
        u16(asset),
        u64(value),
        a,
        rho,
        rcm,
    )


def nullifier(g: bytes, nk: bytes, commitment: bytes) -> bytes:
    return hmac.new(nk, b"gram/v0/nf\0" + g + commitment, hashlib.sha512).digest()


def h_leaf(g: bytes, commitment: bytes) -> bytes:
    return tagged("gram/v0/leaf", g, commitment)


def h_node(g: bytes, level: int, left: bytes, right: bytes) -> bytes:
    return tagged("gram/v0/node", g, bytes([level]), left, right)


def empty_roots(g: bytes) -> list[bytes]:
    roots = [tagged("gram/v0/empty-leaf", g)]
    for level in range(32):
        roots.append(h_node(g, level, roots[-1], roots[-1]))
    return roots


def tree_levels(g: bytes, commitments: list[bytes]):
    zeros = empty_roots(g)
    levels = [[h_leaf(g, c) for c in commitments]]
    for level in range(32):
        previous = levels[-1]
        parents = []
        for i in range(0, len(previous), 2):
            left = previous[i]
            right = previous[i + 1] if i + 1 < len(previous) else zeros[level]
            parents.append(h_node(g, level, left, right))
        levels.append(parents)
    return levels


def tree_root(g: bytes, commitments: list[bytes]) -> bytes:
    levels = tree_levels(g, commitments)
    return levels[32][0] if levels[32] else empty_roots(g)[32]


def tree_path(g: bytes, commitments: list[bytes], index: int) -> list[bytes]:
    zeros = empty_roots(g)
    levels = tree_levels(g, commitments)
    path = []
    for level in range(32):
        sibling = (index >> level) ^ 1
        path.append(levels[level][sibling] if sibling < len(levels[level]) else zeros[level])
    return path


def h_ct(g: bytes, index: int, ct: bytes) -> bytes:
    return tagged("gram/v0/ct", g, bytes([index]), ct)


def txid(g: bytes, tx: dict) -> bytes:
    body = (
        g
        + bytes([tx["version"]])
        + hx(tx["anchor_root"])
        + u64(tx["valid_until"])
        + u64(tx["fee"])
        + hx(tx["nullifiers"][0])
        + hx(tx["nullifiers"][1])
    )
    for output in tx["outputs"]:
        body += hx(output["commitment"]) + hx(output["ciphertext"])
    return tagged("gram/v0/txid", body)


def statement(g: bytes, tx: dict) -> bytes:
    prefix = b"gram/v0/statement"
    body = prefix + b"\0" + g + bytes([tx["version"]]) + hx(tx["anchor_root"])
    body += u64(tx["valid_until"]) + u64(tx["fee"])
    for nf in tx["nullifiers"]:
        body += hx(nf)
    for j, output in enumerate(tx["outputs"]):
        body += hx(output["commitment"])
        body += h_ct(g, j, hx(output["ciphertext"]))
    return body


def encode_tx(tx: dict, proof: bytes) -> bytes:
    raw = (
        bytes([tx["version"]])
        + hx(tx["chain_id"])
        + hx(tx["anchor_root"])
        + u64(tx["valid_until"])
        + u64(tx["fee"])
        + hx(tx["nullifiers"][0])
        + hx(tx["nullifiers"][1])
    )
    for output in tx["outputs"]:
        raw += hx(output["commitment"]) + hx(output["ciphertext"])
    return raw + byte_len(proof)


def state_root(
    g: bytes,
    height: int,
    root: bytes,
    burned: int,
    supply: int,
    all_commitments: list[bytes],
    spent: list[bytes],
) -> bytes:
    ordered = sorted(all_commitments)
    ordered_spent = sorted(spent)
    body = g + u64(height) + root
    body += burned.to_bytes(16, "little") + supply.to_bytes(16, "little")
    body += u32(len(ordered)) + b"".join(ordered)
    body += u32(len(ordered_spent)) + b"".join(ordered_spent)
    return tagged("gram/v0/state-root", body)


def parse_tx(raw: bytes) -> dict:
    view = memoryview(raw)
    at = 0

    def take(n: int) -> bytes:
        nonlocal at
        require(at + n <= len(raw), "transaction truncated")
        if at + n > len(raw):
            raise ValueError("truncated")
        out = bytes(view[at : at + n])
        at += n
        return out

    tx = {"version": take(1)[0]}
    tx["chain_id"] = take(64)
    tx["anchor_root"] = take(64)
    tx["valid_until"] = int.from_bytes(take(8), "little")
    tx["fee"] = int.from_bytes(take(8), "little")
    tx["nullifiers"] = [take(64), take(64)]
    tx["outputs"] = []
    for _ in range(2):
        tx["outputs"].append({"commitment": take(64), "ciphertext": take(1852)})
    proof_len = int.from_bytes(take(4), "little")
    proof = take(proof_len)
    require(at == len(raw), "transaction has trailing bytes")
    tx["proof"] = proof
    return tx


def shape_error(tx: dict):
    if tx["version"] != 0:
        return "UnsupportedVersion"
    if tx["fee"] < 1 or tx["fee"] > 0xFFFFFFFF:
        return "InvalidFee"
    if len(tx["proof"]) > 1_048_576:
        return "ProofTooLarge"
    if tx["nullifiers"][0] == tx["nullifiers"][1]:
        return "DuplicateNullifier"
    if tx["outputs"][0]["commitment"] == tx["outputs"][1]["commitment"]:
        return "DuplicateCommitment"
    return None


def block_error(g: bytes, genesis_commitments: list[bytes], txs: list[bytes], height: int):
    state = {
        "height": 0,
        "roots": {0: tree_root(g, genesis_commitments)},
        "all": set(genesis_commitments),
        "spent": set(),
    }
    if height != state["height"] + 1:
        return "WrongBlockHeight"
    for raw in txs:
        tx = parse_tx(raw)
        error = shape_error(tx)
        if error:
            return error
        if tx["chain_id"] != g:
            return "WrongChain"
        if height > tx["valid_until"]:
            return "Expired"
        lower = max(0, height - 2000)
        allowed = any(
            lower <= h < height and root == tx["anchor_root"]
            for h, root in state["roots"].items()
        )
        if not allowed:
            return "BadAnchor"
        if any(nf in state["spent"] for nf in tx["nullifiers"]):
            return "DuplicateNullifier"
        if any(out["commitment"] in state["all"] for out in tx["outputs"]):
            return "DuplicateCommitment"
        state["spent"].update(tx["nullifiers"])
        state["all"].update(out["commitment"] for out in tx["outputs"])
    return None


def check_note(g: bytes, note: dict, label: str) -> None:
    sk = hx(note["sk_spend"])
    nk = hx(note["nk"])
    ek_raw = hx(note["ek_raw"])
    hek = hx(note["h_ek"])
    eq(hek, h_ek(g, ek_raw), f"{label} h_ek")
    a = address(g, sk, nk, ek_raw, hek)
    eq(a, hx(note["address"]), f"{label} address")
    c = note_commitment(g, 0, 0, note["value"], a, hx(note["rho"]), hx(note["rcm"]))
    eq(c, hx(note["commitment"]), f"{label} commitment")
    eq(nullifier(g, nk, c), hx(note["nullifier"]), f"{label} nullifier")


def main() -> int:
    vector_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parents[1] / "vectors/phase2_vectors.json"
    raw = vector_path.read_bytes()
    d = json.loads(raw)
    eq(d["schema"], "gram-phase2-vectors-v1", "schema")
    g = chain_id(d["config"])
    eq(g, hx(d["g"]), "chain id")
    require(len(g) == 64, "chain id length")

    inputs = d["inputs"]
    for i, note in enumerate(inputs):
        check_note(g, note, f"input {i}")
    commitments = [hx(n["commitment"]) for n in inputs]
    root = tree_root(g, commitments)
    eq(root, hx(d["anchor"]), "anchor tree root")
    for i, note in enumerate(inputs):
        path = [hx(p) for p in note["path"]]
        eq(path, tree_path(g, commitments, note["index"]), f"input {i} path")
        require(len(path) == 32, f"input {i} path depth")

    outputs = d["outputs"]
    for j, output in enumerate(outputs):
        c = note_commitment(
            g, 0, 0, output["value"], hx(output["address"]), hx(output["rho"]), hx(output["rcm"])
        )
        eq(c, hx(output["commitment"]), f"output {j} commitment")
        eq(
            h_ct(g, j, hx(output["ciphertext"])),
            hx(output["ciphertext_hash"]),
            f"output {j} ciphertext hash",
        )
        require(len(hx(output["ciphertext"])) == 1852, f"output {j} ciphertext length")

    stored = d["transaction"]
    tx = {
        "version": stored["version"],
        "chain_id": stored["chain_id"],
        "anchor_root": stored["anchor_root"],
        "valid_until": stored["valid_until"],
        "fee": stored["fee"],
        "nullifiers": stored["nullifiers"],
        "outputs": outputs,
    }
    eq(txid(g, tx), hx(stored["txid"]), "txid")
    statement_bytes = statement(g, tx)
    eq(len(statement_bytes), 547, "statement length")
    eq(statement_bytes.hex(), stored["statement"], "statement bytes")
    proof = hx(stored["proof"])
    encoded = encode_tx(tx, proof)
    eq(encoded.hex(), stored["encoded"], "tx encoding")
    parsed = parse_tx(encoded)
    eq(shape_error(parsed), None, "valid transaction shape")

    allocations = [hx(a["commitment"]) for a in d["allocations"]]
    supply = sum(a["value"] for a in d["allocations"])
    eq(supply, d["state"]["genesis_supply"], "genesis supply")
    genesis_root = tree_root(g, allocations)
    eq(genesis_root.hex(), d["state"]["genesis_note_root"], "genesis note root")
    initial_state_root = state_root(g, 0, genesis_root, 0, supply, allocations, [])
    eq(initial_state_root.hex(), d["state"]["genesis_state_root"], "genesis state root")
    after_commitments = allocations + [hx(o["commitment"]) for o in outputs]
    after_root = tree_root(g, after_commitments)
    after_spent = [hx(n) for n in tx["nullifiers"]]
    after_state_root = state_root(g, 1, after_root, tx["fee"], supply, after_commitments, after_spent)
    after = d["state"]["after_block"]
    eq(after["height"], 1, "after height")
    eq(after_root.hex(), after["note_root"], "after note root")
    eq(after_state_root.hex(), after["state_root"], "after state root")
    eq(after["burned"], tx["fee"], "burned after")
    eq(after["unspent"], supply - tx["fee"], "unspent invariant")
    eq(after["spent_count"], 2, "spent count")
    eq(after["commitment_count"], 4, "commitment count")

    property_notes = d["property_notes"]
    for i, note in enumerate(property_notes):
        check_note(g, note, f"property {i}")
    require(len(property_notes) == 16, "property vector count")

    negatives = d["negative_vectors"]
    for case in negatives:
        name = case["name"]
        if case["kind"] == "tx":
            actual = shape_error(parse_tx(hx(case["tx_hex"])))
        else:
            actual = block_error(
                g, allocations, [hx(t) for t in case["tx_hexs"]], case["block_height"]
            )
        eq(actual, case["expected"], f"negative {name}")
    require(len(negatives) == 8, "negative vector count")

    if FAILURES:
        for failure in FAILURES:
            print("FAIL:", failure)
        return 1
    print(
        "PASS independent Gram Phase 2 oracle: "
        f"2 inputs, 2 outputs, 16 property notes, {len(negatives)} negative cases; "
        f"statement=547 bytes; vectors sha256={hashlib.sha256(raw).hexdigest()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
