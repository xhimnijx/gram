#!/usr/bin/env bash
# Generate Rust-side vectors, then verify every byte with the Python stdlib oracle.
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo run -j 2 -p gram-vectors
python3 spec/reference/verify_vectors.py spec/vectors/phase2_vectors.json
