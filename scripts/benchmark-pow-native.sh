#!/usr/bin/env bash
# Run on native hardware, not in the 7.8 GiB QEMU VM. This script performs no
# proving except the separately-run existing Gram proof benchmark noted below.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo test -j 4 -p gram-pow
cargo run -j 4 --release -p gram-pow --example argon2_profile_bench \
  | tee artifacts/argon2d-profile-native.txt

# The native-only proof gateway emits and verifies the canonical 223,007-byte
# Gram proof. It is deliberately never invoked from the 7.8 GiB QEMU VM.
# Set GRAM_SKIP_PROOF=1 only when measuring Argon2d alone.
if [ "${GRAM_SKIP_PROOF:-0}" != "1" ]; then
  bash scripts/benchmark-native.sh
else
  echo "GRAM_SKIP_PROOF=1: Argon2d gate only; real proof was not run."
fi
