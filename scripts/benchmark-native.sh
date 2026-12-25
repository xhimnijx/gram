#!/usr/bin/env bash
# Run on a native x86-64 Linux host with at least 16 GiB RAM.
# Do not use QEMU TCG timings as the Section 4.3 consumer-CPU baseline.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.risc0/bin:$PATH"
export RISC0_PROVER=ipc
export RISC0_EXECUTOR=ipc
export RISC0_DEV_MODE=0

cd "$(dirname "$0")/.."
cargo build --release -j 4
./target/release/gram-phase1 selftest | tee artifacts/selftest.stdout.txt
./target/release/gram-phase1 cycles | tee artifacts/cycles.stdout.txt
/usr/bin/time -v ./target/release/gram-phase1 prove real poseidon2 \
  2> artifacts/prove-real.time.txt | tee artifacts/prove-real.stdout.txt
/usr/bin/time -v ./target/release/gram-phase1 prove dummy poseidon2 \
  2> artifacts/prove-dummy.time.txt | tee artifacts/prove-dummy.stdout.txt
