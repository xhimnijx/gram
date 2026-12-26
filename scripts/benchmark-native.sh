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

# The prover binary's converter has already checked each canonical 223,007-byte
# proof through gram-zk-verifier. Re-run the standalone hardened verifier as
# the final end-to-end native gate.
IMAGE_ID=53a2cc7445b9369a246ecc7de6c60b5b9c22521e7eed33677d89d2c774f61562
for name in real dummy; do
  cargo run -j 4 -p gram-zk-verifier -- \
    verify "artifacts/canonical-${name}.bin" \
           "artifacts/statement-${name}-public.bin" "$IMAGE_ID"
done
