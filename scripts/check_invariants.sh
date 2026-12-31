#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== Frozen SHA-256 lock =="
sha256sum -c scripts/frozen_hashes.sha256

echo "== Unsafe-code ban (all 11 active V1 crates) =="
# Path roots for the ten active V1 crates. gram-node (legacy BFT) is excluded
# deliberately; gram-miner and gram-cli-v1 are first-class active crates.
crate_paths=(
  gram-circuit-v1
  gram-pow
  gram-storage
  gram-mempool
  core/gram-wallet
  gram-net
  gram-rpc
  gram-node-v1
  gram-miner
  gram-cli-v1
  gram-gui-v1
)
for crate in "${crate_paths[@]}"; do
  if [[ ! -d "$crate/src" ]]; then
    echo "missing active crate source directory: $crate/src" >&2
    exit 1
  fi
  found_root=0
  for root in "$crate/src/lib.rs" "$crate/src/main.rs"; do
    if [[ -f "$root" ]]; then
      found_root=1
      if [[ "$(head -n 1 "$root")" != '#![forbid(unsafe_code)]' ]]; then
        echo "missing crate-root #![forbid(unsafe_code)]: $root" >&2
        exit 1
      fi
    fi
  done
  if [[ "$found_root" -ne 1 ]]; then
    echo "active crate has neither src/lib.rs nor src/main.rs: $crate" >&2
    exit 1
  fi
  if grep -R -n -E '(^|[^A-Za-z0-9_])unsafe([^A-Za-z0-9_]|$)' "$crate/src" --include='*.rs'; then
    echo "unsafe token found in $crate/src" >&2
    exit 1
  fi
done
echo "forbid(unsafe_code) and token scan passed for 11 crates"

echo "== Forbidden normal/build dependencies (all 11 active V1 crates) =="
crate_packages=(
  gram-circuit-v1
  gram-pow
  gram-storage
  gram-mempool
  gram-wallet
  gram-net
  gram-rpc
  gram-node-v1
  gram-miner
  gram-cli-v1
  gram-gui-v1
)
for crate in "${crate_packages[@]}"; do
  for features in "" "--all-features"; do
    echo "--- $crate ${features:-default} ---"
    # Match the crate-name column only. In particular, exact "rsa" must not
    # match the legitimate "universal-hash" crate used by AES-GCM. This is the
    # full classical-crypto/RISC0/ML-DSA/TLS/HTTP/TLS-wrapper forbidden set.
    cargo tree -p "$crate" -e normal,build $features --prefix none |
      awk '
        BEGIN {
          bad = "^(risc0.*|libcrux-ml-dsa.*|ml-dsa.*|pqcrypto.*|rsa|k256|p256|p384|p521|ed25519.*|curve25519.*|x25519.*|secp256.*|ecdsa.*|elliptic.*|groth16|ark-.*|halo2.*|openssl.*|ring|rustls.*|tokio-rustls.*|reqwest.*|hyper-tls.*|native-tls.*|schannel.*|security-framework.*)$"
        }
        $1 ~ bad { print "FORBIDDEN CRATE: " $0; failed=1 }
        END { exit failed }
      '
  done
done

echo "== Zero GPU crates in gram-gui-v1 (pure-CPU tiny-skia) =="
for features in "" "--all-features"; do
  echo "--- gram-gui-v1 ${features:-default} (no GPU) ---"
  cargo tree -p gram-gui-v1 -e normal,build $features --prefix none |
    awk '
      BEGIN {
        gpu = "^(wgpu.*|naga.*|ash|khronos-egl|glow|metal|d3d12|vulkan.*|gpu-alloc.*|gpu-descriptor.*)$"
      }
      $1 ~ gpu { print "FORBIDDEN GPU CRATE: " $0; failed=1 }
      END { exit failed }
    '
done

echo "ALL INVARIANTS PASSED"
