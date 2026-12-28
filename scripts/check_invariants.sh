#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== Frozen SHA-256 lock =="
sha256sum -c scripts/frozen_hashes.sha256

echo "== Unsafe-code ban =="
for crate in \
  gram-circuit-v1 \
  gram-pow \
  gram-storage \
  gram-mempool \
  core/gram-wallet \
  gram-net \
  gram-rpc
do
  root="$crate/src/lib.rs"
  if [[ "$(head -n 1 "$root")" != '#![forbid(unsafe_code)]' ]]; then
    echo "missing crate-root #![forbid(unsafe_code)]: $root" >&2
    exit 1
  fi
  if grep -R -n -E '(^|[^A-Za-z0-9_])unsafe([^A-Za-z0-9_]|$)' "$crate/src" --include='*.rs'; then
    echo "unsafe token found in $crate/src" >&2
    exit 1
  fi
done
echo "forbid(unsafe_code) and token scan passed for 5 crates"

echo "== Forbidden normal/build dependencies =="
for crate in gram-circuit-v1 gram-pow gram-storage gram-mempool gram-wallet gram-net gram-rpc; do
  for features in "" "--all-features"; do
    echo "--- $crate ${features:-default} ---"
    # Match the crate-name column only. In particular, exact "rsa" must not
    # match the legitimate "universal-hash" crate used by AES-GCM.
    cargo tree -p "$crate" -e normal,build $features --prefix none |
      awk '
        BEGIN {
          bad = "^(risc0.*|libcrux-ml-dsa.*|pqcrypto.*|rsa|k256|p256|ed25519|curve25519|x25519|secp256.*|ecdsa.*|elliptic.*|groth16|ark-.*|halo2.*|openssl.*|ring|rustls.*)$"
        }
        $1 ~ bad { print "FORBIDDEN CRATE: " $0; failed=1 }
        END { exit failed }
      '
  done
done

# gram-node retains the legacy frozen verifier dependency closure (including
# risc0/libcrux-ml-dsa), so its historical dependency tree is not subject to
# the new-crate all-forbidden list. It is still gated for TLS/native crypto.
for features in "" "--all-features"; do
  cargo tree -p gram-node -e normal,build $features --prefix none |
    awk '
      BEGIN { bad = "^(openssl.*|ring|rustls.*)$" }
      $1 ~ bad { print "FORBIDDEN NODE TLS CRATE: " $0; failed=1 }
      END { exit failed }
    '
done

echo "ALL INVARIANTS PASSED"
