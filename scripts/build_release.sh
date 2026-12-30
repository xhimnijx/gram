#!/usr/bin/env bash
# Phase V1-6 reproducible release build for the active V1 node/miner/CLI.
#
#   scripts/build_release.sh [--locked]                  build into target/ and dist/
#   scripts/build_release.sh --verify-repro [--locked]   build twice in two distinct
#                                                       /tmp target directories, require
#                                                       bit-identical binaries, then stage dist/
#
# Environment hardened for reproducibility:
#   * cargo --locked (Cargo.lock must be current; never network-resolved silently)
#   * SOURCE_DATE_EPOCH fixed (override only by explicitly exporting it)
#   * CARGO_INCREMENTAL=0
#   * rustc --remap-path-prefix REPO_ROOT->/gram, CARGO_HOME->/cargo, HOME->/home
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERIFY_REPRO=0
for arg in "$@"; do
  case "$arg" in
    --verify-repro) VERIFY_REPRO=1 ;;
    --locked) ;; # --locked is always passed to cargo below
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *)
      echo "build_release.sh: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

# 2026-01-01T00:00:00Z. Do not let the wall clock influence build outputs.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"
export CARGO_INCREMENTAL=0
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export LC_ALL=C
export TZ=UTC
export PATH="$CARGO_HOME/bin:$PATH"
CARGO="${CARGO:-cargo}"
JOBS="${CARGO_BUILD_JOBS:-4}"
if [[ "$JOBS" != "4" ]]; then
  echo "build_release.sh: forcing -j4 (was CARGO_BUILD_JOBS=$JOBS)" >&2
  JOBS=4
fi

PACKAGES=(-p gram-miner -p gram-cli-v1)
BINARIES=(gram-miner gram-cli-v1)

# Use rustc's unit-separator encoding so paths containing spaces stay intact.
# Strip symbols: unstripped symbol-table ordering differed between two builds.
RUSTFLAG_ARGS=(
  "--remap-path-prefix=$HOME=/home"
  "--remap-path-prefix=$CARGO_HOME=/cargo"
  "--remap-path-prefix=$ROOT=/gram"
  "-Cstrip=symbols"
)
HOST_TRIPLE="$("${RUSTC:-rustc}" -vV | awk '/^host:/ { print $2 }')"
EXE_EXT=""
case "$HOST_TRIPLE" in
  *windows*|MINGW*|MSYS*) EXE_EXT=".exe"; RUSTFLAG_ARGS+=("-Clink-arg=-Wl,--no-insert-timestamp") ;;
esac
unset RUSTFLAGS
IFS=$'\x1f'
CARGO_ENCODED_RUSTFLAGS="${RUSTFLAG_ARGS[*]}"
export CARGO_ENCODED_RUSTFLAGS
unset IFS

build_into() {
  local target_dir="$1"
  echo "== cargo build --release --locked -j $JOBS (target: $target_dir) =="
  "$CARGO" build --release --locked "${PACKAGES[@]}" -j "$JOBS" --target-dir "$target_dir"
}

stage_binaries() {
  local target_dir="$1"
  local out_dir="$2"
  mkdir -p "$out_dir"
  for bin in "${BINARIES[@]}"; do
    if [[ ! -f "$target_dir/release/$bin$EXE_EXT" ]]; then
      echo "build_release.sh: missing built binary: $target_dir/release/$bin$EXE_EXT" >&2
      exit 1
    fi
    cp -f "$target_dir/release/$bin$EXE_EXT" "$out_dir/$bin$EXE_EXT"
    chmod 0755 "$out_dir/$bin$EXE_EXT"
  done
}

byte_leak_scan() {
  local dir="$1"
  local leak=0
  for bin in "${BINARIES[@]}"; do
    local file="$dir/$bin$EXE_EXT"
    for needle in "$ROOT" "$HOME" "$CARGO_HOME"; do
      [[ -n "$needle" ]] || continue
      if grep -a -F -q -- "$needle" "$file"; then
        echo "BYTE-SEARCH LEAK: $bin contains literal path: $needle" >&2
        leak=1
      fi
    done
  done
  if [[ "$leak" -ne 0 ]]; then
    exit 1
  fi
  echo "byte-search clean: no REPO_ROOT/HOME/CARGO_HOME literal leaked in ${BINARIES[*]}"
}

write_sha256sums() {
  local dir="$1"
  (
    cd "$dir"
    rm -f SHA256SUMS
    sha256sum "${BINARIES[@]/%/$EXE_EXT}" | sort -k2 > SHA256SUMS
  )
}

if [[ "$VERIFY_REPRO" -eq 1 ]]; then
  TMP_A="$(mktemp -d /tmp/gram-repro-a.XXXXXX)"
  TMP_B="$(mktemp -d /tmp/gram-repro-b.XXXXXX)"
  CLEANUP_DIRS=("$TMP_A" "$TMP_B")
  trap 'rm -rf "${CLEANUP_DIRS[@]}"' EXIT
  build_into "$TMP_A"
  build_into "$TMP_B"
  mkdir -p "$TMP_A/stage" "$TMP_B/stage"
  stage_binaries "$TMP_A" "$TMP_A/stage"
  stage_binaries "$TMP_B" "$TMP_B/stage"
  for bin in "${BINARIES[@]}"; do
    if ! cmp -s "$TMP_A/stage/$bin$EXE_EXT" "$TMP_B/stage/$bin$EXE_EXT"; then
      echo "REPRODUCIBILITY FAILURE: $bin$EXE_EXT differs between $TMP_A and $TMP_B" >&2
      sha256sum "$TMP_A/stage/$bin$EXE_EXT" "$TMP_B/stage/$bin$EXE_EXT" >&2
      exit 1
    fi
    echo "bit-identical: $bin$EXE_EXT"
  done
  DIST="$ROOT/dist"
  rm -rf "$DIST"
  mkdir -p "$DIST"
  for bin in "${BINARIES[@]}"; do
    cp -f "$TMP_A/stage/$bin$EXE_EXT" "$DIST/$bin$EXE_EXT"
  done
else
  TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  build_into "$TARGET_DIR"
  DIST="$ROOT/dist"
  rm -rf "$DIST"
  mkdir -p "$DIST"
  stage_binaries "$TARGET_DIR" "$DIST"
fi

byte_leak_scan "$DIST"
write_sha256sums "$DIST"
echo "== dist/SHA256SUMS =="
cat "$DIST/SHA256SUMS"
echo "release artifacts staged in $DIST"
