#!/usr/bin/env bash
# Stage local dev/test release binaries into the .gitignored prebuilt/<os>/ directory.
#
# Usage:
#   ./scripts/stage_prebuilt.sh              # build release binaries and stage into prebuilt/<os>/
#   ./scripts/stage_prebuilt.sh --no-build   # stage existing target/release/ binaries without building
#   ./scripts/stage_prebuilt.sh --jobs 4     # override cargo build parallelism (default: 4)
#
# Produces:
#   prebuilt/<os>/gram-gui-v1
#   prebuilt/<os>/gram-cli-v1
#   prebuilt/<os>/gram-node-v1
#   prebuilt/<os>/gram-miner
#   prebuilt/<os>/BUILD_INFO.txt
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

NO_BUILD=0
JOBS="${CARGO_BUILD_JOBS:-4}"

usage() {
  sed -n '2,14p' "$0"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-build)
      NO_BUILD=1
      shift
      ;;
    --jobs|-j)
      [[ $# -ge 2 ]] || { echo "stage_prebuilt.sh: $1 requires a value" >&2; exit 2; }
      JOBS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "stage_prebuilt.sh: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"
EXE_EXT=""
case "$UNAME_S" in
  Linux)
    OS_DIR="linux"
    ;;
  Darwin)
    OS_DIR="macos"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    OS_DIR="windows"
    EXE_EXT=".exe"
    ;;
  *)
    OS_DIR="$(printf '%s' "$UNAME_S" | tr '[:upper:]' '[:lower:]')"
    ;;
esac

PACKAGES=(gram-gui-v1 gram-cli-v1 gram-node-v1 gram-miner)
BINARIES=(gram-gui-v1 gram-cli-v1 gram-node-v1 gram-miner)

if [[ "$NO_BUILD" -eq 0 ]]; then
  command -v cargo >/dev/null 2>&1 || { echo "stage_prebuilt.sh: cargo not found on PATH" >&2; exit 1; }
  echo "== Building release binaries (-j $JOBS, --locked) =="
  cargo build --release --locked -j "$JOBS" \
    -p gram-gui-v1 \
    -p gram-cli-v1 \
    -p gram-node-v1 \
    -p gram-miner
else
  echo "== --no-build: staging existing target/release/ binaries =="
fi

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}/release"
OUT_DIR="$ROOT/prebuilt/$OS_DIR"
mkdir -p "$OUT_DIR"

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{ print tolower($1) }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{ print tolower($1) }'
  else
    echo "stage_prebuilt.sh: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

file_size() {
  local path="$1"
  if stat -c%s "$path" >/dev/null 2>&1; then
    stat -c%s "$path"
  else
    stat -f%z "$path"
  fi
}

for bin in "${BINARIES[@]}"; do
  src="$TARGET_DIR/$bin$EXE_EXT"
  if [[ ! -f "$src" ]]; then
    echo "stage_prebuilt.sh: missing release binary: $src" >&2
    echo "Run without --no-build to compile release binaries first." >&2
    exit 1
  fi
  dst="$OUT_DIR/$bin$EXE_EXT"
  cp -f "$src" "$dst"
  chmod 0755 "$dst"
done

COMMIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
BRANCH_NAME="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
if [[ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]]; then
  DIRTY_FLAG="true"
else
  DIRTY_FLAG="false"
fi
BUILT_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
RUSTC_VER="$(rustc --version 2>/dev/null || echo unavailable)"
BUILD_MODE="built"
if [[ "$NO_BUILD" -eq 1 ]]; then
  BUILD_MODE="no-build"
fi

INFO_FILE="$OUT_DIR/BUILD_INFO.txt"
{
  printf 'os: %s (%s)\n' "$OS_DIR" "$UNAME_M"
  printf 'commit: %s\n' "$COMMIT_SHA"
  printf 'branch: %s\n' "$BRANCH_NAME"
  printf 'dirty: %s\n' "$DIRTY_FLAG"
  printf 'built_utc: %s\n' "$BUILT_UTC"
  printf 'rustc: %s\n' "$RUSTC_VER"
  printf 'build_mode: %s\n' "$BUILD_MODE"
  printf '\n'
  printf 'sha256:\n'
  for bin in "${BINARIES[@]}"; do
    dst="$OUT_DIR/$bin$EXE_EXT"
    hash="$(sha256_file "$dst")"
    size="$(file_size "$dst")"
    printf '%s  %s  (%s bytes)\n' "$hash" "$bin$EXE_EXT" "$size"
  done
} > "$INFO_FILE"

echo "[OK] Staged ${#BINARIES[@]} binaries into $OUT_DIR"
cat "$INFO_FILE"
