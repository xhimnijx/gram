#!/usr/bin/env bash
# Offline post-quantum SLH-DSA (Minisign 2) release and announcement signer.
# Zero secrets live in this repository; supply your offline minisign2.key path.
#
# Usage:
#   # Sign a release directory's SHA256SUMS -> SHA256SUMS.minisig2 and self-verify:
#   ./scripts/sign_release.sh \
#       --release-dir ./dist \
#       --key ~/.minisign/minisign2.key \
#       --pub ./minisign2.pub \
#       --version v0.1.0
#
#   # Sign a plain-text announcement for gram.maximgil.com/announcements/:
#   ./scripts/sign_release.sh \
#       --announcement ./2026-release.txt \
#       --key ~/.minisign/minisign2.key \
#       --pub ./minisign2.pub
set -euo pipefail

RELEASE_DIR=""
ANNOUNCEMENT=""
KEY_FILE=""
PUB_FILE=""
VERSION=""
MINISIGN_BIN="${MINISIGN_BIN:-minisign}"

usage() {
  cat <<'EOF'
Usage:
  sign_release.sh --release-dir DIR --key KEY_FILE [--pub PUB_FILE] --version VER [--minisign BIN]
  sign_release.sh --announcement FILE --key KEY_FILE [--pub PUB_FILE] [--version VER] [--minisign BIN]

Options:
  --release-dir DIR     Directory containing SHA256SUMS to sign (-> SHA256SUMS.minisig2)
  --announcement FILE   Plain-text announcement file to sign (-> FILE.minisig2)
  --key FILE            Path to offline SLH-DSA minisign2.key secret key (required)
  --pub FILE            Path to matching minisign2.pub (defaults to sibling .pub of --key or ./minisign2.pub)
  --version VER         Release version/tag embedded in trusted comment (required for --release-dir)
  --minisign BIN        Path to minisign 2.x executable (default: minisign)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release-dir)
      [[ $# -ge 2 ]] || { echo "sign_release.sh: --release-dir requires a path" >&2; exit 2; }
      RELEASE_DIR="$2"
      shift 2
      ;;
    --announcement)
      [[ $# -ge 2 ]] || { echo "sign_release.sh: --announcement requires a file path" >&2; exit 2; }
      ANNOUNCEMENT="$2"
      shift 2
      ;;
    --key)
      [[ $# -ge 2 ]] || { echo "sign_release.sh: --key requires a path" >&2; exit 2; }
      KEY_FILE="$2"
      shift 2
      ;;
    --pub)
      [[ $# -ge 2 ]] || { echo "sign_release.sh: --pub requires a path" >&2; exit 2; }
      PUB_FILE="$2"
      shift 2
      ;;
    --version)
      [[ $# -ge 2 ]] || { echo "sign_release.sh: --version requires a value" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --minisign)
      [[ $# -ge 2 ]] || { echo "sign_release.sh: --minisign requires a binary path" >&2; exit 2; }
      MINISIGN_BIN="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "sign_release.sh: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -n "$RELEASE_DIR" && -n "$ANNOUNCEMENT" ]]; then
  echo "sign_release.sh: specify either --release-dir or --announcement, not both" >&2
  exit 2
fi

if [[ -z "$RELEASE_DIR" && -z "$ANNOUNCEMENT" ]]; then
  echo "sign_release.sh: must specify --release-dir DIR or --announcement FILE" >&2
  usage >&2
  exit 2
fi

if [[ -z "$KEY_FILE" ]]; then
  echo "sign_release.sh: --key PATH to minisign2.key is required" >&2
  exit 2
fi

if [[ ! -f "$KEY_FILE" ]]; then
  echo "sign_release.sh: secret key file not found: $KEY_FILE" >&2
  exit 1
fi

if ! command -v "$MINISIGN_BIN" >/dev/null 2>&1; then
  echo "sign_release.sh: minisign executable not found: $MINISIGN_BIN" >&2
  exit 1
fi

# Verify minisign 2.x (SLH-DSA capable).
MINISIGN_VER="$("$MINISIGN_BIN" -v 2>&1 || true)"
if [[ ! "$MINISIGN_VER" =~ minisign\ 2\. ]]; then
  echo "sign_release.sh: Minisign 2.x (SLH-DSA) is required, found: $MINISIGN_VER" >&2
  exit 1
fi

# Resolve minisign2.pub if omitted.
if [[ -z "$PUB_FILE" ]]; then
  KEY_DIR="$(dirname "$KEY_FILE")"
  KEY_BASE="$(basename "$KEY_FILE" .key)"
  if [[ -f "$KEY_DIR/$KEY_BASE.pub" ]]; then
    PUB_FILE="$KEY_DIR/$KEY_BASE.pub"
  elif [[ -f "$KEY_DIR/minisign2.pub" ]]; then
    PUB_FILE="$KEY_DIR/minisign2.pub"
  elif [[ -f "./minisign2.pub" ]]; then
    PUB_FILE="./minisign2.pub"
  else
    echo "sign_release.sh: matching minisign2.pub not found; pass --pub PATH" >&2
    exit 1
  fi
fi

if [[ ! -f "$PUB_FILE" ]]; then
  echo "sign_release.sh: public key file not found: $PUB_FILE" >&2
  exit 1
fi

# Enforce pure post-quantum SLH-DSA public key (starts with "U0", never Ed25519 "RW").
PUB_LINE="$(sed -n '2p' "$PUB_FILE" | tr -d '\r\n')"
if [[ "${PUB_LINE:0:2}" != "U0" ]]; then
  echo "sign_release.sh: refusing non-SLH-DSA public key in $PUB_FILE (expected prefix 'U0', got '${PUB_LINE:0:2}')" >&2
  exit 1
fi

if [[ -n "$RELEASE_DIR" ]]; then
  if [[ -z "$VERSION" ]]; then
    echo "sign_release.sh: --version is required when signing --release-dir" >&2
    exit 2
  fi
  if [[ ! "$VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z._-]+)?$ ]]; then
    echo "sign_release.sh: --version must be semver (e.g. v1.0.0 or 1.0.0), got: $VERSION" >&2
    exit 2
  fi
  if [[ "${VERSION:0:1}" != "v" ]]; then
    VERSION="v${VERSION}"
  fi
  TARGET_FILE="$RELEASE_DIR/SHA256SUMS"
  if [[ ! -f "$TARGET_FILE" ]]; then
    echo "sign_release.sh: SHA256SUMS not found in $RELEASE_DIR" >&2
    exit 1
  fi
  SIG_FILE="$RELEASE_DIR/SHA256SUMS.minisig2"
  TRUSTED_COMMENT="gram ${VERSION} official release"
else
  TARGET_FILE="$ANNOUNCEMENT"
  if [[ ! -f "$TARGET_FILE" ]]; then
    echo "sign_release.sh: announcement file not found: $TARGET_FILE" >&2
    exit 1
  fi
  SIG_FILE="${TARGET_FILE}.minisig2"
  ANN_BASE="$(basename "$TARGET_FILE")"
  if [[ -n "$VERSION" ]]; then
    TRUSTED_COMMENT="gram announcement ${VERSION} ${ANN_BASE}"
  else
    TRUSTED_COMMENT="gram announcement ${ANN_BASE}"
  fi
fi

echo "== Signing $TARGET_FILE with Minisign 2 (SLH-DSA) =="
"$MINISIGN_BIN" -S -s "$KEY_FILE" -m "$TARGET_FILE" -x "$SIG_FILE" -t "$TRUSTED_COMMENT"

echo "== Self-verifying $SIG_FILE against $PUB_FILE =="
VERIFY_OUT="$("$MINISIGN_BIN" -Vm "$TARGET_FILE" -x "$SIG_FILE" -p "$PUB_FILE")"
printf '%s\n' "$VERIFY_OUT"
if ! printf '%s\n' "$VERIFY_OUT" | grep -F -q -- "Trusted comment: ${TRUSTED_COMMENT}"; then
  rm -f "$SIG_FILE"
  echo "sign_release.sh: self-verification failed trusted-comment binding check (expected: ${TRUSTED_COMMENT})" >&2
  exit 1
fi

echo "[OK] Signed and self-verified: $SIG_FILE"
echo "     Trusted comment: $TRUSTED_COMMENT"
echo "     Public key (SLH-DSA): $PUB_LINE"
