#!/usr/bin/env bash
# Linux/Unix companion verification & 4-case SLH-DSA tamper test suite for
# Phase V1-6d (exercises scripts/sign_release.sh and verifies all 4 adversarial
# cases with real Minisign 2 SLH-DSA).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SIGN_SCRIPT="$REPO_ROOT/scripts/sign_release.sh"
ISS_PATH="$SCRIPT_DIR/gram-setup.iss"
MINISIGN_BIN="${MINISIGN_BIN:-}"

TEMP_ROOT="$(mktemp -d /tmp/gram-v1-6d-verify.XXXXXX)"
trap 'rm -rf "$TEMP_ROOT"' EXIT

if [[ -z "$MINISIGN_BIN" ]]; then
  if command -v minisign >/dev/null 2>&1 && [[ "$(minisign -v 2>&1 || true)" =~ minisign\ 2\. ]]; then
    MINISIGN_BIN="$(command -v minisign)"
  else
    # Fetch official Linux x86_64 minisign 2.0.1 into temporary directory only.
    echo "== Fetching official minisign-2.0.1-linux.tar.gz into temp dir =="
    TARBALL="$TEMP_ROOT/minisign-2.0.1-linux.tar.gz"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 \
      -o "$TARBALL" \
      "https://github.com/jedisct1/minisign/releases/download/2.0.1/minisign-2.0.1-linux.tar.gz"
    mkdir -p "$TEMP_ROOT/minisign-bin"
    tar -xzf "$TARBALL" -C "$TEMP_ROOT/minisign-bin"
    MINISIGN_BIN="$(find "$TEMP_ROOT/minisign-bin" -type f -path '*/x86_64/minisign' | head -n 1)"
    [[ -n "$MINISIGN_BIN" && -x "$MINISIGN_BIN" ]] || {
      echo "failed to locate x86_64 minisign binary in archive" >&2
      exit 1
    }
  fi
fi

echo "== Using Minisign verifier: $MINISIGN_BIN ($("$MINISIGN_BIN" -v)) =="

write_sha256sums() {
  local dir="$1"
  (
    cd "$dir"
    sha256sum gram-cli-v1.exe gram-gui-v1.exe gram-miner.exe | sort -k2 > SHA256SUMS
  )
}

verify_pipeline() {
  local dir="$1"
  local pub="$2"
  if [[ "${pub:0:2}" != "U0" ]]; then
    echo "STAGE=pubkey"
    return 1
  fi
  if ! "$MINISIGN_BIN" -Vm "$dir/SHA256SUMS" -x "$dir/SHA256SUMS.minisig2" -P "$pub" >/dev/null 2>&1; then
    echo "STAGE=minisign"
    return 1
  fi
  if ! (cd "$dir" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    echo "STAGE=sha256"
    return 1
  fi
  echo "STAGE=ok"
  return 0
}

# 1. Generate ephemeral official & attacker SLH-DSA keypairs.
mkdir -p "$TEMP_ROOT/keys"
"$MINISIGN_BIN" -G -W -f -p "$TEMP_ROOT/keys/official.pub" -s "$TEMP_ROOT/keys/official.key" >/dev/null
"$MINISIGN_BIN" -G -W -f -p "$TEMP_ROOT/keys/attacker.pub" -s "$TEMP_ROOT/keys/attacker.key" >/dev/null
OFFICIAL_PUB="$(sed -n '2p' "$TEMP_ROOT/keys/official.pub" | tr -d '\r\n')"
[[ "${OFFICIAL_PUB:0:2}" == "U0" ]] || { echo "expected U0 SLH-DSA key, got $OFFICIAL_PUB" >&2; exit 1; }
echo "[OK] Generated ephemeral SLH-DSA pubkey: $OFFICIAL_PUB"

# 2. Build mock release and sign via scripts/sign_release.sh.
MOCK_DIR="$TEMP_ROOT/release-valid"
mkdir -p "$MOCK_DIR"
printf 'MOCK-GRAM-GUI-V1-BINARY-0001' > "$MOCK_DIR/gram-gui-v1.exe"
printf 'MOCK-GRAM-CLI-V1-BINARY-0002' > "$MOCK_DIR/gram-cli-v1.exe"
printf 'MOCK-GRAM-MINER-BINARY-0003' > "$MOCK_DIR/gram-miner.exe"
write_sha256sums "$MOCK_DIR"

"$SIGN_SCRIPT" \
  --release-dir "$MOCK_DIR" \
  --key "$TEMP_ROOT/keys/official.key" \
  --pub "$TEMP_ROOT/keys/official.pub" \
  --version "v0.1.0-test" \
  --minisign "$MINISIGN_BIN"

# Test announcement signing via scripts/sign_release.sh.
ANN_FILE="$TEMP_ROOT/2026-announcement.txt"
printf 'Gram v0.1.0 official post-quantum release announcement.\n' > "$ANN_FILE"
"$SIGN_SCRIPT" \
  --announcement "$ANN_FILE" \
  --key "$TEMP_ROOT/keys/official.key" \
  --pub "$TEMP_ROOT/keys/official.pub" \
  --version "v0.1.0-test" \
  --minisign "$MINISIGN_BIN"
[[ -f "${ANN_FILE}.minisig2" ]] || { echo "missing announcement signature" >&2; exit 1; }

# 3. Prove all 4 adversarial cases.
OUT1="$(verify_pipeline "$MOCK_DIR" "$OFFICIAL_PUB")"
[[ "$OUT1" == "STAGE=ok" ]] || { echo "Case 1 failed: $OUT1" >&2; exit 1; }
echo "[PASS] Case 1 (Valid release): SLH-DSA + SHA-256 verified"

CASE2="$TEMP_ROOT/case2"
cp -r "$MOCK_DIR" "$CASE2"
printf 'EVIL-TROJAN-GUI-BINARY-XXXX' > "$CASE2/gram-gui-v1.exe"
OUT2="$(verify_pipeline "$CASE2" "$OFFICIAL_PUB" || true)"
[[ "$OUT2" == "STAGE=sha256" ]] || { echo "Case 2 expected STAGE=sha256, got: $OUT2" >&2; exit 1; }
echo "[PASS] Case 2 (Tampered binary): rejected at SHA-256 check"

CASE3="$TEMP_ROOT/case3"
cp -r "$MOCK_DIR" "$CASE3"
printf 'EVIL-GITHUB-TAKEOVER-BINARY' > "$CASE3/gram-gui-v1.exe"
write_sha256sums "$CASE3"
OUT3="$(verify_pipeline "$CASE3" "$OFFICIAL_PUB" || true)"
[[ "$OUT3" == "STAGE=minisign" ]] || { echo "Case 3 expected STAGE=minisign, got: $OUT3" >&2; exit 1; }
echo "[PASS] Case 3 (GitHub takeover — swapped binary + rewritten SHA256SUMS): blocked by SLH-DSA"

CASE4="$TEMP_ROOT/case4"
cp -r "$CASE3" "$CASE4"
"$MINISIGN_BIN" -S -s "$TEMP_ROOT/keys/attacker.key" \
  -m "$CASE4/SHA256SUMS" -x "$CASE4/SHA256SUMS.minisig2" -t "forged" >/dev/null
OUT4="$(verify_pipeline "$CASE4" "$OFFICIAL_PUB" || true)"
[[ "$OUT4" == "STAGE=minisign" ]] || { echo "Case 4 expected STAGE=minisign, got: $OUT4" >&2; exit 1; }
echo "[PASS] Case 4 (Wrong-key SLH-DSA forgery): blocked against pinned key"

# 4. Static audit of gram-setup.iss.
for needle in \
  "ArchitecturesAllowed=x64compatible" \
  "ArchitecturesInstallIn64BitMode=x64compatible" \
  "PrivilegesRequired=lowest" \
  "PrivilegesRequiredOverridesAllowed=dialog" \
  "WizardStyle=modern dynamic" \
  "UsePreviousAppDir=yes" \
  "RedirectionGuard=yes" \
  'Source: "vendor\minisign.exe"; Flags: dontcopy' \
  "GetSHA256OfFile" \
  "ecosystem.toml"; do
  grep -F -q -- "$needle" "$ISS_PATH" || { echo "gram-setup.iss missing: $needle" >&2; exit 1; }
done
echo "[PASS] gram-setup.iss static security directives verified"
echo "ALL LINUX V1-6d VERIFICATION & 4-CASE SLH-DSA TAMPER TESTS PASSED!"
