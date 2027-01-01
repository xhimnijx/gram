#!/usr/bin/env bash
# Linux/Unix companion verification & 5-case SLH-DSA tamper + rollback test suite
# (exercises scripts/sign_release.sh and verifies all 5 adversarial cases with
# real Minisign 2 SLH-DSA, including signed version downgrade protection).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SIGN_SCRIPT="$REPO_ROOT/scripts/sign_release.sh"
ISS_PATH="$SCRIPT_DIR/gram-setup.iss"
ICO_PATH="$SCRIPT_DIR/assets/gram.ico"
MINISIGN_BIN="${MINISIGN_BIN:-}"

TEMP_ROOT="$(mktemp -d /tmp/gram-v1-6f-verify.XXXXXX)"
trap 'rm -rf "$TEMP_ROOT"' EXIT

if [[ -z "$MINISIGN_BIN" ]]; then
  if command -v minisign >/dev/null 2>&1 && [[ "$(minisign -v 2>&1 || true)" =~ minisign\ 2\. ]]; then
    MINISIGN_BIN="$(command -v minisign)"
  else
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

check_trusted_comment_version() {
  local verify_out="$1"
  local min_ver="$2"
  python3 - "$verify_out" "$min_ver" <<'PY'
import re
import sys

out = sys.argv[1]
min_ver = sys.argv[2]

lines = [line.strip() for line in out.splitlines()]
if "Signature and comment signature verified" not in lines:
    sys.exit(1)

tc = None
for line in lines:
    if line.startswith("Trusted comment: "):
        tc = line[len("Trusted comment: "):].strip()
        break
if not tc:
    sys.exit(1)

m = re.fullmatch(r"gram ([^\s]+) official release", tc)
if not m:
    sys.exit(1)
signed_ver = m.group(1)

def parse_semver(raw: str):
    mm = re.fullmatch(r"[vV]?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z._-]+))?(?:\+[0-9A-Za-z._-]+)?", raw.strip())
    if not mm:
        return None
    maj, mn, pat = int(mm.group(1)), int(mm.group(2)), int(mm.group(3))
    pre = mm.group(4) or ""
    return (maj, mn, pat, pre)

pa = parse_semver(signed_ver)
pb = parse_semver(min_ver)
if pa is None or pb is None:
    sys.exit(1)

if pa[:3] != pb[:3]:
    sys.exit(0 if pa[:3] > pb[:3] else 1)
if pa[3] == "" and pb[3] != "":
    sys.exit(0)
if pa[3] != "" and pb[3] == "":
    sys.exit(1)
sys.exit(0 if pa[3].lower() >= pb[3].lower() else 1)
PY
}

verify_pipeline() {
  local dir="$1"
  local pub="$2"
  local min_ver="$3"
  if [[ "${pub:0:2}" != "U0" ]]; then
    echo "STAGE=pubkey"
    return 1
  fi
  local verify_out
  if ! verify_out="$("$MINISIGN_BIN" -Vm "$dir/SHA256SUMS" -x "$dir/SHA256SUMS.minisig2" -P "$pub" 2>&1)"; then
    echo "STAGE=minisign"
    return 1
  fi
  if ! check_trusted_comment_version "$verify_out" "$min_ver"; then
    echo "STAGE=rollback"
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

# 2. Build mock v1.0.0 release and sign via scripts/sign_release.sh.
MOCK_DIR="$TEMP_ROOT/release-valid"
mkdir -p "$MOCK_DIR"
printf 'MOCK-GRAM-GUI-V1-BINARY-1000' > "$MOCK_DIR/gram-gui-v1.exe"
printf 'MOCK-GRAM-CLI-V1-BINARY-1000' > "$MOCK_DIR/gram-cli-v1.exe"
printf 'MOCK-GRAM-MINER-BINARY-1000' > "$MOCK_DIR/gram-miner.exe"
write_sha256sums "$MOCK_DIR"

"$SIGN_SCRIPT" \
  --release-dir "$MOCK_DIR" \
  --key "$TEMP_ROOT/keys/official.key" \
  --pub "$TEMP_ROOT/keys/official.pub" \
  --version "v1.0.0" \
  --minisign "$MINISIGN_BIN"

# Test announcement signing via scripts/sign_release.sh.
ANN_FILE="$TEMP_ROOT/2027-announcement.txt"
printf 'Gram v1.0.0 official post-quantum release announcement.\n' > "$ANN_FILE"
"$SIGN_SCRIPT" \
  --announcement "$ANN_FILE" \
  --key "$TEMP_ROOT/keys/official.key" \
  --pub "$TEMP_ROOT/keys/official.pub" \
  --version "v1.0.0" \
  --minisign "$MINISIGN_BIN"
[[ -f "${ANN_FILE}.minisig2" ]] || { echo "missing announcement signature" >&2; exit 1; }

# 3. Prove all 5 adversarial cases.
OUT1="$(verify_pipeline "$MOCK_DIR" "$OFFICIAL_PUB" "v1.0.0")"
[[ "$OUT1" == "STAGE=ok" ]] || { echo "Case 1 failed: $OUT1" >&2; exit 1; }
echo "[PASS] Case 1 (Valid release v1.0.0 >= v1.0.0): SLH-DSA + version + SHA-256 verified"

CASE2="$TEMP_ROOT/case2"
cp -r "$MOCK_DIR" "$CASE2"
printf 'EVIL-TROJAN-GUI-BINARY-XXXX' > "$CASE2/gram-gui-v1.exe"
OUT2="$(verify_pipeline "$CASE2" "$OFFICIAL_PUB" "v1.0.0" || true)"
[[ "$OUT2" == "STAGE=sha256" ]] || { echo "Case 2 expected STAGE=sha256, got: $OUT2" >&2; exit 1; }
echo "[PASS] Case 2 (Tampered binary): rejected at SHA-256 check"

CASE3="$TEMP_ROOT/case3"
cp -r "$MOCK_DIR" "$CASE3"
printf 'EVIL-GITHUB-TAKEOVER-BINARY' > "$CASE3/gram-gui-v1.exe"
write_sha256sums "$CASE3"
OUT3="$(verify_pipeline "$CASE3" "$OFFICIAL_PUB" "v1.0.0" || true)"
[[ "$OUT3" == "STAGE=minisign" ]] || { echo "Case 3 expected STAGE=minisign, got: $OUT3" >&2; exit 1; }
echo "[PASS] Case 3 (GitHub takeover - swapped binary + rewritten SHA256SUMS): blocked by SLH-DSA"

CASE4="$TEMP_ROOT/case4"
cp -r "$CASE3" "$CASE4"
"$MINISIGN_BIN" -S -s "$TEMP_ROOT/keys/attacker.key" \
  -m "$CASE4/SHA256SUMS" -x "$CASE4/SHA256SUMS.minisig2" -t "gram v1.0.0 official release" >/dev/null
OUT4="$(verify_pipeline "$CASE4" "$OFFICIAL_PUB" "v1.0.0" || true)"
[[ "$OUT4" == "STAGE=minisign" ]] || { echo "Case 4 expected STAGE=minisign, got: $OUT4" >&2; exit 1; }
echo "[PASS] Case 4 (Wrong-key SLH-DSA forgery): blocked against pinned key"

CASE5="$TEMP_ROOT/case5-rollback"
mkdir -p "$CASE5"
printf 'OLD-VULNERABLE-V090-GUI-BINARY' > "$CASE5/gram-gui-v1.exe"
printf 'OLD-VULNERABLE-V090-CLI-BINARY' > "$CASE5/gram-cli-v1.exe"
printf 'OLD-VULNERABLE-V090-MINER-BINARY' > "$CASE5/gram-miner.exe"
write_sha256sums "$CASE5"
"$SIGN_SCRIPT" \
  --release-dir "$CASE5" \
  --key "$TEMP_ROOT/keys/official.key" \
  --pub "$TEMP_ROOT/keys/official.pub" \
  --version "v0.9.0" \
  --minisign "$MINISIGN_BIN" >/dev/null
OUT5="$(verify_pipeline "$CASE5" "$OFFICIAL_PUB" "v1.0.0" || true)"
[[ "$OUT5" == "STAGE=rollback" ]] || { echo "Case 5 expected STAGE=rollback, got: $OUT5" >&2; exit 1; }
echo "[PASS] Case 5a (Valid-signature rollback v0.9.0 < v1.0.0): blocked by trusted-comment version guard"

CASE5B="$TEMP_ROOT/case5b-domain-replay"
cp -r "$MOCK_DIR" "$CASE5B"
"$MINISIGN_BIN" -S -s "$TEMP_ROOT/keys/official.key" \
  -m "$CASE5B/SHA256SUMS" -x "$CASE5B/SHA256SUMS.minisig2" -t "gram announcement v1.0.0 notice.txt" >/dev/null
OUT5B="$(verify_pipeline "$CASE5B" "$OFFICIAL_PUB" "v1.0.0" || true)"
[[ "$OUT5B" == "STAGE=rollback" ]] || { echo "Case 5b expected STAGE=rollback, got: $OUT5B" >&2; exit 1; }
echo "[PASS] Case 5b (Cross-domain announcement replay): blocked by trusted-comment domain guard"

# 4. Static audit of gram-setup.iss & official icon asset.
[[ -f "$ICO_PATH" ]] || { echo "missing official Windows icon: $ICO_PATH" >&2; exit 1; }
for needle in \
  "ArchitecturesAllowed=x64compatible" \
  "ArchitecturesInstallIn64BitMode=x64compatible" \
  "PrivilegesRequired=lowest" \
  "PrivilegesRequiredOverridesAllowed=dialog" \
  "WizardStyle=modern dynamic" \
  "UsePreviousAppDir=yes" \
  "RedirectionGuard=yes" \
  "SetupIconFile=assets\\gram.ico" \
  "GramMinReleaseVersion" \
  "VerifyTrustedCommentVersion" \
  "ROLLBACK / DOWNGRADE" \
  'Source: "vendor\minisign.exe"; Flags: dontcopy' \
  "GetSHA256OfFile" \
  "ecosystem.toml"; do
  grep -F -q -- "$needle" "$ISS_PATH" || { echo "gram-setup.iss missing: $needle" >&2; exit 1; }
done
echo "[PASS] gram-setup.iss static security directives, icon wiring & rollback guards verified"
echo "ALL LINUX V1-6f VERIFICATION & 5-CASE SLH-DSA TAMPER/ROLLBACK TESTS PASSED!"
