#!/usr/bin/env bash
# Stamp the official Minisign 2 (SLH-DSA / FIPS 205) release public key
# consistently across all website trust-anchor endpoints and HTML pages.
#
# Never touches any .key private signing file. Strictly rejects classical
# Ed25519 keys (RW...) and malformed keys.
#
# Usage:
#   ./website/scripts/set_release_key.sh /path/to/gram-release-minisign2.pub
#   ./website/scripts/set_release_key.sh --root /tmp/test-site /path/to/key.pub
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEBSITE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PUB_PATH=""

usage() {
  cat <<'EOF'
Usage:
  set_release_key.sh [--root WEBSITE_DIR] /path/to/gram-release-minisign2.pub

Stamps a verified Minisign 2 SLH-DSA public key (prefix U0) across:
  - keys/gram-release-minisign2.pub
  - .well-known/gram-release-key.txt
  - downloads.html
  - security.html
  - announcements/index.html

Prints the exact DNS TXT record to publish at _gram-release-key.gram.maximgil.com.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      [[ $# -ge 2 ]] || { echo "set_release_key.sh: --root requires a directory" >&2; exit 2; }
      WEBSITE_ROOT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "set_release_key.sh: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [[ -n "$PUB_PATH" ]]; then
        echo "set_release_key.sh: unexpected extra argument: $1" >&2
        exit 2
      fi
      PUB_PATH="$1"
      shift
      ;;
  esac
done

if [[ -z "$PUB_PATH" ]]; then
  echo "set_release_key.sh: path to Minisign 2 .pub file is required" >&2
  usage >&2
  exit 2
fi

if [[ ! -f "$PUB_PATH" ]]; then
  echo "set_release_key.sh: file not found: $PUB_PATH" >&2
  exit 1
fi

case "$PUB_PATH" in
  *.key)
    echo "set_release_key.sh: REFUSED — pass a public .pub file, NEVER a secret .key file" >&2
    exit 1
    ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "set_release_key.sh: python3 is required" >&2
  exit 1
fi

python3 - "$WEBSITE_ROOT" "$PUB_PATH" <<'PYEOF'
import base64
import hashlib
import re
import sys
from pathlib import Path

website_root = Path(sys.argv[1]).resolve()
pub_src = Path(sys.argv[2]).resolve()

raw_bytes = pub_src.read_bytes()
if raw_bytes.startswith(b"\xef\xbb\xbf"):
    raw_bytes = raw_bytes[3:]
try:
    text = raw_bytes.decode("utf-8")
except UnicodeDecodeError as exc:
    sys.exit(f"set_release_key: public key file is not valid UTF-8: {exc}")

lines = [line.strip() for line in text.replace("\r\n", "\n").split("\n") if line.strip()]
if len(lines) < 2:
    sys.exit("set_release_key: expected standard 2-line Minisign .pub format (untrusted comment + key line)")

comment_line = lines[0]
key_line = lines[1]

if "secret key" in comment_line.lower() or "encrypted" in comment_line.lower():
    sys.exit("set_release_key: REFUSED — input looks like a secret key file, not a public key")

if not comment_line.startswith("untrusted comment:"):
    sys.exit("set_release_key: line 1 must start with 'untrusted comment:'")

if key_line.startswith("RW"):
    sys.exit("set_release_key: REFUSED — classical Ed25519 key (RW...) is forbidden; supply a Minisign 2 SLH-DSA key (U0...)")

if not key_line.startswith("U0"):
    sys.exit(f"set_release_key: invalid SLH-DSA public key (must start with 'U0', got '{key_line[:4]}')")

if len(key_line) < 40 or len(key_line) > 256 or not re.fullmatch(r"[A-Za-z0-9+/=]+", key_line):
    sys.exit("set_release_key: malformed base64 public key line")

try:
    decoded = base64.b64decode(key_line, validate=True)
except Exception as exc:
    sys.exit(f"set_release_key: public key is not valid base64: {exc}")

if len(decoded) < 32 or decoded[:2] != b"SL":
    # Minisign 2 SLH-DSA public keys begin with ASCII algorithm ID "SL" (0x53 0x4c -> base64 "U0...")
    sys.exit("set_release_key: decoded key header is not a valid Minisign 2 SLH-DSA public key (expected 'SL' magic)")

fingerprint = hashlib.sha256(key_line.encode("ascii")).hexdigest()

# 1. Write website/keys/gram-release-minisign2.pub (strict LF, no BOM)
pub_dest = website_root / "keys" / "gram-release-minisign2.pub"
pub_dest.parent.mkdir(parents=True, exist_ok=True)
pub_content = (
    "untrusted comment: Gram Project official Minisign 2 (SLH-DSA) release public key\n"
    f"{key_line}\n"
)
with pub_dest.open("w", encoding="utf-8", newline="\n") as fh:
    fh.write(pub_content)

# 2. Write website/.well-known/gram-release-key.txt (strict LF, no BOM)
wk_dest = website_root / ".well-known" / "gram-release-key.txt"
wk_dest.parent.mkdir(parents=True, exist_ok=True)
dns_txt_val = f"v=gram-minisign2; alg=slh-dsa; pub={key_line}"
wk_content = (
    "# Gram Project - Official Post-Quantum Release Signing Key\n"
    "# Canonical URL: https://gram.maximgil.com/.well-known/gram-release-key.txt\n"
    "# Minisign 2 .pub mirror: https://gram.maximgil.com/keys/gram-release-minisign2.pub\n"
    "# DNS TXT verification: _gram-release-key.gram.maximgil.com\n"
    "\n"
    "status: OFFICIAL-SLH-DSA-KEY\n"
    "algorithm: Minisign 2 / SLH-DSA (FIPS 205, stateless hash-based signatures; key prefix U0)\n"
    "forbidden_algorithms: Ed25519 (Minisign 1 / prefix RW), RSA, ECDSA, secp256k1\n"
    f"public_key: {key_line}\n"
    f"public_key_sha256: {fingerprint}\n"
    f'dns_txt_record: _gram-release-key.gram.maximgil.com. 3600 IN TXT "{dns_txt_val}"\n'
    f'verify_command: minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -P "{key_line}"\n'
)
with wk_dest.open("w", encoding="utf-8", newline="\n") as fh:
    fh.write(wk_content)

# 3. Stamp HTML pages cleanly via semantic markers
pubkey_re = re.compile(
    r"(<!-- GRAM_RELEASE_PUBKEY_START -->).*?(<!-- GRAM_RELEASE_PUBKEY_END -->)",
    re.DOTALL,
)
status_re = re.compile(
    r"(<!-- GRAM_RELEASE_KEY_STATUS_START -->).*?(<!-- GRAM_RELEASE_KEY_STATUS_END -->)",
    re.DOTALL,
)

for rel in ("downloads.html", "security.html", "announcements/index.html"):
    page = website_root / rel
    if not page.is_file():
        sys.exit(f"set_release_key: expected HTML file missing: {page}")
    content = page.read_bytes().decode("utf-8").replace("\r\n", "\n")
    content, count_pk = pubkey_re.subn(rf"\g<1>{key_line}\g<2>", content)
    if count_pk == 0:
        sys.exit(f"set_release_key: no GRAM_RELEASE_PUBKEY marker found in {page}")
    content, _ = status_re.subn(
        r"\g<1>Official Release Public Key (SLH-DSA / Minisign 2)\g<2>", content
    )
    content = re.sub(
        r'<div class="notice notice-caution mt-md">(\s*<div class="notice-title">Key Status:)',
        r'<div class="notice notice-emerald mt-md">\1',
        content,
    )
    with page.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)

print("[OK] Stamped official SLH-DSA public key across all website trust anchors:")
print(f"     Public key:         {key_line}")
print(f"     Key SHA-256:        {fingerprint}")
print("")
print("== DNS TXT Record (paste into DNS panel for maximgil.com) ==")
print(f'_gram-release-key.gram.maximgil.com. 3600 IN TXT "{dns_txt_val}"')
print("")
print("== Windows Gram-Setup.exe Release Build Flag ==")
print(f'ISCC.exe /DGramReleaseBuild=1 /DGramReleasePubKey="{key_line}" installer\\windows\\gram-setup.iss')
PYEOF
