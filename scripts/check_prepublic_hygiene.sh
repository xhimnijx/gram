#!/usr/bin/env bash
# Pre-public repository secret, private-IP, personal-path, and placeholder-key scanner.
#
# Usage:
#   ./scripts/check_prepublic_hygiene.sh                  # dev/CI mode (INFO reminder on placeholder SLH-DSA key)
#   ./scripts/check_prepublic_hygiene.sh --strict-release # release mode (FAILS if placeholder SLH-DSA key remains)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

STRICT_RELEASE=0
for arg in "$@"; do
  case "$arg" in
    --strict-release) STRICT_RELEASE=1 ;;
    -h|--help)
      sed -n '2,6p' "$0"
      exit 0
      ;;
    *)
      echo "check_prepublic_hygiene.sh: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

python3 - "$ROOT" "$STRICT_RELEASE" <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
strict_release = int(sys.argv[2]) == 1

tracked = subprocess.check_output(["git", "ls-files"], cwd=root, text=True).splitlines()

failures = []
reminders = []

# 1. Forbidden secret file extensions tracked in git.
SECRET_EXT_RX = re.compile(r"\.(key|jks|pem|p12|pfx|kdbx)$", re.I)
SECRET_NAME_RX = re.compile(r"(^|/)\.env(\.|$)", re.I)

# 2. Private key material headers (assembled dynamically to avoid self-matching).
MINISIGN_SEC_HDR = "untrusted comment: " + "minisign encrypted secret key"
PEM_PRIV_RX = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY-----")

# 3. Private Tailscale CGNAT (100.64.0.0/10) and RFC 1918 192.168.0.0/16 IPs.
TAILSCALE_IP_RX = re.compile(r"\b100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}\b")
LAN_IP_RX = re.compile(r"\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b")

# 4. Hardcoded Authorization: Bearer <24+ char secret> literals.
BEARER_RX = re.compile(r"Authorization:\s*Bearer\s+([A-Za-z0-9._+/=-]{24,})", re.I)

# 5. Personal OS user-home paths (outside documented sanitized/example names).
WIN_USER_RX = re.compile(r"[A-Za-z]:\\+Users\\+([A-Za-z0-9 ._'-]+)")
MAC_USER_RX = re.compile(r"/Users/([A-Za-z0-9._-]+)")
LINUX_HOME_RX = re.compile(r"/home/([A-Za-z0-9._-]+)")
SAFE_EXAMPLE_USERS = {
    "alice", "bob", "user", "username", "you", "example",
    "gram", "runner", "vscode", "ubuntu", "ci", "builder",
}

# 6. Pre-launch placeholder SLH-DSA public keys.
PLACEHOLDER_WEBSITE = "PRE-LAUNCH-PLACEHOLDER-NOT-MAINNET-SLH-DSA-KEY-RUN-SET-RELEASE-KEY"
PLACEHOLDER_INSTALLER = "DEV-PLACEHOLDER-REPLACE-WITH-SLH-DSA-PUBKEY"

SELF_PATH = "scripts/check_prepublic_hygiene.sh"
placeholder_hits = []

for rel in tracked:
    if SECRET_EXT_RX.search(rel) or SECRET_NAME_RX.search(rel):
        failures.append(f"[SECRET FILE] Tracked forbidden secret file: {rel}")

    if rel == SELF_PATH:
        continue

    full = root / rel
    if not full.is_file():
        continue

    raw = full.read_bytes()
    if b"\x00" in raw[:4096]:
        continue
    text = raw.decode("utf-8", errors="ignore")

    for lineno, line in enumerate(text.splitlines(), 1):
        # Private key header check
        if MINISIGN_SEC_HDR in line:
            # Allow the synthetic negative-test line in website/scripts/verify_site.sh
            if not (rel == "website/scripts/verify_site.sh" and "$TEST_PUB_LINE" in line):
                failures.append(f"[PRIVATE KEY] {rel}:{lineno}: minisign secret key header found")
        if PEM_PRIV_RX.search(line):
            failures.append(f"[PRIVATE KEY] {rel}:{lineno}: PEM private key header found")

        # Tailscale CGNAT IP check (100.64.0.0/10)
        for m in TAILSCALE_IP_RX.finditer(line):
            ip = m.group(0)
            # Allow the RFC 6598 CIDR blocklist comment in gram-net/src/peer.rs
            if rel == "gram-net/src/peer.rs" and ip == "100.64.0.0":
                continue
            failures.append(f"[TAILSCALE IP] {rel}:{lineno}: private CGNAT/Tailscale IP '{ip}'")

        # Private 192.168.x.x LAN IP check
        for m in LAN_IP_RX.finditer(line):
            ip = m.group(0)
            # Allow the RFC 1918 blocklist unit test in gram-net/src/peer.rs
            if rel == "gram-net/src/peer.rs" and ip == "192.168.1.2":
                continue
            failures.append(f"[LAN IP] {rel}:{lineno}: private LAN IP '{ip}'")

        # Hardcoded Bearer token check
        for m in BEARER_RX.finditer(line):
            tok = m.group(1)
            # Allow deterministic sequential test dummy in gram-rpc unit tests
            if rel.startswith("gram-rpc/tests/") and tok == "0123456789abcdef0123456789abcdef":
                continue
            failures.append(f"[BEARER TOKEN] {rel}:{lineno}: hardcoded Bearer token literal")

        # Personal Windows / macOS / Linux home paths
        for label, rx in (
            ("WIN PATH", WIN_USER_RX),
            ("MAC PATH", MAC_USER_RX),
            ("LINUX PATH", LINUX_HOME_RX),
        ):
            for m in rx.finditer(line):
                user = m.group(1).strip().lower()
                # Ignore code/doc placeholders like <user> or ...
                if not user or user in SAFE_EXAMPLE_USERS or user.startswith("<"):
                    continue
                failures.append(f"[{label}] {rel}:{lineno}: personal home path for user '{m.group(1)}'")

        # Placeholder SLH-DSA key tracking
        if PLACEHOLDER_WEBSITE in line:
            if rel.startswith("website/") and not rel.startswith("website/scripts/"):
                placeholder_hits.append(f"{rel}:{lineno}")
        if PLACEHOLDER_INSTALLER in line and rel == "installer/windows/gram-setup.iss":
            reminders.append(
                f"{rel}:{lineno}: default compile-time placeholder constant present "
                "(blocked automatically when building with /DGramReleaseBuild=1)"
            )

# Report untracked scratch directories (informational; never fails if gitignored/untracked).
SCRATCH_PREFIXES = (".a2-pass-work", ".b1-pass-work", ".net-v1-", ".rpc-r2-work", ".v1-", ".phase1")
scratch_dirs = []
for entry in sorted(root.iterdir()):
    name = entry.name
    if any(name == p or name.startswith(p) for p in SCRATCH_PREFIXES):
        scratch_dirs.append(name)

print(f"== Pre-Public Hygiene Scan ({len(tracked)} tracked files) ==")
if scratch_dirs:
    print(f"[INFO] Local ignored/untracked scratch directories present (not tracked by git): {', '.join(scratch_dirs)}")
else:
    print("[INFO] No local scratch directories detected in workspace root.")

if placeholder_hits:
    msg = (
        f"Pre-launch placeholder SLH-DSA public key is still active in {len(placeholder_hits)} website location(s): "
        + ", ".join(sorted({h.split(":")[0] for h in placeholder_hits}))
        + ". Stamp the real key via ./website/scripts/set_release_key.sh before mainnet deploy."
    )
    if strict_release:
        failures.append(f"[STRICT-RELEASE PLACEHOLDER KEY] {msg}")
    else:
        print(f"[INFO / PRE-LAUNCH REMINDER] {msg}")
else:
    print("[OK] Website carries a non-placeholder SLH-DSA public key.")

for rem in reminders:
    print(f"[INFO / PRE-LAUNCH REMINDER] {rem}")

if failures:
    print("", file=sys.stderr)
    print(f"PRE-PUBLIC HYGIENE FAILED ({len(failures)} issue(s)):", file=sys.stderr)
    for item in failures:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

print("[PASS] Pre-public hygiene check passed: 0 leaked keys/secrets, 0 private Tailscale/LAN IPs, 0 personal home paths.")
PY
