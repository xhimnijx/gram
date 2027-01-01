#!/usr/bin/env bash
# Automated verification suite for gram.maximgil.com (Phases V1-6e & V1-6e.1).
#
# Proves:
#   1. All internal HTML/CSS/JS/SVG/PNG/text link targets exist (0 broken links).
#   2. Zero external URLs loaded as <script>, <link rel="stylesheet">, <iframe>, or <img>.
#   3. Strict CSP hygiene: ZERO inline <script> tags and ZERO inline on*= event handlers.
#   4. Responsive & Simple/Advanced invariants across all 5 HTML pages:
#      - <meta name="viewport">, mode.js, Simple|Advanced toggle, native <details class="nav-drawer">,
#        .only-simple / .only-advanced sections, and every <table> wrapped inside .table-wrap.
#   5. Zero PRE-LAUNCH-PLACEHOLDER occurrences in live site pages or trust-anchor key files.
#   6. Strict LF-only line endings & zero UTF-8 BOM on signed/key/headers/script files.
#   7. rebuild_announcements.py round-trip preserves mode.js, nav-drawer, toggle & Simple/Advanced
#      views, and rejects CRLF line endings or missing .minisig2 signatures.
#   8. set_release_key.sh stamps a valid SLH-DSA (U0...) public key across all 5 files
#      and rejects malformed keys, classical Ed25519 (RW...) keys, and .key secret files.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEBSITE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  echo "verify_site.sh: python3 is required" >&2
  exit 1
fi

echo "== 1 & 2. Links, zero third-party embeds, CSP, responsive markup & LF/BOM checks =="
python3 - "$WEBSITE_ROOT" <<'PYEOF'
import html.parser
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

root = Path(sys.argv[1]).resolve()
html_files = sorted(root.rglob("*.html"))
if len(html_files) < 5:
    sys.exit(f"verify_site: expected at least 5 HTML files, found {len(html_files)}")

errors: list[str] = []

class SiteAuditor(html.parser.HTMLParser):
    def __init__(self, page: Path):
        super().__init__()
        self.page = page
        self.has_viewport = False
        self.has_mode_js = False
        self.has_simple_btn = False
        self.has_advanced_btn = False
        self.has_nav_drawer = False
        self.has_only_simple = False
        self.has_only_advanced = False
        self.table_count = 0
        self.stack: list[tuple[str, set[str]]] = []

    def handle_starttag(self, tag: str, attrs):
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        classes = set(attr_map.get("class", "").split())

        # Strict CSP: ban ALL inline event handlers (onclick=, onload=, etc.)
        for k in attr_map:
            if k.startswith("on"):
                errors.append(f"{self.page}: forbidden inline event handler attribute '{k}' on <{tag}>")

        if tag == "meta" and attr_map.get("name", "").lower() == "viewport":
            self.has_viewport = True

        if "only-simple" in classes:
            self.has_only_simple = True
        if "only-advanced" in classes:
            self.has_only_advanced = True
        if tag == "details" and "nav-drawer" in classes:
            self.has_nav_drawer = True
        if attr_map.get("data-set-mode") == "simple":
            self.has_simple_btn = True
        if attr_map.get("data-set-mode") == "advanced":
            self.has_advanced_btn = True

        if tag == "table":
            self.table_count += 1
            wrapped = any("table-wrap" in cset for _, cset in self.stack)
            if not wrapped:
                errors.append(f"{self.page}: <table> is not wrapped in a .table-wrap container")

        # Strict zero third-party resource embed & zero inline <script> rule
        if tag == "script":
            src = attr_map.get("src", "").strip()
            if not src:
                errors.append(f"{self.page}: forbidden inline <script> without local src=")
            else:
                self._check_no_external(tag, "src", src)
                self._check_local_exists(src)
                src_clean = src.split("?", 1)[0].split("#", 1)[0]
                if src_clean.endswith("assets/mode.js"):
                    self.has_mode_js = True
        elif tag == "link" and "href" in attr_map:
            rel = attr_map.get("rel", "").lower().split()
            if "stylesheet" in rel or "icon" in rel or "preload" in rel:
                self._check_no_external(tag, "href", attr_map["href"])
                self._check_local_exists(attr_map["href"])
        elif tag == "img" and "src" in attr_map:
            self._check_no_external(tag, "src", attr_map["src"])
            if not attr_map["src"].startswith("data:"):
                self._check_local_exists(attr_map["src"])
        elif tag == "iframe":
            errors.append(f"{self.page}: forbidden <iframe> element found")
        elif tag == "a" and "href" in attr_map:
            href = attr_map["href"].strip()
            if href and not href.startswith(("#", "mailto:")):
                parsed = urlparse(href)
                if parsed.scheme in ("http", "https"):
                    pass
                else:
                    self._check_local_exists(href)

        if tag not in {"meta", "link", "img", "br", "hr", "input", "source", "area", "base", "col", "embed", "param", "track", "wbr"}:
            self.stack.append((tag, classes))

    def handle_endtag(self, tag: str):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def _check_no_external(self, tag: str, attr: str, value: str):
        parsed = urlparse(value.strip())
        if parsed.scheme in ("http", "https") or value.strip().startswith("//"):
            errors.append(
                f"{self.page}: forbidden external resource in <{tag} {attr}=\"{value}\">"
            )

    def _check_local_exists(self, raw_ref: str):
        ref = raw_ref.split("#", 1)[0].split("?", 1)[0].strip()
        if not ref:
            return
        if ref.startswith("/"):
            target = (root / ref.lstrip("/")).resolve()
        else:
            target = (self.page.parent / ref).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            errors.append(f"{self.page}: local link escapes website root: {raw_ref}")
            return
        if target.is_dir():
            if not (target / "index.html").is_file():
                errors.append(f"{self.page}: directory link missing index.html: {raw_ref}")
        elif not target.is_file():
            errors.append(f"{self.page}: broken internal link: {raw_ref} -> {target}")

total_tables = 0
for page in html_files:
    text = page.read_text(encoding="utf-8")
    parser = SiteAuditor(page)
    parser.feed(text)
    total_tables += parser.table_count
    if not parser.has_viewport:
        errors.append(f"{page}: missing <meta name=\"viewport\">")
    if not parser.has_mode_js:
        errors.append(f"{page}: missing pre-paint assets/mode.js <script>")
    if not (parser.has_simple_btn and parser.has_advanced_btn):
        errors.append(f"{page}: missing Simple/Advanced data-set-mode toggle buttons")
    if not parser.has_nav_drawer:
        errors.append(f"{page}: missing zero-JS mobile <details class=\"nav-drawer\">")
    if not (parser.has_only_simple and parser.has_only_advanced):
        errors.append(f"{page}: missing .only-simple or .only-advanced content blocks")
    if "PRE-LAUNCH-PLACEHOLDER" in text:
        errors.append(f"{page}: contains stale PRE-LAUNCH-PLACEHOLDER text")

# Check trust-anchor files for zero PRE-LAUNCH-PLACEHOLDER
for anchor in (
    root / "keys" / "gram-release-minisign2.pub",
    root / ".well-known" / "gram-release-key.txt",
):
    if anchor.is_file() and "PRE-LAUNCH-PLACEHOLDER" in anchor.read_text(encoding="utf-8"):
        errors.append(f"{anchor}: contains stale PRE-LAUNCH-PLACEHOLDER text")

# Strict LF-only and zero UTF-8 BOM checks on all signed/key/headers/script files
lf_targets: list[Path] = []
for pattern in (
    "announcements/*.txt",
    "announcements/*.minisig2",
    "keys/*.pub",
    ".well-known/gram-release-key.txt",
    "releases/*.txt",
    "releases/SHA256SUMS*",
    "_headers",
    "scripts/*.sh",
    "scripts/*.py",
):
    lf_targets.extend(sorted(root.glob(pattern)))

if not lf_targets:
    errors.append("no LF-checked trust anchor files matched")

for path in lf_targets:
    if not path.is_file():
        continue
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"{path}: contains forbidden UTF-8 BOM")
    if b"\r" in raw:
        errors.append(f"{path}: contains forbidden CR/CRLF byte")

# Also check CSS for external url(http...) imports and verify local @font-face files exist
css = (root / "assets" / "style.css").read_text(encoding="utf-8")
if "http://" in css or "https://" in css or "@import" in css:
    errors.append("assets/style.css contains forbidden external URL or @import")
for font_ref in re.findall(r'url\(["\']?([^"\')]+)["\']?\)', css):
    if font_ref.startswith(("http://", "https://", "//")):
        errors.append(f"assets/style.css references forbidden external url: {font_ref}")
    elif not font_ref.startswith("data:"):
        font_target = (root / "assets" / font_ref).resolve()
        if not font_target.is_file():
            errors.append(f"assets/style.css missing local asset: {font_ref} -> {font_target}")

if errors:
    for e in errors:
        print(f"[FAIL] {e}", file=sys.stderr)
    sys.exit(1)

print(
    f"[OK] Checked {len(html_files)} HTML pages ({total_tables} wrapped tables): "
    "0 broken links, 0 third-party embeds, 0 inline scripts/handlers, 0 placeholders, "
    "mode.js + Simple/Advanced toggle + mobile nav drawer verified on every page"
)
print(f"[OK] Strict LF & no-BOM verified on {len(lf_targets)} trust-anchor/config/script files")
PYEOF

echo "== 3. Verify announcements/index.html matches deterministic generator =="
python3 "$WEBSITE_ROOT/scripts/rebuild_announcements.py" --root "$WEBSITE_ROOT" --check

echo "== 4. Test rebuild_announcements.py round-trip & CRLF/missing-sig rejection =="
TMP_SITE="$(mktemp -d /tmp/gram-website-verify.XXXXXX)"
trap 'rm -rf "$TMP_SITE"' EXIT
cp -R "$WEBSITE_ROOT/." "$TMP_SITE/"

# 4a. Valid signed mock announcement pair (strict UTF-8 / LF)
printf 'Subject: Gram Mainnet Genesis Identity Anchor\nDate: 2027-01-06\n\nThis is a verified mock announcement for round-trip testing.\n' \
  > "$TMP_SITE/announcements/2027-01-06-identity.txt"
printf 'untrusted comment: signature from mock SLH-DSA test key\nU01MOCKSIGNATUREPAYLOADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\ntrusted comment: gram announcement 2027-01-06-identity.txt\nMOCKGLOBALSTATELESSHASHBASEDSIGNATUREAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n' \
  > "$TMP_SITE/announcements/2027-01-06-identity.txt.minisig2"

python3 "$TMP_SITE/scripts/rebuild_announcements.py" --root "$TMP_SITE"
python3 "$TMP_SITE/scripts/rebuild_announcements.py" --root "$TMP_SITE" --check
for needle in \
  '2027-01-06-identity.txt' \
  '2027-01-06-identity.txt.minisig2' \
  'Gram Mainnet Genesis Identity Anchor' \
  'assets/mode.js' \
  'data-set-mode="simple"' \
  'data-set-mode="advanced"' \
  'class="nav-drawer"' \
  'only-simple' \
  'only-advanced' \
  'Cryptographically Signed'; do
  grep -F -q -- "$needle" "$TMP_SITE/announcements/index.html" || {
    echo "[FAIL] rebuild_announcements.py output missing: $needle" >&2
    exit 1
  }
done
echo "[OK] rebuild_announcements.py round-trip preserved mode.js, mobile drawer, toggle & Simple/Advanced views"

# 4b. Reject missing .minisig2
printf 'Unsigned notice\n' > "$TMP_SITE/announcements/2027-01-07-unsigned.txt"
if python3 "$TMP_SITE/scripts/rebuild_announcements.py" --root "$TMP_SITE" >/dev/null 2>&1; then
  echo "[FAIL] rebuild_announcements.py accepted announcement without .minisig2" >&2
  exit 1
fi
rm -f "$TMP_SITE/announcements/2027-01-07-unsigned.txt"
echo "[OK] rebuild_announcements.py rejected missing .minisig2"

# 4c. Reject CRLF line endings in announcement .txt
printf 'Bad CRLF announcement\r\nLine 2\r\n' > "$TMP_SITE/announcements/2027-01-08-crlf.txt"
printf 'untrusted comment: mock\nU0MOCK\n' > "$TMP_SITE/announcements/2027-01-08-crlf.txt.minisig2"
if python3 "$TMP_SITE/scripts/rebuild_announcements.py" --root "$TMP_SITE" >/dev/null 2>&1; then
  echo "[FAIL] rebuild_announcements.py accepted CRLF .txt announcement" >&2
  exit 1
fi
rm -f "$TMP_SITE/announcements/2027-01-08-crlf.txt" "$TMP_SITE/announcements/2027-01-08-crlf.txt.minisig2"
echo "[OK] rebuild_announcements.py rejected CRLF announcement"

echo "== 5. Test set_release_key.sh stamping and malformed/Ed25519/secret-key rejection =="
TEST_PUB="$TMP_SITE/test_slh_dsa.pub"
TEST_PUB_LINE="$(python3 - <<'PY'
import base64
payload = b"SL" + b"\x11\x22\x33\x44\x55\x66\x77\x88" + bytes(range(32))
print(base64.b64encode(payload).decode("ascii"))
PY
)"
printf 'untrusted comment: minisign public key TEST\n%s\n' "$TEST_PUB_LINE" > "$TEST_PUB"

bash "$WEBSITE_ROOT/scripts/set_release_key.sh" --root "$TMP_SITE" "$TEST_PUB" | grep -q "_gram-release-key.gram.maximgil.com"

for f in \
  "$TMP_SITE/keys/gram-release-minisign2.pub" \
  "$TMP_SITE/.well-known/gram-release-key.txt" \
  "$TMP_SITE/downloads.html" \
  "$TMP_SITE/security.html" \
  "$TMP_SITE/announcements/index.html"
do
  grep -F -q "$TEST_PUB_LINE" "$f" || { echo "[FAIL] stamped key missing from $f" >&2; exit 1; }
  if grep -q "PRE-LAUNCH-PLACEHOLDER" "$f"; then
    echo "[FAIL] stale placeholder remained in $f" >&2
    exit 1
  fi
done
echo "[OK] set_release_key.sh stamped valid SLH-DSA key across all 5 files"

# 5b. Reject classical Ed25519 key (RW...)
ED25519_PUB="$TMP_SITE/bad_ed25519.pub"
printf 'untrusted comment: minisign public key BAD\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n' > "$ED25519_PUB"
if bash "$WEBSITE_ROOT/scripts/set_release_key.sh" --root "$TMP_SITE" "$ED25519_PUB" >/dev/null 2>&1; then
  echo "[FAIL] set_release_key.sh accepted classical Ed25519 (RW...) key" >&2
  exit 1
fi
echo "[OK] set_release_key.sh rejected classical Ed25519 (RW...) key"

# 5c. Reject malformed key
BAD_PUB="$TMP_SITE/malformed.pub"
printf 'untrusted comment: bad\nNOT-A-VALID-KEY!!!\n' > "$BAD_PUB"
if bash "$WEBSITE_ROOT/scripts/set_release_key.sh" --root "$TMP_SITE" "$BAD_PUB" >/dev/null 2>&1; then
  echo "[FAIL] set_release_key.sh accepted malformed key" >&2
  exit 1
fi
echo "[OK] set_release_key.sh rejected malformed key"

# 5d. Reject .key secret file
SECRET_KEY="$TMP_SITE/minisign2.key"
printf 'untrusted comment: minisign encrypted secret key\n%s\n' "$TEST_PUB_LINE" > "$SECRET_KEY"
if bash "$WEBSITE_ROOT/scripts/set_release_key.sh" --root "$TMP_SITE" "$SECRET_KEY" >/dev/null 2>&1; then
  echo "[FAIL] set_release_key.sh accepted .key secret file" >&2
  exit 1
fi
echo "[OK] set_release_key.sh rejected .key secret file"

echo "ALL WEBSITE VERIFICATION CHECKS PASSED"
