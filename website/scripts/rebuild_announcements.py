#!/usr/bin/env python3
"""Deterministic generator for website/announcements/index.html.

Scans website/announcements/*.txt, enforces strict UTF-8 (no BOM) and LF-only
line endings on both each .txt file and its matching .txt.minisig2 signature,
reads the current release public key from website/keys/gram-release-minisign2.pub,
and regenerates website/announcements/index.html deterministically with both
Simple and Advanced reading modes, mode.js bootstrap, and mobile nav drawer.

Usage:
  python3 website/scripts/rebuild_announcements.py
  python3 website/scripts/rebuild_announcements.py --check
  python3 website/scripts/rebuild_announcements.py --root /path/to/website
"""

from __future__ import annotations

import argparse
import hashlib
import html
import re
import sys
from pathlib import Path

PLACEHOLDER_MARKER = "PRE-LAUNCH-PLACEHOLDER"
DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-(.+)\.txt$")


def check_strict_utf8_lf(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{path}: UTF-8 BOM is forbidden on signed text/signature files")
    if b"\r" in raw:
        raise ValueError(f"{path}: CR/CRLF line endings are forbidden; convert to strict LF (\\n)")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path}: invalid UTF-8 ({exc})") from exc


def load_release_pubkey(website_root: Path) -> tuple[str, bool]:
    pub_path = website_root / "keys" / "gram-release-minisign2.pub"
    if not pub_path.is_file():
        raise ValueError(f"missing public key file: {pub_path}")
    text = check_strict_utf8_lf(pub_path)
    lines = [line for line in text.split("\n") if line != ""]
    if len(lines) < 2:
        raise ValueError(f"{pub_path}: expected 2 lines (untrusted comment + public key)")
    pubkey = lines[1].strip()
    is_placeholder = PLACEHOLDER_MARKER in pubkey
    return pubkey, is_placeholder


def extract_title_and_excerpt(text: str, filename: str) -> tuple[str, str]:
    non_empty = [line.strip() for line in text.split("\n") if line.strip()]
    if not non_empty:
        return filename, ""

    header_prefixes = ("Subject:", "Title:")
    meta_prefixes = ("Date:", "From:", "Author:", "Subject:", "Title:", "---", "===")

    raw_title = ""
    title_idx = -1
    for idx, line in enumerate(non_empty[:6]):
        for prefix in header_prefixes:
            if line.startswith(prefix):
                raw_title = line[len(prefix):].strip()
                title_idx = idx
                break
        if raw_title:
            break

    if not raw_title:
        raw_title = non_empty[0]
        title_idx = 0
        for prefix in ("# ", "## "):
            if raw_title.startswith(prefix):
                raw_title = raw_title[len(prefix):].strip()
                break

    excerpt = ""
    for idx, line in enumerate(non_empty):
        if idx <= title_idx:
            continue
        if line.startswith(meta_prefixes):
            continue
        excerpt = line
        break
    if len(excerpt) > 220:
        excerpt = excerpt[:217].rstrip() + "..."
    return raw_title or filename, excerpt


def scan_announcements(website_root: Path) -> list[dict[str, str]]:
    ann_dir = website_root / "announcements"
    ann_dir.mkdir(parents=True, exist_ok=True)
    txt_files = sorted(ann_dir.glob("*.txt"), key=lambda p: p.name, reverse=True)
    entries: list[dict[str, str]] = []
    for txt_path in txt_files:
        text = check_strict_utf8_lf(txt_path)
        sig_path = ann_dir / f"{txt_path.name}.minisig2"
        if not sig_path.is_file():
            raise ValueError(
                f"{txt_path}: missing matching SLH-DSA signature file {sig_path.name}"
            )
        check_strict_utf8_lf(sig_path)
        raw_bytes = txt_path.read_bytes()
        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        match = DATE_PREFIX_RE.match(txt_path.name)
        date_str = match.group(1) if match else "Undated"
        title, excerpt = extract_title_and_excerpt(text, txt_path.name)
        entries.append(
            {
                "filename": txt_path.name,
                "sig_filename": sig_path.name,
                "date": date_str,
                "title": title,
                "excerpt": excerpt,
                "sha256": sha256_hex,
                "bytes": str(len(raw_bytes)),
            }
        )
    return entries


def render_html(entries: list[dict[str, str]], pubkey: str, is_placeholder: bool) -> str:
    esc_pub = html.escape(pubkey, quote=True)
    status_label = (
        "Pre-Launch Placeholder (Not Yet Mainnet Key)"
        if is_placeholder
        else "Official Release Public Key (SLH-DSA / Minisign 2)"
    )

    if not entries:
        simple_archive_html = """            <div class="notice notice-caution">
              <div class="notice-title">Pre-Launch &mdash; No Updates Published Yet</div>
              <p>
                Official launch updates will appear here ahead of the <strong>January 16, 2027</strong> mainnet target, starting with the identity notice and the fair-launch genesis announcement.
              </p>
              <p class="mt-sm">
                Every update posted on this page is cryptographically signed offline so nobody can forge a post or silently edit history.
              </p>
            </div>"""
        adv_archive_html = """            <div class="notice notice-caution">
              <div class="notice-title">Pre-Launch Archive &mdash; 0 Bulletins Published</div>
              <p>
                No signed announcements have been published yet. The initial identity and launch-schedule anchor
                (<code>2027-01-01-identity.txt</code> + <code>2027-01-01-identity.txt.minisig2</code>) will appear here ahead of the
                <strong>January 16, 2027</strong> mainnet target, followed by the Bitcoin genesis-seed block height notice.
              </p>
              <p class="mt-sm">
                Each bulletin is published as a strict UTF-8 / LF plain-text file paired with its detached Minisign 2 SLH-DSA signature
                signed via <code>scripts/sign_release.sh --announcement</code> or <code>Gram-Signer.ps1</code>.
              </p>
            </div>"""
    else:
        simple_rows: list[str] = []
        adv_rows: list[str] = []
        for item in entries:
            fname = html.escape(item["filename"], quote=True)
            sname = html.escape(item["sig_filename"], quote=True)
            title = html.escape(item["title"])
            date_s = html.escape(item["date"])
            sha = html.escape(item["sha256"])
            nbytes = html.escape(item["bytes"])
            excerpt_block = (
                f'              <p class="mt-sm">{html.escape(item["excerpt"])}</p>\n'
                if item["excerpt"]
                else ""
            )
            simple_rows.append(
                f"""            <article class="announcement-row">
              <div class="announcement-meta">
                <span class="signed-badge">Cryptographically Signed</span>
                <span>{date_s}</span>
              </div>
              <h3><a href="{fname}">{title}</a></h3>
{excerpt_block}              <div class="key-actions">
                <a class="btn btn-primary btn-sm" href="{fname}">Read Update</a>
              </div>
            </article>"""
            )
            verify_cmd = (
                f"curl -fsSLO https://gram.maximgil.com/announcements/{fname}\n"
                f"curl -fsSLO https://gram.maximgil.com/announcements/{sname}\n"
                f'minisign -Vm {fname} -x {sname} \\\n'
                f'  -P "<!-- GRAM_RELEASE_PUBKEY_START -->{esc_pub}<!-- GRAM_RELEASE_PUBKEY_END -->"'
            )
            adv_rows.append(
                f"""            <article class="announcement-row">
              <div class="announcement-meta">
                <span class="signed-flag">SLH-DSA Signed</span>
                <span>{date_s}</span>
                <span>{nbytes} B (UTF-8 / LF)</span>
                <span>SHA-256 {sha[:16]}&hellip;{sha[-12:]}</span>
              </div>
              <h3><a href="{fname}">{title}</a></h3>
{excerpt_block}              <div class="key-actions">
                <a class="btn btn-primary btn-sm" href="{fname}">Read {fname}</a>
                <a class="text-link" href="{sname}">Download .minisig2</a>
              </div>
              <div class="code-block mt-md">
                <div class="code-header">
                  <span>bash &middot; verify {fname}</span>
                  <button type="button" class="copy-btn">Copy</button>
                </div>
                <pre><code>{verify_cmd}</code></pre>
              </div>
            </article>"""
            )
        simple_archive_html = "\n".join(simple_rows)
        adv_archive_html = "\n".join(adv_rows)

    return f"""<!DOCTYPE html>
<html lang="en" class="no-js">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Signed Announcements — Gram</title>
  <meta name="description" content="Official tamper-proof updates and canonical SLH-DSA (Minisign 2) signed plain-text bulletins for Gram at gram.maximgil.com/announcements/.">
  <link rel="icon" type="image/svg+xml" href="../favicon.svg?v=2">
  <link rel="icon" type="image/png" href="../favicon.png">
  <link rel="stylesheet" href="../assets/style.css?v=3">
  <script src="../assets/mode.js?v=1"></script>
</head>
<body>
  <a class="skip-link" href="#main">Skip to content</a>

  <header class="site-header">
    <div class="shell header-inner">
      <a class="brand" href="../index.html">
        <img src="../assets/gram-mark.svg" alt="Gram logo" width="28" height="28">
        <span class="brand-name">Gram</span>
        <span class="brand-sep">/</span>
        <span class="brand-rev">pool_v1</span>
      </a>
      <div class="header-controls">
        <nav class="site-nav" aria-label="Primary navigation">
          <a href="../index.html">Overview</a>
          <a href="../spec.html">Spec</a>
          <a href="../downloads.html">Downloads</a>
          <a href="index.html" aria-current="page">Announcements</a>
          <a href="../security.html">Security</a>
        </nav>
        <div class="mode-toggle" role="group" aria-label="Reading mode">
          <button type="button" class="mode-btn" data-set-mode="simple" aria-pressed="true">Simple</button>
          <button type="button" class="mode-btn" data-set-mode="advanced" aria-pressed="false">Advanced</button>
        </div>
        <details class="nav-drawer">
          <summary class="nav-menu-btn" aria-label="Toggle navigation menu">Menu</summary>
          <div class="nav-drawer-panel">
            <nav class="nav-drawer-links" aria-label="Mobile navigation">
              <a href="../index.html">Overview</a>
              <a href="../spec.html">Spec</a>
              <a href="../downloads.html">Downloads</a>
              <a href="index.html" aria-current="page">Announcements</a>
              <a href="../security.html">Security</a>
            </nav>
          </div>
        </details>
      </div>
    </div>
  </header>

  <main id="main">
    <!-- ==================== SIMPLE MODE ==================== -->
    <div class="only-simple">
      <section class="page-head">
        <div class="shell page-head-grid">
          <div class="page-doc-id">UPDATES</div>
          <div>
            <h1>Official Announcements</h1>
            <p class="lead">
              Launch dates, security notices, and major milestones directly from the Gram project.
              Every post is cryptographically signed offline so nobody can fake or silently alter an announcement.
            </p>
            <div class="mt-md">
              <span class="signed-badge">Cryptographically Signed Archive</span>
            </div>
          </div>
        </div>
      </section>

      <section class="band">
        <div class="shell section-grid">
          <div class="section-rail">
            <span class="section-num">UPDATES</span>
            <div class="section-label">Official<br>Feed ({len(entries)})</div>
          </div>
          <div class="section-body">
            <h2>Recent Posts</h2>
{simple_archive_html}

            <div class="simple-callout mt-lg">
              <p>Want raw <code>.minisig2</code> signatures, the SLH-DSA public key mirror, and <code>curl</code> + <code>minisign</code> verification commands?</p>
              <button type="button" class="btn btn-sm" data-set-mode="advanced">Switch to Advanced View</button>
            </div>
          </div>
        </div>
      </section>
    </div>

    <!-- ==================== ADVANCED MODE ==================== -->
    <div class="only-advanced">
      <section class="page-head">
        <div class="shell page-head-grid">
          <div class="page-doc-id">DOC / ARCHIVE</div>
          <div>
            <h1>Signed Announcements</h1>
            <p class="lead">
              Canonical archive of Gram launch notices, genesis anchors, and security advisories. Every bulletin is published as strict UTF-8 / LF plain text
              (<code>YYYY-MM-DD-&lt;slug&gt;.txt</code>) with a detached <strong>Minisign 2 SLH-DSA (FIPS 205)</strong> signature (<code>.txt.minisig2</code>).
            </p>
          </div>
        </div>
      </section>

      <section class="band">
        <div class="shell section-grid">
          <div class="section-rail">
            <span class="section-num">&sect; 01</span>
            <div class="section-label">Independent<br>Verification</div>
          </div>
          <div class="section-body">
            <h2>Verify Directly With <code>curl</code> and <code>minisign</code></h2>
            <p>
              Do not trust screenshots or reposts. Download the raw text and signature files directly and verify against the official SLH-DSA public key
              (cross-checked via <a href="../.well-known/gram-release-key.txt">/.well-known/gram-release-key.txt</a> and DNS <code>TXT _gram-release-key.gram.maximgil.com</code>).
            </p>

            <div class="key-block">
              <div class="key-block-head">
                <span><!-- GRAM_RELEASE_KEY_STATUS_START -->{status_label}<!-- GRAM_RELEASE_KEY_STATUS_END --></span>
                <span>Mirror: <a href="../keys/gram-release-minisign2.pub">/keys/gram-release-minisign2.pub</a></span>
              </div>
              <div class="key-value" id="ann-pubkey"><!-- GRAM_RELEASE_PUBKEY_START -->{esc_pub}<!-- GRAM_RELEASE_PUBKEY_END --></div>
              <div class="key-actions">
                <button type="button" class="copy-btn" data-copy-target="ann-pubkey">Copy key</button>
                <a class="text-link" href="../keys/gram-release-minisign2.pub">Download .pub</a>
              </div>
            </div>

            <div class="code-block">
              <div class="code-header">
                <span>bash &middot; verify any bulletin</span>
                <button type="button" class="copy-btn">Copy</button>
              </div>
              <pre><code>curl -fsSLO https://gram.maximgil.com/announcements/2027-01-01-identity.txt
curl -fsSLO https://gram.maximgil.com/announcements/2027-01-01-identity.txt.minisig2
minisign -Vm 2027-01-01-identity.txt -x 2027-01-01-identity.txt.minisig2 \\
  -P "<!-- GRAM_RELEASE_PUBKEY_START -->{esc_pub}<!-- GRAM_RELEASE_PUBKEY_END -->"</code></pre>
            </div>
          </div>
        </div>
      </section>

      <section class="band">
        <div class="shell section-grid">
          <div class="section-rail">
            <span class="section-num">&sect; 02</span>
            <div class="section-label">Published<br>Bulletins ({len(entries)})</div>
          </div>
          <div class="section-body">
            <h2>Archive Index</h2>
{adv_archive_html}
          </div>
        </div>
      </section>
    </div>
  </main>

  <footer class="site-footer">
    <div class="shell footer-inner">
      <div>gram.maximgil.com &middot; Static HTML/CSS &middot; Zero trackers, zero cookies, zero external requests.</div>
      <div class="footer-links">
        <a href="../index.html">Overview</a>
        <a href="../spec.html">Spec</a>
        <a href="../downloads.html">Downloads</a>
        <a href="../security.html">Security</a>
        <a href="../.well-known/gram-release-key.txt">Release Key</a>
        <a href="https://github.com/xhimnijx/gram" rel="noopener noreferrer">GitHub</a>
      </div>
    </div>
  </footer>
  <script src="../assets/site.js?v=2" defer></script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically rebuild website/announcements/index.html."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to website/ root directory (default: auto-detected).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify announcements/index.html matches deterministic output without writing.",
    )
    args = parser.parse_args()
    website_root = args.root.resolve()

    try:
        pubkey, is_placeholder = load_release_pubkey(website_root)
        entries = scan_announcements(website_root)
    except ValueError as err:
        print(f"rebuild_announcements.py: ERROR: {err}", file=sys.stderr)
        return 1

    rendered = render_html(entries, pubkey, is_placeholder)
    out_path = website_root / "announcements" / "index.html"

    if args.check:
        if not out_path.is_file():
            print(f"rebuild_announcements.py: missing {out_path}", file=sys.stderr)
            return 1
        current = out_path.read_bytes().decode("utf-8")
        if current != rendered:
            print(
                f"rebuild_announcements.py: {out_path} is out of date; re-run without --check",
                file=sys.stderr,
            )
            return 1
        print(f"[OK] {out_path} is up to date ({len(entries)} signed announcement(s))")
        return 0

    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)
    print(f"[OK] Generated {out_path} ({len(entries)} signed announcement(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
