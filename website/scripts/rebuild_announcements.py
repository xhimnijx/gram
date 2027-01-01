#!/usr/bin/env python3
"""Deterministic generator for website/announcements/index.html.

Scans website/announcements/*.txt, enforces strict UTF-8 (no BOM) and LF-only
line endings on both each .txt file and its matching .txt.minisig2 signature,
reads the current release public key from website/keys/gram-release-minisign2.pub,
and regenerates website/announcements/index.html deterministically.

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
    raw_title = non_empty[0]
    for prefix in ("Subject:", "Title:", "# ", "## "):
        if raw_title.startswith(prefix):
            raw_title = raw_title[len(prefix):].strip()
            break
    excerpt = ""
    for line in non_empty[1:]:
        if line.startswith(("Date:", "From:", "Author:", "---", "===")):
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
        else "Official SLH-DSA Public Key (FIPS 205)"
    )

    if not entries:
        archive_html = """        <div class="callout callout-warn mt-md">
          <h3>Pre-Launch Archive &mdash; Awaiting First Signed Announcement</h3>
          <p>
            No signed announcements have been published yet. The initial identity and launch-schedule anchor
            (<code>2027-01-06-identity.txt</code> + <code>2027-01-06-identity.txt.minisig2</code>) will appear here ahead of the
            <strong>January 16, 2027</strong> mainnet target, followed by the Bitcoin genesis-seed anchor block height announcement.
          </p>
          <p class="mt-sm">
            Every future announcement is published as a strict UTF-8 / LF-only <code>.txt</code> file paired with its detached
            Minisign 2 SLH-DSA signature (<code>.txt.minisig2</code>) signed via <code>scripts/sign_release.sh --announcement</code> or <code>Gram-Signer.ps1</code>.
          </p>
        </div>"""
    else:
        cards: list[str] = []
        for item in entries:
            fname = html.escape(item["filename"], quote=True)
            sname = html.escape(item["sig_filename"], quote=True)
            title = html.escape(item["title"])
            date_s = html.escape(item["date"])
            sha = html.escape(item["sha256"])
            nbytes = html.escape(item["bytes"])
            excerpt_block = (
                f'          <p class="mt-sm">{html.escape(item["excerpt"])}</p>\n'
                if item["excerpt"]
                else ""
            )
            verify_cmd = (
                f"curl -fsSLO https://gram.maximgil.com/announcements/{fname}\n"
                f"curl -fsSLO https://gram.maximgil.com/announcements/{sname}\n"
                f'minisign -Vm {fname} -x {sname} \\\n'
                f'  -P "<!-- GRAM_RELEASE_PUBKEY_START -->{esc_pub}<!-- GRAM_RELEASE_PUBKEY_END -->"'
            )
            cards.append(
                f"""        <article class="announcement-item">
          <div class="announcement-meta">
            <span class="pill pill-emerald">SLH-DSA Signed</span>
            <span>{date_s}</span>
            <span>{nbytes} bytes (UTF-8 / LF)</span>
            <span>SHA-256: <code>{sha[:16]}&hellip;{sha[-12:]}</code></span>
          </div>
          <h3><a href="{fname}">{title}</a></h3>
{excerpt_block}          <div class="cta-row mt-sm">
            <a class="btn btn-primary btn-sm" href="{fname}">Read {fname}</a>
            <a class="btn btn-sm" href="{sname}">Download .minisig2</a>
          </div>
          <div class="code-block mt-md">
            <div class="code-header">
              <span>Independent verification</span>
              <button type="button" class="copy-btn">Copy</button>
            </div>
            <pre><code>{verify_cmd}</code></pre>
          </div>
        </article>"""
            )
        archive_html = "\n".join(cards)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Signed Announcements Archive — Gram</title>
  <meta name="description" content="Canonical archive of SLH-DSA (Minisign 2) signed plain-text announcements for Gram at gram.maximgil.com/announcements/.">
  <link rel="icon" type="image/png" href="../favicon.png">
  <link rel="icon" type="image/svg+xml" href="../favicon.svg">
  <link rel="stylesheet" href="../assets/style.css">
</head>
<body>
  <header class="site-header">
    <div class="container header-inner">
      <a class="brand" href="../index.html">
        <img src="../assets/gram-logo.png" alt="Gram logo" width="34" height="34">
        <span>GRAM</span>
        <span class="brand-tag">pool_v1</span>
      </a>
      <nav class="site-nav" aria-label="Primary navigation">
        <a href="../index.html">Overview</a>
        <a href="../spec.html">Spec</a>
        <a href="../downloads.html">Downloads</a>
        <a href="index.html" aria-current="page">Announcements</a>
        <a href="../security.html">Security</a>
      </nav>
    </div>
  </header>

  <main>
    <section class="page-hero">
      <div class="container">
        <div class="section-kicker">Canonical Signed Archive &middot; /announcements/</div>
        <h1>SLH-DSA Signed Announcements</h1>
        <p class="lead">
          Every official Gram launch notice, genesis anchor, security advisory, and release statement is published here as a strict UTF-8 / LF plain-text file
          (<code>YYYY-MM-DD-&lt;slug&gt;.txt</code>) alongside its detached <strong>Minisign 2 SLH-DSA (FIPS 205)</strong> signature (<code>.txt.minisig2</code>).
        </p>
      </div>
    </section>

    <section class="section">
      <div class="container">
        <div class="section-kicker">Independent Verification</div>
        <h2>How to Verify Any Announcement</h2>
        <p>
          Never trust a webpage, social media post, or screenshot alone. Fetch both raw files with <code>curl</code> and verify locally against the official SLH-DSA public key
          (cross-checked via <a href="../.well-known/gram-release-key.txt">/.well-known/gram-release-key.txt</a> and DNS <code>TXT _gram-release-key.gram.maximgil.com</code>).
        </p>

        <div class="card mt-md">
          <div class="announcement-meta">
            <span class="pill pill-gold"><!-- GRAM_RELEASE_KEY_STATUS_START -->{status_label}<!-- GRAM_RELEASE_KEY_STATUS_END --></span>
            <span>Canonical key mirror: <a href="../keys/gram-release-minisign2.pub">/keys/gram-release-minisign2.pub</a></span>
          </div>
          <div class="key-box mt-sm" id="ann-pubkey"><!-- GRAM_RELEASE_PUBKEY_START -->{esc_pub}<!-- GRAM_RELEASE_PUBKEY_END --></div>
          <div class="code-block mt-md">
            <div class="code-header">
              <span>bash &middot; verify any announcement</span>
              <button type="button" class="copy-btn">Copy</button>
            </div>
            <pre><code>curl -fsSLO https://gram.maximgil.com/announcements/2027-01-06-identity.txt
curl -fsSLO https://gram.maximgil.com/announcements/2027-01-06-identity.txt.minisig2
minisign -Vm 2027-01-06-identity.txt -x 2027-01-06-identity.txt.minisig2 \\
  -P "<!-- GRAM_RELEASE_PUBKEY_START -->{esc_pub}<!-- GRAM_RELEASE_PUBKEY_END -->"</code></pre>
          </div>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container">
        <div class="section-kicker">Published Archive</div>
        <h2>Announcements ({len(entries)})</h2>
{archive_html}
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <div>
        <strong>Gram Project</strong> &middot; <code>gram.maximgil.com</code><br>
        Pure static HTML/CSS &middot; Zero trackers, zero cookies, zero third-party requests.
      </div>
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
  <script src="../assets/site.js" defer></script>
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
