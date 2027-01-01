# Deploying `gram.maximgil.com` (`website/`)

`website/` is a zero-build-step, zero-tracker, zero-CDN static root ready to deploy directly to Cloudflare Pages, GitHub Pages, Caddy, or Nginx.

---

## 1. Pre-Deploy Trust Anchor Checklist (REQUIRED BEFORE MAINNET)

1. **Stamp the permanent offline SLH-DSA (Minisign 2) public key** (never commit any `.key` file):
   ```bash
   ./website/scripts/set_release_key.sh /path/to/gram-release-minisign2.pub
   ```
   Or on Windows PowerShell:
   ```powershell
   .\website\scripts\set_release_key.ps1 -PubKeyPath C:\path\to\gram-release-minisign2.pub
   ```
   This updates `website/keys/gram-release-minisign2.pub`, `website/.well-known/gram-release-key.txt`, `website/downloads.html`, `website/security.html`, and `website/announcements/index.html` atomically and prints the exact DNS `TXT` record.

2. **Publish the out-of-band DNS `TXT` record** (with DNSSEC enabled on `maximgil.com`):
   ```text
   Name:  _gram-release-key.gram.maximgil.com
   Type:  TXT
   TTL:   3600
   Value: v=gram-minisign2; alg=slh-dsa; pub=<YOUR_U0_SLH_DSA_PUBLIC_KEY>
   ```
   Verify propagation:
   ```bash
   dig +short TXT _gram-release-key.gram.maximgil.com
   ```

3. **Add signed announcements** (`YYYY-MM-DD-<slug>.txt` + `.txt.minisig2`, strict UTF-8 / LF only) into `website/announcements/` and rebuild the archive index:
   ```bash
   python3 website/scripts/rebuild_announcements.py
   ./website/scripts/verify_site.sh
   ```

---

## 2. TLS & Post-Quantum Transport Checklist

Web browsers do not yet support pure SLH-DSA X.509 leaf certificates, so HTTPS is treated strictly as transport while SLH-DSA signs every checksum and announcement offline. Still, harden the TLS layer:

- **TLS 1.3 minimum** (disable TLS 1.0/1.1; prefer TLS 1.3 exclusively or TLS 1.2+ with AEAD-only ciphers).
- **Post-quantum hybrid key exchange enabled:** `X25519MLKEM768` (enabled by default on Cloudflare, modern Caddy/Go 1.24+, and OpenSSL 3.5+ / BoringSSL).
- **Certificate key type:** Prefer **ECDSA P-384** or **RSA-3072+** (avoid ECDSA P-256 leaf certs where your CA/ACME provider allows selecting `ec384` or `rsa4096`).
- **Disable HTML/text minification & proxy transforms** on `/announcements/*`, `/keys/*`, `/.well-known/*`, and `/releases/*` so signed bytes are NEVER altered in transit (`Cache-Control: no-transform`).

---

## 3. Cloudflare Pages

- **Build command:** *(none — static root)*
- **Build output directory:** `website`
- **`website/_headers`** is picked up automatically by Cloudflare Pages (enforces strict CSP, HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Content-Type: text/plain; charset=utf-8` + `Cache-Control: no-transform` on all signed endpoints).
- In Cloudflare Dashboard → **SSL/TLS → Edge Certificates**: enable **Always Use HTTPS**, **TLS 1.3**, **Post-Quantum Cryptography (ML-KEM)**, and **HSTS**.
- In Cloudflare Dashboard → **Speed → Optimization**: leave **Auto Minify** and **Rocket Loader** **OFF** so zero scripts are injected and signed text bytes are never transformed.

---

## 4. Caddy (`Caddyfile`)

```caddyfile
gram.maximgil.com {
    root * /srv/gram/website
    file_server

    tls {
        protocols tls1.3
        key_type p384
    }

    header {
        Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'"
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "no-referrer"
        Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
        -Server
    }

    @signed {
        path /announcements/*.txt /announcements/*.minisig2 /keys/*.pub /.well-known/gram-release-key.txt /releases/SHA256SUMS /releases/SHA256SUMS.minisig2 /releases/*.txt
    }
    header @signed {
        Content-Type "text/plain; charset=utf-8"
        Cache-Control "public, max-age=300, no-transform"
    }
}
```

---

## 5. Nginx (`gram.maximgil.com.conf`)

```nginx
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name gram.maximgil.com;

    root /srv/gram/website;
    index index.html;

    # Issue a P-384 or RSA-4096 cert (e.g. certbot --key-type ecdsa --elliptic-curve secp384r1)
    ssl_certificate     /etc/letsencrypt/live/gram.maximgil.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/gram.maximgil.com/privkey.pem;
    ssl_protocols       TLSv1.3;
    # On OpenSSL 3.5+, enable hybrid PQ key exchange:
    # ssl_ecdh_curve    X25519MLKEM768:secp384r1;

    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'" always;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()" always;

    # Never gzip-transform or mangle signed plain-text / signature files.
    location ~* ^/(announcements/.+\.(txt|minisig2)|keys/.+\.pub|\.well-known/gram-release-key\.txt|releases/(SHA256SUMS(\.minisig2)?|.+\.txt))$ {
        gzip off;
        default_type text/plain;
        charset utf-8;
        add_header Cache-Control "public, max-age=300, no-transform" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    }

    location / {
        try_files $uri $uri/ =404;
    }
}
```
