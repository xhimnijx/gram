Gram Project — Mirrored Release Checksums Directory
Canonical URL: https://gram.maximgil.com/releases/

Status: Pre-launch (target mainnet launch: January 16, 2027).

At each release tag, this directory mirrors:
  - SHA256SUMS
  - SHA256SUMS.minisig2 (Minisign 2 / SLH-DSA signature over SHA256SUMS)

Always verify SHA256SUMS against SHA256SUMS.minisig2 using the official SLH-DSA
public key before verifying or executing any downloaded binary:

  minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -p gram-release-minisign2.pub
  sha256sum -c SHA256SUMS

Canonical GitHub Releases: https://github.com/xhimnijx/gram/releases
Official key anchor: https://gram.maximgil.com/.well-known/gram-release-key.txt
