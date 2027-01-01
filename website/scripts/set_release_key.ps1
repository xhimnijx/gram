<#
.SYNOPSIS
  Stamp the official Minisign 2 (SLH-DSA / FIPS 205) release public key
  consistently across all website trust-anchor files and HTML pages.

.DESCRIPTION
  Reads ONLY a public .pub file (strictly refuses .key secret files and
  classical Ed25519 RW... keys). Updates:
    - website/keys/gram-release-minisign2.pub
    - website/.well-known/gram-release-key.txt
    - website/downloads.html
    - website/security.html
    - website/announcements/index.html
  All output files are written as UTF-8 without BOM with strict LF line endings.

.EXAMPLE
  .\website\scripts\set_release_key.ps1 -PubKeyPath C:\keys\gram-release-minisign2.pub
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$PubKeyPath,

    [Parameter(Mandatory = $false)]
    [string]$WebsiteRoot = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($WebsiteRoot)) {
    $WebsiteRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
} else {
    $WebsiteRoot = (Resolve-Path $WebsiteRoot).Path
}

if (-not (Test-Path -LiteralPath $PubKeyPath -PathType Leaf)) {
    throw "Public key file not found: $PubKeyPath"
}

if ($PubKeyPath.ToLowerInvariant().EndsWith(".key")) {
    throw "REFUSED: pass a public .pub file, NEVER a secret .key file."
}

$rawText = [System.IO.File]::ReadAllText($PubKeyPath, [System.Text.Encoding]::UTF8)
if ($rawText.Length -gt 0 -and [int]$rawText[0] -eq 0xFEFF) {
    $rawText = $rawText.Substring(1)
}
$lines = @($rawText -replace "`r`n", "`n" -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
if ($lines.Count -lt 2) {
    throw "Expected standard 2-line Minisign .pub format (untrusted comment + key line)."
}

$commentLine = $lines[0]
$keyLine = $lines[1]

if ($commentLine.ToLowerInvariant().Contains("secret key") -or $commentLine.ToLowerInvariant().Contains("encrypted")) {
    throw "REFUSED: input looks like a secret key file, not a public key."
}
if (-not $commentLine.StartsWith("untrusted comment:")) {
    throw "Line 1 must start with 'untrusted comment:'."
}
if ($keyLine.StartsWith("RW")) {
    throw "REFUSED: classical Ed25519 key (RW...) is forbidden; supply a Minisign 2 SLH-DSA key (U0...)."
}
if (-not $keyLine.StartsWith("U0")) {
    throw "Invalid SLH-DSA public key (must start with 'U0')."
}
if ($keyLine.Length -lt 40 -or $keyLine.Length -gt 256 -or ($keyLine -notmatch '^[A-Za-z0-9+/=]+$')) {
    throw "Malformed base64 public key line."
}

try {
    $decoded = [System.Convert]::FromBase64String($keyLine)
} catch {
    throw "Public key is not valid base64: $_"
}
if ($decoded.Length -lt 32 -or $decoded[0] -ne 0x53 -or $decoded[1] -ne 0x4C) {
    throw "Decoded key header is not a valid Minisign 2 SLH-DSA public key (expected 'SL' magic)."
}

$sha = [System.Security.Cryptography.SHA256]::Create()
$fpBytes = $sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($keyLine))
$fingerprint = ([System.BitConverter]::ToString($fpBytes) -replace "-", "").ToLowerInvariant()
$sha.Dispose()

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# 1. website/keys/gram-release-minisign2.pub
$pubDest = Join-Path $WebsiteRoot "keys\gram-release-minisign2.pub"
New-Item -ItemType Directory -Force -Path (Split-Path $pubDest -Parent) | Out-Null
$pubContent = "untrusted comment: Gram Project official Minisign 2 (SLH-DSA) release public key`n$keyLine`n"
[System.IO.File]::WriteAllText($pubDest, $pubContent, $utf8NoBom)

# 2. website/.well-known/gram-release-key.txt
$wkDest = Join-Path $WebsiteRoot ".well-known\gram-release-key.txt"
New-Item -ItemType Directory -Force -Path (Split-Path $wkDest -Parent) | Out-Null
$dnsTxtVal = "v=gram-minisign2; alg=slh-dsa; pub=$keyLine"
$wkContent = @(
    "# Gram Project - Official Post-Quantum Release Signing Key",
    "# Canonical URL: https://gram.maximgil.com/.well-known/gram-release-key.txt",
    "# Minisign 2 .pub mirror: https://gram.maximgil.com/keys/gram-release-minisign2.pub",
    "# DNS TXT verification: _gram-release-key.gram.maximgil.com",
    "",
    "status: OFFICIAL-SLH-DSA-KEY",
    "algorithm: Minisign 2 / SLH-DSA (FIPS 205, stateless hash-based signatures; key prefix U0)",
    "forbidden_algorithms: Ed25519 (Minisign 1 / prefix RW), RSA, ECDSA, secp256k1",
    "public_key: $keyLine",
    "public_key_sha256: $fingerprint",
    "dns_txt_record: _gram-release-key.gram.maximgil.com. 3600 IN TXT `"$dnsTxtVal`"",
    "verify_command: minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -P `"$keyLine`""
) -join "`n"
$wkContent += "`n"
[System.IO.File]::WriteAllText($wkDest, $wkContent, $utf8NoBom)

# 3. Stamp HTML pages via semantic markers
$pkPattern = '(?s)(<!-- GRAM_RELEASE_PUBKEY_START -->).*?(<!-- GRAM_RELEASE_PUBKEY_END -->)'
$stPattern = '(?s)(<!-- GRAM_RELEASE_KEY_STATUS_START -->).*?(<!-- GRAM_RELEASE_KEY_STATUS_END -->)'

foreach ($rel in @("downloads.html", "security.html", "announcements\index.html")) {
    $pagePath = Join-Path $WebsiteRoot $rel
    if (-not (Test-Path -LiteralPath $pagePath -PathType Leaf)) {
        throw "Expected HTML file missing: $pagePath"
    }
    $content = [System.IO.File]::ReadAllText($pagePath, [System.Text.Encoding]::UTF8) -replace "`r`n", "`n"
    if ($content -notmatch $pkPattern) {
        throw "No GRAM_RELEASE_PUBKEY marker found in $pagePath"
    }
    $content = [System.Text.RegularExpressions.Regex]::Replace($content, $pkPattern, "`${1}$keyLine`${2}")
    $content = [System.Text.RegularExpressions.Regex]::Replace($content, $stPattern, "`${1}Official Release Public Key (SLH-DSA / Minisign 2)`${2}")
    $content = [System.Text.RegularExpressions.Regex]::Replace($content, '<div class="notice notice-caution mt-md">(\s*<div class="notice-title">Key Status:)', '<div class="notice notice-emerald mt-md">$1')
    [System.IO.File]::WriteAllText($pagePath, $content, $utf8NoBom)
}

Write-Host "[OK] Stamped official SLH-DSA public key across all website trust anchors:"
Write-Host "     Public key:         $keyLine"
Write-Host "     Key SHA-256:        $fingerprint"
Write-Host ""
Write-Host "== DNS TXT Record (paste into DNS panel for maximgil.com) =="
Write-Host "_gram-release-key.gram.maximgil.com. 3600 IN TXT `"$dnsTxtVal`""
Write-Host ""
Write-Host "== Windows Gram-Setup.exe Release Build Flag =="
Write-Host "ISCC.exe /DGramReleaseBuild=1 /DGramReleasePubKey=`"$keyLine`" installer\windows\gram-setup.iss"
