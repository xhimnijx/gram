<#
.SYNOPSIS
    Offline post-quantum SLH-DSA (Minisign 2) signer for Gram releases and announcements.

.DESCRIPTION
    Zero secrets live in this repository. Signs a release directory's `SHA256SUMS`
    (producing `SHA256SUMS.minisig2`) or a plain-text announcement file (producing
    `<file>.minisig2`) with Minisign 2 SLH-DSA, then immediately self-verifies the
    signature against `minisign2.pub` before exiting 0.

.EXAMPLE
    .\scripts\sign_release.ps1 -ReleaseDir .\dist -KeyPath C:\offline\minisign2.key -PubKeyPath .\minisign2.pub -Version v0.1.0

.EXAMPLE
    .\scripts\sign_release.ps1 -Announcement .\2026-release.txt -KeyPath C:\offline\minisign2.key -PubKeyPath .\minisign2.pub
#>
[CmdletBinding()]
param(
    [string]$ReleaseDir = "",
    [string]$Announcement = "",
    [Parameter(Mandatory = $true)]
    [string]$KeyPath,
    [string]$PubKeyPath = "",
    [string]$Version = "",
    [string]$MinisignBin = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not [string]::IsNullOrWhiteSpace($ReleaseDir) -and -not [string]::IsNullOrWhiteSpace($Announcement)) {
    throw "Specify either -ReleaseDir or -Announcement, not both."
}
if ([string]::IsNullOrWhiteSpace($ReleaseDir) -and [string]::IsNullOrWhiteSpace($Announcement)) {
    throw "Must specify either -ReleaseDir <dir> or -Announcement <file>."
}
if (-not (Test-Path -LiteralPath $KeyPath)) {
    throw "Secret key file not found: $KeyPath"
}

# Resolve minisign 2.x binary (explicit parameter, vendored installer binary, or PATH).
if ([string]::IsNullOrWhiteSpace($MinisignBin)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $vendored = Join-Path $repoRoot "installer\windows\vendor\minisign.exe"
    if (Test-Path -LiteralPath $vendored) {
        $MinisignBin = $vendored
    } else {
        $cmd = Get-Command minisign -ErrorAction SilentlyContinue
        if ($null -eq $cmd) {
            throw "minisign 2.x not found on PATH and not staged at $vendored. Run installer\windows\fetch_minisign.ps1 first or pass -MinisignBin."
        }
        $MinisignBin = $cmd.Source
    }
}

$verOut = & $MinisignBin -v 2>&1
if ($LASTEXITCODE -ne 0 -or -not ($verOut -match "minisign 2\.")) {
    throw "Minisign 2.x (SLH-DSA) is required; '$MinisignBin' reported: $verOut"
}

# Resolve matching minisign2.pub if omitted.
if ([string]::IsNullOrWhiteSpace($PubKeyPath)) {
    $keyDir = Split-Path -Parent $KeyPath
    $keyStem = [System.IO.Path]::GetFileNameWithoutExtension($KeyPath)
    $candidates = @(
        (Join-Path $keyDir "$keyStem.pub"),
        (Join-Path $keyDir "minisign2.pub"),
        (Join-Path (Get-Location).Path "minisign2.pub")
    )
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath $cand) {
            $PubKeyPath = $cand
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($PubKeyPath)) {
        throw "Matching minisign2.pub not found; pass -PubKeyPath explicitly."
    }
}
if (-not (Test-Path -LiteralPath $PubKeyPath)) {
    throw "Public key file not found: $PubKeyPath"
}

# Enforce pure post-quantum SLH-DSA public key (starts with "U0", never Ed25519 "RW").
$pubLines = Get-Content -LiteralPath $PubKeyPath
if ($pubLines.Count -lt 2) {
    throw "Invalid minisign public key file format: $PubKeyPath"
}
$pubKey = $pubLines[1].Trim()
if (-not $pubKey.StartsWith("U0")) {
    throw "Refusing non-SLH-DSA public key in $PubKeyPath (expected prefix 'U0', got '$($pubKey.Substring(0, [Math]::Min(2, $pubKey.Length)))')."
}

if (-not [string]::IsNullOrWhiteSpace($ReleaseDir)) {
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "-Version is required when signing -ReleaseDir."
    }
    if (-not ($Version -match '^v?[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z._-]+)?$')) {
        throw "-Version must be semver (e.g. v1.0.0 or 1.0.0), got: $Version"
    }
    if (-not $Version.StartsWith("v")) {
        $Version = "v$Version"
    }
    $targetFile = Join-Path $ReleaseDir "SHA256SUMS"
    if (-not (Test-Path -LiteralPath $targetFile)) {
        throw "SHA256SUMS not found in release directory: $ReleaseDir"
    }
    $sigFile = Join-Path $ReleaseDir "SHA256SUMS.minisig2"
    $trustedComment = "gram $Version official release"
} else {
    if (-not (Test-Path -LiteralPath $Announcement)) {
        throw "Announcement file not found: $Announcement"
    }
    $targetFile = $Announcement
    $sigFile = "$Announcement.minisig2"
    $annBase = Split-Path -Leaf $Announcement
    if (-not [string]::IsNullOrWhiteSpace($Version)) {
        $trustedComment = "gram announcement $Version $annBase"
    } else {
        $trustedComment = "gram announcement $annBase"
    }
}

Write-Host "== Signing $targetFile with Minisign 2 (SLH-DSA) =="
& $MinisignBin -S -s $KeyPath -m $targetFile -x $sigFile -t $trustedComment
if ($LASTEXITCODE -ne 0) {
    throw "minisign signing failed with exit code $LASTEXITCODE"
}

Write-Host "== Self-verifying $sigFile against $PubKeyPath =="
$verifyOut = & $MinisignBin -Vm $targetFile -x $sigFile -p $PubKeyPath 2>&1
$verifyExit = $LASTEXITCODE
$verifyOut | ForEach-Object { Write-Host $_ }
if ($verifyExit -ne 0) {
    Remove-Item -LiteralPath $sigFile -Force -ErrorAction SilentlyContinue
    throw "SELF-VERIFICATION FAILED (exit $verifyExit); removed untrusted signature file."
}
$expectedLine = "Trusted comment: $trustedComment"
if (-not (($verifyOut | ForEach-Object { $_.ToString().Trim() }) -contains $expectedLine)) {
    Remove-Item -LiteralPath $sigFile -Force -ErrorAction SilentlyContinue
    throw "SELF-VERIFICATION FAILED: trusted comment mismatch (expected '$expectedLine'); removed signature file."
}

Write-Host "[OK] Signed and self-verified: $sigFile"
Write-Host "     Trusted comment: $trustedComment"
Write-Host "     Public key (SLH-DSA): $pubKey"
