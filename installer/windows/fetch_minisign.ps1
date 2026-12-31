<#
.SYNOPSIS
    Downloads, SHA-256 verifies, and extracts the exact x86_64 Windows Minisign 2.0.1
    verifier (SLH-DSA post-quantum support) into installer/windows/vendor/minisign.exe.

.DESCRIPTION
    Fetches official minisign-2.0.1-win64.zip from jedisct1/minisign, verifies its exact
    pinned SHA-256 digest before extraction, and explicitly extracts ONLY
    `minisign-win64/x86_64/minisign.exe` (never the aarch64 binary also shipped in the zip).
    The staged binary is gitignored under `installer/windows/vendor/`.

.PARAMETER OutputPath
    Destination path for the verified x86_64 minisign.exe binary.
    Defaults to `<script_dir>\vendor\minisign.exe`.

.PARAMETER OfflineZip
    Optional path to an already-downloaded `minisign-2.0.1-win64.zip` for air-gapped builds.
    Its SHA-256 is still strictly verified against the pinned digest.

.PARAMETER Force
    Overwrite an existing staged `minisign.exe`.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = "",
    [string]$OfflineZip = "",
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$MINISIGN_VERSION = "2.0.1"
$MINISIGN_URL = "https://github.com/jedisct1/minisign/releases/download/2.0.1/minisign-2.0.1-win64.zip"
$EXPECTED_ZIP_SHA256 = "C96DBA875B7B8AD9C0E5F1341182EE1854F03F8B0315DFD7FAA39A9770297BF9"
$EXPECTED_ZIP_ENTRY = "minisign-win64/x86_64/minisign.exe"

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $PSScriptRoot "vendor\minisign.exe"
}

if ((Test-Path -LiteralPath $OutputPath) -and (-not $Force)) {
    $verOut = & $OutputPath -v 2>&1
    if ($LASTEXITCODE -eq 0 -and ($verOut -match "minisign 2\.0\.1")) {
        Write-Host "[OK] Verified minisign 2.0.1 already staged at: $OutputPath"
        exit 0
    }
    Write-Host "[WARN] Existing binary at $OutputPath did not report minisign 2.0.1; refreshing..."
}

$outDir = Split-Path -Parent $OutputPath
if (-not [string]::IsNullOrWhiteSpace($outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gram-minisign-fetch-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    $zipPath = Join-Path $tempDir "minisign-2.0.1-win64.zip"

    if (-not [string]::IsNullOrWhiteSpace($OfflineZip)) {
        if (-not (Test-Path -LiteralPath $OfflineZip)) {
            throw "OfflineZip path does not exist: $OfflineZip"
        }
        Copy-Item -LiteralPath $OfflineZip -Destination $zipPath -Force
    } else {
        Write-Host "Downloading $MINISIGN_URL ..."
        if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
            & curl.exe -fSL --proto "=https" --tlsv1.2 --retry 3 --retry-delay 2 -o $zipPath $MINISIGN_URL
            if ($LASTEXITCODE -ne 0) {
                throw "curl.exe failed to download minisign-$MINISIGN_VERSION-win64.zip (exit $LASTEXITCODE)"
            }
        } else {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $MINISIGN_URL -OutFile $zipPath -UseBasicParsing
        }
    }

    $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToUpperInvariant()
    if ($actualHash -ne $EXPECTED_ZIP_SHA256) {
        throw ("SHA-256 MISMATCH for minisign-2.0.1-win64.zip!`n" +
               "  Expected: $EXPECTED_ZIP_SHA256`n" +
               "  Actual:   $actualHash`n" +
               "Refusing to extract untrusted archive.")
    }
    Write-Host "[OK] Zip SHA-256 verified: $actualHash"

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entry = $archive.Entries | Where-Object {
            ($_.FullName -replace '\\', '/') -eq $EXPECTED_ZIP_ENTRY
        } | Select-Object -First 1

        if ($null -eq $entry) {
            throw "Expected x86_64 entry '$EXPECTED_ZIP_ENTRY' not found inside zip archive."
        }

        $stagedTmp = Join-Path $tempDir "minisign.x86_64.exe"
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $stagedTmp, $true)
    } finally {
        $archive.Dispose()
    }

    # Verify PE header confirms AMD64 (0x8664), not ARM64 (0xAA64).
    $bytes = [System.IO.File]::ReadAllBytes($stagedTmp)
    if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Extracted minisign.exe is not a valid PE executable (missing MZ header)."
    }
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 6) -gt $bytes.Length) {
        throw "Extracted minisign.exe has an invalid PE header offset."
    }
    $machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
    if ($machine -ne 0x8664) {
        throw ("Extracted minisign.exe has wrong PE machine type 0x{0:X4} (expected 0x8664 AMD64)." -f $machine)
    }

    Move-Item -LiteralPath $stagedTmp -Destination $OutputPath -Force

    $verOut = & $OutputPath -v 2>&1
    if ($LASTEXITCODE -ne 0 -or -not ($verOut -match "minisign 2\.0\.1")) {
        Remove-Item -LiteralPath $OutputPath -Force -ErrorAction SilentlyContinue
        throw "Staged minisign.exe failed version check (got: $verOut)"
    }
    $exeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $OutputPath).Hash.ToUpperInvariant()
    Write-Host "[OK] Extracted x86_64 minisign 2.0.1 -> $OutputPath"
    Write-Host "     PE Machine: 0x8664 (AMD64)"
    Write-Host "     Binary SHA-256: $exeHash"
} finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
