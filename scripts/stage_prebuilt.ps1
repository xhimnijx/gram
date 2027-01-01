<#
.SYNOPSIS
    Stages Windows release binaries and the SLH-DSA-pinned Gram-Setup.exe installer
    into the .gitignored prebuilt\windows\ directory.

.DESCRIPTION
    1. Builds release .exe binaries (gram-gui-v1.exe, gram-cli-v1.exe, gram-node-v1.exe,
       gram-miner.exe) unless -NoBuild is passed, and stages them into prebuilt\windows\.
    2. Unless -SkipInstaller is passed, auto-detects ISCC.exe (PATH, Program Files,
       and %LOCALAPPDATA%\Programs\Inno Setup 6/7), verifies the exact SHA-256 of the
       pinned x86_64 minisign.exe verifier (failing closed on mismatch), compiles
       installer\windows\gram-setup.iss with the official SLH-DSA release public key
       (never a placeholder, never touching any .key file), and stages Gram-Setup.exe
       into prebuilt\windows\Gram-Setup.exe.
    3. Writes prebuilt\windows\BUILD_INFO.txt with commit SHA, branch, dirty flag,
       UTC timestamp, embedded pubkey ID, and SHA-256 checksums for every staged .exe.

.EXAMPLE
    .\scripts\stage_prebuilt.ps1

.EXAMPLE
    .\scripts\stage_prebuilt.ps1 -NoBuild

.EXAMPLE
    .\scripts\stage_prebuilt.ps1 -SkipInstaller
#>
[CmdletBinding()]
param(
    [switch]$NoBuild,
    [switch]$SkipInstaller,
    [int]$Jobs = 4,
    [string]$IsccPath = "",
    [string]$Toolchain = "",
    [string]$ReleasePubKey = "U0wo7pUMkYJt5HGxFUPDgS/ASQUHGduCbNvkqJjVGRFb9LQWI5Zu4Qxh"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $repoRoot "prebuilt\windows"
$targetDir = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    Join-Path $env:CARGO_TARGET_DIR "release"
} else {
    Join-Path $repoRoot "target\release"
}
$issPath = Join-Path $repoRoot "installer\windows\gram-setup.iss"
$fetchMinisignScript = Join-Path $repoRoot "installer\windows\fetch_minisign.ps1"
$vendorMinisign = Join-Path $repoRoot "installer\windows\vendor\minisign.exe"

# Exact pinned SHA-256 of x86_64 minisign.exe extracted from official minisign-2.0.1-win64.zip.
$EXPECTED_MINISIGN_EXE_SHA256 = "6A77AA1044FCB96F507263BAECA5E895193E41608DE759EF8E8F7E6D210BF438"

$binaries = @(
    "gram-gui-v1.exe",
    "gram-cli-v1.exe",
    "gram-node-v1.exe",
    "gram-miner.exe"
)

function Get-MinisignKeyId {
    param([string]$PubKey)
    if ([string]::IsNullOrWhiteSpace($PubKey)) {
        throw "ReleasePubKey cannot be empty."
    }
    if ($PubKey.Contains("PLACEHOLDER")) {
        throw "Refusing placeholder ReleasePubKey; supply a real Minisign 2 SLH-DSA public key (U0...)."
    }
    if ($PubKey.StartsWith("RW")) {
        throw "Classical Ed25519 public key (RW...) is forbidden; supply an SLH-DSA key (U0...)."
    }
    if (-not $PubKey.StartsWith("U0") -or $PubKey.Length -lt 40) {
        throw "Invalid Minisign 2 SLH-DSA public key (must start with U0): $PubKey"
    }
    $decoded = [System.Convert]::FromBase64String($PubKey)
    if ($decoded.Length -lt 10 -or $decoded[0] -ne 0x53 -or $decoded[1] -ne 0x4C) {
        throw "Decoded public key does not carry Minisign 2 SLH-DSA 'SL' header."
    }
    # Minisign prints the 8-byte key ID in big-endian display order (bytes 9..2).
    $idBytes = $decoded[2..9]
    [Array]::Reverse($idBytes)
    return ([System.BitConverter]::ToString($idBytes) -replace "-", "").ToUpperInvariant()
}

function Find-Iscc {
    param([string]$OverridePath)
    if (-not [string]::IsNullOrWhiteSpace($OverridePath)) {
        if (Test-Path -LiteralPath $OverridePath -PathType Leaf) {
            return $OverridePath
        }
        throw "Explicit -IsccPath not found: $OverridePath"
    }
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    $candidates = @(
        "C:\Program Files (x86)\Inno Setup 7\ISCC.exe",
        "C:\Program Files\Inno Setup 7\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 7\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    )
    foreach ($cand in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
            return $cand
        }
    }
    return $null
}

function Resolve-WindowsCargoToolchain {
    param([string]$ExplicitToolchain, [string]$RootDir)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitToolchain)) {
        return @{ Toolchain = $ExplicitToolchain; ExtraPath = "" }
    }
    # Prefer default MSVC toolchain whenever link.exe is available on PATH.
    if ($null -ne (Get-Command link.exe -ErrorAction SilentlyContinue)) {
        return @{ Toolchain = ""; ExtraPath = "" }
    }
    # Otherwise, check if a MinGW gcc linker and GNU Rust toolchain are installed.
    $mingwBin = ""
    if ($null -eq (Get-Command gcc.exe -ErrorAction SilentlyContinue)) {
        foreach ($cand in @("C:\msys64\mingw64\bin", "C:\msys64\ucrt64\bin", "C:\mingw64\bin")) {
            if (Test-Path -LiteralPath (Join-Path $cand "gcc.exe") -PathType Leaf) {
                $mingwBin = $cand
                break
            }
        }
    }
    $hasGcc = ($null -ne (Get-Command gcc.exe -ErrorAction SilentlyContinue)) -or (-not [string]::IsNullOrWhiteSpace($mingwBin))
    if ($hasGcc -and ($null -ne (Get-Command rustup -ErrorAction SilentlyContinue))) {
        $installed = @(& rustup toolchain list 2>$null | ForEach-Object { ($_ -split '\s+')[0].Trim() })
        # Prefer the rust-toolchain.toml pinned channel's GNU variant if installed.
        $pinnedChannel = ""
        $rtToml = Join-Path $RootDir "rust-toolchain.toml"
        if (Test-Path -LiteralPath $rtToml -PathType Leaf) {
            $rtText = Get-Content -Raw -LiteralPath $rtToml
            if ($rtText -match 'channel\s*=\s*"([^"]+)"') {
                $pinnedChannel = $Matches[1]
            }
        }
        $preferred = @()
        if (-not [string]::IsNullOrWhiteSpace($pinnedChannel)) {
            $preferred += "$pinnedChannel-x86_64-pc-windows-gnu"
        }
        $preferred += "stable-x86_64-pc-windows-gnu"
        foreach ($tc in $preferred) {
            if ($installed -contains $tc) {
                return @{ Toolchain = $tc; ExtraPath = $mingwBin }
            }
        }
    }
    return @{ Toolchain = ""; ExtraPath = "" }
}

$pubkeyId = Get-MinisignKeyId -PubKey $ReleasePubKey
$tcInfo = Resolve-WindowsCargoToolchain -ExplicitToolchain $Toolchain -RootDir $repoRoot
$activeToolchain = $tcInfo.Toolchain
$origPath = $env:PATH
if (-not [string]::IsNullOrWhiteSpace($tcInfo.ExtraPath)) {
    $env:PATH = "$($tcInfo.ExtraPath);$env:PATH"
}

Push-Location $repoRoot
try {
    if (-not $NoBuild) {
        $cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
        if ($null -eq $cargoCmd) {
            throw "cargo.exe not found on PATH. Install Rust or pass -NoBuild to stage existing binaries."
        }
        $cargoArgs = New-Object System.Collections.ArrayList
        if (-not [string]::IsNullOrWhiteSpace($activeToolchain)) {
            [void]$cargoArgs.Add("+$activeToolchain")
            Write-Host "== Building Windows release binaries (-j $Jobs, --locked, toolchain +$activeToolchain) =="
        } else {
            Write-Host "== Building Windows release binaries (-j $Jobs, --locked) =="
        }
        foreach ($a in @("build", "--release", "--locked", "-j", "$Jobs", "-p", "gram-gui-v1", "-p", "gram-cli-v1", "-p", "gram-node-v1", "-p", "gram-miner")) {
            [void]$cargoArgs.Add($a)
        }
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }
    } else {
        Write-Host "== -NoBuild: staging existing target\release\ binaries =="
    }

    New-Item -ItemType Directory -Force -Path $outDir | Out-Null

    $stagedFiles = New-Object System.Collections.ArrayList
    foreach ($bin in $binaries) {
        $src = Join-Path $targetDir $bin
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
            throw "Missing release binary: $src (run without -NoBuild to compile first)."
        }
        $dst = Join-Path $outDir $bin
        Copy-Item -LiteralPath $src -Destination $dst -Force
        [void]$stagedFiles.Add($bin)
    }

    $installerStatus = "skipped (-SkipInstaller)"
    $minisignVerifiedHash = "n/a"

    if (-not $SkipInstaller) {
        $iscc = Find-Iscc -OverridePath $IsccPath
        if ($null -eq $iscc) {
            $installerStatus = "skipped (ISCC.exe not found)"
            Write-Host "[WARN] ISCC.exe (Inno Setup) not found; skipping Gram-Setup.exe."
            Write-Host "       Install Inno Setup 6+ via: winget install JRSoftware.InnoSetup (or https://jrsoftware.org/isdl.php)"
        } else {
            Write-Host "== Verifying pinned x86_64 minisign.exe =="
            if (-not (Test-Path -LiteralPath $vendorMinisign -PathType Leaf)) {
                & powershell -NoProfile -ExecutionPolicy Bypass -File $fetchMinisignScript -OutputPath $vendorMinisign
                if ($LASTEXITCODE -ne 0) {
                    throw "fetch_minisign.ps1 failed with exit code $LASTEXITCODE"
                }
            }
            if (-not (Test-Path -LiteralPath $vendorMinisign -PathType Leaf)) {
                throw "Pinned minisign.exe missing at $vendorMinisign"
            }
            $actualMinisignHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $vendorMinisign).Hash.ToUpperInvariant()
            if ($actualMinisignHash -ne $EXPECTED_MINISIGN_EXE_SHA256) {
                throw ("SHA-256 MISMATCH for pinned minisign.exe at $vendorMinisign!`n" +
                       "  Expected: $EXPECTED_MINISIGN_EXE_SHA256`n" +
                       "  Actual:   $actualMinisignHash`n" +
                       "Refusing to compile Gram-Setup.exe with unverified verifier binary.")
            }
            $minisignVerifiedHash = $actualMinisignHash
            Write-Host "[OK] Verified pinned minisign.exe SHA-256: $minisignVerifiedHash"

            Write-Host "== Compiling Gram-Setup.exe via Inno Setup ($iscc) =="
            & $iscc `
                "/DGramReleaseBuild=1" `
                "/DGramReleasePubKey=$ReleasePubKey" `
                "/O$outDir" `
                $issPath
            if ($LASTEXITCODE -ne 0) {
                throw "ISCC.exe failed to compile gram-setup.iss (exit $LASTEXITCODE)"
            }
            $setupPath = Join-Path $outDir "Gram-Setup.exe"
            if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
                throw "Expected compiled installer missing at $setupPath"
            }
            [void]$stagedFiles.Add("Gram-Setup.exe")
            $installerStatus = "built"
            Write-Host "[OK] Staged compiled installer: $setupPath"
        }
    }

    $commitSha = (& git rev-parse HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($commitSha)) { $commitSha = "unknown" } else { $commitSha = $commitSha.Trim() }
    $branchName = (& git rev-parse --abbrev-ref HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($branchName)) { $branchName = "unknown" } else { $branchName = $branchName.Trim() }
    $porcelain = (& git status --porcelain --untracked-files=no 2>$null)
    $dirtyFlag = if ([string]::IsNullOrWhiteSpace(($porcelain -join ""))) { "false" } else { "true" }
    $builtUtc = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    $rustcVer = "unavailable"
    if (Get-Command rustc -ErrorAction SilentlyContinue) {
        if (-not [string]::IsNullOrWhiteSpace($activeToolchain)) {
            $rustcVer = ((& rustc "+$activeToolchain" --version 2>$null) -join " ").Trim()
        } else {
            $rustcVer = ((& rustc --version 2>$null) -join " ").Trim()
        }
    }
    $buildMode = if ($NoBuild) { "no-build" } else { "built" }

    $infoLines = New-Object System.Collections.ArrayList
    [void]$infoLines.Add("os: windows (x86_64)")
    [void]$infoLines.Add("commit: $commitSha")
    [void]$infoLines.Add("branch: $branchName")
    [void]$infoLines.Add("dirty: $dirtyFlag")
    [void]$infoLines.Add("built_utc: $builtUtc")
    [void]$infoLines.Add("rustc: $rustcVer")
    [void]$infoLines.Add("build_mode: $buildMode")
    [void]$infoLines.Add("installer_status: $installerStatus")
    [void]$infoLines.Add("embedded_pubkey: $ReleasePubKey")
    [void]$infoLines.Add("embedded_pubkey_id: $pubkeyId")
    [void]$infoLines.Add("minisign_vendor_sha256: $minisignVerifiedHash")
    [void]$infoLines.Add("")
    [void]$infoLines.Add("sha256:")
    foreach ($name in $stagedFiles) {
        $fullPath = Join-Path $outDir $name
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $fullPath).Hash.ToLowerInvariant()
        $size = (Get-Item -LiteralPath $fullPath).Length
        [void]$infoLines.Add("$hash  $name  ($size bytes)")
    }

    $infoPath = Join-Path $outDir "BUILD_INFO.txt"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($infoPath, (($infoLines -join "`n") + "`n"), $utf8NoBom)

    Write-Host ""
    Write-Host "[OK] Staged $($stagedFiles.Count) executable(s) into $outDir"
    Get-Content -LiteralPath $infoPath
} finally {
    $env:PATH = $origPath
    Pop-Location
}
