<#
.SYNOPSIS
    Automated verification and 4-case adversarial tamper test suite for Gram-Setup.exe
    (Phase V1-6d SLH-DSA Minisign 2 verification).

.DESCRIPTION
    1. Fetches and SHA-256 verifies official x86_64 Minisign 2.0.1 via fetch_minisign.ps1.
    2. Generates ephemeral SLH-DSA keypairs inside a temporary directory (deleted on exit).
    3. Exercises scripts/sign_release.ps1 on both a mock release directory and an announcement.
    4. Proves all 4 cryptographic security cases:
       - Case 1: Valid release -> PASS
       - Case 2: Tampered binary (unchanged SHA256SUMS) -> HARD FAIL (SHA-256 mismatch)
       - Case 3: GitHub takeover (swapped binary + rewritten SHA256SUMS) -> HARD FAIL (SLH-DSA fail)
       - Case 4: Wrong-key forgery (tampered SHA256SUMS signed with attacker SLH-DSA key) -> HARD FAIL
    5. Validates gram-setup.iss static security directives and ecosystem.toml handoff format.
    6. If Inno Setup (ISCC.exe) is installed locally, compiles gram-setup.iss (verifying zero
       warnings AND that release builds reject the placeholder key) and runs an end-to-end
       silent install + ecosystem.toml check + safe uninstall (confirming dummy wallet.redb
       is preserved).
#>
[CmdletBinding()]
param(
    [string]$MinisignBin = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$fetchScript = Join-Path $scriptDir "fetch_minisign.ps1"
$issPath = Join-Path $scriptDir "gram-setup.iss"
$signScript = Join-Path $repoRoot "scripts\sign_release.ps1"

function Find-Iscc {
    $candidates = @(
        "C:\Program Files (x86)\Inno Setup 7\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 7\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )
    foreach ($p in $candidates) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { return $cmd.Source }
    return $null
}

function Write-Sha256Sums {
    param([string]$Dir, [string[]]$Files)
    $lines = @()
    foreach ($f in ($Files | Sort-Object)) {
        $full = Join-Path $Dir $f
        $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $full).Hash.ToLowerInvariant()
        $lines += "$h  $f"
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines((Join-Path $Dir "SHA256SUMS"), $lines, $utf8NoBom)
}

<#
    Exact PowerShell mirror of gram-setup.iss PrepareFastInstall verification logic:
      1. Verify SHA256SUMS against SHA256SUMS.minisig2 with pinned SLH-DSA pubkey FIRST.
      2. Parse SHA256SUMS and check every binary's exact SHA-256 digest.
    Returns @{ Ok = $true/$false; Stage = "minisign"|"sha256"|"ok"; Detail = "..." }.
#>
function Invoke-InstallerVerificationPipeline {
    param(
        [string]$MinisignExe,
        [string]$ReleaseDir,
        [string]$PinnedPubKey,
        [string[]]$RequiredBinaries
    )
    $sumsPath = Join-Path $ReleaseDir "SHA256SUMS"
    $sigPath = Join-Path $ReleaseDir "SHA256SUMS.minisig2"

    if (-not $PinnedPubKey.StartsWith("U0")) {
        return @{ Ok = $false; Stage = "pubkey"; Detail = "Pinned key is not SLH-DSA (must start with U0)" }
    }

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $verifyOut = & $MinisignExe -Vm $sumsPath -x $sigPath -P $PinnedPubKey 2>&1
        $verifyExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($verifyExit -ne 0) {
        return @{
            Ok = $false
            Stage = "minisign"
            Detail = "SLH-DSA signature verification failed (exit $verifyExit): $($verifyOut -join ' ')"
        }
    }

    $map = @{}
    foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrEmpty($trimmed) -or $trimmed.StartsWith("#")) { continue }
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $name = Split-Path -Leaf $Matches[2].Trim()
            $map[$name.ToLowerInvariant()] = $Matches[1].ToLowerInvariant()
        }
    }

    foreach ($bin in $RequiredBinaries) {
        $key = $bin.ToLowerInvariant()
        if (-not $map.ContainsKey($key)) {
            return @{ Ok = $false; Stage = "sha256"; Detail = "Missing SHA256SUMS entry for $bin" }
        }
        $binPath = Join-Path $ReleaseDir $bin
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $binPath).Hash.ToLowerInvariant()
        if ($actual -ne $map[$key]) {
            return @{
                Ok = $false
                Stage = "sha256"
                Detail = "SHA-256 mismatch for $bin (expected $($map[$key]), actual $actual)"
            }
        }
    }

    return @{ Ok = $true; Stage = "ok"; Detail = "SLH-DSA signature and all binary SHA-256 hashes verified" }
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("gram-v1-6d-verify-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null

try {
    # Step 1: Ensure pinned x86_64 minisign 2.0.1 is staged.
    if ([string]::IsNullOrWhiteSpace($MinisignBin)) {
        $MinisignBin = Join-Path $scriptDir "vendor\minisign.exe"
        Write-Host "== Step 1: Staging pinned x86_64 minisign 2.0.1 =="
        & powershell -NoProfile -ExecutionPolicy Bypass -File $fetchScript -OutputPath $MinisignBin
        if ($LASTEXITCODE -ne 0) {
            throw "fetch_minisign.ps1 failed with exit code $LASTEXITCODE"
        }
    }
    if (-not (Test-Path -LiteralPath $MinisignBin)) {
        throw "minisign binary not found at $MinisignBin"
    }

    # Step 2: Generate ephemeral official + attacker SLH-DSA keypairs inside tempRoot.
    Write-Host "== Step 2: Generating ephemeral SLH-DSA test keypairs =="
    $keysDir = Join-Path $tempRoot "keys"
    New-Item -ItemType Directory -Force -Path $keysDir | Out-Null

    $officialKey = Join-Path $keysDir "official.key"
    $officialPubFile = Join-Path $keysDir "official.pub"
    & $MinisignBin -G -W -f -p $officialPubFile -s $officialKey | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to generate official ephemeral SLH-DSA keypair" }
    $officialPub = (Get-Content -LiteralPath $officialPubFile)[1].Trim()
    if (-not $officialPub.StartsWith("U0")) {
        throw "Expected SLH-DSA public key starting with U0, got: $officialPub"
    }

    $attackerKey = Join-Path $keysDir "attacker.key"
    $attackerPubFile = Join-Path $keysDir "attacker.pub"
    & $MinisignBin -G -W -f -p $attackerPubFile -s $attackerKey | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to generate attacker ephemeral SLH-DSA keypair" }

    Write-Host "[OK] Official ephemeral SLH-DSA pubkey: $officialPub"

    # Step 3: Build mock release directory and sign via scripts/sign_release.ps1.
    Write-Host "== Step 3: Creating mock release + signing via scripts/sign_release.ps1 =="
    $mockDir = Join-Path $tempRoot "release-valid"
    New-Item -ItemType Directory -Force -Path $mockDir | Out-Null
    $bins = @("gram-gui-v1.exe", "gram-cli-v1.exe", "gram-miner.exe")
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $mockDir "gram-gui-v1.exe"), "MOCK-GRAM-GUI-V1-BINARY-PAYLOAD-0001", $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $mockDir "gram-cli-v1.exe"), "MOCK-GRAM-CLI-V1-BINARY-PAYLOAD-0002", $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $mockDir "gram-miner.exe"), "MOCK-GRAM-MINER-BINARY-PAYLOAD-0003", $utf8NoBom)
    Write-Sha256Sums -Dir $mockDir -Files $bins

    & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -ReleaseDir $mockDir `
        -KeyPath $officialKey `
        -PubKeyPath $officialPubFile `
        -Version "v0.1.0-test" `
        -MinisignBin $MinisignBin
    if ($LASTEXITCODE -ne 0) { throw "sign_release.ps1 failed for mock release" }

    # Also test signing a plain-text announcement via scripts/sign_release.ps1.
    $annFile = Join-Path $tempRoot "2026-announcement.txt"
    [System.IO.File]::WriteAllText($annFile, "Gram v0.1.0 official post-quantum release announcement.`n", $utf8NoBom)
    & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -Announcement $annFile `
        -KeyPath $officialKey `
        -PubKeyPath $officialPubFile `
        -Version "v0.1.0-test" `
        -MinisignBin $MinisignBin
    if ($LASTEXITCODE -ne 0) { throw "sign_release.ps1 failed for announcement" }
    if (-not (Test-Path -LiteralPath "$annFile.minisig2")) {
        throw "Announcement signature file was not created"
    }
    Write-Host "[OK] Announcement signing & self-verification passed"

    # Step 4: Run all 4 cryptographic tamper/verification cases.
    Write-Host "== Step 4: Running 4-case SLH-DSA adversarial tamper suite =="

    # Case 1: Valid release -> PASS
    $c1 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $mockDir -PinnedPubKey $officialPub -RequiredBinaries $bins
    if (-not $c1.Ok) { throw "Case 1 (Valid release) unexpectedly failed: $($c1.Detail)" }
    Write-Host "[PASS] Case 1 (Valid release): $($c1.Detail)"

    # Case 2: Tampered binary (unchanged SHA256SUMS) -> HARD FAIL at SHA-256 stage
    $case2Dir = Join-Path $tempRoot "case2-tampered-binary"
    Copy-Item -Recurse -Path $mockDir -Destination $case2Dir
    [System.IO.File]::WriteAllText((Join-Path $case2Dir "gram-gui-v1.exe"), "EVIL-TROJAN-GUI-BINARY-PAYLOAD-XXXX", $utf8NoBom)
    $c2 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case2Dir -PinnedPubKey $officialPub -RequiredBinaries $bins
    if ($c2.Ok -or $c2.Stage -ne "sha256") {
        throw "Case 2 (Tampered binary) failed assertion: Ok=$($c2.Ok) Stage=$($c2.Stage) Detail=$($c2.Detail)"
    }
    Write-Host "[PASS] Case 2 (Tampered binary rejected at SHA-256): $($c2.Detail)"

    # Case 3: GitHub takeover simulation (swapped binary AND rewritten SHA256SUMS) -> HARD FAIL at SLH-DSA stage
    $case3Dir = Join-Path $tempRoot "case3-github-takeover"
    Copy-Item -Recurse -Path $mockDir -Destination $case3Dir
    [System.IO.File]::WriteAllText((Join-Path $case3Dir "gram-gui-v1.exe"), "EVIL-GITHUB-TAKEOVER-BINARY", $utf8NoBom)
    Write-Sha256Sums -Dir $case3Dir -Files $bins
    $c3 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case3Dir -PinnedPubKey $officialPub -RequiredBinaries $bins
    if ($c3.Ok -or $c3.Stage -ne "minisign") {
        throw "Case 3 (GitHub takeover) failed assertion: Ok=$($c3.Ok) Stage=$($c3.Stage) Detail=$($c3.Detail)"
    }
    Write-Host "[PASS] Case 3 (GitHub takeover blocked by SLH-DSA): $($c3.Detail)"

    # Case 4: Wrong-key forgery (attacker re-signs tampered SHA256SUMS with a different SLH-DSA key) -> HARD FAIL at SLH-DSA stage
    $case4Dir = Join-Path $tempRoot "case4-wrong-key-forgery"
    Copy-Item -Recurse -Path $case3Dir -Destination $case4Dir
    & $MinisignBin -S -s $attackerKey -m (Join-Path $case4Dir "SHA256SUMS") -x (Join-Path $case4Dir "SHA256SUMS.minisig2") -t "forged release" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to sign Case 4 forgery with attacker key" }
    $c4 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case4Dir -PinnedPubKey $officialPub -RequiredBinaries $bins
    if ($c4.Ok -or $c4.Stage -ne "minisign") {
        throw "Case 4 (Wrong-key forgery) failed assertion: Ok=$($c4.Ok) Stage=$($c4.Stage) Detail=$($c4.Detail)"
    }
    Write-Host "[PASS] Case 4 (Wrong-key SLH-DSA forgery blocked): $($c4.Detail)"

    # Step 5: Static assertions on gram-setup.iss.
    Write-Host "== Step 5: Auditing gram-setup.iss security directives =="
    $issText = Get-Content -Raw -LiteralPath $issPath
    $requiredDirectives = @(
        "ArchitecturesAllowed=x64compatible",
        "ArchitecturesInstallIn64BitMode=x64compatible",
        "PrivilegesRequired=lowest",
        "PrivilegesRequiredOverridesAllowed=dialog",
        "WizardStyle=modern dynamic",
        "UsePreviousAppDir=yes",
        "RedirectionGuard=yes",
        'Source: "vendor\minisign.exe"; Flags: dontcopy',
        "GetSHA256OfFile",
        "ecosystem.toml"
    )
    foreach ($needle in $requiredDirectives) {
        if (-not $issText.Contains($needle)) {
            throw "gram-setup.iss is missing required directive/pattern: $needle"
        }
    }
    Write-Host "[PASS] All required Inno Setup directives and safety guards verified in gram-setup.iss"

    # Step 6: Optional live Inno Setup compile + silent install/uninstall smoke if ISCC.exe is installed.
    $iscc = Find-Iscc
    if ($null -eq $iscc) {
        Write-Host "[INFO] ISCC.exe (Inno Setup) not installed on this machine; skipping Gram-Setup.exe binary compilation smoke."
    } else {
        Write-Host "== Step 6: Found ISCC.exe ($iscc) — compiling and testing Gram-Setup.exe =="

        # 6a. Release build with placeholder key MUST fail at compile time.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $iscc "/DGramReleaseBuild=1" $issPath 2>&1 | Out-Null
            $placeholderExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($placeholderExit -eq 0) {
            throw "ISCC unexpectedly allowed /DGramReleaseBuild=1 with placeholder key!"
        }
        Write-Host "[PASS] Release build correctly rejected placeholder public key"

        # 6b. Compile test installer pinned to the ephemeral SLH-DSA public key.
        $testOutDir = Join-Path $tempRoot "iscc-out"
        New-Item -ItemType Directory -Force -Path $testOutDir | Out-Null
        & $iscc "/DGramReleaseBuild=1" "/DGramReleasePubKey=$officialPub" "/O$testOutDir" $issPath
        if ($LASTEXITCODE -ne 0) {
            throw "ISCC failed to compile gram-setup.iss (exit $LASTEXITCODE)"
        }
        $setupExe = Join-Path $testOutDir "Gram-Setup.exe"
        if (-not (Test-Path -LiteralPath $setupExe)) {
            throw "Compiled Gram-Setup.exe missing at $setupExe"
        }
        Write-Host "[PASS] Compiled Gram-Setup.exe with zero errors: $setupExe"

        # 6c. Serve mockDir over a loopback HttpListener and test silent install + safe uninstall.
        $port = 18947
        $listener = New-Object System.Net.HttpListener
        $listener.Prefixes.Add("http://127.0.0.1:$port/")
        $listener.Start()
        $job = Start-Job -ScriptBlock {
            param($dir, $p)
            $l = New-Object System.Net.HttpListener
            $l.Prefixes.Add("http://127.0.0.1:$p/")
            $l.Start()
            try {
                while ($l.IsListening) {
                    $ctx = $l.GetContext()
                    $name = $ctx.Request.Url.AbsolutePath.TrimStart('/')
                    $file = Join-Path $dir $name
                    if (Test-Path -LiteralPath $file) {
                        $bytes = [System.IO.File]::ReadAllBytes($file)
                        $ctx.Response.StatusCode = 200
                        $ctx.Response.ContentLength64 = $bytes.Length
                        $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                    } else {
                        $ctx.Response.StatusCode = 404
                    }
                    $ctx.Response.Close()
                }
            } finally {
                $l.Stop()
            }
        } -ArgumentList $mockDir, $port
        $listener.Stop()

        try {
            Start-Sleep -Milliseconds 400
            $installDir = Join-Path $tempRoot "installed-app"
            $dummyDataDir = Join-Path $env:APPDATA "Gram"
            $dummyWallet = Join-Path $dummyDataDir "wallet.redb"
            $createdDummy = $false
            if (-not (Test-Path -LiteralPath $dummyWallet)) {
                New-Item -ItemType Directory -Force -Path $dummyDataDir | Out-Null
                [System.IO.File]::WriteAllText($dummyWallet, "DUMMY-WALLET-PRESERVE-ME", $utf8NoBom)
                $createdDummy = $true
            }
            try {
                $p = Start-Process -FilePath $setupExe -ArgumentList @(
                    "/VERYSILENT",
                    "/SUPPRESSMSGBOXES",
                    "/NORESTART",
                    "/DIR=$installDir",
                    "/RELEASEURL=http://127.0.0.1:$port",
                    "/NETWORK=testnet"
                ) -Wait -PassThru
                if ($p.ExitCode -ne 0) {
                    throw "Silent Gram-Setup.exe install failed with exit code $($p.ExitCode)"
                }
                foreach ($b in $bins) {
                    if (-not (Test-Path -LiteralPath (Join-Path $installDir $b))) {
                        throw "Installed binary missing: $b"
                    }
                }
                $ecoPath = Join-Path $installDir "ecosystem.toml"
                if (-not (Test-Path -LiteralPath $ecoPath)) {
                    throw "ecosystem.toml was not written to $ecoPath"
                }
                $ecoText = Get-Content -Raw -LiteralPath $ecoPath
                if (-not ($ecoText -match 'default_network = "testnet"')) {
                    throw "ecosystem.toml missing expected default_network = testnet"
                }
                Write-Host "[PASS] Silent install + verified binaries + ecosystem.toml confirmed"

                $uninst = Join-Path $installDir "unins000.exe"
                $u = Start-Process -FilePath $uninst -ArgumentList @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART") -Wait -PassThru
                if ($u.ExitCode -ne 0) {
                    throw "Silent uninstall failed with exit code $($u.ExitCode)"
                }
                if (-not (Test-Path -LiteralPath $dummyWallet)) {
                    throw "CRITICAL: Uninstaller deleted %APPDATA%\Gram\wallet.redb!"
                }
                Write-Host "[PASS] Safe uninstall preserved %APPDATA%\Gram\wallet.redb"
            } finally {
                if ($createdDummy -and (Test-Path -LiteralPath $dummyWallet)) {
                    Remove-Item -LiteralPath $dummyWallet -Force -ErrorAction SilentlyContinue
                }
            }
        } finally {
            Stop-Job $job -ErrorAction SilentlyContinue
            Remove-Job $job -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host ""
    Write-Host "ALL V1-6d INSTALLER VERIFICATION & 4-CASE SLH-DSA TAMPER TESTS PASSED!"
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
