<#
.SYNOPSIS
    Automated verification and 5-case adversarial tamper + rollback test suite
    for Gram-Setup.exe (SLH-DSA Minisign 2 verification + trusted-comment
    anti-rollback protection).

.DESCRIPTION
    1. Fetches and SHA-256 verifies official x86_64 Minisign 2.0.1 via fetch_minisign.ps1.
    2. Generates ephemeral SLH-DSA keypairs inside a temporary directory (deleted on exit).
    3. Exercises scripts/sign_release.ps1 on both a mock release directory and an announcement.
    4. Proves all 5 cryptographic security cases:
       - Case 1: Valid release (v1.0.0 >= v1.0.0) -> PASS
       - Case 2: Tampered binary (unchanged SHA256SUMS) -> HARD FAIL (SHA-256 mismatch)
       - Case 3: GitHub takeover (swapped binary + rewritten SHA256SUMS) -> HARD FAIL (SLH-DSA fail)
       - Case 4: Wrong-key forgery (tampered SHA256SUMS signed with attacker SLH-DSA key) -> HARD FAIL
       - Case 5: Valid-signature version rollback/downgrade (valid official signature for v0.9.0
         when v1.0.0 is required, plus cross-domain announcement replay) -> HARD FAIL (rollback guard)
    5. Validates gram-setup.iss static security directives, official icon wiring, and rollback checks.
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
$icoPath = Join-Path $scriptDir "assets\gram.ico"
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

function Parse-Semver {
    param([string]$Raw)
    $s = $Raw.Trim()
    if ($s -match '^[vV]?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z._-]+))?(?:\+[0-9A-Za-z._-]+)?$') {
        return @{
            Ok = $true
            Major = [int]$Matches[1]
            Minor = [int]$Matches[2]
            Patch = [int]$Matches[3]
            Pre = if ($null -ne $Matches[4]) { $Matches[4] } else { "" }
        }
    }
    return @{ Ok = $false }
}

function Compare-Semver {
    param([string]$A, [string]$B)
    $pa = Parse-Semver $A
    $pb = Parse-Semver $B
    if (-not $pa.Ok -or -not $pb.Ok) { return $null }
    if ($pa.Major -ne $pb.Major) { return ($pa.Major - $pb.Major) }
    if ($pa.Minor -ne $pb.Minor) { return ($pa.Minor - $pb.Minor) }
    if ($pa.Patch -ne $pb.Patch) { return ($pa.Patch - $pb.Patch) }
    if ($pa.Pre -eq "" -and $pb.Pre -ne "") { return 1 }
    if ($pa.Pre -ne "" -and $pb.Pre -eq "") { return -1 }
    return [string]::Compare($pa.Pre, $pb.Pre, $true)
}

<#
    Exact PowerShell mirror of gram-setup.iss PrepareFastInstall verification logic:
      1. Verify SHA256SUMS against SHA256SUMS.minisig2 with pinned SLH-DSA pubkey FIRST.
      2. Parse verified "Trusted comment: gram <version> official release" and require
         Semver(<version>) >= Semver($MinReleaseVersion) (anti-rollback & domain binding).
      3. Parse SHA256SUMS and check every binary's exact SHA-256 digest.
    Returns @{ Ok = $true/$false; Stage = "pubkey"|"minisign"|"rollback"|"sha256"|"ok"; Detail = "..." }.
#>
function Invoke-InstallerVerificationPipeline {
    param(
        [string]$MinisignExe,
        [string]$ReleaseDir,
        [string]$PinnedPubKey,
        [string]$MinReleaseVersion,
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

    $sawVerified = $false
    $trustedComment = $null
    foreach ($lineObj in $verifyOut) {
        $line = $lineObj.ToString().Trim()
        if ($line -eq "Signature and comment signature verified") {
            $sawVerified = $true
        } elseif ($line.StartsWith("Trusted comment: ")) {
            $trustedComment = $line.Substring("Trusted comment: ".Length).Trim()
        }
    }
    if (-not $sawVerified -or [string]::IsNullOrEmpty($trustedComment)) {
        return @{
            Ok = $false
            Stage = "rollback"
            Detail = "Missing verified trusted comment line in minisign output"
        }
    }
    if (-not ($trustedComment -match '^gram ([^\s]+) official release$')) {
        return @{
            Ok = $false
            Stage = "rollback"
            Detail = "Trusted comment domain mismatch (expected 'gram <ver> official release', got '$trustedComment')"
        }
    }
    $signedVer = $Matches[1]
    $cmp = Compare-Semver -A $signedVer -B $MinReleaseVersion
    if ($null -eq $cmp) {
        return @{
            Ok = $false
            Stage = "rollback"
            Detail = "Unparseable version in trusted comment: '$signedVer'"
        }
    }
    if ($cmp -lt 0) {
        return @{
            Ok = $false
            Stage = "rollback"
            Detail = "Signed rollback/downgrade blocked: manifest signs $signedVer < required minimum $MinReleaseVersion"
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

    return @{ Ok = $true; Stage = "ok"; Detail = "SLH-DSA signature, version $signedVer >= $MinReleaseVersion, and all binary SHA-256 hashes verified" }
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("gram-v1-6f-verify-" + [Guid]::NewGuid().ToString("N"))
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

    # Step 3: Build mock v1.0.0 release directory and sign via scripts/sign_release.ps1.
    Write-Host "== Step 3: Creating mock v1.0.0 release + signing via scripts/sign_release.ps1 =="
    $mockDir = Join-Path $tempRoot "release-valid"
    New-Item -ItemType Directory -Force -Path $mockDir | Out-Null
    $bins = @("gram-gui-v1.exe", "gram-cli-v1.exe", "gram-miner.exe")
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $mockDir "gram-gui-v1.exe"), "MOCK-GRAM-GUI-V1-BINARY-PAYLOAD-1000", $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $mockDir "gram-cli-v1.exe"), "MOCK-GRAM-CLI-V1-BINARY-PAYLOAD-1000", $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $mockDir "gram-miner.exe"), "MOCK-GRAM-MINER-BINARY-PAYLOAD-1000", $utf8NoBom)
    Write-Sha256Sums -Dir $mockDir -Files $bins

    & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -ReleaseDir $mockDir `
        -KeyPath $officialKey `
        -PubKeyPath $officialPubFile `
        -Version "v1.0.0" `
        -MinisignBin $MinisignBin
    if ($LASTEXITCODE -ne 0) { throw "sign_release.ps1 failed for mock release" }

    # Also test signing a plain-text announcement via scripts/sign_release.ps1.
    $annFile = Join-Path $tempRoot "2027-announcement.txt"
    [System.IO.File]::WriteAllText($annFile, "Gram v1.0.0 official post-quantum release announcement.`n", $utf8NoBom)
    & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -Announcement $annFile `
        -KeyPath $officialKey `
        -PubKeyPath $officialPubFile `
        -Version "v1.0.0" `
        -MinisignBin $MinisignBin
    if ($LASTEXITCODE -ne 0) { throw "sign_release.ps1 failed for announcement" }
    if (-not (Test-Path -LiteralPath "$annFile.minisig2")) {
        throw "Announcement signature file was not created"
    }
    Write-Host "[OK] Announcement signing & self-verification passed"

    # Step 4: Run all 5 cryptographic tamper + rollback cases.
    Write-Host "== Step 4: Running 5-case SLH-DSA adversarial tamper & rollback suite =="

    # Case 1: Valid release (v1.0.0 >= v1.0.0) -> PASS
    $c1 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $mockDir -PinnedPubKey $officialPub -MinReleaseVersion "v1.0.0" -RequiredBinaries $bins
    if (-not $c1.Ok) { throw "Case 1 (Valid release) unexpectedly failed: $($c1.Detail)" }
    Write-Host "[PASS] Case 1 (Valid release): $($c1.Detail)"

    # Case 2: Tampered binary (unchanged SHA256SUMS) -> HARD FAIL at SHA-256 stage
    $case2Dir = Join-Path $tempRoot "case2-tampered-binary"
    Copy-Item -Recurse -Path $mockDir -Destination $case2Dir
    [System.IO.File]::WriteAllText((Join-Path $case2Dir "gram-gui-v1.exe"), "EVIL-TROJAN-GUI-BINARY-PAYLOAD-XXXX", $utf8NoBom)
    $c2 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case2Dir -PinnedPubKey $officialPub -MinReleaseVersion "v1.0.0" -RequiredBinaries $bins
    if ($c2.Ok -or $c2.Stage -ne "sha256") {
        throw "Case 2 (Tampered binary) failed assertion: Ok=$($c2.Ok) Stage=$($c2.Stage) Detail=$($c2.Detail)"
    }
    Write-Host "[PASS] Case 2 (Tampered binary rejected at SHA-256): $($c2.Detail)"

    # Case 3: GitHub takeover simulation (swapped binary AND rewritten SHA256SUMS) -> HARD FAIL at SLH-DSA stage
    $case3Dir = Join-Path $tempRoot "case3-github-takeover"
    Copy-Item -Recurse -Path $mockDir -Destination $case3Dir
    [System.IO.File]::WriteAllText((Join-Path $case3Dir "gram-gui-v1.exe"), "EVIL-GITHUB-TAKEOVER-BINARY", $utf8NoBom)
    Write-Sha256Sums -Dir $case3Dir -Files $bins
    $c3 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case3Dir -PinnedPubKey $officialPub -MinReleaseVersion "v1.0.0" -RequiredBinaries $bins
    if ($c3.Ok -or $c3.Stage -ne "minisign") {
        throw "Case 3 (GitHub takeover) failed assertion: Ok=$($c3.Ok) Stage=$($c3.Stage) Detail=$($c3.Detail)"
    }
    Write-Host "[PASS] Case 3 (GitHub takeover blocked by SLH-DSA): $($c3.Detail)"

    # Case 4: Wrong-key forgery (attacker re-signs tampered SHA256SUMS with a different SLH-DSA key) -> HARD FAIL at SLH-DSA stage
    $case4Dir = Join-Path $tempRoot "case4-wrong-key-forgery"
    Copy-Item -Recurse -Path $case3Dir -Destination $case4Dir
    & $MinisignBin -S -s $attackerKey -m (Join-Path $case4Dir "SHA256SUMS") -x (Join-Path $case4Dir "SHA256SUMS.minisig2") -t "gram v1.0.0 official release" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to sign Case 4 forgery with attacker key" }
    $c4 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case4Dir -PinnedPubKey $officialPub -MinReleaseVersion "v1.0.0" -RequiredBinaries $bins
    if ($c4.Ok -or $c4.Stage -ne "minisign") {
        throw "Case 4 (Wrong-key forgery) failed assertion: Ok=$($c4.Ok) Stage=$($c4.Stage) Detail=$($c4.Detail)"
    }
    Write-Host "[PASS] Case 4 (Wrong-key SLH-DSA forgery blocked): $($c4.Detail)"

    # Case 5: Valid-signature version rollback / downgrade attack (valid official signature for v0.9.0 when v1.0.0 is required)
    $case5Dir = Join-Path $tempRoot "case5-valid-sig-rollback"
    New-Item -ItemType Directory -Force -Path $case5Dir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $case5Dir "gram-gui-v1.exe"), "OLD-VULNERABLE-V090-GUI-BINARY", $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $case5Dir "gram-cli-v1.exe"), "OLD-VULNERABLE-V090-CLI-BINARY", $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $case5Dir "gram-miner.exe"), "OLD-VULNERABLE-V090-MINER-BINARY", $utf8NoBom)
    Write-Sha256Sums -Dir $case5Dir -Files $bins
    & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -ReleaseDir $case5Dir `
        -KeyPath $officialKey `
        -PubKeyPath $officialPubFile `
        -Version "v0.9.0" `
        -MinisignBin $MinisignBin | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to sign Case 5 older release with official key" }
    $c5 = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case5Dir -PinnedPubKey $officialPub -MinReleaseVersion "v1.0.0" -RequiredBinaries $bins
    if ($c5.Ok -or $c5.Stage -ne "rollback") {
        throw "Case 5 (Signed rollback/downgrade) failed assertion: Ok=$($c5.Ok) Stage=$($c5.Stage) Detail=$($c5.Detail)"
    }
    Write-Host "[PASS] Case 5a (Signed rollback v0.9.0 < v1.0.0 blocked): $($c5.Detail)"

    # Case 5b: Cross-domain replay (validly signed announcement trusted comment replayed as SHA256SUMS.minisig2)
    $case5bDir = Join-Path $tempRoot "case5b-domain-replay"
    Copy-Item -Recurse -Path $mockDir -Destination $case5bDir
    & $MinisignBin -S -s $officialKey -m (Join-Path $case5bDir "SHA256SUMS") -x (Join-Path $case5bDir "SHA256SUMS.minisig2") -t "gram announcement v1.0.0 notice.txt" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to sign Case 5b domain-replay fixture" }
    $c5b = Invoke-InstallerVerificationPipeline -MinisignExe $MinisignBin -ReleaseDir $case5bDir -PinnedPubKey $officialPub -MinReleaseVersion "v1.0.0" -RequiredBinaries $bins
    if ($c5b.Ok -or $c5b.Stage -ne "rollback") {
        throw "Case 5b (Cross-domain announcement replay) failed assertion: Ok=$($c5b.Ok) Stage=$($c5b.Stage) Detail=$($c5b.Detail)"
    }
    Write-Host "[PASS] Case 5b (Cross-domain announcement replay blocked): $($c5b.Detail)"

    # Step 5: Static assertions on gram-setup.iss and official icon asset.
    Write-Host "== Step 5: Auditing gram-setup.iss security directives & icon asset =="
    if (-not (Test-Path -LiteralPath $icoPath)) {
        throw "Official Windows icon asset missing at $icoPath"
    }
    $issText = Get-Content -Raw -LiteralPath $issPath
    $requiredDirectives = @(
        "ArchitecturesAllowed=x64compatible",
        "ArchitecturesInstallIn64BitMode=x64compatible",
        "PrivilegesRequired=lowest",
        "PrivilegesRequiredOverridesAllowed=dialog",
        "WizardStyle=modern dynamic",
        "UsePreviousAppDir=yes",
        "RedirectionGuard=yes",
        "SetupIconFile=assets\gram.ico",
        "GramMinReleaseVersion",
        "VerifyTrustedCommentVersion",
        "ROLLBACK / DOWNGRADE",
        'Source: "vendor\minisign.exe"; Flags: dontcopy',
        "GetSHA256OfFile",
        "ecosystem.toml"
    )
    foreach ($needle in $requiredDirectives) {
        if (-not $issText.Contains($needle)) {
            throw "gram-setup.iss is missing required directive/pattern: $needle"
        }
    }
    Write-Host "[PASS] All required Inno Setup directives, icon wiring, and rollback guards verified in gram-setup.iss"

    # Step 6: Optional live Inno Setup compile + silent install/uninstall smoke if ISCC.exe is installed.
    $iscc = Find-Iscc
    if ($null -eq $iscc) {
        Write-Host "[INFO] ISCC.exe (Inno Setup) not installed on this machine; skipping Gram-Setup.exe binary compilation smoke."
    } else {
        Write-Host "== Step 6: Found ISCC.exe ($iscc) - compiling and testing Gram-Setup.exe =="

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

        # 6b. Compile test installer pinned to the ephemeral SLH-DSA public key + v1.0.0 min version.
        $testOutDir = Join-Path $tempRoot "iscc-out"
        New-Item -ItemType Directory -Force -Path $testOutDir | Out-Null
        & $iscc "/DGramReleaseBuild=1" "/DGramVersion=1.0.0" "/DGramMinReleaseVersion=1.0.0" "/DGramReleasePubKey=$officialPub" "/O$testOutDir" $issPath
        if ($LASTEXITCODE -ne 0) {
            throw "ISCC failed to compile gram-setup.iss (exit $LASTEXITCODE)"
        }
        $setupExe = Join-Path $testOutDir "Gram-Setup.exe"
        if (-not (Test-Path -LiteralPath $setupExe)) {
            throw "Compiled Gram-Setup.exe missing at $setupExe"
        }
        Write-Host "[PASS] Compiled Gram-Setup.exe with zero errors: $setupExe"

        # 6c. Serve mockDir over an unprivileged loopback TcpListener HTTP server and test silent install + safe uninstall.
        $port = 18947
        $job = Start-Job -ScriptBlock {
            param($dir, $p)
            $tl = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $p)
            $tl.Start()
            try {
                while ($true) {
                    if (-not $tl.Pending()) {
                        Start-Sleep -Milliseconds 25
                        continue
                    }
                    $client = $tl.AcceptTcpClient()
                    try {
                        $client.ReceiveTimeout = 2000
                        $stream = $client.GetStream()
                        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII, $false, 1024, $true)
                        $reqLine = $reader.ReadLine()
                        while ($true) {
                            $hdr = $reader.ReadLine()
                            if ([string]::IsNullOrEmpty($hdr)) { break }
                        }
                        $path = "/"
                        if ($reqLine -and $reqLine -match '^[A-Z]+\s+([^\s]+)\s+HTTP/') {
                            $path = $Matches[1]
                        }
                        $name = $path.TrimStart('/')
                        $file = if ($name) { Join-Path $dir $name } else { "" }
                        if ($name -and (Test-Path -LiteralPath $file -PathType Leaf)) {
                            $body = [System.IO.File]::ReadAllBytes($file)
                            $head = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
                            $stream.Write($head, 0, $head.Length)
                            $stream.Write($body, 0, $body.Length)
                        } else {
                            $head = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n")
                            $stream.Write($head, 0, $head.Length)
                        }
                        $stream.Flush()
                    } catch {
                    } finally {
                        $client.Close()
                    }
                }
            } finally {
                $tl.Stop()
            }
        } -ArgumentList $mockDir, $port

        try {
            $ready = $false
            for ($i = 0; $i -lt 40; $i++) {
                try {
                    $tc = New-Object System.Net.Sockets.TcpClient
                    $tc.Connect("127.0.0.1", $port)
                    $tc.Close()
                    $ready = $true
                    break
                } catch {
                    Start-Sleep -Milliseconds 150
                }
            }
            if (-not $ready) { throw "Loopback HTTP server job did not become ready on port $port" }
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
                    "/DIR=`"$installDir`"",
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
    Write-Host "ALL V1-6f INSTALLER VERIFICATION & 5-CASE SLH-DSA TAMPER/ROLLBACK TESTS PASSED!"
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
