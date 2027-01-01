; =============================================================================
; Gram-Setup.exe — Windows Bootstrapper Installer (Phase V1-6d)
; Compatible with Inno Setup 7.1+ and Inno Setup 6.7+
;
; Pure Post-Quantum Trust Anchor:
;   Bundles pinned x86_64 Minisign 2.0.1 (SLH-DSA) via `Flags: dontcopy`.
;   Before downloading or installing ANY binary, verifies `SHA256SUMS` against
;   `SHA256SUMS.minisig2` using the compile-time hardcoded SLH-DSA public key.
;   If GitHub is compromised and an attacker swaps both the binaries and
;   `SHA256SUMS`, setup aborts immediately with a tamper alert and installs
;   nothing.
;
; Build examples:
;   Dev / local test build (custom ephemeral SLH-DSA key):
;     ISCC.exe /DGramReleasePubKey="U0..." gram-setup.iss
;
;   Production release build (enforces real SLH-DSA key starting with U0):
;     ISCC.exe /DGramReleaseBuild=1 /DGramVersion="1.0.0" /DGramReleaseTag="v1.0.0" ^
;              /DGramMinReleaseVersion="1.0.0" /DGramReleasePubKey="U0..." gram-setup.iss
;
; Runtime overrides (for mirrors / local test harnesses):
;   Gram-Setup.exe /RELEASEURL="https://mirror.example/gram/v1.0.0"
;   Gram-Setup.exe /MODE=fast|source /NETWORK=mainnet|testnet
; =============================================================================

#ifndef GramVersion
  #define GramVersion "0.1.0"
#endif

#ifndef GramReleaseTag
  #define GramReleaseTag "v" + GramVersion
#endif

#ifndef GramMinReleaseVersion
  #define GramMinReleaseVersion GramVersion
#endif

#ifndef GramReleaseBaseUrl
  #define GramReleaseBaseUrl "https://github.com/xhimnijx/gram/releases/download/" + GramReleaseTag
#endif

#ifndef GramRepoUrl
  #define GramRepoUrl "https://github.com/xhimnijx/gram.git"
#endif

#define GramPlaceholderPubKey "DEV-PLACEHOLDER-REPLACE-WITH-SLH-DSA-PUBKEY"

#ifndef GramReleasePubKey
  #define GramReleasePubKey GramPlaceholderPubKey
#endif

#ifndef GramReleaseBuild
  #define GramReleaseBuild 0
#endif

; Enforce pure post-quantum SLH-DSA key rules at compile time:
;   - Classical Ed25519 Minisign keys start with "RW" -> ALWAYS forbidden.
;   - Release builds (/DGramReleaseBuild=1) MUST provide a real SLH-DSA key ("U0...").
#if Copy(GramReleasePubKey, 1, 2) == "RW"
  #error "Classical Ed25519 public key (RW...) is forbidden. Supply a Minisign 2 SLH-DSA public key (U0...) via /DGramReleasePubKey=..."
#endif

#if Int(GramReleaseBuild, 0) != 0
  #if GramReleasePubKey == GramPlaceholderPubKey || GramReleasePubKey == ""
    #error "Release build aborted: /DGramReleasePubKey is still set to the placeholder. Supply the real SLH-DSA public key (U0...)."
  #endif
  #if Copy(GramReleasePubKey, 1, 2) != "U0" || Len(GramReleasePubKey) < 40
    #error "Release build aborted: /DGramReleasePubKey must be a valid Minisign 2 SLH-DSA public key (starting with U0)."
  #endif
#endif

#define GramReleasePubKeyFp LowerCase(GetSHA256OfString(GramReleasePubKey))

[Setup]
AppId={{B4B7F5E3-8C46-4F1D-9A7B-41E72E6E1B91}
AppName=Gram
AppVersion={#GramVersion}
AppVerName=Gram {#GramVersion}
AppPublisher=Gram Project
AppPublisherURL=https://gram.maximgil.com
AppSupportURL=https://gram.maximgil.com
DefaultDirName={autopf}\Gram
DefaultGroupName=Gram
DisableProgramGroupPage=auto
UsePreviousAppDir=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern dynamic
#if VER >= 0x06060000
RedirectionGuard=yes
#endif
OutputDir=output
OutputBaseFilename=Gram-Setup
SetupIconFile=assets\gram.ico
Compression=lzma2/ultra64
SolidCompression=yes
ChangesEnvironment=yes
UninstallDisplayIcon={app}\gram-gui-v1.exe
AllowNoIcons=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "full"; Description: "Full Gram Suite (Desktop Wallet, CLI, CPU Miner)"
Name: "compact"; Description: "Desktop Wallet Only"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "gui"; Description: "Gram Desktop Wallet & Node (gram-gui-v1.exe)"; Types: full compact custom
Name: "cli"; Description: "Gram CLI (gram-cli-v1.exe)"; Types: full custom
Name: "miner"; Description: "Gram CPU Miner (gram-miner.exe)"; Types: full custom

[Tasks]
Name: "addtopath"; Description: "Add Gram directory to user PATH (recommended for CLI and Miner)"; Components: cli or miner
Name: "startmenuicon"; Description: "Create a Start Menu shortcut for Gram Desktop Wallet"; Components: gui
Name: "desktopicon"; Description: "Create a Desktop shortcut for Gram Desktop Wallet"; Components: gui; Flags: unchecked

[Files]
; Bundled pinned x86_64 Minisign 2.0.1 verifier: extracted ONLY to protected {tmp}
; during install and automatically removed by Inno Setup on exit.
Source: "vendor\minisign.exe"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\Gram\Gram Desktop Wallet"; Filename: "{app}\gram-gui-v1.exe"; Components: gui; Tasks: startmenuicon
Name: "{autodesktop}\Gram Desktop Wallet"; Filename: "{app}\gram-gui-v1.exe"; Components: gui; Tasks: desktopicon

[UninstallDelete]
; Clean up dynamically staged/built binaries and ecosystem.toml only.
; NEVER touches %APPDATA%\Gram (wallets, keys, or chain data).
Type: files; Name: "{app}\gram-gui-v1.exe"
Type: files; Name: "{app}\gram-cli-v1.exe"
Type: files; Name: "{app}\gram-miner.exe"
Type: files; Name: "{app}\ecosystem.toml"
Type: dirifempty; Name: "{app}"

[Code]
const
  GRAM_VERSION = '{#GramVersion}';
  GRAM_RELEASE_TAG = '{#GramReleaseTag}';
  GRAM_MIN_RELEASE_VERSION = '{#GramMinReleaseVersion}';
  GRAM_DEFAULT_RELEASE_URL = '{#GramReleaseBaseUrl}';
  GRAM_DEFAULT_REPO_URL = '{#GramRepoUrl}';
  GRAM_RELEASE_PUBKEY = '{#GramReleasePubKey}';
  GRAM_RELEASE_PUBKEY_FP = '{#GramReleasePubKeyFp}';
  GRAM_PLACEHOLDER_PUBKEY = '{#GramPlaceholderPubKey}';
  ENV_REG_KEY = 'Environment';

var
  ModePage: TInputOptionWizardPage;
  NetworkPage: TInputOptionWizardPage;
  DownloadPage: TDownloadWizardPage;
  VerifiedGuiPath: String;
  VerifiedCliPath: String;
  VerifiedMinerPath: String;
  VerifiedSumsLines: TArrayOfString;
  VerifiedManifestReady: Boolean;

function TrimTrailingSlash(const S: String): String;
begin
  Result := Trim(S);
  while (Length(Result) > 1) and (Copy(Result, Length(Result), 1) = '/') do
    Delete(Result, Length(Result), 1);
end;

function GetEffectiveReleaseUrl: String;
begin
  Result := ExpandConstant('{param:RELEASEURL|}');
  if Trim(Result) = '' then
    Result := GRAM_DEFAULT_RELEASE_URL;
  Result := TrimTrailingSlash(Result);
end;

function GetEffectiveRepoUrl: String;
begin
  Result := ExpandConstant('{param:REPOURL|}');
  if Trim(Result) = '' then
    Result := GRAM_DEFAULT_REPO_URL;
  Result := Trim(Result);
end;

function IsSourceBuildMode: Boolean;
var
  ParamMode: String;
begin
  ParamMode := Lowercase(Trim(ExpandConstant('{param:MODE|}')));
  if ParamMode = 'source' then
  begin
    Result := True;
    Exit;
  end;
  if ParamMode = 'fast' then
  begin
    Result := False;
    Exit;
  end;
  Result := (ModePage <> nil) and (ModePage.SelectedValueIndex = 1);
end;

function GetSelectedNetwork: String;
var
  ParamNet: String;
begin
  ParamNet := Lowercase(Trim(ExpandConstant('{param:NETWORK|}')));
  if (ParamNet = 'mainnet') or (ParamNet = 'testnet') or (ParamNet = 'regtest') then
  begin
    Result := ParamNet;
    Exit;
  end;
  if (NetworkPage <> nil) and (NetworkPage.SelectedValueIndex = 1) then
    Result := 'testnet'
  else
    Result := 'mainnet';
end;

function EscapeTomlString(const S: String): String;
var
  I: Integer;
  Ch: Char;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    if Ch = '\' then
      Result := Result + '\\'
    else if Ch = '"' then
      Result := Result + '\"'
    else
      Result := Result + Ch;
  end;
end;

function IsHex64(const S: String): Boolean;
var
  I: Integer;
  Ch: Char;
begin
  if Length(S) <> 64 then
  begin
    Result := False;
    Exit;
  end;
  for I := 1 to 64 do
  begin
    Ch := S[I];
    if not (((Ch >= '0') and (Ch <= '9')) or
            ((Ch >= 'a') and (Ch <= 'f')) or
            ((Ch >= 'A') and (Ch <= 'F'))) then
    begin
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

{ Extract the filename basename after the last / or \ in a SHA256SUMS line. }
function ExtractBasename(const S: String): String;
var
  I: Integer;
begin
  Result := Trim(S);
  if (Length(Result) > 0) and (Result[1] = '*') then
    Delete(Result, 1, 1);
  for I := Length(Result) downto 1 do
  begin
    if (Result[I] = '/') or (Result[I] = '\') then
    begin
      Result := Copy(Result, I + 1, Length(Result) - I);
      Exit;
    end;
  end;
end;

{ Look up exact expected SHA-256 hex digest for FileName inside verified SHA256SUMS. }
function LookupExpectedSha256(const FileName: String; var ExpectedHash: String): Boolean;
var
  I: Integer;
  Line, HashPart, NamePart: String;
  SpacePos: Integer;
begin
  Result := False;
  ExpectedHash := '';
  for I := 0 to GetArrayLength(VerifiedSumsLines) - 1 do
  begin
    Line := Trim(VerifiedSumsLines[I]);
    if (Line = '') or (Copy(Line, 1, 1) = '#') then
      Continue;
    SpacePos := Pos(' ', Line);
    if SpacePos = 0 then
      SpacePos := Pos(#9, Line);
    if SpacePos <= 1 then
      Continue;
    HashPart := Trim(Copy(Line, 1, SpacePos - 1));
    NamePart := ExtractBasename(Copy(Line, SpacePos + 1, Length(Line) - SpacePos));
    if (CompareText(NamePart, FileName) = 0) and IsHex64(HashPart) then
    begin
      ExpectedHash := Lowercase(HashPart);
      Result := True;
      Exit;
    end;
  end;
end;

{ Parse a non-negative decimal integer strictly (digits only). }
function ParseStrictUInt(const S: String; var Value: Integer): Boolean;
var
  I: Integer;
begin
  Result := False;
  Value := 0;
  if Length(S) = 0 then
    Exit;
  for I := 1 to Length(S) do
  begin
    if (S[I] < '0') or (S[I] > '9') then
      Exit;
  end;
  Value := StrToIntDef(S, -1);
  Result := Value >= 0;
end;

{ Parse a semver tag such as "v1.0.0", "1.0.0", or "v1.0.0-rc1". }
function ParseSemver(const Raw: String; var Major, Minor, Patch: Integer; var PreRelease: String): Boolean;
var
  S, Core: String;
  SepPos, Dot1, Dot2: Integer;
begin
  Result := False;
  Major := 0;
  Minor := 0;
  Patch := 0;
  PreRelease := '';

  S := Trim(Raw);
  if (Length(S) > 0) and ((S[1] = 'v') or (S[1] = 'V')) then
    Delete(S, 1, 1);
  if Length(S) = 0 then
    Exit;

  { Strip optional +build metadata first. }
  SepPos := Pos('+', S);
  if SepPos > 0 then
    S := Copy(S, 1, SepPos - 1);

  { Split optional -prerelease suffix. }
  SepPos := Pos('-', S);
  if SepPos > 0 then
  begin
    Core := Copy(S, 1, SepPos - 1);
    PreRelease := Copy(S, SepPos + 1, Length(S) - SepPos);
    if PreRelease = '' then
      Exit;
  end else
    Core := S;

  Dot1 := Pos('.', Core);
  if Dot1 <= 1 then
    Exit;
  Delete(Core, 1, 0);
  Dot2 := Pos('.', Copy(Core, Dot1 + 1, Length(Core) - Dot1));
  if Dot2 <= 1 then
    Exit;
  Dot2 := Dot1 + Dot2;
  if Pos('.', Copy(Core, Dot2 + 1, Length(Core) - Dot2)) > 0 then
    Exit;

  if not ParseStrictUInt(Copy(Core, 1, Dot1 - 1), Major) then Exit;
  if not ParseStrictUInt(Copy(Core, Dot1 + 1, Dot2 - Dot1 - 1), Minor) then Exit;
  if not ParseStrictUInt(Copy(Core, Dot2 + 1, Length(Core) - Dot2), Patch) then Exit;
  Result := True;
end;

{ Compare two semver tuples: returns <0 if A < B, 0 if A == B, >0 if A > B. }
function CompareSemver(const A, B: String; var Cmp: Integer): Boolean;
var
  MajA, MinA, PatA, MajB, MinB, PatB: Integer;
  PreA, PreB: String;
begin
  Result := False;
  Cmp := 0;
  if not ParseSemver(A, MajA, MinA, PatA, PreA) then Exit;
  if not ParseSemver(B, MajB, MinB, PatB, PreB) then Exit;

  if MajA <> MajB then
    Cmp := MajA - MajB
  else if MinA <> MinB then
    Cmp := MinA - MinB
  else if PatA <> PatB then
    Cmp := PatA - PatB
  else if (PreA = '') and (PreB <> '') then
    Cmp := 1
  else if (PreA <> '') and (PreB = '') then
    Cmp := -1
  else
    Cmp := CompareText(PreA, PreB);

  Result := True;
end;

{ Validate that a string contains only safe Minisign base64 public-key chars. }
function IsSafePubKeyChars(const S: String): Boolean;
var
  I: Integer;
  Ch: Char;
begin
  if Length(S) < 40 then
  begin
    Result := False;
    Exit;
  end;
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    if not (((Ch >= 'A') and (Ch <= 'Z')) or
            ((Ch >= 'a') and (Ch <= 'z')) or
            ((Ch >= '0') and (Ch <= '9')) or
            (Ch = '+') or (Ch = '/') or (Ch = '=')) then
    begin
      Result := False;
      Exit;
    end;
  end;
  Result := True;
end;

{ Parse verified minisign -Vm stdout to enforce anti-rollback / domain binding.
  Requires:
    1. "Signature and comment signature verified" confirmation line.
    2. "Trusted comment: gram <version> official release" (blocks replay of
       announcements or non-release signatures).
    3. Semver(<version>) >= Semver(GRAM_MIN_RELEASE_VERSION) (blocks signed
       rollback / downgrade attacks from a compromised release host). }
function VerifyTrustedCommentVersion(const VerifyLines: TArrayOfString; var SignedVer, ErrMsg: String): Boolean;
var
  I, Cmp: Integer;
  PrefixTc, PrefixGram, SuffixRel: String;
  Line, CommentText, VerToken: String;
  SawVerified, SawTrustedComment: Boolean;
begin
  Result := False;
  SignedVer := '';
  ErrMsg := '';
  PrefixTc := 'Trusted comment: ';
  PrefixGram := 'gram ';
  SuffixRel := ' official release';
  SawVerified := False;
  SawTrustedComment := False;
  CommentText := '';

  for I := 0 to GetArrayLength(VerifyLines) - 1 do
  begin
    Line := Trim(VerifyLines[I]);
    if Line = 'Signature and comment signature verified' then
      SawVerified := True
    else if Copy(Line, 1, Length(PrefixTc)) = PrefixTc then
    begin
      CommentText := Trim(Copy(Line, Length(PrefixTc) + 1, Length(Line) - Length(PrefixTc)));
      SawTrustedComment := True;
    end;
  end;

  if (not SawVerified) or (not SawTrustedComment) then
  begin
    ErrMsg :=
      'SECURITY ALERT: Minisign 2 output did not contain a verified trusted comment.' + #13#10 +
      'Refusing to install without verified release version metadata.';
    Exit;
  end;

  if (Copy(CommentText, 1, Length(PrefixGram)) <> PrefixGram) or
     (Copy(CommentText, Length(CommentText) - Length(SuffixRel) + 1, Length(SuffixRel)) <> SuffixRel) then
  begin
    ErrMsg :=
      'SECURITY ALERT: ROLLBACK / DOMAIN MISMATCH in signed manifest!' + #13#10 + #13#10 +
      'Expected trusted comment format: "gram v<version> official release"' + #13#10 +
      'Received trusted comment:        "' + CommentText + '"' + #13#10 + #13#10 +
      'Installation has been ABORTED and NO files were installed.';
    Exit;
  end;

  VerToken := Trim(Copy(
    CommentText,
    Length(PrefixGram) + 1,
    Length(CommentText) - Length(PrefixGram) - Length(SuffixRel)
  ));
  if (VerToken = '') or (Pos(' ', VerToken) > 0) then
  begin
    ErrMsg :=
      'SECURITY ALERT: Malformed version token in signed trusted comment: "' + CommentText + '".' + #13#10 +
      'Installation has been ABORTED and NO files were installed.';
    Exit;
  end;

  SignedVer := VerToken;
  if not CompareSemver(SignedVer, GRAM_MIN_RELEASE_VERSION, Cmp) then
  begin
    ErrMsg :=
      'SECURITY ALERT: Unparseable release version in signed trusted comment ("' + SignedVer +
      '"). Minimum required version: ' + GRAM_MIN_RELEASE_VERSION + '.' + #13#10 +
      'Installation has been ABORTED and NO files were installed.';
    Exit;
  end;

  if Cmp < 0 then
  begin
    ErrMsg :=
      'SECURITY ALERT: ROLLBACK / DOWNGRADE ATTACK BLOCKED!' + #13#10 + #13#10 +
      'The SLH-DSA signature on SHA256SUMS is cryptographically valid, but it signs an OLDER release:' + #13#10 +
      '  Signed manifest version: ' + SignedVer + #13#10 +
      '  Minimum required version: ' + GRAM_MIN_RELEASE_VERSION + #13#10 + #13#10 +
      'A compromised release host may be attempting a downgrade attack to a vulnerable release.' + #13#10 +
      'Installation has been ABORTED and NO files were installed.';
    Exit;
  end;

  Log('Verified signed release version ' + SignedVer + ' (>= minimum ' + GRAM_MIN_RELEASE_VERSION + ').');
  Result := True;
end;

{ Fail-closed SLH-DSA Minisign 2 verification of SHA256SUMS against SHA256SUMS.minisig2,
  including trusted-comment version rollback/downgrade protection. }
function VerifySha256SumsWithMinisign(const SumsPath, SigPath: String; var ErrMsg: String): Boolean;
var
  MinisignExe, VerifyOutPath, VerifyCmdPath, CmdBody, SignedVer: String;
  VerifyLines: TArrayOfString;
  ResultCode: Integer;
begin
  Result := False;
  ErrMsg := '';

  if (GRAM_RELEASE_PUBKEY = '') or (GRAM_RELEASE_PUBKEY = GRAM_PLACEHOLDER_PUBKEY) then
  begin
    ErrMsg := 'This installer was built with a placeholder public key and cannot verify official releases. Rebuild with /DGramReleasePubKey=U0...';
    Exit;
  end;

  if (Copy(GRAM_RELEASE_PUBKEY, 1, 2) <> 'U0') or (not IsSafePubKeyChars(GRAM_RELEASE_PUBKEY)) then
  begin
    ErrMsg := 'Configured release key is not a valid Minisign 2 SLH-DSA public key (must start with U0). Refusing to verify.';
    Exit;
  end;

  try
    ExtractTemporaryFile('minisign.exe');
  except
    ErrMsg := 'Failed to extract bundled minisign.exe verifier to protected temporary directory.';
    Exit;
  end;

  MinisignExe := ExpandConstant('{tmp}\minisign.exe');
  VerifyOutPath := ExpandConstant('{tmp}\minisign-verify.out');
  VerifyCmdPath := ExpandConstant('{tmp}\minisign-verify.cmd');
  DeleteFile(VerifyOutPath);
  DeleteFile(VerifyCmdPath);

  CmdBody :=
    '@echo off' + #13#10 +
    '"' + MinisignExe + '" -Vm "' + SumsPath + '" -x "' + SigPath + '" -P "' + GRAM_RELEASE_PUBKEY + '" > "' + VerifyOutPath + '" 2>&1' + #13#10 +
    'exit /b %ERRORLEVEL%' + #13#10;

  if not SaveStringToFile(VerifyCmdPath, CmdBody, False) then
  begin
    ErrMsg := 'Failed to stage temporary verifier helper in protected temporary directory.';
    Exit;
  end;

  Log('Verifying SHA256SUMS with Minisign 2 (SLH-DSA) + rollback guard...');

  if not Exec(ExpandConstant('{cmd}'), '/C "' + VerifyCmdPath + '"', ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    DeleteFile(VerifyCmdPath);
    DeleteFile(VerifyOutPath);
    ErrMsg := 'Failed to execute bundled minisign.exe verifier.';
    Exit;
  end;
  DeleteFile(VerifyCmdPath);

  if ResultCode <> 0 then
  begin
    DeleteFile(VerifyOutPath);
    DeleteFile(SumsPath);
    DeleteFile(SigPath);
    ErrMsg :=
      'SECURITY ALERT: Post-quantum SLH-DSA signature verification FAILED for SHA256SUMS!' + #13#10 + #13#10 +
      'The release server, network connection, or SHA256SUMS manifest may have been tampered with or compromised.' + #13#10 +
      'Installation has been ABORTED and NO files were installed.';
    Exit;
  end;

  if not LoadStringsFromFile(VerifyOutPath, VerifyLines) then
  begin
    DeleteFile(VerifyOutPath);
    DeleteFile(SumsPath);
    DeleteFile(SigPath);
    ErrMsg := 'Minisign 2 verification output could not be read for trusted-comment version check.';
    Exit;
  end;
  DeleteFile(VerifyOutPath);

  if not VerifyTrustedCommentVersion(VerifyLines, SignedVer, ErrMsg) then
  begin
    DeleteFile(SumsPath);
    DeleteFile(SigPath);
    Exit;
  end;

  if not LoadStringsFromFile(SumsPath, VerifiedSumsLines) then
  begin
    ErrMsg := 'Verified SHA256SUMS could not be read from temporary storage.';
    Exit;
  end;

  VerifiedManifestReady := True;
  Result := True;
end;

function DownloadAndVerifyManifest(const BaseUrl: String; var ErrMsg: String): Boolean;
var
  SumsPath, SigPath: String;
begin
  Result := False;
  ErrMsg := '';
  VerifiedManifestReady := False;

  SumsPath := ExpandConstant('{tmp}\SHA256SUMS');
  SigPath := ExpandConstant('{tmp}\SHA256SUMS.minisig2');
  DeleteFile(SumsPath);
  DeleteFile(SigPath);

  DownloadPage.Clear;
  DownloadPage.Add(BaseUrl + '/SHA256SUMS', 'SHA256SUMS', '');
  DownloadPage.Add(BaseUrl + '/SHA256SUMS.minisig2', 'SHA256SUMS.minisig2', '');
  DownloadPage.Show;
  try
    try
      DownloadPage.Download;
    except
      if DownloadPage.AbortedByUser then
        ErrMsg := 'Download cancelled by user.'
      else
        ErrMsg := 'Failed to download SHA256SUMS / SHA256SUMS.minisig2 from ' + BaseUrl + ': ' + GetExceptionMessage;
      Exit;
    end;
  finally
    DownloadPage.Hide;
  end;

  Result := VerifySha256SumsWithMinisign(SumsPath, SigPath, ErrMsg);
end;

function VerifyFileSha256(const FilePath, ExpectedHash, DisplayName: String; var ErrMsg: String): Boolean;
var
  ActualHash: String;
begin
  Result := False;
  if not FileExists(FilePath) then
  begin
    ErrMsg := 'Expected binary not found after download/build: ' + DisplayName;
    Exit;
  end;
  ActualHash := Lowercase(GetSHA256OfFile(FilePath));
  if ActualHash <> Lowercase(ExpectedHash) then
  begin
    DeleteFile(FilePath);
    ErrMsg :=
      'SECURITY ALERT: SHA-256 checksum mismatch for ' + DisplayName + '!' + #13#10 + #13#10 +
      'Expected: ' + Lowercase(ExpectedHash) + #13#10 +
      'Actual:   ' + ActualHash + #13#10 + #13#10 +
      'The downloaded binary was rejected and deleted. NO files were installed.';
    Exit;
  end;
  Result := True;
end;

function PrepareFastInstall(var ErrMsg: String): Boolean;
var
  BaseUrl: String;
  NeedGui, NeedCli, NeedMiner: Boolean;
  HashGui, HashCli, HashMiner: String;
begin
  Result := False;
  VerifiedGuiPath := '';
  VerifiedCliPath := '';
  VerifiedMinerPath := '';

  NeedGui := WizardIsComponentSelected('gui');
  NeedCli := WizardIsComponentSelected('cli');
  NeedMiner := WizardIsComponentSelected('miner');

  if (not NeedGui) and (not NeedCli) and (not NeedMiner) then
  begin
    ErrMsg := 'Select at least one Gram component to install.';
    Exit;
  end;

  BaseUrl := GetEffectiveReleaseUrl;

  { STEP 1: Download & cryptographically verify SHA256SUMS with SLH-DSA FIRST. }
  if not DownloadAndVerifyManifest(BaseUrl, ErrMsg) then
    Exit;

  { STEP 2: Confirm every selected binary has a valid entry in verified SHA256SUMS. }
  if NeedGui and (not LookupExpectedSha256('gram-gui-v1.exe', HashGui)) then
  begin
    ErrMsg := 'Verified SHA256SUMS does not contain a valid SHA-256 entry for gram-gui-v1.exe.';
    Exit;
  end;
  if NeedCli and (not LookupExpectedSha256('gram-cli-v1.exe', HashCli)) then
  begin
    ErrMsg := 'Verified SHA256SUMS does not contain a valid SHA-256 entry for gram-cli-v1.exe.';
    Exit;
  end;
  if NeedMiner and (not LookupExpectedSha256('gram-miner.exe', HashMiner)) then
  begin
    ErrMsg := 'Verified SHA256SUMS does not contain a valid SHA-256 entry for gram-miner.exe.';
    Exit;
  end;

  // STEP 3: Download ONLY the selected binaries into protected temp dir with expected SHA-256 checks.
  DownloadPage.Clear;
  if NeedGui then
    DownloadPage.Add(BaseUrl + '/gram-gui-v1.exe', 'gram-gui-v1.exe', HashGui);
  if NeedCli then
    DownloadPage.Add(BaseUrl + '/gram-cli-v1.exe', 'gram-cli-v1.exe', HashCli);
  if NeedMiner then
    DownloadPage.Add(BaseUrl + '/gram-miner.exe', 'gram-miner.exe', HashMiner);

  DownloadPage.Show;
  try
    try
      DownloadPage.Download;
    except
      if DownloadPage.AbortedByUser then
        ErrMsg := 'Binary download cancelled by user.'
      else
        ErrMsg := 'SECURITY ALERT or Download Failure: ' + GetExceptionMessage + #13#10 +
                  'No files were installed.';
      Exit;
    end;
  finally
    DownloadPage.Hide;
  end;

  { STEP 4: Independent explicit GetSHA256OfFile cross-check before installing anything. }
  if NeedGui then
  begin
    VerifiedGuiPath := ExpandConstant('{tmp}\gram-gui-v1.exe');
    if not VerifyFileSha256(VerifiedGuiPath, HashGui, 'gram-gui-v1.exe', ErrMsg) then
      Exit;
  end;
  if NeedCli then
  begin
    VerifiedCliPath := ExpandConstant('{tmp}\gram-cli-v1.exe');
    if not VerifyFileSha256(VerifiedCliPath, HashCli, 'gram-cli-v1.exe', ErrMsg) then
      Exit;
  end;
  if NeedMiner then
  begin
    VerifiedMinerPath := ExpandConstant('{tmp}\gram-miner.exe');
    if not VerifyFileSha256(VerifiedMinerPath, HashMiner, 'gram-miner.exe', ErrMsg) then
      Exit;
  end;

  Result := True;
end;

function ToolAvailable(const ExeName, TestArgs: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExeName, TestArgs, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

function PrepareSourceBuild(var ErrMsg: String): Boolean;
var
  NeedGui, NeedCli, NeedMiner: Boolean;
  RepoUrl, SrcDir, ScriptPath, BuildCmd, Packages: String;
  ResultCode: Integer;
  BaseUrl, ManifestErr, ExpectedHash: String;
  HasManifest: Boolean;
begin
  Result := False;
  VerifiedGuiPath := '';
  VerifiedCliPath := '';
  VerifiedMinerPath := '';

  NeedGui := WizardIsComponentSelected('gui');
  NeedCli := WizardIsComponentSelected('cli');
  NeedMiner := WizardIsComponentSelected('miner');

  if (not NeedGui) and (not NeedCli) and (not NeedMiner) then
  begin
    ErrMsg := 'Select at least one Gram component to build.';
    Exit;
  end;

  if not ToolAvailable('git.exe', '--version') then
  begin
    ErrMsg :=
      'Build From Source requires Git for Windows (git.exe on PATH).' + #13#10 +
      'Install Git from https://git-scm.com/download/win or switch to Fast Install (Verified Binaries).';
    Exit;
  end;

  if not ToolAvailable('cargo.exe', '--version') then
  begin
    ErrMsg :=
      'Build From Source requires the Rust toolchain (cargo.exe on PATH).' + #13#10 +
      'Install Rust via https://rustup.rs or switch to Fast Install (Verified Binaries).';
    Exit;
  end;

  { Optionally fetch and SLH-DSA verify SHA256SUMS so locally built binaries can be
    cross-checked for reproducibility when online. }
  BaseUrl := GetEffectiveReleaseUrl;
  HasManifest := DownloadAndVerifyManifest(BaseUrl, ManifestErr);
  if not HasManifest then
    Log('Optional SHA256SUMS manifest check skipped/unavailable in source mode: ' + ManifestErr);

  RepoUrl := GetEffectiveRepoUrl;
  SrcDir := ExpandConstant('{tmp}\gram-src');
  Packages := '';
  if NeedGui then Packages := Packages + ' -p gram-gui-v1';
  if NeedCli then Packages := Packages + ' -p gram-cli-v1';
  if NeedMiner then Packages := Packages + ' -p gram-miner';

  ScriptPath := ExpandConstant('{tmp}\gram-source-build.cmd');
  BuildCmd :=
    '@echo off' + #13#10 +
    'setlocal enabledelayedexpansion' + #13#10 +
    'set SOURCE_DATE_EPOCH=1767225600' + #13#10 +
    'set CARGO_INCREMENTAL=0' + #13#10 +
    'set LC_ALL=C' + #13#10 +
    'set TZ=UTC' + #13#10 +
    'if exist "' + SrcDir + '" rmdir /s /q "' + SrcDir + '"' + #13#10 +
    'git clone --depth 1 --branch "' + GRAM_RELEASE_TAG + '" "' + RepoUrl + '" "' + SrcDir + '"' + #13#10 +
    'if errorlevel 1 exit /b 10' + #13#10 +
    'cd /d "' + SrcDir + '"' + #13#10 +
    'set "RUSTFLAGS=--remap-path-prefix=%USERPROFILE%=/home --remap-path-prefix=%CD%=/gram -Cstrip=symbols"' + #13#10 +
    'cargo build --release --locked -j 4' + Packages + #13#10 +
    'if errorlevel 1 exit /b 11' + #13#10 +
    'exit /b 0' + #13#10;

  if not SaveStringToFile(ScriptPath, BuildCmd, False) then
  begin
    ErrMsg := 'Failed to stage local source build script in temporary directory.';
    Exit;
  end;

  if not Exec(ExpandConstant('{cmd}'), '/C "' + ScriptPath + '"', ExpandConstant('{tmp}'), SW_SHOW, ewWaitUntilTerminated, ResultCode) then
  begin
    ErrMsg := 'Failed to launch source build command shell.';
    Exit;
  end;

  if ResultCode <> 0 then
  begin
    ErrMsg := 'Local reproducible build failed (exit code ' + IntToStr(ResultCode) + '). Ensure tag ' + GRAM_RELEASE_TAG + ' exists and Rust toolchain matches rust-toolchain.toml.';
    Exit;
  end;

  if NeedGui then
  begin
    VerifiedGuiPath := SrcDir + '\target\release\gram-gui-v1.exe';
    if not FileExists(VerifiedGuiPath) then
    begin
      ErrMsg := 'Source build succeeded but gram-gui-v1.exe was not produced.';
      Exit;
    end;
    if HasManifest and LookupExpectedSha256('gram-gui-v1.exe', ExpectedHash) then
    begin
      if not VerifyFileSha256(VerifiedGuiPath, ExpectedHash, 'gram-gui-v1.exe (reproducible build)', ErrMsg) then
        Exit;
    end;
  end;
  if NeedCli then
  begin
    VerifiedCliPath := SrcDir + '\target\release\gram-cli-v1.exe';
    if not FileExists(VerifiedCliPath) then
    begin
      ErrMsg := 'Source build succeeded but gram-cli-v1.exe was not produced.';
      Exit;
    end;
    if HasManifest and LookupExpectedSha256('gram-cli-v1.exe', ExpectedHash) then
    begin
      if not VerifyFileSha256(VerifiedCliPath, ExpectedHash, 'gram-cli-v1.exe (reproducible build)', ErrMsg) then
        Exit;
    end;
  end;
  if NeedMiner then
  begin
    VerifiedMinerPath := SrcDir + '\target\release\gram-miner.exe';
    if not FileExists(VerifiedMinerPath) then
    begin
      ErrMsg := 'Source build succeeded but gram-miner.exe was not produced.';
      Exit;
    end;
    if HasManifest and LookupExpectedSha256('gram-miner.exe', ExpectedHash) then
    begin
      if not VerifyFileSha256(VerifiedMinerPath, ExpectedHash, 'gram-miner.exe (reproducible build)', ErrMsg) then
        Exit;
    end;
  end;

  Result := True;
end;

procedure WriteEcosystemToml;
var
  AppDir, OutPath, NetName, ComponentsList: String;
  Lines: TArrayOfString;
begin
  AppDir := ExpandConstant('{app}');
  OutPath := AddBackslash(AppDir) + 'ecosystem.toml';
  NetName := GetSelectedNetwork;

  ComponentsList := '';
  if WizardIsComponentSelected('gui') then
    ComponentsList := '"gui"';
  if WizardIsComponentSelected('cli') then
  begin
    if ComponentsList <> '' then ComponentsList := ComponentsList + ', ';
    ComponentsList := ComponentsList + '"cli"';
  end;
  if WizardIsComponentSelected('miner') then
  begin
    if ComponentsList <> '' then ComponentsList := ComponentsList + ', ';
    ComponentsList := ComponentsList + '"miner"';
  end;

  SetArrayLength(Lines, 8);
  Lines[0] := '# Generated by Gram-Setup.exe (Phase V1-6d SLH-DSA verified installer)';
  Lines[1] := 'installed_version = "' + EscapeTomlString(GRAM_RELEASE_TAG) + '"';
  Lines[2] := 'install_dir = "' + EscapeTomlString(AppDir) + '"';
  Lines[3] := 'default_network = "' + NetName + '"';
  Lines[4] := 'default_connection_mode = "local"';
  Lines[5] := 'installed_components = [' + ComponentsList + ']';
  Lines[6] := 'release_pubkey_fingerprint = "' + GRAM_RELEASE_PUBKEY_FP + '"';
  Lines[7] := 'bootstrap_peers = []';

  if not SaveStringsToUTF8FileWithoutBOM(OutPath, Lines, False) then
    Log('Warning: could not write ecosystem.toml to ' + OutPath);
end;

function PathContainsDir(const PathVal, DirToFind: String): Boolean;
var
  NormPath, NormDir: String;
begin
  NormPath := ';' + Lowercase(PathVal) + ';';
  NormDir := ';' + Lowercase(RemoveBackslashUnlessRoot(DirToFind)) + ';';
  Result := (Pos(NormDir, NormPath) > 0) or (Pos(';' + Lowercase(AddBackslash(DirToFind)) + ';', NormPath) > 0);
end;

procedure AddDirToUserPath(const DirToAdd: String);
var
  OldPath, NewPath, CleanDir: String;
begin
  CleanDir := RemoveBackslashUnlessRoot(DirToAdd);
  if not RegQueryStringValue(HKEY_CURRENT_USER, ENV_REG_KEY, 'Path', OldPath) then
    OldPath := '';
  if PathContainsDir(OldPath, CleanDir) then
    Exit;
  if (OldPath <> '') and (Copy(OldPath, Length(OldPath), 1) <> ';') then
    NewPath := OldPath + ';' + CleanDir
  else
    NewPath := OldPath + CleanDir;
  RegWriteExpandStringValue(HKEY_CURRENT_USER, ENV_REG_KEY, 'Path', NewPath);
end;

procedure RemoveDirFromUserPath(const DirToRemove: String);
var
  OldPath, Remaining, Entry, NewPath, TargetA, TargetB: String;
  SepPos: Integer;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, ENV_REG_KEY, 'Path', OldPath) then
    Exit;
  TargetA := Lowercase(RemoveBackslashUnlessRoot(DirToRemove));
  TargetB := Lowercase(AddBackslash(DirToRemove));
  Remaining := OldPath;
  NewPath := '';

  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if (Trim(Entry) <> '') and
       (Lowercase(Entry) <> TargetA) and
       (Lowercase(Entry) <> TargetB) then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Entry;
    end;
  end;

  RegWriteExpandStringValue(HKEY_CURRENT_USER, ENV_REG_KEY, 'Path', NewPath);
end;

procedure InitializeWizard;
begin
  ModePage := CreateInputOptionPage(
    wpWelcome,
    'Choose Installation Mode',
    'How should Gram binaries be obtained and verified?',
    'Fast Install verifies official releases with post-quantum SLH-DSA (Minisign 2) and SHA-256 before installing any binary.',
    True,
    False
  );
  ModePage.Add('Fast Install (Verified Binaries — Recommended)');
  ModePage.Add('Build From Source (Local Reproducible Build via git + cargo)');
  if Lowercase(Trim(ExpandConstant('{param:MODE|}'))) = 'source' then
    ModePage.SelectedValueIndex := 1
  else
    ModePage.SelectedValueIndex := 0;

  NetworkPage := CreateInputOptionPage(
    ModePage.ID,
    'Default Network Selection',
    'Select the initial Gram network written to ecosystem.toml',
    'You can switch networks or configure remote nodes inside Gram Desktop Wallet at any time.',
    True,
    False
  );
  NetworkPage.Add('Mainnet (Default production network)');
  NetworkPage.Add('Testnet (Public test network)');
  if Lowercase(Trim(ExpandConstant('{param:NETWORK|}'))) = 'testnet' then
    NetworkPage.SelectedValueIndex := 1
  else
    NetworkPage.SelectedValueIndex := 0;

  DownloadPage := CreateDownloadPage(
    'Downloading & Verifying Gram Release',
    'Verifying SLH-DSA Minisign 2 signature and SHA-256 checksums...',
    nil
  );
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  ErrMsg: String;
begin
  if CurPageID = wpReady then
  begin
    if IsSourceBuildMode then
      Result := PrepareSourceBuild(ErrMsg)
    else
      Result := PrepareFastInstall(ErrMsg);

    if not Result then
      SuppressibleMsgBox(ErrMsg, mbCriticalError, MB_OK, IDOK);
  end else
    Result := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir: String;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := ExpandConstant('{app}');
    ForceDirectories(AppDir);

    if (VerifiedGuiPath <> '') and FileExists(VerifiedGuiPath) then
      CopyFile(VerifiedGuiPath, AddBackslash(AppDir) + 'gram-gui-v1.exe', False);
    if (VerifiedCliPath <> '') and FileExists(VerifiedCliPath) then
      CopyFile(VerifiedCliPath, AddBackslash(AppDir) + 'gram-cli-v1.exe', False);
    if (VerifiedMinerPath <> '') and FileExists(VerifiedMinerPath) then
      CopyFile(VerifiedMinerPath, AddBackslash(AppDir) + 'gram-miner.exe', False);

    WriteEcosystemToml;

    if WizardIsTaskSelected('addtopath') then
      AddDirToUserPath(AppDir);
  end;
end;

function HasUninstallFlag(const FlagName: String): Boolean;
var
  I: Integer;
  Arg: String;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    Arg := Uppercase(Trim(ParamStr(I)));
    if (Arg = Uppercase(FlagName)) or (Copy(Arg, 1, Length(FlagName) + 1) = Uppercase(FlagName) + '=') then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  UserDataDir: String;
  ExplicitPurge: Boolean;
  WarnText: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RemoveDirFromUserPath(ExpandConstant('{app}'));

    { SAFE UNINSTALL: NEVER delete %APPDATA%\Gram by default.
      Only prompt if the user explicitly passed /DELETEUSERDATA or /PURGEUSERDATA,
      and default strictly to NO (preserving funds in silent/non-interactive runs). }
    ExplicitPurge :=
      HasUninstallFlag('/DELETEUSERDATA') or
      HasUninstallFlag('/PURGEUSERDATA');

    UserDataDir := ExpandConstant('{userappdata}\Gram');
    if ExplicitPurge and DirExists(UserDataDir) then
    begin
      WarnText :=
        'DANGER: PERMANENT LOSS OF FUNDS WARNING' + #13#10 + #13#10 +
        'You requested deletion of your Gram user data folder:' + #13#10 +
        '  ' + UserDataDir + #13#10 + #13#10 +
        'This folder contains your encrypted wallet files (wallet.redb, wallet.redb.keys) and local blockchain state.' + #13#10 +
        'Deleting these files without a verified backup of your 25-word recovery seed will PERMANENTLY DESTROY YOUR FUNDS.' + #13#10 + #13#10 +
        'Are you absolutely sure you want to permanently delete ' + UserDataDir + '?';
      if SuppressibleMsgBox(WarnText, mbCriticalError, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
        DelTree(UserDataDir, True, True, True);
    end;
  end;
end;
