# release.ps1 — build both binaries, tag, and publish a GitHub release
# Usage:  .\scripts\release.ps1 v1.2.3 ["Release notes here"]
#
# Release notes: the given text, else the version's section of CHANGELOG.md. A "## Unreleased"
# heading there is renamed to the version in the bump commit.
#
# Requires: gh CLI authenticated, WSL2 with build-linux.sh dependencies available

param(
    [Parameter(Mandatory)][string]$Version,
    [string]$Notes = ""
)

$ErrorActionPreference = "Stop"
$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
Set-Location $ProjectRoot

# Validate version format
if ($Version -notmatch '^v\d+\.\d+\.\d+$') {
    Write-Error "Version must be in the form v1.2.3"
    exit 1
}

# Ensure no uncommitted changes (untracked files are fine)
$status = git status --porcelain | Where-Object { $_ -notmatch '^\?\?' }
if ($status) {
    Write-Error "Working tree has uncommitted changes. Commit or stash first.`n$status"
    exit 1
}

# Ensure tag doesn't already exist
if (git tag -l $Version) {
    Write-Error "Tag $Version already exists."
    exit 1
}

$WinBin       = Join-Path $ProjectRoot "dist\windows\stealthops.exe"
$LinuxBin     = Join-Path $ProjectRoot "dist\linux\stealthops"
$WinUpload    = Join-Path $ProjectRoot "dist\stealthops-windows-x64.exe"
$LinuxUpload  = Join-Path $ProjectRoot "dist\stealthops-linux-x64"
$ChecksumFile = Join-Path $ProjectRoot "dist\checksums.txt"

# Locate gh CLI (check PATH, then common install locations)
$GhExe = (Get-Command gh -ErrorAction SilentlyContinue)?.Source
if (-not $GhExe) {
    foreach ($candidate in @(
        "C:\Program Files\GitHub CLI\gh.exe",
        "$env:LOCALAPPDATA\Programs\GitHub CLI\gh.exe",
        "$env:ProgramFiles\GitHub CLI\gh.exe"
    )) {
        if (Test-Path $candidate) { $GhExe = $candidate; break }
    }
}
if (-not $GhExe) {
    Write-Error ("gh CLI not found. Install from https://cli.github.com/ then run:`n" +
        "  gh release create $Version --title 'StealthOps $Version' ``
        --notes 'StealthOps $Version' ``
        '${WinBin}#stealthops-windows-x64.exe' ``
        '${LinuxBin}#stealthops-linux-x64'")
    exit 1
}

# ── Stamp version ────────────────────────────────────────────────────────────
$VersionNum = $Version.TrimStart("v")
$VersionFile = Join-Path $ProjectRoot "stealthops\_version.py"
$Stamp = "__version__ = `"$VersionNum`""
if ((Get-Content $VersionFile -Raw).Trim() -eq $Stamp) {
    # Re-run after a failed build: the bump commit is already there.
    Write-Host "Version already stamped as $VersionNum, skipping bump commit"
} else {
    Set-Content $VersionFile "$Stamp`n"
    git add "stealthops/_version.py"
    $ChangelogFile = Join-Path $ProjectRoot "CHANGELOG.md"
    if (Test-Path $ChangelogFile) {
        $Log = Get-Content $ChangelogFile -Raw
        $Heading = '(?m)^## ' + [regex]::Escape($Version) + '[ \t]*\r?$'
        if ($Log -notmatch $Heading -and $Log -match '(?m)^## Unreleased[ \t]*\r?$') {
            $Log = ([regex]'(?m)^## Unreleased[ \t]*(?=\r?$)').Replace($Log, "## $Version", 1)
            [System.IO.File]::WriteAllText($ChangelogFile, $Log)
            git add "CHANGELOG.md"
        }
    }
    git commit -m "Bump version to $Version"
    git push
}

# A binary left over from an earlier build must never be published as this one:
# remove both before building, then require each to report this version.
Remove-Item $WinBin, $LinuxBin -Force -ErrorAction SilentlyContinue
function Assert-BinaryVersion {
    param([string]$Label, [string[]]$Command)
    $Out = (& $Command[0] $Command[1..($Command.Count - 1)] 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $Out -notmatch "(^|\s)StealthOps $([regex]::Escape($VersionNum))$") {
        Write-Error "$Label binary reports '$Out', expected 'StealthOps $VersionNum' -- not releasing"
        exit 1
    }
    Write-Host "  $Label binary: $Out" -ForegroundColor Green
}

# ── Build Windows ────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "=== Building Windows EXE ===" -ForegroundColor Cyan
& "$ScriptDir\build.ps1"
if (-not (Test-Path $WinBin)) { Write-Error "Windows build failed — $WinBin not found"; exit 1 }
Assert-BinaryVersion "Windows" @($WinBin, "--version")

# ── Build Linux ──────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "=== Building Linux binary (via WSL) ===" -ForegroundColor Cyan
wsl bash scripts/build-linux.sh
if ($LASTEXITCODE -ne 0) { Write-Error "Linux build failed (exit $LASTEXITCODE)"; exit 1 }
if (-not (Test-Path $LinuxBin)) { Write-Error "Linux build failed — $LinuxBin not found"; exit 1 }
Assert-BinaryVersion "Linux" @("wsl", "--", "./dist/linux/stealthops", "--version")

# ── Checksums ────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "=== Generating checksums ===" -ForegroundColor Cyan
Copy-Item $WinBin   $WinUpload   -Force
Copy-Item $LinuxBin $LinuxUpload -Force
$WinHash   = (Get-FileHash $WinUpload   -Algorithm SHA256).Hash.ToLower()
$LinuxHash = (Get-FileHash $LinuxUpload -Algorithm SHA256).Hash.ToLower()
"$WinHash  stealthops-windows-x64.exe`n$LinuxHash  stealthops-linux-x64" | Set-Content $ChecksumFile
Write-Host "  $WinHash  stealthops-windows-x64.exe"
Write-Host "  $LinuxHash  stealthops-linux-x64"

$CaseTemplate = Join-Path $ProjectRoot "stealthops\resources\investigation\CLAUDE.md"
if (-not (Test-Path $CaseTemplate)) { Write-Error "Investigation template missing: $CaseTemplate"; exit 1 }

# ── Tag and release ──────────────────────────────────────────────────────────
Write-Host ""
Write-Host "=== Creating release $Version ===" -ForegroundColor Cyan

git tag $Version
git push origin $Version

$InstallLine      = "irm https://github.com/presack/StealthOps/releases/latest/download/install.ps1 | iex"
$LinuxInstallLine = "curl -fsSL https://github.com/presack/StealthOps/releases/latest/download/install.sh | bash"
# Notes: the given text, else this version's CHANGELOG.md section (up to the next "## " heading).
if (-not $Notes) {
    $ChangelogFile = Join-Path $ProjectRoot "CHANGELOG.md"
    if (Test-Path $ChangelogFile) {
        $Pattern = '(?ms)^## ' + [regex]::Escape($Version) + '[ \t]*\r?\n(.*?)(?=^## |\z)'
        $Match = [regex]::Match((Get-Content $ChangelogFile -Raw), $Pattern)
        if ($Match.Success) { $Notes = $Match.Groups[1].Value.Trim() }
    }
}
$Summary = if ($Notes) { "$Notes`n`n---`n" } else { "" }
$ReleaseNotes = @"
$Summary
StealthOps ${Version}: privacy-first infrastructure investigation for threat intel and incident response. Tor wherever the target could see you.

**Install (Windows — no admin required)**

Open PowerShell and run:

``````powershell
$InstallLine
``````

**Install (Linux x86_64)**

``````bash
$LinuxInstallLine
``````

**Install (any platform with Python 3.12+)**

``````bash
pipx install git+https://github.com/presack/StealthOps
``````

**Downloads**
- ``stealthops-windows-x64.exe`` — Windows x64
- ``stealthops-linux-x64`` — Linux x64 (glibc)
- ``CLAUDE.md`` — investigation template for Claude Code (``stealthops new-case <folder>`` writes the same file)

Full changelog: [CHANGELOG.md](https://github.com/presack/StealthOps/blob/main/CHANGELOG.md)
"@

$InstallPs1 = Join-Path $ProjectRoot "scripts\install.ps1"
$InstallSh  = Join-Path $ProjectRoot "scripts\install.sh"

& $GhExe release create $Version `
    --title "StealthOps $Version" `
    --notes $ReleaseNotes `
    $WinUpload `
    $LinuxUpload `
    "$ChecksumFile#checksums.txt" `
    "$InstallPs1#install.ps1" `
    "$InstallSh#install.sh" `
    "$CaseTemplate#CLAUDE.md"

Write-Host ""
Write-Host "Release $Version published." -ForegroundColor Green
& $GhExe release view $Version --web
