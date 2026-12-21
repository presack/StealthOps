# StealthOps installer for Windows (+ WSL2)
# Usage: irm https://github.com/presack/StealthOps/releases/latest/download/install.ps1 | iex

[CmdletBinding()]
param(
    [string]$Version = "",   # pin to a specific tag e.g. "v1.0.4"; default = latest
    [switch]$NoWsl,          # skip WSL2 Linux binary setup
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\StealthOps")
)

$ErrorActionPreference = "Stop"
$Repo = "presack/StealthOps"

function Write-Step { param([string]$Msg) Write-Host "  $Msg" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Msg) Write-Host "  + $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "  ! $Msg" -ForegroundColor Yellow }

Write-Host ""
Write-Host "  StealthOps Installer" -ForegroundColor White
Write-Host ("  " + "-" * 38)
Write-Host ""

# Fetch release metadata
$ApiBase = "https://api.github.com/repos/$Repo/releases"
$ApiUrl  = if ($Version) { "$ApiBase/tags/$Version" } else { "$ApiBase/latest" }

Write-Step "Fetching release info..."
try {
    $Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{ "User-Agent" = "StealthOps-Installer" }
} catch {
    Write-Host "  ERROR: Could not reach GitHub API. Check network and try again." -ForegroundColor Red
    exit 1
}

$Tag    = $Release.tag_name
$Assets = @{}
foreach ($a in $Release.assets) { $Assets[$a.name] = $a }
Write-Ok "Release: $Tag"

# Resolve asset URLs
$WinAsset      = "stealthops-windows-x64.exe"
$LinuxAsset    = "stealthops-linux-x64"
$ChecksumAsset = "checksums.txt"

if (-not $Assets.ContainsKey($WinAsset)) {
    Write-Host "  ERROR: Windows binary '$WinAsset' not found in release $Tag." -ForegroundColor Red
    exit 1
}

$WinUrl      = $Assets[$WinAsset].browser_download_url
$LinuxUrl    = if ($Assets.ContainsKey($LinuxAsset))    { $Assets[$LinuxAsset].browser_download_url }    else { $null }
$ChecksumUrl = if ($Assets.ContainsKey($ChecksumAsset)) { $Assets[$ChecksumAsset].browser_download_url } else { $null }

# Download and parse checksums
# Fail closed: without a published checksum for a binary, nothing is installed.
$Checksums = @{}
if (-not $ChecksumUrl) {
    Write-Host "  ERROR: release $Tag has no checksums.txt; refusing to install unverified binaries." -ForegroundColor Red
    exit 1
}
Write-Step "Fetching checksums..."
try {
    $Raw = (Invoke-WebRequest -Uri $ChecksumUrl -UseBasicParsing -Headers @{ "User-Agent" = "StealthOps-Installer" }).Content
    if ($Raw -is [byte[]]) { $Raw = [System.Text.Encoding]::UTF8.GetString($Raw) }
} catch {
    Write-Host "  ERROR: could not download checksums.txt ($_); refusing to install unverified binaries." -ForegroundColor Red
    exit 1
}
foreach ($Line in ($Raw -split "`n")) {
    $Parts = $Line.Trim() -split '\s+'
    if ($Parts.Count -eq 2 -and $Parts[0] -match '^[0-9a-fA-F]{64}$') {
        $Checksums[$Parts[1].TrimStart('*')] = $Parts[0].ToLower()
    }
}

# Helper: download, verify, place
function Install-Asset {
    param([string]$Url, [string]$AssetName, [string]$DestPath)
    $Tmp = "$DestPath.tmp"
    Write-Step "Downloading $AssetName..."
    try {
        Invoke-WebRequest -Uri $Url -OutFile $Tmp -Headers @{ "User-Agent" = "StealthOps-Installer" }
    } catch {
        Write-Host "  ERROR: Download failed for ${AssetName}: $_" -ForegroundColor Red
        if (Test-Path $Tmp) { Remove-Item $Tmp -Force }
        exit 1
    }
    $Expected = $Checksums[$AssetName]
    if (-not $Expected) {
        Remove-Item $Tmp -Force
        Write-Host "  ERROR: checksums.txt has no SHA-256 for $AssetName; nothing installed." -ForegroundColor Red
        exit 1
    }
    $Actual = (Get-FileHash $Tmp -Algorithm SHA256).Hash.ToLower()
    if ($Actual -ne $Expected) {
        Remove-Item $Tmp -Force
        Write-Host "  ERROR: SHA256 mismatch for $AssetName (nothing installed)" -ForegroundColor Red
        Write-Host "    expected: $Expected"
        Write-Host "    got:      $Actual"
        exit 1
    }
    Write-Ok "SHA256 verified"
    Move-Item -Path $Tmp -Destination $DestPath -Force
}

# Create install directory
Write-Step "Installing to $InstallDir ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Install Windows binary
$WinDest = Join-Path $InstallDir "stealthops.exe"
Install-Asset -Url $WinUrl -AssetName $WinAsset -DestPath $WinDest
Write-Ok "stealthops.exe installed"

# Install Linux binary (used by WSL2)
$LinuxDest = $null
if ($LinuxUrl) {
    $LinuxDest = Join-Path $InstallDir "stealthops"
    Install-Asset -Url $LinuxUrl -AssetName $LinuxAsset -DestPath $LinuxDest
    Write-Ok "stealthops (Linux) installed"
} else {
    Write-Warn "Linux binary not found in release $Tag -- skipping"
}

# Add InstallDir to the user PATH registry key (no admin required)
Write-Step "Updating PATH..."
$RegPath     = "HKCU:\Environment"
$CurrentPath = (Get-ItemProperty -Path $RegPath -Name Path -ErrorAction SilentlyContinue).Path
if (-not $CurrentPath) { $CurrentPath = "" }

$AlreadyInRegistry = ($CurrentPath -split ";" | Where-Object { $_ -ieq $InstallDir }).Count -gt 0
if (-not $AlreadyInRegistry) {
    $NewPath = ($CurrentPath.TrimEnd(";") + ";" + $InstallDir).TrimStart(";")
    Set-ItemProperty -Path $RegPath -Name Path -Value $NewPath
    Write-Ok "Added to user PATH (registry)"
} else {
    Write-Ok "Already in user PATH"
}

# Also update the current session so stealthops works immediately without reopening the terminal
$AlreadyInSession = ($env:PATH -split ";" | Where-Object { $_ -ieq $InstallDir }).Count -gt 0
if (-not $AlreadyInSession) {
    $env:PATH = $env:PATH.TrimEnd(";") + ";" + $InstallDir
    Write-Ok "Added to current session PATH"
}

# Broadcast WM_SETTINGCHANGE so other open terminals pick up the registry change
try {
    $sig  = '[DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
    $Type = Add-Type -MemberDefinition $sig -Name WinApi -Namespace Win32 -PassThru -ErrorAction SilentlyContinue
    $result = [UIntPtr]::Zero
    $Type::SendMessageTimeout([IntPtr]0xffff, 0x1a, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$result) | Out-Null
} catch { }

# Installed WSL distros. `wsl -l -q` prints UTF-16 unless WSL_UTF8 is set;
# stripping NULs covers older WSL builds that ignore it. Docker's internal
# distros are not user shells.
function Get-WslDistros {
    $env:WSL_UTF8 = "1"
    $Names = @(wsl -l -q 2>$null | ForEach-Object { ($_ -replace "`0", "").Trim() } |
        Where-Object { $_ -and $_ -notlike "docker-desktop*" })
    return $Names
}

# WSL2: chmod, symlink into ~/.local/bin, ensure ~/.local/bin is in PATH
# (every installed distro, not only the default one)
$WslConfigured = $false
if (-not $NoWsl -and $LinuxDest -and (Get-Command wsl -ErrorAction SilentlyContinue)) {
    Write-Step "Configuring WSL2..."
    $Distros = @(Get-WslDistros)
    if (-not $Distros) { Write-Warn "No WSL distros found -- Linux binary is installed but not linked." }
    foreach ($Distro in $Distros) {
    try {
        # Convert Windows paths to this distro's mount equivalents (automount
        # root can differ per distro via /etc/wsl.conf)
        $WslSrc     = (wsl -d $Distro -- wslpath -u ($LinuxDest -replace '\\', '/')).Trim()
        $WinKeysDir = Join-Path $env:LOCALAPPDATA "StealthOps"
        $WslKeysDir = (wsl -d $Distro -- wslpath -u ($WinKeysDir -replace '\\', '/')).Trim()
        if (-not $WslSrc -or -not $WslKeysDir) { throw "wslpath failed" }

        # `wsl env VAR=val bash -c <script>` does not actually pass VAR into the
        # script's bash environment -- wsl.exe rebuilds the command line when
        # relaying to the Linux side and the env passthrough doesn't survive it.
        # So the values are substituted directly into the script text instead,
        # written to a temp file, and run by path.
        $VarLines = "STEALTHOPS_SRC='$WslSrc'`nSTEALTHOPS_KEYS_DIR='$WslKeysDir'`n"
        $BashBody = @'
set -e
chmod +x "$STEALTHOPS_SRC"
mkdir -p ~/.local/bin
ln -sf "$STEALTHOPS_SRC" ~/.local/bin/stealthops

# Add ~/.local/bin to PATH
grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.bashrc 2>/dev/null \
  || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
if [ -f ~/.zshrc ]; then
  grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.zshrc \
    || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
fi

# Point the Linux binary at the Windows keys store so both binaries share
# the same keys.env file and API keys only need to be entered once.
mkdir -p "$STEALTHOPS_KEYS_DIR"
KEYS_LINE="export STEALTHOPS_KEYS_DIR=\"$STEALTHOPS_KEYS_DIR\""
grep -qF "STEALTHOPS_KEYS_DIR" ~/.bashrc 2>/dev/null \
  || echo "$KEYS_LINE" >> ~/.bashrc
if [ -f ~/.zshrc ]; then
  grep -qF "STEALTHOPS_KEYS_DIR" ~/.zshrc \
    || echo "$KEYS_LINE" >> ~/.zshrc
fi
'@
        $TempScript = Join-Path $env:TEMP "stealthops-wsl-setup.sh"
        Set-Content -Path $TempScript -Value ($VarLines + $BashBody) -NoNewline -Encoding utf8
        $WslScriptPath = (wsl -d $Distro -- wslpath -u ($TempScript -replace '\\', '/')).Trim()
        wsl -d $Distro -- bash $WslScriptPath
        if ($LASTEXITCODE -ne 0) { throw "setup script exited with $LASTEXITCODE" }
        Remove-Item $TempScript -Force -ErrorAction SilentlyContinue
        Write-Ok "${Distro}: symlinked ~/.local/bin/stealthops, key store $WslKeysDir"
        $WslConfigured = $true
    } catch {
        Write-Warn "WSL2 setup skipped for ${Distro}: $_"
    }
    }
} elseif (-not $NoWsl -and -not (Get-Command wsl -ErrorAction SilentlyContinue)) {
    Write-Warn "WSL2 not detected -- Linux binary is installed but not linked."
    Write-Warn "If you add WSL2 later, re-run this installer to set it up."
}

# Done
Write-Host ""
Write-Host "  StealthOps $Tag installed." -ForegroundColor Green
Write-Host ""
Write-Host "  stealthops is ready in this terminal. Try:" -ForegroundColor White
Write-Host "    stealthops --console" -ForegroundColor Cyan
Write-Host "    stealthops example.com" -ForegroundColor Cyan
Write-Host ""
Write-Host "  To configure API keys:" -ForegroundColor White
Write-Host "    stealthops --configure-keys" -ForegroundColor Cyan
Write-Host ""
if ($WslConfigured) {
    Write-Host "  WSL2: open a new WSL terminal (or run 'source ~/.bashrc')" -ForegroundColor Gray
    Write-Host "        to use stealthops there. API keys set as Windows user" -ForegroundColor Gray
    Write-Host "        environment variables are read automatically." -ForegroundColor Gray
    Write-Host ""
}
