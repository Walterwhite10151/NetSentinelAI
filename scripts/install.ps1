param(
    [switch]$SkipVenv,
    [switch]$SkipDbInit,
    [string]$ModelsRoot = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

Write-Host "=== NetSentinel AI 2.0 Windows Installer ==="

$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    throw "Python >= 3.11 was not found on PATH. Install Python 3.11+ before running install.ps1."
}

$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not $SkipVenv) {
    if (-not (Test-Path $VenvPy)) {
        Write-Host "Creating virtual environment in .venv..."
        & python -m venv .venv
    }
    Write-Host "Installing dependencies from requirements.txt..."
    & $VenvPy -m pip install --upgrade pip
    & $VenvPy -m pip install -r requirements.txt
} else {
    $VenvPy = $PythonCmd.Source
}

Write-Host "Verifying dependency consistency (pip check)..."
& $VenvPy -m pip check

if (-not $SkipDbInit) {
    Write-Host "Initializing local SQLite baseline and incident databases..."
    & $VenvPy scripts/init_db.py
}

Write-Host "Checking Npcap / WinPcap availability..."
$NpcapFound = (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll") -or (Test-Path "$env:WINDIR\System32\wpcap.dll")
if ($NpcapFound) {
    Write-Host "PASSIVE CAPTURE CHECK: wpcap.dll detected (Npcap/WinPcap present)."
} else {
    Write-Warning "wpcap.dll not detected. Install Npcap before enabling LIVE packet capture on Windows."
}

if ($ModelsRoot -and (Test-Path $ModelsRoot)) {
    Write-Host "Verifying model bundles under $ModelsRoot..."
    & $VenvPy scripts/verify_bundles.py --models-root $ModelsRoot | Out-Null
}

Write-Host "Running launcher preflight validation (DEMO check-only)..."
& $VenvPy scripts/start_netsentinel.py --mode demo --check-only

Write-Host "Installation and preflight complete."
Write-Host "Next: set NETSENTINEL_MODELS_ROOT=<PATH_TO_MODELS_V2> and launch with:"
Write-Host "  .venv\Scripts\python.exe scripts/start_netsentinel.py --mode live"
