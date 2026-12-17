<#
.SYNOPSIS
    Skandavel Static Analysis Workbench - Windows & Windows Cloud Launcher
.EXAMPLE
    .\run_windows.ps1
    .\run_windows.ps1 -Port 8080 -OpenFirewall
#>
param(
    [string]$HostAddr = "0.0.0.0",
    [int]$Port = 8000,
    [switch]$Minimal,
    [switch]$OpenFirewall
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

Write-Host "=== Skandavel Static Analysis Workbench (Windows Launcher) ===" -ForegroundColor Yellow

# 1. Locate Python >= 3.9
$PyCmd = $null
foreach ($candidate in @("py -3", "python", "python3")) {
    try {
        $ver = Invoke-Expression "$candidate -c `"import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')`"" 2>$null
        if ($LASTEXITCODE -eq 0 -and $ver) {
            $parts = $ver.Trim().Split(".")
            if ([int]$parts[0] -gt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 9)) {
                $PyCmd = $candidate
                Write-Host "[OK] Found Python $ver via '$candidate'" -ForegroundColor Green
                break
            }
        }
    } catch {}
}

if (-not $PyCmd) {
    Write-Host "[ERROR] Python 3.9+ was not found on PATH." -ForegroundColor Red
    Write-Host "Install via: winget install Python.Python.3.12  (then reopen PowerShell)" -ForegroundColor Cyan
    exit 1
}

# 2. Create virtual environment if missing
$VenvPython = Join-Path $RepoRoot "backend\venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "[*] Creating virtual environment in backend\venv..."
    Invoke-Expression "$PyCmd -m venv backend\venv"
}

# 3. Install dependencies across OS & Python versions cleanly
if ($Minimal) {
    Write-Host "[*] Installing pure-Python minimal profile (requirements-minimal.txt)..."
    & $VenvPython -m pip install --upgrade pip
    & $VenvPython -m pip install -r backend\requirements-minimal.txt
} else {
    Write-Host "[*] Running cross-platform dependency installer (install_deps.py)..."
    & $VenvPython install_deps.py
}
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Failed to install core Python dependencies." -ForegroundColor Red
    exit 1
}

# 4. Optional Windows Firewall helper for Windows Cloud VMs
if ($OpenFirewall) {
    try {
        $ruleName = "Skandavel Workbench TCP $Port"
        if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
            Write-Host "[OK] Added Windows Firewall inbound rule for TCP port $Port" -ForegroundColor Green
        }
    } catch {
        Write-Host "[WARN] Could not create firewall rule automatically (run PowerShell as Administrator)." -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "[READY] Launching Skandavel Workbench..." -ForegroundColor Green
Write-Host "  Local browser (this PC/VM) : http://127.0.0.1:$Port" -ForegroundColor Cyan
Write-Host "  API Documentation          : http://127.0.0.1:$Port/api/docs" -ForegroundColor Cyan
Write-Host "  Windows Cloud remote access: http://<PUBLIC_OR_PRIVATE_IP>:$Port (ensure Cloud Security Group allows TCP $Port)" -ForegroundColor Gray
Write-Host ""

& $VenvPython backend\main.py --host $HostAddr --port $Port
