<#
.SYNOPSIS
    AlgoSafe — Edge & Local Host Monitoring Agent Launcher for Windows
.DESCRIPTION
    Launches the AlgoSafe monitoring agent in either:
    1. Connected Cloud Mode (transmits sanitized telemetry to public AlgoSafe API)
    2. Local Standalone Mode (collects and records directly to local SQLite database)
.PARAMETER CloudUrl
    The HTTPS base URL of your AlgoSafe backend (e.g. https://algosafe-api.onrender.com)
.PARAMETER EnrollToken
    Single-use enrollment token generated from the web dashboard
.PARAMETER Token
    Pre-existing secret agent authentication token
.PARAMETER Interval
    Collection interval in seconds (default: 5)
#>

[CmdletBinding()]
param(
    [string]$CloudUrl = "",
    [string]$EnrollToken = "",
    [string]$Token = "",
    [int]$Interval = 5
)

$ErrorActionPreference = "Stop"

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "   AlgoSafe — Secure Edge Monitoring Agent Launcher    " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan

# Check Python installation
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    Write-Host "[ERROR] Python 3.9+ was not found in PATH." -ForegroundColor Red
    Write-Host "Please install Python 3 from https://www.python.org/" -ForegroundColor Yellow
    exit 1
}

# Check psutil dependency
Write-Host "[*] Checking Python dependencies..." -ForegroundColor Gray
python -c "import psutil; import requests" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[*] Installing required packages (psutil, requests)..." -ForegroundColor Yellow
    pip install psutil requests
}

if ($EnrollToken -ne "") {
    if ($CloudUrl -eq "") {
        $CloudUrl = Read-Host "Enter the AlgoSafe Cloud API URL (e.g., https://algosafe-api.onrender.com or http://localhost:5000)"
    }
    Write-Host "[+] Enrolling new agent with token to $CloudUrl..." -ForegroundColor Green
    python run_agent.py --cloud $CloudUrl --enroll $EnrollToken --interval $Interval
    exit $LASTEXITCODE
}

if ($Token -ne "") {
    if ($CloudUrl -eq "") {
        $CloudUrl = Read-Host "Enter the AlgoSafe Cloud API URL (e.g., https://algosafe-api.onrender.com or http://localhost:5000)"
    }
    Write-Host "[+] Starting authenticated agent with token to $CloudUrl..." -ForegroundColor Green
    python run_agent.py --cloud $CloudUrl --token $Token --interval $Interval
    exit $LASTEXITCODE
}

if ($CloudUrl -ne "") {
    Write-Host "[+] Starting cloud agent to $CloudUrl..." -ForegroundColor Green
    python run_agent.py --cloud $CloudUrl --interval $Interval
    exit $LASTEXITCODE
}

# Interactive selection
Write-Host "`nChoose an operational mode:" -ForegroundColor White
Write-Host "  [1] Connected Cloud Agent (stream live telemetry to Cloud AlgoSafe Platform)" -ForegroundColor Yellow
Write-Host "  [2] Enroll New Agent (with single-use token from dashboard)" -ForegroundColor Yellow
Write-Host "  [3] Local Standalone Collector (records directly to local SQLite)" -ForegroundColor Yellow
Write-Host "  [4] Exit" -ForegroundColor Gray

$choice = Read-Host "`nEnter selection (1-4)"

switch ($choice) {
    "1" {
        $targetUrl = Read-Host "Enter AlgoSafe API URL [default: http://localhost:5000]"
        if ($targetUrl -eq "") { $targetUrl = "http://localhost:5000" }
        $agentToken = Read-Host "Enter Agent Secret Token (leave empty for unauthenticated dev)"
        if ($agentToken -ne "") {
            python run_agent.py --cloud $targetUrl --token $agentToken --interval $Interval
        } else {
            python run_agent.py --cloud $targetUrl --interval $Interval
        }
    }
    "2" {
        $targetUrl = Read-Host "Enter AlgoSafe API URL [default: http://localhost:5000]"
        if ($targetUrl -eq "") { $targetUrl = "http://localhost:5000" }
        $enrollment = Read-Host "Enter Single-Use Enrollment Token from Dashboard"
        python run_agent.py --cloud $targetUrl --enroll $enrollment --interval $Interval
    }
    "3" {
        Write-Host "[*] Launching local standalone collector (main.py)..." -ForegroundColor Green
        python main.py
    }
    Default {
        Write-Host "Exiting." -ForegroundColor Gray
    }
}
