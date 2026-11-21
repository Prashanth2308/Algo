# AlgoSafe — start_algosafe.ps1
# Windows PowerShell startup script.
# Opens the collector, API server, and React dashboard in separate terminal windows.
#
# Usage:
#   .\start_algosafe.ps1
#
# Requirements:
#   - Python 3.9+ in PATH
#   - Node.js 18+ in PATH
#   - pip install -r requirements.txt (run once)
#   - cd frontend && npm install (run once)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  AlgoSafe — Hackathon Startup" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# ------------------------------------------------------------------
# Pre-flight checks
# ------------------------------------------------------------------

Write-Host "[Check] Python version..." -ForegroundColor Yellow
try {
    $pyVersion = python --version 2>&1
    Write-Host "        $pyVersion" -ForegroundColor Green
} catch {
    Write-Host "  ERROR: Python not found in PATH. Install Python 3.9+ and retry." -ForegroundColor Red
    exit 1
}

Write-Host "[Check] Node.js version..." -ForegroundColor Yellow
try {
    $nodeVersion = node --version 2>&1
    Write-Host "        Node.js $nodeVersion" -ForegroundColor Green
} catch {
    Write-Host "  ERROR: Node.js not found in PATH. Install Node.js 18+ and retry." -ForegroundColor Red
    exit 1
}

Write-Host "[Check] Python dependencies..." -ForegroundColor Yellow
$reqFile = Join-Path $ProjectRoot "requirements.txt"
python -m pip install -r $reqFile --quiet
if ($LASTEXITCODE -ne 0) {
    Write-Host "  ERROR: pip install failed. Check requirements.txt and your Python environment." -ForegroundColor Red
    exit 1
}
Write-Host "        Python deps OK" -ForegroundColor Green

Write-Host "[Check] Frontend dependencies..." -ForegroundColor Yellow
$frontendDir = Join-Path $ProjectRoot "frontend"
if (-not (Test-Path (Join-Path $frontendDir "node_modules"))) {
    Write-Host "        node_modules not found — running npm install..." -ForegroundColor Yellow
    Push-Location $frontendDir
    npm install --silent
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  ERROR: npm install failed. Check Node.js and frontend/package.json." -ForegroundColor Red
        Pop-Location
        exit 1
    }
    Pop-Location
}
Write-Host "        Frontend deps OK" -ForegroundColor Green

# ------------------------------------------------------------------
# Launch services in separate windows
# ------------------------------------------------------------------

Write-Host ""
Write-Host "[Launch] Opening 3 terminal windows..." -ForegroundColor Yellow
Write-Host ""

# Window 1 — Collector
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "cd '$ProjectRoot'; Write-Host 'AlgoSafe Collector' -ForegroundColor Cyan; python main.py"
) -WindowStyle Normal

Start-Sleep -Milliseconds 500

# Window 2 — Flask API
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "cd '$ProjectRoot'; Write-Host 'AlgoSafe API Server' -ForegroundColor Cyan; python run_api.py"
) -WindowStyle Normal

Start-Sleep -Milliseconds 500

# Window 3 — React Dashboard
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "cd '$frontendDir'; Write-Host 'AlgoSafe React Dashboard' -ForegroundColor Cyan; npm run dev"
) -WindowStyle Normal

# ------------------------------------------------------------------
# Instructions
# ------------------------------------------------------------------

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  AlgoSafe is starting up!" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  3 windows have been opened:"
Write-Host "    Window 1  Collector    (python main.py)"
Write-Host "    Window 2  API Server   (python run_api.py)"
Write-Host "    Window 3  Dashboard    (npm run dev)"
Write-Host ""
Write-Host "  Wait ~5 seconds, then open:" -ForegroundColor Yellow
Write-Host "    Dashboard:  http://localhost:5173" -ForegroundColor Cyan
Write-Host "    API health: http://127.0.0.1:5000/api/health" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Demo (uses isolated temp DB, never touches production):"
Write-Host "    python demo.py"
Write-Host ""
Write-Host "  Tests:"
Write-Host "    python -m pytest tests/ -v"
Write-Host "    node frontend/test_frontend_logic.mjs"
Write-Host ""
Write-Host "  To stop: close the 3 terminal windows." -ForegroundColor Yellow
Write-Host ""
