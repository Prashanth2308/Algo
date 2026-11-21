
$ErrorActionPreference = "Stop"

$ProjectRoot = $PSScriptRoot
$FrontendDir = Join-Path $ProjectRoot "frontend"

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "       AlgoSafe Startup" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# Check required files
$RequiredFiles = @(
    "main.py",
    "run_api.py",
    "requirements.txt",
    "frontend\package.json"
)

foreach ($File in $RequiredFiles) {
    $FullPath = Join-Path $ProjectRoot $File

    if (-not (Test-Path $FullPath)) {
        Write-Host "Missing required file: $File" -ForegroundColor Red
        exit 1
    }
}

# Check Python
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "Python was not found in PATH." -ForegroundColor Red
    exit 1
}

# Check Node.js
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host "Node.js was not found in PATH." -ForegroundColor Red
    exit 1
}

Write-Host "Python and Node.js found." -ForegroundColor Green

# Check frontend dependencies
if (-not (Test-Path (Join-Path $FrontendDir "node_modules"))) {
    Write-Host "Installing frontend dependencies..." -ForegroundColor Yellow

    Push-Location $FrontendDir
    npm install
    $InstallResult = $LASTEXITCODE
    Pop-Location

    if ($InstallResult -ne 0) {
        Write-Host "Frontend dependency installation failed." -ForegroundColor Red
        exit 1
    }
}

Write-Host "Starting AlgoSafe services..." -ForegroundColor Green

# Start collector
Start-Process -FilePath "powershell.exe" `
    -WorkingDirectory $ProjectRoot `
    -ArgumentList @("-NoExit", "-Command", "python main.py")

Start-Sleep -Seconds 1

# Start API
Start-Process -FilePath "powershell.exe" `
    -WorkingDirectory $ProjectRoot `
    -ArgumentList @("-NoExit", "-Command", "python run_api.py")

Start-Sleep -Seconds 1

# Start dashboard
Start-Process -FilePath "powershell.exe" `
    -WorkingDirectory $FrontendDir `
    -ArgumentList @("-NoExit", "-Command", "npm run dev")

Write-Host ""
Write-Host "AlgoSafe startup commands launched." -ForegroundColor Green
Write-Host "Dashboard: http://localhost:5173"
Write-Host "API:       http://127.0.0.1:5000"
Write-Host ""
