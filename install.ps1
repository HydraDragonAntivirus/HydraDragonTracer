# HydraDragon Tracer Installation Script (PowerShell)
# Requires Python 3.12+

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "HydraDragon Tracer Installation" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check Python
try {
    $pythonVersion = & python --version 2>&1
    Write-Host "Python detected: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "ERROR: Python is not installed or not in PATH" -ForegroundColor Red
    Write-Host "Please install Python 3.12 or later from https://www.python.org/" -ForegroundColor Yellow
    pause
    exit 1
}

# Check Python version
$versionCheck = & python -c "import sys; exit(0 if sys.version_info >= (3, 12) else 1)" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Python 3.12 or later is required" -ForegroundColor Red
    Write-Host "Please upgrade your Python installation" -ForegroundColor Yellow
    pause
    exit 1
}

Write-Host "Python version check passed!" -ForegroundColor Green
Write-Host ""

# Upgrade pip
Write-Host "Upgrading pip..." -ForegroundColor Yellow
& python -m pip install --upgrade pip
Write-Host ""

# Install dependencies
Write-Host "Installing required packages..." -ForegroundColor Yellow
& python -m pip install -r requirements.txt
Write-Host ""

# Check for Administrator privileges
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host ""
    Write-Host "WARNING: Not running as Administrator" -ForegroundColor Yellow
    Write-Host "Network packet capture features will require Administrator privileges" -ForegroundColor Yellow
    Write-Host "To use network tracing, run PowerShell as Administrator" -ForegroundColor Yellow
    Write-Host ""
}

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Installation Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "To run HydraDragon Tracer:" -ForegroundColor Cyan
Write-Host "  python hydra_tracer.py" -ForegroundColor White
Write-Host ""
Write-Host "For network capture features, run as Administrator:" -ForegroundColor Cyan
Write-Host "  Right-click PowerShell" -ForegroundColor White
Write-Host "  Select 'Run as Administrator'" -ForegroundColor White
Write-Host "  Then run: python hydra_tracer.py" -ForegroundColor White
Write-Host ""

pause
