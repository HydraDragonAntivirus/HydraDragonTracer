# HydraDragon Tracer Installation Script (Poetry - PowerShell)
# Requires Python 3.12+

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "HydraDragon Tracer Installation (Poetry)" -ForegroundColor Cyan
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

# Check if Poetry is installed
try {
    $poetryVersion = & poetry --version 2>&1
    Write-Host "Poetry detected: $poetryVersion" -ForegroundColor Green
} catch {
    Write-Host "Poetry not found. Installing Poetry..." -ForegroundColor Yellow
    Write-Host ""

    # Install Poetry
    (Invoke-WebRequest -Uri https://install.python-poetry.org -UseBasicParsing).Content | python -

    Write-Host ""
    Write-Host "Poetry installed! Please restart your terminal and run this script again." -ForegroundColor Yellow
    Write-Host "Or add Poetry to your PATH manually." -ForegroundColor Yellow
    pause
    exit 0
}

Write-Host ""

# Configure Poetry
Write-Host "Configuring Poetry..." -ForegroundColor Yellow
& poetry config virtualenvs.in-project true
Write-Host ""

# Install dependencies
Write-Host "Installing dependencies with Poetry..." -ForegroundColor Yellow
& poetry install

if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "ERROR: Poetry installation failed" -ForegroundColor Red
    Write-Host "Please check the error messages above" -ForegroundColor Yellow
    pause
    exit 1
}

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
Write-Host "  poetry run python hydra_tracer.py" -ForegroundColor White
Write-Host ""
Write-Host "Or activate the virtual environment:" -ForegroundColor Cyan
Write-Host "  poetry shell" -ForegroundColor White
Write-Host "  python hydra_tracer.py" -ForegroundColor White
Write-Host ""
Write-Host "For network capture features, run as Administrator" -ForegroundColor Cyan
Write-Host ""

pause
