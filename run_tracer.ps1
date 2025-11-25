# HydraDragon Tracer Quick Launcher (PowerShell)

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   HydraDragon Tracer Launcher" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check for admin privileges
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "WARNING: Not running as Administrator" -ForegroundColor Yellow
    Write-Host "Network capture features will be limited" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "To enable all features:" -ForegroundColor Yellow
    Write-Host "1. Right-click PowerShell" -ForegroundColor White
    Write-Host "2. Select 'Run as Administrator'" -ForegroundColor White
    Write-Host "3. Navigate to this directory" -ForegroundColor White
    Write-Host "4. Run: .\run_tracer.ps1" -ForegroundColor White
    Write-Host ""
}

Write-Host "Launching HydraDragon Tracer..." -ForegroundColor Green
Write-Host ""

try {
    & python hydra_tracer.py
} catch {
    Write-Host ""
    Write-Host "ERROR: Failed to launch HydraDragon Tracer" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please ensure:" -ForegroundColor Yellow
    Write-Host "- Python 3.12+ is installed" -ForegroundColor White
    Write-Host "- Dependencies are installed (run .\install.ps1)" -ForegroundColor White
    Write-Host ""
    pause
}
