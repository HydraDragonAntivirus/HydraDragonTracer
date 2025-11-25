@echo off
REM HydraDragon Tracer Installation Script
REM Requires Python 3.12+

echo ========================================
echo HydraDragon Tracer Installation
echo ========================================
echo.

REM Check Python version
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python 3.12 or later from https://www.python.org/
    pause
    exit /b 1
)

echo Python detected. Checking version...
python -c "import sys; exit(0 if sys.version_info >= (3, 12) else 1)"
if errorlevel 1 (
    echo ERROR: Python 3.12 or later is required
    echo Please upgrade your Python installation
    pause
    exit /b 1
)

echo Python version check passed!
echo.

REM Upgrade pip
echo Upgrading pip...
python -m pip install --upgrade pip
echo.

REM Install dependencies
echo Installing required packages...
python -m pip install -r requirements.txt
echo.

REM Check for Administrator privileges (required for network capture)
net session >nul 2>&1
if errorlevel 1 (
    echo.
    echo WARNING: Not running as Administrator
    echo Network packet capture features will require Administrator privileges
    echo To use network tracing, right-click and "Run as Administrator"
    echo.
)

echo ========================================
echo Installation Complete!
echo ========================================
echo.
echo To run HydraDragon Tracer:
echo   python hydra_tracer.py
echo.
echo For network capture features, run as Administrator:
echo   Right-click Command Prompt or PowerShell
echo   Select "Run as Administrator"
echo   Then run: python hydra_tracer.py
echo.
pause
