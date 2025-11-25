@echo off
REM HydraDragon Tracer Installation Script (Poetry)
REM Requires Python 3.12+

echo ========================================
echo HydraDragon Tracer Installation (Poetry)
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

REM Check if Poetry is installed
poetry --version >nul 2>&1
if errorlevel 1 (
    echo Poetry not found. Installing Poetry...
    echo.
    curl -sSL https://install.python-poetry.org | python -
    echo.
    echo Poetry installed! Please restart your terminal and run this script again.
    echo Or add Poetry to your PATH manually.
    pause
    exit /b 0
)

echo Poetry detected!
poetry --version
echo.

REM Configure Poetry to create virtual environment in project
echo Configuring Poetry...
poetry config virtualenvs.in-project true
echo.

REM Install dependencies
echo Installing dependencies with Poetry...
poetry install
echo.

REM Check for Administrator privileges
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
echo   poetry run python hydra_tracer.py
echo.
echo Or activate the virtual environment:
echo   poetry shell
echo   python hydra_tracer.py
echo.
echo For network capture features, run as Administrator
echo.
pause
