@echo off
REM HydraDragon Tracer Quick Launcher
title HydraDragon Tracer

echo ========================================
echo    HydraDragon Tracer Launcher
echo ========================================
echo.

REM Check for admin privileges
net session >nul 2>&1
if errorlevel 1 (
    echo WARNING: Not running as Administrator
    echo Network capture features will be limited
    echo.
    echo To enable all features:
    echo 1. Right-click this file
    echo 2. Select "Run as Administrator"
    echo.
)

echo Launching HydraDragon Tracer...
echo.

python hydra_tracer.py

if errorlevel 1 (
    echo.
    echo ERROR: Failed to launch HydraDragon Tracer
    echo.
    echo Please ensure:
    echo - Python 3.12+ is installed
    echo - Dependencies are installed (run install.bat)
    echo.
    pause
)
