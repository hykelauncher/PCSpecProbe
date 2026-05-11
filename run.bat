@echo off
title PC Spec Analyzer
color 0B
chcp 65001 >nul
cd /d "%~dp0"

echo(
echo  PC Spec Analyzer - checking your system specs...
echo  =====================================================
echo(

python --version >nul 2>&1
if errorlevel 1 (
    echo  [ERROR] Python is not installed or not in PATH.
    echo(
    echo  Please download Python from:
    echo    https://www.python.org/downloads/
    echo(
    echo  Make sure to check "Add Python to PATH" during install.
    echo(
    pause
    exit /b 1
)

python "%~dp0check_pc.py"

if errorlevel 1 (
    echo(
    echo  [ERROR] The analyzer exited with an error.
    echo  Make sure you are running on Windows with Python 3.8+.
)

pause
