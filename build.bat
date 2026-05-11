@echo off
title PCSpecProbe - EXE Builder
chcp 65001 >nul
cd /d "%~dp0"

echo.
echo  =====================================================
echo   PCSpecProbe - Building Standalone EXE
echo   by Hykelauncher
echo  =====================================================
echo.

:: Check Python is available
python --version >nul 2>&1
if errorlevel 1 (
    echo  [ERROR] Python not found.
    echo  Download from: https://www.python.org/downloads/
    echo  Make sure to tick "Add Python to PATH" during install.
    echo.
    pause
    exit /b 1
)

echo  Python found:
python --version
echo.

:: Step 1 - virtual environment
echo  [1/4] Creating isolated build environment...
if exist build_env rmdir /s /q build_env
python -m venv build_env
if errorlevel 1 (
    echo  [ERROR] Could not create virtual environment.
    pause
    exit /b 1
)
echo         Done.
echo.

:: Step 2 - install PyInstaller inside venv only
echo  [2/4] Installing PyInstaller (inside venv only, not global)...
call build_env\Scripts\pip install pyinstaller --quiet --disable-pip-version-check
if errorlevel 1 (
    echo  [ERROR] Failed to install PyInstaller. Check your internet connection.
    pause
    exit /b 1
)
echo         Done.
echo.

:: Step 3 - build the exe
echo  [3/4] Building PC_Spec_Analyzer.exe ...
echo         This may take 30-60 seconds.
echo.
call build_env\Scripts\pyinstaller ^
    --onefile ^
    --console ^
    --name "PCSpecProbe" ^
    --clean ^
    --log-level WARN ^
    check_pc.py

if errorlevel 1 (
    echo.
    echo  [ERROR] Build failed. See output above for details.
    pause
    exit /b 1
)
echo.

:: Step 4 - move exe to root folder
echo  [4/4] Finalising...
if not exist dist\PCSpecProbe.exe (
    echo  [ERROR] Executable not found after build.
    pause
    exit /b 1
)

if exist PCSpecProbe.exe del /q PCSpecProbe.exe
move dist\PCSpecProbe.exe .\PCSpecProbe.exe >nul

:: Clean up all build junk
rmdir /s /q build      2>nul
rmdir /s /q dist       2>nul
rmdir /s /q build_env  2>nul
del  /q PC_Spec_Analyzer.spec 2>nul

echo         Done.
echo.
echo  =====================================================
echo   BUILD SUCCESSFUL
echo.
for %%F in (PCSpecProbe.exe) do (
    set /a MB=%%~zF/1048576
    echo   File : PCSpecProbe.exe
    echo   Size : %%~zF bytes  (~!MB! MB^)
)
echo.
echo   Copy PCSpecProbe.exe to your USB stick.
echo   It runs on any Windows PC - no Python needed.
echo.
echo   TIP: Right-click the exe and choose
echo        "Run as administrator" for full SMART data.
echo  =====================================================
echo.
pause
