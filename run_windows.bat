@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo === Skandavel Static Analysis Workbench (Windows CMD) ===

set "PY_CMD="
where py >nul 2>nul && (py -3 --version >nul 2>nul && set "PY_CMD=py -3")
if "%PY_CMD%"=="" (where python >nul 2>nul && set "PY_CMD=python")
if "%PY_CMD%"=="" (
    echo [ERROR] Python 3.9+ not found. Download Python or run: winget install Python.Python.3.12
    pause
    exit /b 1
)

if not exist "backend\venv\Scripts\python.exe" (
    echo [*] Creating virtual environment in backend\venv...
    %PY_CMD% -m venv backend\venv
    if errorlevel 1 exit /b 1
)

echo [*] Checking and installing cross-platform dependencies...
"backend\venv\Scripts\python.exe" install_deps.py
if errorlevel 1 exit /b 1

echo.
echo [READY] Open http://127.0.0.1:8000 in your browser (or http://^<CLOUD_IP^>:8000 remotely)
echo.
"backend\venv\Scripts\python.exe" backend\main.py --host 0.0.0.0 --port 8000
