@echo off
echo --------------------------------------------
echo Project Setup & Run Script
echo --------------------------------------------

REM Ensure Python and pip are available and in PATH (user prerequisite)
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: Python is not installed or not in PATH. Please install Python.
    goto :EndScript
)

pip --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: pip is not installed or not in PATH. Please install pip.
    goto :EndScript
)

echo.
echo [1/6] Checking and installing/updating virtualenv...
pip install --user -q virtualenv
if %errorlevel% neq 0 (
    echo Error: Failed to install virtualenv. Please check your Python/pip setup.
    goto :EndScript
)

echo.
echo [2/6] Creating virtual environment 'venv'...
python -m virtualenv venv
if %errorlevel% neq 0 (
    echo Error: Failed to create virtual environment.
    goto :EndScript
)

REM Define path to venv executables
set "VENV_PIP=.\venv\Scripts\pip.exe"
set "VENV_PYTHON=.\venv\Scripts\python.exe"
set "VENV_STREAMLIT=.\venv\Scripts\streamlit.exe"
set "VENV_PLAYWRIGHT=.\venv\Scripts\playwright.exe"

echo.
echo [3/6] Installing dependencies from requirements.txt into venv...
if not exist "requirements.txt" (
    echo Error: requirements.txt not found in the current directory.
    goto :EndScript
)
%VENV_PIP% install -q -r requirements.txt
if %errorlevel% neq 0 (
    echo Error: Failed to install dependencies from requirements.txt.
    goto :EndScript
)

echo.
echo [4/6] Installing Playwright browsers...
%VENV_PLAYWRIGHT% install
if %errorlevel% neq 0 (
    echo Error: Failed to install Playwright browsers.
    goto :EndScript
)

echo.
echo [5/6] Setup Complete!
echo --------------------------------------------

echo.
echo [6/6] Post-Setup Options:
choice /C YN /M "Do you want to try running the application now? (Y/N)"
if errorlevel 2 (
    echo To run the app later:
    echo 1. Activate the virtual environment: .\venv\Scripts\activate.bat
    echo 2. Then run: streamlit run run_app.py
) else if errorlevel 1 (
    echo Attempting to run the application using python from venv...
    if not exist "run_app.py" (
        echo Error: run_app.py not found in the current directory.
        goto :EndScript
    )
    %VENV_STREAMLIT% run run_app.py
)
echo --------------------------------------------

:EndScript