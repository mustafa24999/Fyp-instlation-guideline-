@echo off
rem One-time setup: creates a private Python environment (.venv) and installs the libraries.
cd /d "%~dp0"
where py >nul 2>nul && (py -3 -m venv .venv) || (python -m venv .venv)
if errorlevel 1 (
  echo Could not create the virtual environment. Install Python 3.11 or newer from python.org first.
  pause & exit /b 1
)
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -r requirements.txt
echo.
echo Setup finished. Next: run_tests.bat, then run_app.bat
pause
