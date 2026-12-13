@echo off
rem Same as run_app.bat but keeps a console open so any error message stays visible.
cd /d "%~dp0desktop"
"..\.venv\Scripts\python.exe" ThreatSift.pyw
echo.
echo ThreatSift closed (exit code %errorlevel%).
pause
