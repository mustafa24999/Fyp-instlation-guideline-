@echo off
rem Runs every automated test (URL rules, file rules, scoring, API, VirusTotal handling).
cd /d "%~dp0"
.venv\Scripts\python -m pytest -v
pause
