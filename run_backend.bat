@echo off
rem Starts the ThreatSift engine on http://127.0.0.1:8765  (API docs: http://127.0.0.1:8765/docs)
cd /d "%~dp0backend"
..\.venv\Scripts\python -m threatsift
pause
