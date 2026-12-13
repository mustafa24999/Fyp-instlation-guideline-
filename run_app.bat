@echo off
rem Starts the ThreatSift desktop app (the engine starts inside it).
cd /d "%~dp0desktop"
start "" "..\.venv\Scripts\pythonw.exe" ThreatSift.pyw
