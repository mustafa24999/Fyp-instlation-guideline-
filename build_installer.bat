@echo off
rem Step 6: makes installer\Output\ThreatSift-Setup.exe from dist\ThreatSift (run build_exe.bat first).
rem Needs Inno Setup 6 (free): https://jrsoftware.org/isinfo.php
cd /d "%~dp0"
if not exist "dist\ThreatSift\ThreatSift.exe" (
  echo Run build_exe.bat first.
  exit /b 1
)
set ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe
if not exist "%ISCC%" set ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe
if not exist "%ISCC%" set ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe
if not exist "%ISCC%" (
  echo Inno Setup 6 is not installed. Get it from https://jrsoftware.org/isinfo.php
  exit /b 1
)
"%ISCC%" installer\ThreatSift.iss
if errorlevel 1 (
  echo Installer build failed - see the messages above.
  exit /b 1
)
echo Built: installer\Output\ThreatSift-Setup.exe
