@echo off
rem Puts a "ThreatSift" icon on the Desktop and in the Start menu (run once, after setup.bat).
cd /d "%~dp0"
if not exist ".venv\Scripts\pythonw.exe" (
  echo Run setup.bat first.
  pause & exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$root = (Get-Location).Path;" ^
  "$ws = New-Object -ComObject WScript.Shell;" ^
  "$targets = @([Environment]::GetFolderPath('Desktop'), (Join-Path ([Environment]::GetFolderPath('Programs')) ''));" ^
  "foreach ($dir in $targets) {" ^
  "  $lnk = $ws.CreateShortcut((Join-Path $dir 'ThreatSift.lnk'));" ^
  "  $lnk.TargetPath = Join-Path $root '.venv\Scripts\pythonw.exe';" ^
  "  $lnk.Arguments = '\"' + (Join-Path $root 'desktop\ThreatSift.pyw') + '\"';" ^
  "  $lnk.WorkingDirectory = Join-Path $root 'desktop';" ^
  "  $lnk.IconLocation = (Join-Path $root 'desktop\ThreatSift.ico') + ',0';" ^
  "  $lnk.Description = 'ThreatSift - check links and files before they open';" ^
  "  $lnk.Save() }"
if errorlevel 1 (
  echo Could not create the shortcuts.
) else (
  echo Done. ThreatSift is now on your Desktop and in the Start menu.
)
pause
