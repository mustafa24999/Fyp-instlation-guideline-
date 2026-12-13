@echo off
rem Step 6: builds dist\ThreatSift\ThreatSift.exe, a folder holding the program and everything it needs,
rem so ThreatSift runs on a PC without Python. First run setup.bat, then once:
rem     .venv\Scripts\python -m pip install -r requirements-build.txt
cd /d "%~dp0"

rem --windowed        no console window (like pythonw.exe and the desktop icon)
rem --paths           where our two packages are (backend\threatsift and desktop\threatsift_app)
rem --add-data        the files the app reads at run time: the AI model, the built-in whitelist, the icon and
rem                   the fonts (tests\test_packaging.py checks that every file the app reads is listed here)
rem --collect-data    tldextract's built-in list of web endings (.com, .com.my ...), so no internet is needed
rem --collect-submodules uvicorn   the web server loads some of its parts by name, so list them all
rem --exclude-module  the training libraries: only ai\train_url_model.py uses them, not the app
.venv\Scripts\pyinstaller --noconfirm --clean --windowed --name ThreatSift ^
  --icon desktop\ThreatSift.ico ^
  --paths backend --paths desktop ^
  --add-data "backend\threatsift\models\url_model.json.gz;threatsift\models" ^
  --add-data "backend\threatsift\models\file_model.json.gz;threatsift\models" ^
  --add-data "backend\threatsift\data\genuine_sites.txt;threatsift\data" ^
  --add-data "desktop\ThreatSift.ico;." ^
  --add-data "desktop\threatsift_app\fonts;threatsift_app\fonts" ^
  --collect-data tldextract ^
  --collect-submodules uvicorn ^
  --exclude-module sklearn --exclude-module pandas --exclude-module scipy ^
  desktop\ThreatSift.pyw
if errorlevel 1 (
  echo Build failed - see the messages above.
  exit /b 1
)
echo Built: dist\ThreatSift\ThreatSift.exe
