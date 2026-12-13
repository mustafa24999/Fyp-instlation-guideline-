# ThreatSift (FYP2)

Static file and URL threat detection for Windows. Links and files are stopped before they open, checked locally,
and given a score from 0 to 10: **Safe** below 3, **Suspicious** 3 to below 7, **Malicious** 7 and above.

## Build status
| Step | Part | Status |
|---|---|---|
| 1 | Analysis engine (rules, scoring, SQLite, VirusTotal, API) + tests | Done |
| 2 | Desktop application (PyQt6): dashboard, result, history, settings, system, tray (Safe view removed 24 Nov 2026) | Done |
| 3 | Interception: link handler, file-type handler, Downloads watcher, Explorer menu | Done (needs a Windows test) |
| 4 | Local AI model (URL names, Random Forest, max +3.0 points) — see `ai/README.md` | Done |
| 4b | Features 1–6: look-alike "Did you mean", first-time site, Malaysia scam pack, ZIP inspection, QR code check, evidence report | Done |
| 5 | Evaluation scripts (incl. feature 7: rules vs rules+AI vs rules+AI+VirusTotal) — see `evaluation/README.md` | In progress: safe file set and Malaysian link list done; PhiUSIIL hold-out and VirusTotal runs to do |
| 6 | Packaging (ThreatSift.exe) — `build_exe.bat` | Done: the exe and `ThreatSift-Setup.exe` build; install, run and uninstall tested |

## First run (Windows)
1. Install Python 3.11 or newer from python.org (tick "Add python.exe to PATH").
2. Double-click `setup.bat` (one time, and again after an update that adds libraries, e.g. OpenCV for QR codes).
3. Double-click `run_tests.bat`: all tests should pass.
4. Double-click `run_app.bat` to start ThreatSift (it lives in the system tray when you close the window).
   If it does not appear, use `run_app_debug.bat`: it keeps a console open with the error
   (start-up errors are also saved to `%APPDATA%\ThreatSift\crash.log`).
5. Optional: double-click `create_shortcut.bat` once to put a ThreatSift icon on your Desktop and in the
   Start menu. In Settings you can also tick **Start ThreatSift in the tray when Windows starts**.
6. Turn on protection for links and files from other apps (WhatsApp, Telegram, Outlook …): when ThreatSift opens it
   asks **Turn on now** (or click **Turn on** in the dashboard's Protection card, or **Settings → Set up Windows
   integration…**). Windows then opens its *Default apps* page: choose **ThreatSift** for HTTP, HTTPS and the file
   types you want checked (.pdf, .docx, .zip …). Windows only lets you make that choice yourself.
7. Optional: `run_backend.bat` starts only the engine; its API docs are at http://127.0.0.1:8765/docs
   (token in `%APPDATA%\ThreatSift\api_token.txt`).

## Building ThreatSift.exe (step 6)
1. `.venv\Scripts\python -m pip install -r requirements-build.txt` (PyInstaller, once).
2. Double-click `build_exe.bat`. The result is the folder `dist\ThreatSift\` (about 266 MB): run
   `dist\ThreatSift\ThreatSift.exe`. It needs no Python. Every option in `build_exe.bat` is explained there.
3. `requirements-lock.txt` lists the exact library versions that passed all tests (24 Oct 2026).
4. Installer: install Inno Setup 6 (free, https://jrsoftware.org/isinfo.php), then double-click
   `build_installer.bat`. Result: `installer\Output\ThreatSift-Setup.exe` (about 80 MB). It installs for the
   current user (no admin rights); uninstalling also removes ThreatSift from Windows (`--unregister`).

## Code map (`backend/threatsift/`)
| File | What it does | Report link |
|---|---|---|
| `config.py` | Scale, thresholds, all indicator weights | FR07, Table 4.1 |
| `indicators.py` | The record for one warning sign (points + plain-language reason) | FR08 |
| `url_analysis.py` | 8 URL checks, never visits the URL | FR03 |
| `file_analysis.py` | Magic bytes, extension mismatch, entropy (executables only), macros | FR05, Section 4.4.2 |
| `threat_intel.py` | VirusTotal: hash/URL only, 24 h cache, 4/min limit, 2.5 s deadline | FR06, FR11, NFR01 |
| `engine.py` | Combines rules + AI + VirusTotal into one score and saves it | Section 4.3.2 |
| `db.py` | SQLite tables: ScanRecord, TriggeredIndicator, VirusTotalCache, ConfigSetting | Section 4.6 |
| `security.py` | API token; VirusTotal key encrypted with Windows DPAPI | FR10, NFR09 |
| `api.py` | REST API on 127.0.0.1 only | NFR06 |
| `brands.py` | Brands and their official domains, incl. the Malaysia scam pack | FYP2 features 1, 3 |
| `lookalike.py` | "Did you mean ...?": look-alike letters and one/two-letter changes vs official domains | FYP2 feature 1 |
| `qr.py` | Reads the link inside a QR code picture (OpenCV) | FYP2 feature 5 |
| `report.py` | Printable evidence report for one scan, with Malaysian reporting channels | FYP2 feature 6 |
| `ai_features.py`, `ai_model.py` | Local AI model: features of the website name, trained forest run in plain Python | Section 4.3, Table 4.1 (AI_MODEL_RISK) |

## API
`GET /health` · `POST /scan/url` · `POST /scan/path` · `POST /scan/file` · `GET /history` · `GET /history/{id}` ·
`POST /history/{id}/action` · `GET /stats` · `GET/PUT /settings` · `GET/PUT /prefs` · `GET /system` (read-only overview)

## Desktop app map (`desktop/threatsift_app/`)
| File | What it does | Report link |
|---|---|---|
| `app.py` | Main window, tray icon, single instance, and the scan flow (prompt → scan → result → open/cancel) | Figures 4.2, 4.3 |
| `intercept.py` | Windows registration (links, file types, right-click), opening approved items in the real browser/program, Downloads watcher | FR01, FR02, FR13, FR14 |
| `dialogs.py` | Interception prompt and scan result window | Figure 4.8 |
| `pages.py` | Dashboard, History (with Export to CSV), Settings, System (read-only view of the database and the AI model) | Figures 4.9–4.13 |
| `widgets.py` | Score ring, activity graph, verdict pills | FR08 |
| `engine_host.py`, `client.py` | Start the engine in the app; REST client with token | FR10 |
| `theme.py` | Colours and fonts from the design | Section 4.8 |

Command-line (used by Windows): `ThreatSift.pyw --open-url "<link>"`, `--open-file "<path>"`, `--scan "<path>"`, `--background`.
