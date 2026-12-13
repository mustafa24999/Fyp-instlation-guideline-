# ThreatSift: Installation and Running Guide

ThreatSift is a Windows desktop app that stops a link before it opens, checks it on the PC, and shows a
score from 0 to 10 with plain reasons (Safe below 3, Suspicious 3 to below 7, Malicious 7 or more).
Files and QR code pictures are scanned inside the app.

Final Year Project, Universiti Tenaga Nasional (UNITEN), College of Computing and Informatics.

**Everything is in one place: https://github.com/mustafa24999/Fyp-instlation-guideline-**

The same guide with pictures of each step is in **`ThreatSift_Installation_Guide.pdf`**.

## Briefing

| | |
|---|---|
| What it does | Stops a link clicked in another app before it opens, checks it on the PC and gives a 0 to 10 score with plain reasons. Files and QR code pictures are checked inside the app. |
| How it decides | Fixed-weight rules, two local AI models (a fine-tuned Qwen2.5 language model for website names, run by Ollama, and a Random Forest for Windows programs trained on EMBER2024) and, when online and switched on, VirusTotal. The same input always gets the same score. |
| Privacy | Everything runs on the PC. Only a link or a file's SHA-256 fingerprint goes to VirusTotal, and only when VirusTotal is switched on. |
| Built with | Python, FastAPI (local engine), PyQt6 (desktop app), SQLite, Ollama, Inno Setup (installer) |
| Tested | 311 automated tests; 52,570 unseen PhiUSIIL website names; a safe file test set; 110 Malaysian links (33 of 37 trick links warned, no false alarm on 73 genuine links) |

**What is in this repository**

| Item | Where |
|---|---|
| Ready-to-install program | `release/ThreatSift-Setup.exe` |
| Language model and its installer | `install/` |
| Installation and running guide | this page, and `ThreatSift_Installation_Guide.pdf` |
| All source code | `backend/`, `desktop/`, `ai/`, `evaluation/`, `tests/` |

---

## What you need

| | |
|---|---|
| Computer | Windows 10 or 11, 64-bit, about 300 MB free (plus 1.7 GB for the optional language model) |
| Admin rights | Not needed (ThreatSift installs for the current user only) |
| Internet | Not needed for the local checks. Only needed for VirusTotal (optional) and for downloading |

## Downloads (in this repository)

| File (click to open, then press the Download button) | Size | SHA-256 | Needed? |
|---|---|---|---|
| [`release/ThreatSift-Setup.exe`](https://github.com/mustafa24999/Fyp-instlation-guideline-/blob/main/release/ThreatSift-Setup.exe) | 87.3 MB | `fe99bdabb300b8debd9404d25fcc2d1dd0ec395d3b88081ae5b4af2350ec5360` | Yes |
| [`install/Qwen2.5-1.5B-Instruct.Q8_0.gguf`](https://github.com/mustafa24999/Fyp-instlation-guideline-/blob/main/install/Qwen2.5-1.5B-Instruct.Q8_0.gguf) | 1.65 GB | `5c0e47d97564d4618ce530c581289d56e3ff4a20e2d162c741d701d1ce201137` | Optional (language model) |

The `.gguf` file is ThreatSift's own fine-tuned version of Qwen2.5-1.5B-Instruct (Apache 2.0 licence),
trained to label website names as phishing or legitimate. The file name comes from the training tool.
It is stored with Git LFS, so **Download ZIP** does not include it: download it on its own with the link above.

To check a download, open PowerShell in the download folder and run `Get-FileHash ThreatSift-Setup.exe`.
The hash must equal the one in the table.

---

## Step 1: Install ThreatSift

1. Download `release/ThreatSift-Setup.exe` (link in the table above).
2. Double-click it. If Windows SmartScreen says "Windows protected your PC", click **More info**, then
   **Run anyway** (the installer is not code-signed).
3. Click **Next** and **Install**. It installs into `%LOCALAPPDATA%\Programs\ThreatSift` in about 15 seconds.
4. Leave **Start ThreatSift now** ticked and click **Finish**.

## Step 2: Let ThreatSift check links from other apps

Windows only lets the user choose which app opens links, so this step is done by you:

1. When ThreatSift starts it asks to turn on protection. Click **Turn on now**
   (or later: **Settings > Protection > Links from other apps**).
2. Windows opens **Default apps**. Search for **HTTPS**, click the current browser and choose **ThreatSift**.
   Do the same for **HTTP**.
3. Back in ThreatSift, **Settings > Protection** now shows links as **On** (green).

From now on, a link clicked in another app (for example WhatsApp Desktop, Outlook or a PDF reader) is
stopped first. You choose **Scan first** (recommended), **Open anyway** or **Cancel**; after the scan you see the score and choose **Open** or **Don't open**. An approved link opens in the
browser you used before.

Links clicked inside a web browser are not checked (ThreatSift is a desktop app, not a browser extension).

## Step 3 (optional): Install the language model

Without this step ThreatSift still works: the built-in Random Forest model is used for links instead.

1. Install **Ollama** from https://ollama.com/download (free). Keep it running (it sits in the tray).
2. Download this repository (green **Code** button > **Download ZIP**) and unzip it.
3. Download `Qwen2.5-1.5B-Instruct.Q8_0.gguf` (link in the table above) and put it into the unzipped `install` folder.
4. Double-click `install\install_llm.bat`. It runs `ollama create threatsift-llm -f Modelfile`.
5. In ThreatSift open the **System** page: under **AI models** the language model shows as **running**.

Ollama stores models on drive C: by default. To keep them on another drive, set the Windows user
environment variable `OLLAMA_MODELS` (for example `D:\Ollama\models`) before step 4 and restart Ollama.

## Step 4 (optional): Turn on VirusTotal

1. Make a free account at https://www.virustotal.com and copy your API key.
2. In ThreatSift: **Settings > VirusTotal API key**, paste the key and click **Save**. Then switch **VirusTotal** on in **Settings > Protection**.

Only the link or the file's SHA-256 fingerprint is sent, never the file. A file is uploaded only if you click
**Upload to VirusTotal** in a result window and agree to the warning. The key is stored encrypted on the PC.

---

## Using ThreatSift

| Task | How |
|---|---|
| Check a link | Click a link in another app, or paste it in the **Dashboard** link box and press **Scan link** |
| Check a file | **Dashboard > Browse files** (or drag the file onto the window) |
| Check a QR code picture | **Dashboard > Scan QR code** (or copy the picture and press Ctrl+V in the link box) |
| Past results | **Scan history** (click a row to see it again; **Export to CSV**) |
| Evidence report | In a result window, **Save evidence report** (an HTML page) |
| Switch parts on/off | **Settings > Protection** |
| See saved data and models | **System** page (link at the bottom of the sidebar) |

Safe test examples: `https://stackoverfl0w.com/login` (look-alike of stackoverflow.com) should give a
warning, and `https://www.uniten.edu.my/` should be Safe.

## Uninstall

**Windows Settings > Apps > Installed apps > ThreatSift > Uninstall.** This removes the program and its
Windows link registration. Your scan history stays in `%APPDATA%\ThreatSift` (delete that folder to remove it).
To remove the language model: `ollama rm threatsift-llm`.

## Problems

| Problem | Fix |
|---|---|
| Links still open in the browser directly | Do Step 2 again; check **Settings > Protection** |
| System page says the language model is not running | Start Ollama; the first check after a long pause may use the backup model while it loads |
| App does not start | Look at `%APPDATA%\ThreatSift\crash.log` |
| Something went wrong while running | `%APPDATA%\ThreatSift\error.log` |

---

## Running from the source code (for examiners and developers)

The full source code is in this repository.

| Folder | What it holds |
|---|---|
| `backend/threatsift` | The engine: rules, scoring, AI models, VirusTotal, database, local API |
| `desktop/threatsift_app` | The desktop app (PyQt6) |
| `ai` | Training scripts and results of the AI models |
| `evaluation` | Test sets, evaluation scripts and result reports |
| `tests` | Automated tests (pytest) |
| `installer` | Inno Setup script for `ThreatSift-Setup.exe` |
| `release` | The ready-made installer, `ThreatSift-Setup.exe` (built from this code, commit 9443ff2 of the project) |
| `install` | The language model file, its Modelfile and the install script |

1. Install **Python 3.15** (64-bit) from https://www.python.org.
2. Run `setup.bat` (makes `.venv` and installs `requirements.txt`).
3. Start the app: `run_app.bat` (or `run_app_debug.bat` to see errors).
4. Run the tests: `run_tests.bat`.
5. Build the program yourself: `build_exe.bat`, then `build_installer.bat` (needs Inno Setup 6).

The datasets used for training and testing are not in this repository (licence and size). Where to get them is
written in `evaluation/README.md` and in the reports in `ai/reports`. More technical notes: `DEVELOPER_NOTES.md`.
