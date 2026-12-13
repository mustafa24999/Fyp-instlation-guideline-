"""
ThreatSift configuration.

Everything that decides a verdict lives in this one file, so the scoring rules
can be explained (and changed) in one place:
  * the 0-10 score scale and the two thresholds (3 and 7)
  * the penalty weight of every indicator (report Table 4.1, x10)
  * where the local database and secrets are stored
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Score scale (report FR07)
# ---------------------------------------------------------------------------
SCORE_MIN = 0.0
SCORE_MAX = 10.0
SAFE_BELOW = 3.0        # score < 3            -> Safe
MALICIOUS_FROM = 7.0    # 3 <= score < 7       -> Suspicious ; score >= 7 -> Malicious

# ---------------------------------------------------------------------------
# Indicator weights on the 0-10 scale (report Table 4.1, literature weight x 10)
# ---------------------------------------------------------------------------
WEIGHTS: dict[str, float] = {
    # URL indicators
    "URL_LENGTH_HIGH": 1.0,              # Sahingoz et al., 2019
    "RAW_IP_HOST": 3.0,                  # Sahingoz et al., 2019
    "SUBDOMAIN_COUNT_HIGH": 1.5,         # Sahingoz et al., 2019; Aljofey et al., 2026
    "SUSPICIOUS_KEYWORD_IN_PATH": 2.0,   # Sahingoz et al., 2019
    "NO_HTTPS": 1.0,                     # Sahingoz et al., 2019
    "URL_SHORTENER": 1.5,                # Sruthi & Manohar, 2025
    "IDN_PUNYCODE_USE": 2.0,             # Aljofey et al., 2026
    "BRAND_IN_SUBDOMAIN": 2.5,           # Aljofey et al., 2026; Bari et al., 2025
    "LOOKALIKE_DOMAIN": 3.0,             # FYP2 addition: name made to look like an official brand domain
    "FIRST_TIME_SITE": 0.5,              # FYP2 addition: never opened before on this PC (small, context only)
    # File indicators
    "EXT_MISMATCH": 3.5,                 # Lyda & Hamrock, 2007; Bari et al., 2025
    "ENTROPY_HIGH": 3.0,                 # Lyda & Hamrock, 2007 (executables only)
    "OLE2_MACRO_PRESENT": 2.5,           # Bari et al., 2025
    "DOUBLE_EXTENSION": 4.0,             # FYP2 addition: e.g. invoice.pdf.exe, or a hidden right-to-left mark
    "ARCHIVE_HAS_EXECUTABLE": 3.0,       # FYP2 addition: a ZIP that contains a program or script
    "ARCHIVE_ENCRYPTED": 1.5,            # FYP2 addition: password-protected ZIP (scanners cannot look inside)
    "PDF_ACTIVE_CONTENT": 2.5,           # FYP2 addition (9 Dec 2026): JavaScript / Launch / hidden file in a PDF;
                                         #   same weight as Office macros (both are programs inside a document)
    "SCRIPT_FILE": 3.0,                  # FYP2 addition (9 Dec 2026): a script or shortcut that runs when opened
}

# What each rule checks, in plain words (shown on the System page next to its weight)
RULE_TEXT: dict[str, str] = {
    "URL_LENGTH_HIGH": "The link is very long (over 75 characters)",
    "RAW_IP_HOST": "The link uses a number address (IP) instead of a website name",
    "SUBDOMAIN_COUNT_HIGH": "The website name has many parts (3 or more before the name)",
    "SUSPICIOUS_KEYWORD_IN_PATH": "The link contains words like login, verify or account",
    "NO_HTTPS": "The link is not secure (http instead of https)",
    "URL_SHORTENER": "The link uses a link shortener, which hides where it goes",
    "IDN_PUNYCODE_USE": "The website name uses foreign letters that can look like normal ones",
    "BRAND_IN_SUBDOMAIN": "A brand name (e.g. Maybank) appears on a website that is not the brand's",
    "LOOKALIKE_DOMAIN": "The website name copies a brand or a well-known website",
    "FIRST_TIME_SITE": "You have never opened this website through ThreatSift",
    "EXT_MISMATCH": "The file's real type does not match its name (e.g. a program named .pdf)",
    "ENTROPY_HIGH": "The program is packed or scrambled (often used to hide malware)",
    "OLE2_MACRO_PRESENT": "The Office document contains macros (small programs)",
    "DOUBLE_EXTENSION": "The file name hides its real type (e.g. invoice.pdf.exe)",
    "ARCHIVE_HAS_EXECUTABLE": "The ZIP file contains a program or script",
    "ARCHIVE_ENCRYPTED": "The ZIP file has a password, so it cannot be checked inside",
    "PDF_ACTIVE_CONTENT": "The PDF contains JavaScript, starts a program, or hides another file inside",
    "SCRIPT_FILE": "The file is a script or shortcut that runs as soon as it is opened (e.g. .js, .vbs, .bat)",
}

# VirusTotal score (Mustafa, 9 Dec 2026): when VirusTotal answers, its own 0-10 score is worked out from how many
# antivirus companies say "dangerous", and the final score is the HIGHER of this and the local checks' score
# (VirusTotal is never added on top). The two ends come from Zhu et al. (USENIX Security 2020): 1 engine is
# "not a good threshold", and a threshold "between 2-15" balances catching malware against false alarms.
#   0 -> 0.0 | 1 -> 1.5 (Safe) | 2 -> 3.0 (Suspicious starts) | straight line | 15 or more -> 10.0
VT_ONE_ENGINE_SCORE = 1.5      # one company alone never makes a warning
VT_GOOD_FROM = 2               # Zhu et al.: bottom of the good range -> the Suspicious line (SAFE_BELOW)
VT_GOOD_UP_TO = 15             # Zhu et al.: top of the good range -> the top of the scale (SCORE_MAX)

# AI model contribution (added in build step 4): probability x AI_MAX_POINTS
AI_MAX_POINTS = 3.0
# Local LLM (8 Dec 2026): a small LLM trained on the PhiUSIIL training names, run by Ollama on this PC only.
# If Ollama is off, slow, or the model is not installed, the Random Forest model answers instead.
LLM_URL = "http://127.0.0.1:11434"     # Ollama on this computer (it does not listen to the network)
LLM_MODEL = "threatsift-llm"           # the trained model's name in Ollama
LLM_TIMEOUT_SECONDS = 2.0              # keeps a link check under NFR01's 3 seconds
LLM_SEED = 42                          # with temperature 0: the same name always gets the same answer

# ---------------------------------------------------------------------------
# Thresholds used by individual indicators
# ---------------------------------------------------------------------------
URL_LENGTH_LIMIT = 75          # characters; longer URLs trigger URL_LENGTH_HIGH
SUBDOMAIN_LIMIT = 3            # this many subdomain labels or more (ignoring "www")
ENTROPY_LIMIT = 7.2            # bits per byte, executables only (Lyda & Hamrock, 2007)
MAX_FILE_BYTES = 50 * 1024 * 1024   # NFR08: 50 MB
HISTORY_GRAPH_WINDOW = 50      # activity graph covers the last 50 scans

# ---------------------------------------------------------------------------
# VirusTotal (free tier: 4 requests / minute, 500 / day)
# ---------------------------------------------------------------------------
VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_TIMEOUT_SECONDS = 2.5       # hard deadline so a scan stays under NFR01's 3 s
VT_REQUESTS_PER_MINUTE = 4
VT_CACHE_HOURS = 24
# A fresh VirusTotal scan (a link VirusTotal had never seen, or a file the user chose to upload) runs AFTER the
# result window is shown, so it may take longer than the 3 s above. ThreatSift asks VirusTotal for the answer
# every VT_POLL_SECONDS (15 s keeps inside the 4-per-minute limit) and gives up after VT_ANALYSIS_WAIT_SECONDS.
VT_POLL_SECONDS = 15
VT_ANALYSIS_WAIT_SECONDS = 180
VT_UPLOAD_MAX_BYTES = 32 * 1024 * 1024     # VirusTotal's limit for a direct upload (bigger files need another route)
VT_FLAGGED_SHOWN = 10                      # engine names kept for the result window

# ---------------------------------------------------------------------------
# Network binding: the engine only listens on this computer (NFR02)
# ---------------------------------------------------------------------------
HOST = "127.0.0.1"
PORT = int(os.environ.get("THREATSIFT_PORT", "8765"))
TOKEN_HEADER = "X-ThreatSift-Token"


def data_dir() -> Path:
    """Folder for the database, the API token and the encrypted VT key.

    Windows: %APPDATA%\\ThreatSift.  Override with THREATSIFT_DATA_DIR (used by tests).
    """
    override = os.environ.get("THREATSIFT_DATA_DIR")
    if override:
        path = Path(override)
    elif sys.platform == "win32" and os.environ.get("APPDATA"):
        path = Path(os.environ["APPDATA"]) / "ThreatSift"
    else:
        path = Path.home() / ".threatsift"
    path.mkdir(parents=True, exist_ok=True)
    return path


def verdict_for(score: float) -> str:
    """Map a 0-10 score to its label (FR07)."""
    if score < SAFE_BELOW:
        return "Safe"
    if score < MALICIOUS_FROM:
        return "Suspicious"
    return "Malicious"
