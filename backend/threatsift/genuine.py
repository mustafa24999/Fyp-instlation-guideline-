"""
The built-in whitelist: well-known genuine websites.

The list is the text file data/genuine_sites.txt, made once by tools/build_genuine_sites.py from the public
Tranco ranking of the most-visited websites (the file's first lines give the list's ID and date, and the
fixed rules used to choose the sites). The app only reads this file; it never downloads anything, so the
same link always gets the same score.

How the rules use it:
  * a website on the list is known, so it gets no "first time" point and is not judged by the AI model
    (engine.py, ai_model.py) - fewer false alarms on genuine sites;
  * a website whose name looks like a copy of a listed site gets the look-alike warning (lookalike.py) -
    this is the part that detects threats.
Every other check (http, IP address, long link, login words, brand name, VirusTotal) still runs on a
listed site. Website-hosting names (blogspot.com ...) are not on the list, because anyone can publish there.
"""
from __future__ import annotations

from pathlib import Path

LIST_FILE = Path(__file__).resolve().parent / "data" / "genuine_sites.txt"


def load_genuine_sites(path: Path = LIST_FILE) -> frozenset[str]:
    """Read the list: one website per line; lines starting with # are notes. A missing file gives an empty
    list, and ThreatSift then works exactly as it did without a whitelist."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(line.strip().lower() for line in lines if line.strip() and not line.startswith("#"))


def list_source(path: Path = LIST_FILE) -> str:
    """The 'Source: ...' note from the top of the file, for the System page and the report."""
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("# Source:"):
                return line[len("# Source:"):].strip()
    except OSError:
        pass
    return ""


GENUINE_SITES: frozenset[str] = load_genuine_sites()
