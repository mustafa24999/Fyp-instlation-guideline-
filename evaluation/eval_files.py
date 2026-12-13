r"""
Step 5: evaluate ThreatSift on the safe file test set (feature 7 for files).

    .venv\Scripts\python evaluation\build_file_set.py              (first, to make the test files)
    .venv\Scripts\python evaluation\eval_files.py
    .venv\Scripts\python evaluation\eval_files.py --with-virustotal

Files are scanned the way the app scans them: read, never opened or run. The EICAR test file is scanned
from memory and never written to disk. With --with-virustotal only each file's SHA-256 hash is sent to
VirusTotal, never the file itself.

Note: for files the AI is the file AI (file_model.py, 8 Dec 2026). It judges only Windows programs (files that
start with MZ), so set-ups 1 and 2 can differ only for programs; every other file gets the same result in both.

Results: evaluation/reports/files_items.csv and evaluation/reports/files_results.md
"""
from __future__ import annotations

import csv
import hashlib
import sys
from pathlib import Path

import build_file_set
import runner

MANIFEST = build_file_set.DATA_DIR / "files_manifest.csv"

# Printed at the top of the report (tests/test_evaluation.py checks the first one)
NOTES = ["The file AI judges only Windows programs (files that start with MZ), so set-ups 1 and 2 can differ "
         "only for programs; every other file gets the same result in both.",
         "Speed: files on disk are timed including reading the file (as in the app); EICAR is scanned from memory."]


def file_path(item: dict) -> Path:
    """Where a manifest item is: a made-up file in data/files, or a Windows file at its full path."""
    path = Path(item["location"])
    return path if path.is_absolute() else build_file_set.DATA_DIR / path


def load_files() -> list[dict]:
    """Read the manifest and check every file is still exactly the one the manifest describes."""
    if not MANIFEST.is_file():
        raise SystemExit("No test files yet. Run evaluation\\build_file_set.py first.")
    items = []
    with MANIFEST.open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            item = {"name": row["name"], "should_warn": row["should_warn"] == "yes", "group": row["group"],
                    "technique": row["trick"], "location": row["location"]}
            if item["location"] == "memory":
                data = build_file_set.eicar_bytes()
            elif file_path(item).is_file():
                data = file_path(item).read_bytes()
            else:
                raise SystemExit(f"Missing test file {file_path(item)}. Run evaluation\\build_file_set.py again.")
            if hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise SystemExit(f"{row['name']} has changed since the manifest was made (for example after a "
                                 "Windows update). Run evaluation\\build_file_set.py again.")
            items.append(item)
    return items


async def scan(engine, item: dict):
    """Scan one file exactly as the app does. EICAR is passed from memory; every other file by its path."""
    if item["location"] == "memory":
        return await engine.scan_file(build_file_set.eicar_bytes(), item["name"], source="evaluation")
    return await engine.scan_path(str(file_path(item)), source="evaluation")


def main(args: list[str]) -> None:
    runner.evaluate(title="File evaluation: safe test set", script="eval_files.py", items=load_files(), scan=scan,
                    input_file=MANIFEST, out_name="files", with_vt="--with-virustotal" in args, notes=NOTES)


if __name__ == "__main__":
    main(sys.argv[1:])
