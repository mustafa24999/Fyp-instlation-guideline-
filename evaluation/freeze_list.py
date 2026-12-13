r"""
Freeze a hand-checked link list, so nobody (us included) can change it later without it being noticed.

    .venv\Scripts\python evaluation\freeze_list.py evaluation\data\malaysia_real_scams.csv

Why: a test list is only a fair test when it is fixed BEFORE the rules are changed. Otherwise the rules can be
tuned to pass that exact list, and its results stop saying anything about new scams.

Freezing writes <list>.frozen.json next to the list: the list's SHA-256 fingerprint, its number of rows, the date
and the code commit at that moment. From then on eval_urls.py checks the fingerprint every time and refuses to
run if the list has changed. Freezing refuses a list that is empty, or that has a row which is not checked = yes,
or a row with an empty source or source_date (when the list has those columns).
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime
from pathlib import Path

import runner


def frozen_file(list_path: Path) -> Path:
    """malaysia_real_scams.csv -> malaysia_real_scams.frozen.json, in the same folder."""
    return list_path.with_name(list_path.stem + ".frozen.json")


def freeze(list_path: Path) -> dict:
    """Check that the list is complete and hand-checked, then record its fingerprint."""
    target = frozen_file(list_path)
    if target.exists():
        raise SystemExit(f"{list_path.name} is already frozen ({target.name}). To change a frozen list you must "
                         f"delete {target.name} on purpose, and say so in the report.")
    with list_path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        columns = reader.fieldnames or []
        rows = list(reader)
    if not rows:
        raise SystemExit(f"{list_path.name} has no rows yet. Fill it in first.")
    must_fill = [c for c in ("url", "should_warn", "source", "source_date") if c in columns]
    for line, row in enumerate(rows, start=2):                     # line 1 is the header
        for column in must_fill:
            if not (row.get(column) or "").strip():
                raise SystemExit(f"{list_path.name} line {line}: '{column}' is empty.")
        if (row.get("checked") or "").strip().lower() != "yes":
            raise SystemExit(f"{list_path.name} line {line}: checked must be yes before freezing "
                             "(check that row by hand first).")
    record = {"list": list_path.name, "sha256": runner.sha256_of(list_path), "rows": len(rows),
              "frozen_on": datetime.now().strftime("%Y-%m-%d %H:%M"), "code_at_freeze": runner.code_version()}
    target.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def check(list_path: Path) -> dict | None:
    """None when the list was never frozen. Stops with a message when it was frozen and has changed since."""
    target = frozen_file(list_path)
    if not target.exists():
        return None
    record = json.loads(target.read_text(encoding="utf-8"))
    if runner.sha256_of(list_path) != record["sha256"]:
        raise SystemExit(f"{list_path.name} has changed since it was frozen on {record['frozen_on']}. "
                         "A frozen test list must not change; put it back as it was (git can restore it).")
    return record


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    info = freeze(Path(sys.argv[1]))
    print(f"Frozen: {info['list']}, {info['rows']} rows, SHA-256 {info['sha256']}, code {info['code_at_freeze']}.")
    print("Next: commit the list and its .frozen.json, then run eval_urls.py on it once, BEFORE changing any rule.")
