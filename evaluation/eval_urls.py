r"""
Step 5: evaluate ThreatSift on a labelled list of links (feature 7: rules / rules + AI / rules + AI + VirusTotal).

    .venv\Scripts\python evaluation\eval_urls.py                                  (the Malaysian list)
    .venv\Scripts\python evaluation\eval_urls.py <list.csv>
    .venv\Scripts\python evaluation\eval_urls.py <list.csv> --with-virustotal

The list is a CSV file with these columns:
    url          the link (only read as text, never visited)
    should_warn  yes = a scam or phishing link (ThreatSift should warn), no = a genuine link
  and, optionally: group, technique, source, source_date, checked (yes once Mustafa has checked that row by hand)
A list frozen with freeze_list.py is checked against its fingerprint first; a changed frozen list is refused.

Results: evaluation/reports/<list name>_items.csv (every link, every set-up) and <list name>_results.md.
With --with-virustotal the script asks for your API key (typing hidden) and sends each link to VirusTotal,
the same as the app does when VirusTotal is switched on. Nothing else ever leaves the computer.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

import freeze_list
import runner

DEFAULT_LIST = Path(__file__).resolve().parent / "data" / "malaysia_urls.csv"


def load_links(path: Path) -> list[dict]:
    """Read the list. Stops with a clear message if a row is not filled in correctly."""
    items = []
    with path.open(newline="", encoding="utf-8-sig") as fh:          # utf-8-sig also reads files saved by Excel
        reader = csv.DictReader(fh)
        has_checked_column = "checked" in (reader.fieldnames or [])
        for line, row in enumerate(reader, start=2):                  # line 1 is the header
            answer = (row.get("should_warn") or "").strip().lower()
            if answer not in ("yes", "no"):
                raise SystemExit(f"{path.name} line {line}: should_warn must be yes or no, not '{answer}'.")
            url = (row.get("url") or "").strip()
            if not url:
                raise SystemExit(f"{path.name} line {line}: the url is empty.")
            checked = None             # None = the list has no 'checked' column (e.g. an already-labelled dataset)
            if has_checked_column:
                checked = (row.get("checked") or "").strip().lower() == "yes"
            items.append({"name": url, "should_warn": answer == "yes", "group": (row.get("group") or "").strip(),
                          "technique": (row.get("technique") or "").strip(), "checked": checked})
    return items


async def scan(engine, item: dict):
    """Score one link exactly as the app does (the link is not visited)."""
    return await engine.scan_url(item["name"], source="evaluation")


def main(args: list[str]) -> None:
    with_vt = "--with-virustotal" in args
    paths = [a for a in args if not a.startswith("--")]
    list_file = Path(paths[0]) if paths else DEFAULT_LIST
    frozen = freeze_list.check(list_file)           # stops here if a frozen list has been changed
    items = load_links(list_file)
    if not items:
        raise SystemExit(f"{list_file.name} has no rows yet. Fill it in (see evaluation/README.md) and run again.")

    notes = []
    if frozen:
        notes.append(f"FROZEN list: fixed on {frozen['frozen_on']} at code {frozen['code_at_freeze']} with "
                     f"{frozen['rows']} rows, and unchanged since (SHA-256 matches {frozen['list']}.frozen.json).")
    checked = [item["checked"] for item in items if item["checked"] is not None]
    if checked and not all(checked):
        notes.append(f"DRAFT: only {sum(checked)} of {len(checked)} rows of this list have been checked by hand "
                     "(column 'checked'). Do not use these numbers in the report until every row is checked.")
    if list_file.stem.startswith("phiusiil"):
        notes.append("PhiUSIIL: the phishing and legitimate links of this dataset look different (see 'What the links "
                     "look like' in reports/phiusiil_holdout_check.md), so the rules that look at the path or at http "
                     "can have an easier job here than on real links.")
    if list_file.stem == "phiusiil_vt_sample":
        notes.append("This sample has as many phishing as legitimate links, unlike the full test set: compare the "
                     "set-ups with each other on it, not with the numbers of the full test set.")

    runner.evaluate(title=f"Link evaluation: {list_file.stem}", script="eval_urls.py", items=items, scan=scan,
                    input_file=list_file, out_name=list_file.stem, with_vt=with_vt, notes=notes)


if __name__ == "__main__":
    main(sys.argv[1:])
