r"""
Shared code for the step 5 evaluation scripts (eval_files.py and eval_urls.py).

Feature 7 compares three set-ups on exactly the same test items:
  1. rules only               the fixed-weight checks, plus the "never opened this site before" check
  2. rules + AI               set-up 1 plus the local AI model (judges links only; adds at most 3.0 points)
  3. rules + AI + VirusTotal  set-up 2 plus VirusTotal (online; needs your API key; only a link or a
                              SHA-256 hash is sent, exactly as in the app)

Each set-up gets a brand-new, empty database in a temporary folder that is deleted afterwards. So your real
ThreatSift history in %APPDATA%\ThreatSift is never read or changed, and every website counts as "never
opened before" (the worst case for false alarms).

Every item is scanned the way the app scans it (VerificationEngine), and each scan is timed. In set-ups 1
and 2 every item is scanned a second time to check that the same input gives the same result. Set-up 3
skips that check because VirusTotal's answers come from outside and can change from day to day.
"""
from __future__ import annotations

import asyncio
import csv
import getpass
import hashlib
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from threatsift import config  # noqa: E402
from threatsift.ai_model import MODEL_FILE, load_default_model  # noqa: E402
from threatsift.db import Database  # noqa: E402
from threatsift.engine import VerificationEngine  # noqa: E402
from threatsift.security import SecretBox  # noqa: E402
from threatsift.threat_intel import ThreatIntelService  # noqa: E402

import metrics  # noqa: E402  (evaluation/metrics.py, in the same folder as this file)

REPORT_DIR = ROOT / "evaluation" / "reports"
RULES, RULES_AI, RULES_AI_VT = "rules only", "rules + AI", "rules + AI + VirusTotal"
# A free VirusTotal key allows 4 lookups a minute, so set-up 3 waits 15.5 seconds between items.
VT_WAIT_SECONDS = 60 / config.VT_REQUESTS_PER_MINUTE + 0.5
LIST_LIMIT = 30          # longest list of examples in the summary (the CSV always has every item)
GIT_FOR_WINDOWS = Path(r"C:\Program Files\Git\cmd\git.exe")     # where Git for Windows is normally installed


# --------------------------------------------------------------------------- small helpers
def printable(text: str) -> str:
    """Show special characters as codes (the hidden right-to-left mark becomes \\u202e) so lines stay readable."""
    return text.encode("ascii", "backslashreplace").decode("ascii")


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def shown_path(path: Path) -> str:
    """The path relative to the project folder when possible (shorter, and the same on every PC)."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def git_program() -> str:
    """'git' when it is on PATH; otherwise Git for Windows' usual place (a window opened before Git was
    installed does not have it on PATH yet)."""
    if shutil.which("git") is None and GIT_FOR_WINDOWS.is_file():
        return str(GIT_FOR_WINDOWS)
    return "git"


def code_version() -> str:
    """The git commit the code is at, e.g. '9831531'.

    '+ uncommitted changes' is added when any file in the project folder (changed or new) is not committed
    yet: then the commit alone does not describe exactly what produced the results. The result files these
    scripts write (evaluation/reports) are not counted, because they cannot change any result.
    """
    try:
        commit = subprocess.run([git_program(), "rev-parse", "--short", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True, timeout=10).stdout.strip()
        changes = subprocess.run([git_program(), "status", "--porcelain", "--", ".", ":(exclude)evaluation/reports"],
                                 cwd=ROOT, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown (git not found)"
    if not commit:
        return "unknown (not a git repository)"
    return commit + (" + uncommitted changes" if changes else "")


def run_details(input_file: Path) -> dict:
    """Everything needed to trace a result back to the exact code, model and data that produced it."""
    return {"date": datetime.now().strftime("%Y-%m-%d %H:%M"), "code": code_version(),
            "python": platform.python_version(), "system": platform.platform(),
            "model_sha256": sha256_of(MODEL_FILE), "input": shown_path(input_file),
            "input_sha256": sha256_of(input_file)}


def ask_vt_key() -> str | None:
    """Ask for the VirusTotal API key. Typing is hidden. The key is kept in memory and (encrypted, as the app
    does) in the temporary database that is deleted afterwards. It is never printed or saved anywhere else.

    A VirusTotal key is 64 characters, each 0-9 or a-f. If something else arrives (often a paste that did not
    work in the hidden prompt), the script says so and asks again, instead of sending a wrong key.
    """
    for _ in range(3):
        key = getpass.getpass("VirusTotal API key (typing is hidden; press Enter to skip set-up 3): ").strip()
        if not key:
            return None
        if len(key) == 64 and all(c in "0123456789abcdef" for c in key.lower()):
            print("Key received (64 characters).")
            return key
        print(f"That is not the shape of a VirusTotal key: it has {len(key)} characters, but a key has 64 "
              "letters and digits (0-9, a-f). If you pasted it, try pasting with a right-click.")
    raise SystemExit("No key of the right shape after 3 tries, so nothing was sent to VirusTotal.")


# --------------------------------------------------------------------------- running one set-up
def build_engine(setup: str, folder: Path, ai_model, vt_key: str | None) -> VerificationEngine:
    """A fresh engine with its own empty database in `folder`, switched on the way the app would be."""
    db = Database(folder / "threatsift.db")
    box = SecretBox(folder)
    if setup == RULES_AI_VT:
        # Saved the same way the Settings page saves it (api.py, put_settings), so the engine reads it normally.
        db.set_setting("vt_enabled", "true")
        db.set_setting("vt_api_key", box.encrypt(vt_key))
    model = ai_model if setup in (RULES_AI, RULES_AI_VT) else None
    return VerificationEngine(db, box, ThreatIntelService(db), model)


def fingerprint(verdict) -> tuple:
    """What must be identical when the same item is scanned twice: score, verdict and the reasons."""
    return verdict.score, verdict.verdict, tuple(i.name for i in verdict.indicators)


def result_row(setup: str, item: dict, verdict, took_ms: float, same: bool | None) -> dict:
    """One line of the items CSV."""
    ai_points = sum(i.weight for i in verdict.indicators if i.category == "AI model")
    return {"setup": setup, "item": printable(item["name"]), "group": item.get("group", ""),
            "technique": item.get("technique", ""), "should_warn": item["should_warn"],
            "score": verdict.score, "verdict": verdict.verdict, "ai_points": ai_points,
            "vt_status": verdict.vt.status, "vt_engines_flagging": verdict.vt.malicious,
            "indicators": "; ".join(f"{i.name} {i.weight:g}" for i in verdict.indicators),
            "ms": round(took_ms, 2), "same_second_time": same, "error": ""}


def error_row(setup: str, item: dict, exc: Exception) -> dict:
    """An item that could not be scanned (e.g. a link that is not valid). It is listed but not counted."""
    return {"setup": setup, "item": printable(item["name"]), "group": item.get("group", ""),
            "technique": item.get("technique", ""), "should_warn": item["should_warn"],
            "score": None, "verdict": None, "ai_points": None, "vt_status": None, "vt_engines_flagging": None,
            "indicators": "", "ms": None, "same_second_time": None, "error": f"{type(exc).__name__}: {exc}"}


async def run_setup(setup: str, items: list[dict], scan, ai_model=None, vt_key: str | None = None) -> list[dict]:
    """Scan every item under one set-up, on a fresh temporary database, and return one result row per item.

    scan(engine, item) is the coroutine that scans one item (a link or a file) and returns its Verdict.
    """
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        engine = build_engine(setup, Path(folder), ai_model, vt_key)
        try:
            return await scan_all(setup, items, scan, engine)
        finally:
            # Close the database file even when the run stops early (e.g. VirusTotal rejects the key). Only a
            # closed file can be deleted on Windows, so this makes sure the temporary folder, and the encrypted
            # key saved in it, are always removed.
            engine.db.engine.dispose()


async def scan_all(setup: str, items: list[dict], scan, engine: VerificationEngine) -> list[dict]:
    """The scanning loop of run_setup: scan, time, scan again (same-score check), and keep one row per item."""
    rows = []
    for number, item in enumerate(items, start=1):
        if setup == RULES_AI_VT and number > 1:
            await asyncio.sleep(VT_WAIT_SECONDS)              # stay inside VirusTotal's free limit
        started = time.perf_counter()
        try:
            verdict = await scan(engine, item)
        except Exception as exc:                              # recorded and shown in the report, not counted
            print(f"  [{setup}] could not scan {printable(item['name'])}: {exc}")
            rows.append(error_row(setup, item, exc))
            continue
        took_ms = (time.perf_counter() - started) * 1000

        if setup == RULES_AI_VT and number == 1 and verdict.vt.status == "error":
            raise SystemExit(f"VirusTotal problem: {verdict.vt.message} Check the key and the internet "
                             "connection, then run again.")
        same = None
        if setup != RULES_AI_VT:
            again = await scan(engine, item)                  # the same input must give the same result
            same = fingerprint(again) == fingerprint(verdict)
        rows.append(result_row(setup, item, verdict, took_ms, same))
        if len(items) <= 200 or number % 1000 == 0:
            print(f"  [{setup}] {number}/{len(items)}  {verdict.score:4.1f} {verdict.verdict:<10} "
                  f"{printable(item['name'])}")
    return rows


# --------------------------------------------------------------------------- measures and tables
def summarise(rows: list[dict]) -> dict:
    """All measures for one set-up. Items that could not be scanned are left out (and listed separately)."""
    done = [r for r in rows if not r["error"]]
    if not done:
        raise SystemExit("No item could be scanned; see the messages above.")
    should = [r["should_warn"] for r in done]
    warn = metrics.confusion(should, [r["verdict"] != "Safe" for r in done])
    strict = metrics.confusion(should, [r["verdict"] == "Malicious" for r in done])
    checked = [r["same_second_time"] for r in done if r["same_second_time"] is not None]
    return {"warn": warn, "warn_rates": metrics.rates(warn), "strict": strict, "strict_rates": metrics.rates(strict),
            "auc": metrics.roc_auc(should, [r["score"] for r in done]),
            "speed": metrics.latency_summary([r["ms"] for r in done]),
            "same": sum(checked), "same_checked": len(checked)}


def number(value: float | None) -> str:
    """0.87142 -> '0.871'; None (cannot be worked out) -> 'n/a'."""
    return "n/a" if value is None else f"{value:.3f}"


def shorten(lines: list[str]) -> list[str]:
    """Keep long example lists readable; the CSV still has every item."""
    if len(lines) <= LIST_LIMIT:
        return lines
    return lines[:LIST_LIMIT] + [f"- ... and {len(lines) - LIST_LIMIT} more (see the items CSV)"]


def measures_table(summaries: dict, which: str) -> list[str]:
    """One line per set-up with the counts and measures. which = 'warn' (score >= 3) or 'strict' (score >= 7)."""
    lines = ["| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |",
             "| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |"]
    for setup, s in summaries.items():
        c, r = s[which], s[which + "_rates"]
        lines.append(f"| {setup} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | {number(r['accuracy'])} | "
                     f"{number(r['precision'])} | {number(r['recall'])} | {number(r['f1'])} | "
                     f"{number(r['false_alarm_rate'])} |")
    return lines


def verdict_table(results: dict) -> list[str]:
    lines = ["| Set-up | Should warn: Safe / Suspicious / Malicious | Should not warn: Safe / Suspicious / Malicious |",
             "| --- | --- | --- |"]
    for setup, rows in results.items():
        threats = Counter(r["verdict"] for r in rows if not r["error"] and r["should_warn"])
        safe = Counter(r["verdict"] for r in rows if not r["error"] and not r["should_warn"])
        lines.append(f"| {setup} | {threats['Safe']} / {threats['Suspicious']} / {threats['Malicious']} | "
                     f"{safe['Safe']} / {safe['Suspicious']} / {safe['Malicious']} |")
    return lines


def breakdown_table(results: dict, key: str, heading: str) -> list[str]:
    """Warnings per group (key='group') or per trick (key='technique'), for every set-up."""
    setups = list(results)
    first_rows = results[setups[0]]
    names = []                                            # in the order they first appear in the list
    for r in first_rows:
        if r[key] and r[key] not in names:
            names.append(r[key])
    lines = [f"| {heading} | Should warn? | Items | " + " | ".join(f"Warned: {s}" for s in setups) + " |",
             "| --- | --- | --: | " + " | ".join("--:" for _ in setups) + " |"]
    for name in names:
        expected = {r["should_warn"] for r in first_rows if r[key] == name}
        if len(expected) > 1:
            answer = "mixed"
        elif True in expected:
            answer = "yes"
        else:
            answer = "no"
        cells = []
        for setup in setups:
            in_group = [r for r in results[setup] if r[key] == name and not r["error"]]
            cells.append(str(sum(r["verdict"] != "Safe" for r in in_group)))
        count = sum(1 for r in first_rows if r[key] == name)
        lines.append(f"| {name} | {answer} | {count} | " + " | ".join(cells) + " |")
    return lines


def speed_table(summaries: dict) -> list[str]:
    lines = ["| Set-up | Median (ms) | 95th percentile (ms) | Slowest (ms) |", "| --- | --: | --: | --: |"]
    for setup, s in summaries.items():
        sp = s["speed"]
        lines.append(f"| {setup} | {sp['median_ms']:.1f} | {sp['p95_ms']:.1f} | {sp['max_ms']:.1f} |")
    return lines


def indicator_table(results: dict) -> list[str]:
    """How many items each warning sign fired on, in every set-up, split into threats / safe items."""
    on_threats = {setup: Counter() for setup in results}
    on_safe = {setup: Counter() for setup in results}
    for setup, rows in results.items():
        for r in rows:
            if not r["indicators"]:
                continue
            for part in r["indicators"].split("; "):
                name = part.rsplit(" ", 1)[0]                   # "BRAND_IN_SUBDOMAIN 2.5" -> "BRAND_IN_SUBDOMAIN"
                if r["should_warn"]:
                    on_threats[setup][name] += 1
                else:
                    on_safe[setup][name] += 1
    setups = list(results)
    last = setups[-1]
    every_name = set().union(*on_threats.values(), *on_safe.values())
    # most frequent first (in the last set-up); equal counts in alphabetical order, so the order never changes
    every_name = sorted(every_name, key=lambda n: (-(on_threats[last][n] + on_safe[last][n]), n))
    lines = ["| Indicator | " + " | ".join(f"{s}: threats / safe items" for s in setups) + " |",
             "| --- | " + " | ".join("--:" for _ in setups) + " |"]
    for name in every_name:
        cells = [f"{on_threats[s][name]} / {on_safe[s][name]}" for s in setups]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return lines


def mistakes(rows: list[dict]) -> tuple[list[str], list[str]]:
    """Missed threats (should warn, said Safe) and false alarms (should not warn, but warned)."""
    missed, false_alarms = [], []
    for r in rows:
        if r["error"]:
            continue
        line = f"- `{r['item']}`: {r['score']} {r['verdict']} ({r['indicators'] or 'no warning signs'})"
        if r["should_warn"] and r["verdict"] == "Safe":
            missed.append(line)
        elif not r["should_warn"] and r["verdict"] != "Safe":
            false_alarms.append(line)
    return missed, false_alarms


def changes(before: list[dict], after: list[dict]) -> list[str]:
    """Items whose verdict changed between two set-ups (e.g. what adding the AI model changed)."""
    lines = []
    for b, a in zip(before, after, strict=True):
        if b["error"] or a["error"] or b["verdict"] == a["verdict"]:
            continue
        expected = "should warn" if b["should_warn"] else "should not warn"
        lines.append(f"- `{b['item']}` ({expected}): {b['verdict']} {b['score']} -> {a['verdict']} {a['score']}")
    return lines


def write_report(path: Path, title: str, details: dict, results: dict, notes: list[str]) -> None:
    """The summary in Markdown, ready to copy into Chapter 5. Every number comes from `results`."""
    summaries = {setup: summarise(rows) for setup, rows in results.items()}
    first_rows = next(iter(results.values()))
    n_warn = sum(r["should_warn"] for r in first_rows)
    setups = list(results)
    lines = [f"# {title}", "",
             f"Made by `evaluation/{details['script']}`; do not edit by hand (run the script again instead).", "",
             f"- Run: {details['date']}, code commit `{details['code']}`, Python {details['python']}, {details['system']}",
             f"- Input: `{details['input']}`, SHA-256 `{details['input_sha256']}`",
             f"- Items: {len(first_rows)} ({n_warn} should warn, {len(first_rows) - n_warn} should not)",
             f"- AI model file SHA-256 `{details['model_sha256']}` (loaded in {details['model_load_ms']:.0f} ms)",
             "- Positive = should warn. ThreatSift warns when the verdict is Suspicious or Malicious (score >= 3).",
             ""]
    for note in notes:
        lines += [f"> **{note}**", ""]

    lines += ["## Main results (warning = Suspicious or Malicious, score >= 3)", ""] + measures_table(summaries, "warn")
    lines += ["", "ROC AUC (how well the 0-10 score ranks threats above safe items; 0.5 = guessing): " +
              ", ".join(f"{setup} {number(s['auc'])}" for setup, s in summaries.items()), ""]
    lines += ["## Strict results (warning = Malicious only, score >= 7)", ""] + measures_table(summaries, "strict")
    lines += ["", "## Verdicts", ""] + verdict_table(results)
    lines += ["", "## By group", ""] + breakdown_table(results, "group", "Group")
    if any(r["technique"] for r in first_rows):
        lines += ["", "## By trick", ""] + breakdown_table(results, "technique", "Trick")
    lines += ["", "## Speed (time per check, first scan of each item)", ""] + speed_table(summaries)
    lines += ["", "## Same input = same result (each item scanned twice)", "",
              "| Set-up | Same result on the second scan |", "| --- | --- |"]
    for setup, s in summaries.items():
        result = f"{s['same']} of {s['same_checked']}" if s["same_checked"] else "not checked (VirusTotal answers can change)"
        lines.append(f"| {setup} | {result} |")
    if RULES_AI_VT in results:
        vt = Counter(r["vt_status"] for r in results[RULES_AI_VT] if not r["error"])
        lines += ["", "## VirusTotal answers", "", "| Answer | Items |", "| --- | --: |"]
        lines += [f"| {status} | {count} |" for status, count in vt.most_common()]
    lines += ["", "## Warning signs that fired (number of items)", ""] + indicator_table(results)
    for before, after in zip(setups, setups[1:]):
        lines += ["", f"## What changed from '{before}' to '{after}'", ""]
        lines += shorten(changes(results[before], results[after])) or ["- nothing changed"]
    for setup in setups:
        missed, false_alarms = mistakes(results[setup])
        lines += ["", f"## Missed threats: {setup} ({len(missed)})", ""] + (shorten(missed) or ["- none"])
        lines += ["", f"## False alarms: {setup} ({len(false_alarms)})", ""] + (shorten(false_alarms) or ["- none"])
    errors = [r for r in first_rows if r["error"]]
    if errors:
        lines += ["", f"## Could not be scanned ({len(errors)}, left out of every measure)", ""]
        lines += shorten([f"- `{r['item']}`: {r['error']}" for r in errors])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_items_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as fh:      # utf-8-sig: Excel opens it correctly
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


# --------------------------------------------------------------------------- the whole evaluation
def evaluate(title: str, script: str, items: list[dict], scan, input_file: Path, out_name: str,
             with_vt: bool, notes: list[str]) -> None:
    """Run the set-ups on the items and write reports/<out_name>_items.csv and <out_name>_results.md.

    A run that includes VirusTotal writes to <out_name>_with_virustotal_..., so a later quick run without
    VirusTotal never overwrites those slow results.
    """
    details = run_details(input_file)
    details["script"] = script
    started = time.perf_counter()
    ai_model = load_default_model()
    details["model_load_ms"] = (time.perf_counter() - started) * 1000
    if ai_model is None:
        raise SystemExit("The AI model file could not be loaded, so set-ups 2 and 3 cannot run.")

    setups = [RULES, RULES_AI]
    vt_key = ask_vt_key() if with_vt else None
    if vt_key:
        setups.append(RULES_AI_VT)
        out_name += "_with_virustotal"
        print(f"Set-up 3 will take about {len(items) * VT_WAIT_SECONDS / 60:.0f} minutes "
              "(VirusTotal allows 4 lookups a minute).")
    else:
        notes.append("Set-up 3 (rules + AI + VirusTotal) was not run for this report.")

    results = {}
    for setup in setups:
        print(f"Set-up '{setup}': {len(items)} items")
        results[setup] = asyncio.run(run_setup(setup, items, scan, ai_model, vt_key))

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    all_rows = [row for rows in results.values() for row in rows]
    csv_path = REPORT_DIR / f"{out_name}_items.csv"
    md_path = REPORT_DIR / f"{out_name}_results.md"
    write_items_csv(csv_path, all_rows)
    write_report(md_path, title, details, results, notes)
    print(f"Results: {md_path}\nEvery item: {csv_path}")

    changed = [r for r in all_rows if r["same_second_time"] is False]
    if changed:
        raise SystemExit(f"STOP: {len(changed)} item(s) gave a different result on the second scan "
                         "(see same_second_time in the CSV). This breaks the 'same input = same score' rule.")
