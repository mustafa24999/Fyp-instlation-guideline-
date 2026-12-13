r"""
Step 5: rebuild the PhiUSIIL test set (the 30 % the AI model never learned from) as a list of links.

    .venv\Scripts\python -m pip install -r ai\requirements-train.txt      (once: scikit-learn and pandas)
    .venv\Scripts\python evaluation\make_phiusiil_holdout.py <path to PhiUSIIL_Phishing_URL_Dataset.csv>

Why: the whole of ThreatSift (rules, AI model, VirusTotal) must be tested on links the AI model did not learn
from. This script calls the training script's OWN functions (ai/train_url_model.py: load_domains and
split_train_test, fixed seed 42), so it rebuilds exactly the same 30 % test set.

It then CHECKS that the test set really is the same, and stops if anything differs from what the training run
saved in ai/reports/url_model_metrics.json:
  1. the data preparation counts (rows in the CSV, unique domains, ...);
  2. the training and test set sizes;
  3. the AI model's results on the test set: the shipped model must give exactly the same confusion matrix,
     and the same accuracy, precision, recall, F1 and ROC AUC (to 4 decimals).

Output (the two lists are only written if every check passes):
  evaluation/data/phiusiil_holdout.csv      every test domain with its original link (one link per domain)
  evaluation/data/phiusiil_vt_sample.csv    the first 100 phishing and the first 100 legitimate links of the
                                            test set, for the slow VirusTotal set-up
  evaluation/reports/phiusiil_holdout_check.md   the checks side by side, the dataset file's SHA-256, and how
                                            the links of each group look (path, http, www.)

Dataset: PhiUSIIL Phishing URL Dataset, Prasad & Chandra (2024), UCI Machine Learning Repository, CC BY 4.0,
https://archive.ics.uci.edu/dataset/967 . In the CSV, label 1 = legitimate and label 0 = phishing.
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime
from pathlib import Path

import sklearn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai"))
import train_url_model as training  # noqa: E402  (this also puts backend/ on the path)
from threatsift.ai_features import domain_features  # noqa: E402
from threatsift.ai_model import LocalAIModel  # noqa: E402
from threatsift.url_analysis import parse  # noqa: E402

import metrics  # noqa: E402  (evaluation/metrics.py)
import runner  # noqa: E402  (evaluation/runner.py: code_version, sha256_of, shown_path)

DATA_DIR = ROOT / "evaluation" / "data"
CHECK_REPORT = ROOT / "evaluation" / "reports" / "phiusiil_holdout_check.md"
RECORDED = ROOT / "ai" / "reports" / "url_model_metrics.json"       # what the training run saved
VT_SAMPLE_PER_LABEL = 100        # links of each kind for set-up 3 (VirusTotal allows only 4 lookups a minute)


def rebuild(csv_path: Path):
    """Exactly the training steps: read and clean the domains, then the same 70/30 split."""
    df = training.load_domains(csv_path)
    train_df, test_df = training.split_train_test(df)
    return df.attrs["prep"], train_df, test_df


def four_decimals(value: float | None) -> float | None:
    return None if value is None else round(value, 4)


def model_results(test_df) -> dict:
    """The shipped AI model's results on the test set, measured the same way the training script measured them.

    The forest is called directly instead of LocalAIModel.probability(): the training measurement did not have
    the app's extra rule that official brand domains are never judged, so that rule is left out here too.
    """
    model = LocalAIModel.load()
    probabilities, is_phishing = [], []
    for label_text, suffix, phishing in zip(test_df["label_text"], test_df["suffix"], test_df["phishing"]):
        features = domain_features(label_text, suffix, model.tld_list, model.trigrams.score(label_text))
        probabilities.append(model.forest.predict_proba(features))
        is_phishing.append(int(phishing) == 1)
    counts = metrics.confusion(is_phishing, [p >= model.report_from for p in probabilities])   # as in training
    rates = metrics.rates(counts)
    return {"accuracy": four_decimals(rates["accuracy"]), "precision": four_decimals(rates["precision"]),
            "recall": four_decimals(rates["recall"]), "f1": four_decimals(rates["f1"]),
            "roc_auc": four_decimals(metrics.roc_auc(is_phishing, probabilities)),
            "confusion_matrix": {"true_negative": counts["tn"], "false_positive": counts["fp"],
                                 "false_negative": counts["fn"], "true_positive": counts["tp"]}}


def check_rows(found: dict, recorded: dict) -> list[tuple[str, object, object]]:
    """(name, value at training time, value found now) for every value that must be the same."""
    rows = []
    for key, value in recorded["prep"].items():
        rows.append((key.replace("_", " "), value, found["prep"].get(key)))
    rows.append(("training rows", recorded["train_rows"], found["train_rows"]))
    rows.append(("test rows", recorded["test_rows"], found["test_rows"]))
    for key, value in recorded["metrics_on_test"]["confusion_matrix"].items():
        rows.append((key.replace("_", " "), value, found["metrics_on_test"]["confusion_matrix"][key]))
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc"):
        rows.append((key, recorded["metrics_on_test"][key], found["metrics_on_test"][key]))
    return rows


def holdout_links(test_df) -> list[tuple[str, int, str]]:
    """(original link, 1 if phishing else 0, registered domain) for every test domain, in the test set's order."""
    rows = []
    for url, phishing, registered in zip(test_df["url"], test_df["phishing"], test_df["registered"]):
        rows.append((str(url), int(phishing), str(registered)))
    return rows


def vt_sample(rows: list[tuple[str, int, str]], per_label: int) -> list[tuple[str, int, str]]:
    """The first `per_label` phishing and the first `per_label` legitimate links, in the test set's order.

    The split already shuffled the test set (seed 42), so this is a fixed, repeatable sample: no new random
    choice is made. Note it is balanced (as many phishing as legitimate), unlike the full test set.
    """
    chosen = []
    taken = {0: 0, 1: 0}
    for url, phishing, registered in rows:
        if taken[phishing] < per_label:
            chosen.append((url, phishing, registered))
            taken[phishing] += 1
    return chosen


def write_links(path: Path, rows: list[tuple[str, int, str]]) -> None:
    """Write a link list in the format eval_urls.py reads (the same columns as malaysia_urls.csv)."""
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "should_warn", "group", "registered_domain"])
        for url, phishing, registered in rows:
            if phishing == 1:
                writer.writerow([url, "yes", "phishing", registered])
            else:
                writer.writerow([url, "no", "legitimate", registered])


def link_shapes(rows: list[tuple[str, int, str]]) -> dict[str, dict[str, int]]:
    """How the links of each group look: with a path, using plain http, without 'www.'.

    This shows in numbers how different the two groups of the dataset look, which matters for the rules that
    look at the path or at http (see ai/README.md, "Why only the domain name?").
    """
    shapes = {"phishing": {"links": 0, "with a path": 0, "plain http": 0, "no www.": 0},
              "legitimate": {"links": 0, "with a path": 0, "plain http": 0, "no www.": 0}}
    for url, phishing, _ in rows:
        counts = shapes["phishing" if phishing == 1 else "legitimate"]
        p = parse(url)
        counts["links"] += 1
        if p.path_and_query not in ("", "/"):
            counts["with a path"] += 1
        if p.had_scheme and p.scheme == "http":
            counts["plain http"] += 1
        if not p.host.startswith("www."):
            counts["no www."] += 1
    return shapes


def shown(value) -> str:
    """235795 -> '235,795'; 0.8714 -> '0.8714'."""
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def write_check_report(csv_path: Path, recorded: dict, check: list, same: bool, shapes: dict,
                       written: list[tuple[Path, int]]) -> None:
    lines =["# PhiUSIIL test set: rebuilt and checked", "",
             "Made by `evaluation/make_phiusiil_holdout.py`; do not edit by hand (run the script again instead).", "",
             f"- Run: {datetime.now():%Y-%m-%d %H:%M}, code commit `{runner.code_version()}`",
             f"- Dataset file: `{csv_path.name}`, {csv_path.stat().st_size:,} bytes, "
             f"SHA-256 `{runner.sha256_of(csv_path)}`",
             f"- scikit-learn: {recorded['sklearn_version']} at training time, {sklearn.__version__} now",
             "- Compared with `ai/reports/url_model_metrics.json`, saved by the training run.", "",
             "| Value | At training time | This run | Same? |", "| --- | --: | --: | --- |"]
    for name, at_training, now in check:
        lines.append(f"| {name} | {shown(at_training)} | {shown(now)} | {'yes' if at_training == now else '**NO**'} |")
    lines.append("")
    if same:
        lines += ["**Result: the same.** The rebuilt test set is the one the AI model was tested on after training, "
                  "so the model never learned from these domains.", ""]
        for path, count in written:
            lines.append(f"- Written `{runner.shown_path(path)}`: {count:,} links, SHA-256 `{runner.sha256_of(path)}`")
    else:
        lines += ["**Result: NOT the same.** Do not use this test set. Check that the dataset file is the original "
                  "PhiUSIIL CSV and that scikit-learn is the version used for training. No link lists were written."]
    lines += ["", "## What the links look like (test set)", "",
              "| Group | Links | With a path | Plain http | No 'www.' |", "| --- | --: | --: | --: | --: |"]
    for group, c in shapes.items():
        lines.append(f"| {group} | {c['links']:,} | {c['with a path']:,} | {c['plain http']:,} | {c['no www.']:,} |")
    CHECK_REPORT.parent.mkdir(parents=True, exist_ok=True)
    CHECK_REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(csv_path: Path) -> None:
    if not csv_path.is_file():
        raise SystemExit(f"No such file: {csv_path}")
    recorded = json.loads(RECORDED.read_text(encoding="utf-8"))
    print("Reading and cleaning the dataset (the same steps as training); this takes a minute ...")
    prep, train_df, test_df = rebuild(csv_path)
    print("Running the AI model on the test set ...")
    found = {"prep": prep, "train_rows": len(train_df), "test_rows": len(test_df),
             "metrics_on_test": model_results(test_df)}
    check = check_rows(found, recorded)
    same = all(at_training == now for _, at_training, now in check)

    rows = holdout_links(test_df)
    written = []
    if same:
        for path, part in ((DATA_DIR / "phiusiil_holdout.csv", rows),
                           (DATA_DIR / "phiusiil_vt_sample.csv", vt_sample(rows, VT_SAMPLE_PER_LABEL))):
            write_links(path, part)
            written.append((path, len(part)))
    write_check_report(csv_path, recorded, check, same, link_shapes(rows), written)
    for name, at_training, now in check:
        print(f"  {name:<28} training {shown(at_training):>10}   now {shown(now):>10}   "
              f"{'same' if at_training == now else 'DIFFERENT'}")
    print(f"Check report: {CHECK_REPORT}")
    if not same:
        raise SystemExit("STOP: the rebuilt test set is NOT the same as at training time (see the report).")
    print("Same test set as at training time. Next:\n"
          "  .venv\\Scripts\\python evaluation\\eval_urls.py evaluation\\data\\phiusiil_holdout.csv\n"
          "  .venv\\Scripts\\python evaluation\\eval_urls.py evaluation\\data\\phiusiil_vt_sample.csv --with-virustotal")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]))
