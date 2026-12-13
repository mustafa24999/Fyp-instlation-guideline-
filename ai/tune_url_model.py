r"""
Tune the URL model's settings and its cut-off (AI model improvement, Nov 2026).

    .venv\Scripts\python ai\tune_url_model.py <path to PhiUSIIL_Phishing_URL_Dataset.csv>

The first model (24 Oct 2026) used fixed settings that were never compared with others, and it only added
points when P(phishing) >= 0.5. It caught 35 % of the phishing names in the test set. This script looks for
better settings in a fair way:

  * It uses ONLY the training 70 % (the same split as ai/train_url_model.py). The test 30 % is never read
    here, because it is used later to report the final results and for the Chapter 5 evaluation.
  * 5-fold cross-validation on the training part: the training part is cut into 5 pieces; each piece is
    predicted by a forest trained on the other 4. Every step (top-level-domain list, 3-letter-chunk counts)
    is rebuilt from those 4 pieces only, exactly as the real training does, so nothing about the piece
    being predicted leaks into its features.
  * Every setting in GRID is tried, and every cut-off in CUTOFFS.

The choosing rule, fixed BEFORE the run:
  1. a setting + cut-off is allowed only if it gives false alarms on at most MAX_FALSE_ALARM_RATE (2 %) of
     the legitimate names (the first model gives about 1.7 %), and the model file stays under MAX_FILE_MB;
  2. among the allowed ones, the highest recall (share of phishing names caught) wins;
  3. on equal recall, the smaller model wins (fewer tree nodes = smaller file, faster scan).

Output: ai/reports/url_model_tuning.md and url_model_tuning.json. The chosen settings are then copied by hand
into PARAMS and REPORT_FROM in ai/train_url_model.py, and the model is trained once on the whole training part.
"""
from __future__ import annotations

import datetime as dt
import gzip
import itertools
import json
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold

sys.path.insert(0, str(Path(__file__).resolve().parent))
import train_url_model as training  # noqa: E402

GRID = {
    "class_weight": [None, "balanced_subsample"],   # balanced: phishing names count more (they are only ~25 %)
    "n_estimators": [60, 150],                      # number of trees
    "max_depth": [14, 20, 28],                      # how many questions one tree may ask in a row
    "min_samples_leaf": [5, 10],                    # each final answer must rest on at least this many names
}
CUTOFFS = [round(0.20 + 0.05 * i, 2) for i in range(9)]   # 0.20, 0.25 ... 0.60
MAX_FALSE_ALARM_RATE = 0.02
MAX_FILE_MB = 8.0
FIRST_MODEL = {"class_weight": None, "n_estimators": 60, "max_depth": 14, "min_samples_leaf": 5}
REPORT_DIR = training.REPORT_DIR


def fold_data(train_df):
    """For each of the 5 folds: (X_fit, y_fit, X_check, y_check), built only from the training part."""
    folds = []
    splitter = StratifiedKFold(5, shuffle=True, random_state=training.SEED)
    for k, (fit_idx, check_idx) in enumerate(splitter.split(train_df, train_df["phishing"]), 1):
        fit_part, check_part = train_df.iloc[fit_idx], train_df.iloc[check_idx]
        _, X_fit, y_fit, tld_list, scorer = training.training_features(fit_part)
        X_check = training.feature_matrix(check_part, tld_list, [scorer.score(l) for l in check_part["label_text"]])
        folds.append((X_fit, y_fit, X_check, check_part["phishing"].to_numpy()))
        print(f"  fold {k}: {len(y_fit):,} names to learn from, {len(check_idx):,} to check", flush=True)
    return folds


def file_megabytes(model) -> float:
    """Size of the trees as they would be stored in url_model.json.gz (the trigram tables add ~0.4 MB)."""
    raw = json.dumps(training.export_forest(model), separators=(",", ":")).encode()
    return len(gzip.compress(raw)) / 1e6


def at_cutoff(y, proba, cutoff) -> dict:
    pred = proba >= cutoff
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    return {"cutoff": cutoff, "recall": round(tp / (tp + fn), 4), "false_alarm_rate": round(fp / (fp + tn), 4),
            "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0, "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def try_setting(setting, folds, y_all_order):
    """Out-of-fold probabilities for every training name, plus model size."""
    probas, ys, nodes, mb = [], [], 0, 0.0
    for k, (X_fit, y_fit, X_check, y_check) in enumerate(folds):
        model = RandomForestClassifier(**setting, random_state=training.SEED, n_jobs=-1).fit(X_fit, y_fit)
        probas.append(model.predict_proba(X_check)[:, 1]); ys.append(y_check)
        if k == 0:                                     # size measured on the first fold's forest
            nodes = int(sum(e.tree_.node_count for e in model.estimators_))
            mb = round(file_megabytes(model), 2)
    y, proba = np.concatenate(ys), np.concatenate(probas)
    return {"setting": setting, "roc_auc": round(float(roc_auc_score(y, proba)), 4), "nodes": nodes, "file_mb": mb,
            "cutoffs": [at_cutoff(y, proba, c) for c in CUTOFFS]}


def choose(results):
    allowed = [(r, c) for r in results if r["file_mb"] <= MAX_FILE_MB
               for c in r["cutoffs"] if c["false_alarm_rate"] <= MAX_FALSE_ALARM_RATE]
    return max(allowed, key=lambda rc: (rc[1]["recall"], -rc[0]["nodes"]))


def main(csv_path: str):
    start = time.time()
    df = training.load_domains(Path(csv_path))
    train_df, _test_not_used = training.split_train_test(df)
    del _test_not_used                                       # the test 30 % is never looked at here
    train_df = train_df.reset_index(drop=True)
    print(f"Training part: {len(train_df):,} names. Building the 5 folds...", flush=True)
    folds = fold_data(train_df)

    keys = list(GRID)
    settings = [dict(zip(keys, values)) for values in itertools.product(*(GRID[k] for k in keys))]
    results = []
    for i, setting in enumerate(settings, 1):
        r = try_setting(setting, folds, None)
        results.append(r)
        best = max((c for c in r["cutoffs"] if c["false_alarm_rate"] <= MAX_FALSE_ALARM_RATE),
                   key=lambda c: c["recall"], default=None)
        print(f"  {i:2}/{len(settings)} {setting}  AUC {r['roc_auc']}  {r['file_mb']} MB  "
              f"best allowed: {best}", flush=True)

    first = next(r for r in results if r["setting"] == FIRST_MODEL)
    first_at_half = next(c for c in first["cutoffs"] if c["cutoff"] == 0.5)
    chosen, chosen_cut = choose(results)

    out = {"created": dt.date.today().isoformat(), "seconds": round(time.time() - start),
           "rule": {"max_false_alarm_rate": MAX_FALSE_ALARM_RATE, "max_file_mb": MAX_FILE_MB,
                    "pick": "highest recall, then fewest nodes", "data": "training 70 % only, 5-fold CV"},
           "grid": GRID, "cutoffs": CUTOFFS, "first_model": {"setting": FIRST_MODEL, "at_0.5": first_at_half,
                                                             "roc_auc": first["roc_auc"]},
           "chosen": {"setting": chosen["setting"], "cutoff": chosen_cut, "roc_auc": chosen["roc_auc"],
                      "nodes": chosen["nodes"], "file_mb": chosen["file_mb"]},
           "results": results}
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "url_model_tuning.json").write_text(json.dumps(out, indent=2))

    def row(r, c):
        s = r["setting"]
        return (f"| {s['class_weight'] or 'none'} | {s['n_estimators']} | {s['max_depth']} | {s['min_samples_leaf']} "
                f"| {c['cutoff']} | {c['recall']} | {c['false_alarm_rate']} | {c['precision']} | {r['roc_auc']} "
                f"| {r['file_mb']} |")

    head = ["| class weight | trees | depth | min leaf | cut-off | recall | false-alarm rate | precision | ROC AUC "
            "| file MB |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    best_rows = []
    for r in results:
        allowed = [c for c in r["cutoffs"] if c["false_alarm_rate"] <= MAX_FALSE_ALARM_RATE]
        if allowed:
            best_rows.append(row(r, max(allowed, key=lambda c: c["recall"])))
    lines = [f"# URL model tuning ({out['created']})", "",
             "Data: the TRAINING 70 % of PhiUSIIL only (122,662 names), 5-fold cross-validation. "
             "The test 30 % was not used.", "",
             f"Rule fixed before the run: false alarms on at most {MAX_FALSE_ALARM_RATE:.0%} of legitimate names, "
             f"model file at most {MAX_FILE_MB} MB; then the highest recall wins; on equal recall the smaller model.",
             "", "## First model (24 Oct 2026) under the same test", "", *head, row(first, first_at_half), "",
             "## Chosen", "", *head, row(chosen, chosen_cut), "",
             "## Every setting at its best allowed cut-off", "", *head, *best_rows, "",
             f"Run time: {out['seconds']} s.", ""]
    (REPORT_DIR / "url_model_tuning.md").write_text("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
