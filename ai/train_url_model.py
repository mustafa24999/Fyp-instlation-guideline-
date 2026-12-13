"""
Train the ThreatSift URL model (build step 4).

    python ai/train_url_model.py <path to PhiUSIIL_Phishing_URL_Dataset.csv>

Dataset: PhiUSIIL Phishing URL Dataset, Prasad & Chandra (2024), UCI Machine Learning
Repository, CC BY 4.0,
https://archive.ics.uci.edu/dataset/967 (paper: https://doi.org/10.1016/j.cose.2023.103545).
In the CSV, label 1 = legitimate and 0 = phishing; this script flips it so 1 = phishing.

What it does, in order:
  1. reads every URL, keeps its registered domain (see ai_features.py for why), drops IP hosts
  2. removes duplicate domains and domains that appear with both labels
  3. splits 70 % train / 30 % test, stratified, with a fixed seed
  4. trains a Random Forest with a fixed seed (same data -> same model -> same scores)
  5. measures accuracy, precision, recall, F1 and ROC AUC on the unseen 30 %
  6. exports the trees to backend/threatsift/models/url_model.json.gz, so the app can run the
     model in plain Python without scikit-learn, and checks the export gives identical answers
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import StratifiedKFold, train_test_split

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from threatsift.ai_features import TrigramScorer, all_feature_names, count_trigrams, domain_features  # noqa: E402
from threatsift.url_analysis import InvalidURL, _is_ip, parse  # noqa: E402

SEED = 42
TOP_TLDS = 40
PARAMS = dict(n_estimators=60, max_depth=14, min_samples_leaf=5, random_state=SEED, n_jobs=1)
REPORT_FROM = 0.5        # the cut-off: the app adds AI points only when P(phishing) >= this
MODEL_OUT = ROOT / "backend" / "threatsift" / "models" / "url_model.json.gz"
REPORT_DIR = ROOT / "ai" / "reports"


def load_domains(csv_path: Path) -> pd.DataFrame:
    raw = pd.read_csv(csv_path, usecols=["URL", "label"])
    rows, skipped_invalid, skipped_ip = [], 0, 0
    for url, label in zip(raw["URL"], raw["label"]):
        try:
            p = parse(str(url))
        except InvalidURL:
            skipped_invalid += 1
            continue
        if _is_ip(p.host) or not p.domain:
            skipped_ip += 1
            continue
        rows.append((p.domain, p.suffix, f"{p.domain}.{p.suffix}", 1 - int(label), str(url)))   # 1 = phishing
    # "url" is not used for training; it keeps each domain's original link for the step 5 evaluation
    df = pd.DataFrame(rows, columns=["label_text", "suffix", "registered", "phishing", "url"])
    conflicts = df.groupby("registered")["phishing"].nunique()
    conflicting = set(conflicts[conflicts > 1].index)
    df = df[~df["registered"].isin(conflicting)].drop_duplicates("registered").reset_index(drop=True)
    df.attrs["prep"] = {"rows_in_csv": int(len(raw)), "invalid_urls": skipped_invalid, "ip_or_no_domain": skipped_ip,
                        "conflicting_domains_removed": len(conflicting), "unique_domains": int(len(df))}
    return df


def split_train_test(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """70 % train / 30 % test, stratified by label, fixed seed, so the split is the same every time.

    evaluation/make_phiusiil_holdout.py calls this same function, so the evaluation uses exactly this test set.
    """
    return train_test_split(df, test_size=0.30, stratify=df["phishing"], random_state=SEED)


def export_forest(model: RandomForestClassifier) -> list[dict]:
    trees = []
    for est in model.estimators_:
        t = est.tree_
        value = t.value[:, 0, :]
        p_phish = (value[:, 1] / value.sum(axis=1)).tolist()
        trees.append({"feature": t.feature.tolist(), "threshold": [float(x) for x in t.threshold],
                      "left": t.children_left.tolist(), "right": t.children_right.tolist(),
                      "p": [round(x, 6) for x in p_phish]})
    return trees


def scorer_from(part) -> TrigramScorer:
    """3-letter-chunk counts of the legitimate and the phishing names in `part`."""
    return TrigramScorer(count_trigrams(part.loc[part["phishing"] == 0, "label_text"]),
                         count_trigrams(part.loc[part["phishing"] == 1, "label_text"]))


def feature_matrix(part, tld_list, trigram_scores) -> np.ndarray:
    return np.array([domain_features(l, s, tld_list, t)
                     for l, s, t in zip(part["label_text"], part["suffix"], trigram_scores)])


def training_features(train_df):
    """Everything the forest learns from, built from the TRAINING part only.

    Returns (train_df with a fresh index, X_train, y_train, tld_list, final_scorer).
    ai/tune_url_model.py uses this same function, so the tuning sees exactly the training features.
    """
    tld_counts = Counter(s.rsplit(".", 1)[-1] for s in train_df["suffix"])      # from training data only
    tld_list = [t for t, _ in tld_counts.most_common(TOP_TLDS)]
    # Trigram score for TRAINING rows comes from counts that did not include that row (5-fold, out-of-fold),
    # otherwise the forest would learn to trust a score that has already "seen" the answer.
    train_df = train_df.reset_index(drop=True)
    oof = np.zeros(len(train_df))
    for fit_idx, score_idx in StratifiedKFold(5, shuffle=True, random_state=SEED).split(train_df, train_df["phishing"]):
        sc = scorer_from(train_df.iloc[fit_idx])
        oof[score_idx] = [sc.score(l) for l in train_df["label_text"].iloc[score_idx]]
    final_scorer = scorer_from(train_df)          # the one shipped in the model file, used for test + the app
    X_train = feature_matrix(train_df, tld_list, oof)
    return train_df, X_train, train_df["phishing"].to_numpy(), tld_list, final_scorer


def main(csv_path: str):
    df = load_domains(Path(csv_path))
    prep = df.attrs["prep"]
    train_df, test_df = split_train_test(df)
    train_df, X_train, y_train, tld_list, final_scorer = training_features(train_df)
    names = all_feature_names(tld_list)
    X_test = feature_matrix(test_df, tld_list, [final_scorer.score(l) for l in test_df["label_text"]])
    y_test = test_df["phishing"].to_numpy()
    model = RandomForestClassifier(**PARAMS).fit(X_train, y_train)
    proba = model.predict_proba(X_test)[:, 1]
    pred = (proba >= REPORT_FROM).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()
    metrics = {
        "accuracy": accuracy_score(y_test, pred), "precision": precision_score(y_test, pred),
        "recall": recall_score(y_test, pred), "f1": f1_score(y_test, pred), "roc_auc": roc_auc_score(y_test, proba),
        "confusion_matrix": {"true_negative": int(tn), "false_positive": int(fp),
                             "false_negative": int(fn), "true_positive": int(tp)},
    }
    metrics = {k: (round(v, 4) if isinstance(v, float) else v) for k, v in metrics.items()}
    importance = sorted(zip(names, model.feature_importances_), key=lambda x: -x[1])

    trees = export_forest(model)
    from threatsift.ai_model import ForestModel           # check the plain-Python copy gives the same answers
    forest = ForestModel(trees)
    check = np.array([forest.predict_proba(row) for row in X_test.tolist()])
    max_diff = float(np.abs(check - proba).max())
    assert max_diff < 1e-5, f"exported model differs from scikit-learn by {max_diff}"

    meta = {
        "name": "ThreatSift URL model", "version": 1, "created": dt.date.today().isoformat(),
        "dataset": "PhiUSIIL Phishing URL Dataset (Prasad & Chandra, 2024), UCI dataset 967, CC BY 4.0, paper doi:10.1016/j.cose.2023.103545",
        "looks_at": "registered domain only (name + suffix)", "algorithm": "RandomForestClassifier",
        "params": PARAMS, "report_from": REPORT_FROM, "sklearn_version": sklearn.__version__, "prep": prep,
        "train_rows": int(len(train_df)), "test_rows": int(len(test_df)),
        "train_phishing_share": round(float(y_train.mean()), 4), "metrics_on_test": metrics,
        "export_max_difference": max_diff,
    }
    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(MODEL_OUT, "wt", encoding="utf-8") as fh:
        json.dump({"meta": meta, "tld_list": tld_list, "feature_names": names,
                   "trigrams": {"legit": final_scorer.legit, "phish": final_scorer.phish}, "trees": trees}, fh,
                  separators=(",", ":"))

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "url_model_metrics.json").write_text(json.dumps(
        {**meta, "feature_importance": [[n, round(float(v), 4)] for n, v in importance]}, indent=2))
    lines = [f"# URL model results ({meta['created']})", "", f"Dataset: {meta['dataset']}", "",
             "## Data preparation", ""] + [f"- {k.replace('_', ' ')}: {v:,}" for k, v in prep.items()] + [
             f"- training rows: {meta['train_rows']:,}  |  test rows: {meta['test_rows']:,}", "",
             "## Results on the unseen 30 % test set", "", "| Measure | Value |", "| --- | --- |"] + [
             f"| {k} | {v} |" for k, v in metrics.items() if k != "confusion_matrix"] + [
             "", "| | Predicted legitimate | Predicted phishing |", "| --- | --- | --- |",
             f"| Actually legitimate | {tn:,} | {fp:,} |", f"| Actually phishing | {fn:,} | {tp:,} |", "",
             "## Most important features", "", "| Feature | Importance |", "| --- | --- |"] + [
             f"| {n} | {v:.4f} |" for n, v in importance[:12]] + [
             "", f"Exported model matches scikit-learn to within {max_diff:.2e}.", ""]
    (REPORT_DIR / "url_model_results.md").write_text("\n".join(lines))
    print("\n".join(lines))
    print(f"Model written to {MODEL_OUT} ({MODEL_OUT.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
