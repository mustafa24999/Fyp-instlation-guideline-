r"""
Train the FILE model (Mustafa, 8 Dec 2026): is a Windows program malware? Data: EMBER2024, Win64 part.

    .venv\Scripts\python ai\train_file_model.py D:\ThreatSift-data\ember2024\Win64_test.zip

Dataset: EMBER2024 (Joyce et al., 2025, arXiv:2506.05074), Hugging Face joyce8/EMBER2024, Apache 2.0.
It holds NUMBERS describing real programs (no programs), so nothing in it can run or infect the PC.
The file Win64_test.zip has 12 weekly files (22 Sep - 14 Dec 2024), 10,000 malware + 10,000 safe programs each.

Steps:
  1. every row is turned into the 518 numbers of threatsift/file_features.py (the app counts the same numbers
     from a real file; tests/test_file_features.py checks they agree with EMBER's own code)
  2. split BY TIME: weeks 1-8 to learn from, weeks 9-12 (newer programs, never seen) to test on
  3. a Random Forest with a fixed seed (42), so the same data always gives the same model
  4. measured on the test weeks at the cut-off 0.5, plus ROC AUC
  5. saved as plain JSON trees (backend/threatsift/models/file_model.json.gz), run in pure Python by the app's
     ForestModel, the same way as the link model
Report: ai/reports/file_model_results.md
"""
from __future__ import annotations

import gzip
import hashlib
import json
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "ai"))
from threatsift.file_features import FEATURE_COUNT, FEATURE_NAMES, from_ember_row  # noqa: E402
from train_url_model import export_forest  # noqa: E402

SEED = 42
TRAIN_WEEKS = 8                  # the first 8 weekly files; the last 4 are the test
TREES, MAX_DEPTH, MIN_LEAF = 60, 14, 5     # limits keep the model file small enough to ship
CUTOFF = 0.5
MODEL_OUT = ROOT / "backend" / "threatsift" / "models" / "file_model.json.gz"
REPORT = ROOT / "ai" / "reports" / "file_model_results.md"


def read_weeks(zip_path: Path):
    """Yield (week file name, numbers, label) for every program; label 1 = malware, 0 = safe."""
    with zipfile.ZipFile(zip_path) as z:
        for name in sorted(n for n in z.namelist() if n.endswith(".jsonl")):
            numbers, labels = [], []
            with z.open(name) as fh:
                for line in fh:
                    row = json.loads(line)
                    if row.get("label") not in (0, 1):
                        continue                       # unlabelled rows are not used
                    numbers.append(from_ember_row(row))
                    labels.append(row["label"])
            print(f"  {name}: {len(labels):,} programs", flush=True)
            yield name, np.array(numbers, dtype=np.float32), np.array(labels)


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main(zip_path: str):
    start = time.time()
    path = Path(zip_path)
    print("Reading EMBER2024 ...")
    weeks = list(read_weeks(path))
    train, test = weeks[:TRAIN_WEEKS], weeks[TRAIN_WEEKS:]
    x_train = np.vstack([w[1] for w in train]); y_train = np.concatenate([w[2] for w in train])
    x_test = np.vstack([w[1] for w in test]); y_test = np.concatenate([w[2] for w in test])

    print(f"Training on {len(y_train):,} programs ...", flush=True)
    model = RandomForestClassifier(n_estimators=TREES, max_depth=MAX_DEPTH, min_samples_leaf=MIN_LEAF,
                                   random_state=SEED, n_jobs=-1)
    model.fit(x_train, y_train)

    p = model.predict_proba(x_test)[:, 1]
    tn, fp, fn, tp = confusion_matrix(y_test, p >= CUTOFF).ravel()
    m = {"programs_train": int(len(y_train)), "programs_test": int(len(y_test)),
         "tp": int(tp), "fn": int(fn), "fp": int(fp), "tn": int(tn),
         "accuracy": round((tp + tn) / len(y_test), 4), "recall": round(tp / (tp + fn), 4),
         "precision": round(tp / (tp + fp), 4), "false_alarm_rate": round(fp / (fp + tn), 4),
         "roc_auc": round(float(roc_auc_score(y_test, p)), 4)}
    print(json.dumps(m, indent=2))

    meta = {"created": datetime.now().strftime("%Y-%m-%d"), "dataset": "EMBER2024 Win64_test.zip",
            "dataset_sha256": sha256_of(path), "train_weeks": [w[0] for w in train],
            "test_weeks": [w[0] for w in test], "trees": TREES, "max_depth": MAX_DEPTH,
            "min_samples_leaf": MIN_LEAF, "seed": SEED, "report_from": CUTOFF, "metrics": m}
    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(MODEL_OUT, "wt", encoding="utf-8") as fh:
        json.dump({"meta": meta, "feature_names": FEATURE_NAMES, "trees": export_forest(model)}, fh)

    top = sorted(zip(model.feature_importances_, FEATURE_NAMES), reverse=True)[:10]
    lines = [f"# File model results ({datetime.now():%d %b %Y %H:%M})", "",
             f"- Dataset: EMBER2024 `Win64_test.zip`, SHA-256 `{meta['dataset_sha256']}` (Hugging Face "
             "joyce8/EMBER2024, Apache 2.0). Numbers only, no programs.",
             f"- {FEATURE_COUNT} numbers per program (threatsift/file_features.py, counted as in EMBER).",
             f"- Split by time: learn from weeks 1-{TRAIN_WEEKS} ({m['programs_train']:,} programs), test on the "
             f"{len(test)} newer weeks ({m['programs_test']:,} programs, never seen).",
             f"- Random Forest: {TREES} trees, max depth {MAX_DEPTH}, min {MIN_LEAF} per leaf, seed {SEED}; "
             f"warning when P(malware) >= {CUTOFF}.", "",
             "| Caught (TP) | Missed (FN) | False alarms (FP) | Correct safe (TN) | Accuracy | Recall | Precision | "
             "False-alarm rate | ROC AUC |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
             f"| {tp:,} | {fn:,} | {fp:,} | {tn:,} | {m['accuracy']} | {m['recall']} | {m['precision']} | "
             f"{m['false_alarm_rate']} | {m['roc_auc']} |", "",
             "Most used numbers: " + ", ".join(f"{n} ({v:.3f})" for v, n in top), "",
             f"Model file: `{MODEL_OUT.relative_to(ROOT)}` ({MODEL_OUT.stat().st_size / 1e6:.1f} MB). "
             f"Run time {time.time() - start:.0f} s.", ""]
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
