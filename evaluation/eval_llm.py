r"""
LLM against the old AI model (Random Forest), on the SAME website names (Mustafa, 8 Dec 2026).

    .venv\Scripts\python evaluation\eval_llm.py <PhiUSIIL csv> <phishtrap_full.csv> [ollama model name]

The ollama model name is optional: the default is the app's model (config.LLM_MODEL = threatsift-llm).
Give "qwen2.5:1.5b" to measure the plain, untrained Qwen as a baseline.

Two test sets, both never used for training:
  1. PhiUSIIL TEST part (the 30 % that neither model learned from; same load_domains + split_train_test, seed 42).
     A fixed sample keeps the run short: 1,000 phishing + 3,000 genuine names (about the same 1 : 3 mix as the
     whole test part).
  2. PhishTrap (a newer dataset collected by someone else; see eval_phishtrap.py), names NOT in the PhiUSIIL
     training part only: 1,000 phishing + 1,000 genuine, fixed seed.

Both models judge the registered website name only, "model alone" (no whitelist, no brand list), so the
comparison is fair. Cut-off 0.5 for both (the app's REPORT_FROM).
Also measured: the LLM's time per name, and whether it gives the same answer twice (the first 200 names are asked
again: rule 1, "no random calculation").

Nothing leaves the computer: the names are read as text and sent only to Ollama on 127.0.0.1.
Output: evaluation/reports/llm_vs_old_model_<model>.md and ..._items.csv (every name with both chances).
"""
from __future__ import annotations

import csv
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai"))
import train_url_model as training  # noqa: E402  (this also puts backend/ on the path)
from threatsift import config  # noqa: E402
from threatsift.ai_features import domain_features  # noqa: E402
from threatsift.ai_model import LocalAIModel, load_default_model  # noqa: E402
from threatsift.llm_model import REPORT_FROM, LLMModel  # noqa: E402

import eval_phishtrap  # noqa: E402  (load_phishtrap: the same cleaning as the earlier PhishTrap test)
import metrics  # noqa: E402
import runner  # noqa: E402  (code_version, sha256_of)

SEED = 42
PHIUSIIL_SAMPLE = (1000, 3000)      # phishing, genuine
PHISHTRAP_SAMPLE = (1000, 1000)
SAME_ANSWER_CHECK = 200


def sample(df: pd.DataFrame, phishing: int, genuine: int) -> pd.DataFrame:
    """A fixed sample: the same names on every run."""
    p = df[df["phishing"] == 1].sample(n=min(phishing, int((df["phishing"] == 1).sum())), random_state=SEED)
    g = df[df["phishing"] == 0].sample(n=min(genuine, int((df["phishing"] == 0).sum())), random_state=SEED)
    return pd.concat([p, g]).reset_index(drop=True)


def measure(is_phishing: list, chances: list) -> dict:
    counts = metrics.confusion(is_phishing, [p >= REPORT_FROM for p in chances])
    return {**counts, **metrics.rates(counts), "roc_auc": metrics.roc_auc(is_phishing, chances)}


def main(phiusiil_csv: str, phishtrap_csv: str, llm_name: str):
    start = time.time()
    config.LLM_MODEL = llm_name
    old = LocalAIModel.load()
    llm = LLMModel(load_default_model())
    llm.client.timeout = 60                                 # the first question also loads the model
    if llm.ask_llm("example.com") is None:
        sys.exit(f"Ollama did not answer with the model '{llm_name}'. Is Ollama running and the model installed?")

    train_df, test_df = training.split_train_test(training.load_domains(Path(phiusiil_csv)))
    trap, _prep = eval_phishtrap.load_phishtrap(Path(phishtrap_csv))
    trap = trap[~trap["registered"].isin(set(train_df["registered"]))]       # new names only
    sets = {"PhiUSIIL test part": sample(test_df, *PHIUSIIL_SAMPLE),
            "PhishTrap, new names": sample(trap, *PHISHTRAP_SAMPLE)}

    rows, results, seconds = [], {}, []
    for set_name, df in sets.items():
        truth, p_old, p_llm = [], [], []
        for reg, label_text, suffix, phishing in zip(df["registered"], df["label_text"], df["suffix"], df["phishing"]):
            f = domain_features(label_text, suffix, old.tld_list, old.trigrams.score(label_text))
            t0 = time.perf_counter()
            answer = llm.ask_llm(reg)
            seconds.append(time.perf_counter() - t0)
            truth.append(int(phishing) == 1)
            p_old.append(old.forest.predict_proba(f))
            p_llm.append(0.0 if answer is None else answer)     # no answer = no warning (counted below)
            rows.append((set_name, reg, int(phishing), round(p_old[-1], 4),
                         "" if answer is None else round(answer, 4)))
        results[set_name] = {"Old model (Random Forest)": measure(truth, p_old),
                             f"LLM ({llm_name})": measure(truth, p_llm)}

    # Same answer twice?
    first = rows[:SAME_ANSWER_CHECK]
    same = 0
    for r in first:
        again = llm.ask_llm(r[1])
        same += ("" if again is None else round(again, 4)) == r[4]
    no_answer = sum(1 for r in rows if r[4] == "")

    slug = llm_name.replace(":", "_").replace("/", "_")
    items = ROOT / "evaluation" / "reports" / f"llm_vs_old_model_{slug}_items.csv"
    with items.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["set", "website_name", "is_phishing", "old_model_chance", "llm_chance"])
        w.writerows(rows)

    def f3(x):
        return "n/a" if x is None else f"{x:.3f}"
    lines = [f"# LLM against the old AI model ({datetime.now():%d %b %Y %H:%M})", "",
             f"- LLM: Ollama model `{llm_name}`; old model: `{old.meta['created']}` (Random Forest).",
             f"- Both judge the registered website name only, model alone; warning when the chance >= {REPORT_FROM}.",
             f"- PhiUSIIL file SHA-256 `{runner.sha256_of(Path(phiusiil_csv))}`; PhishTrap file SHA-256 "
             f"`{runner.sha256_of(Path(phishtrap_csv))}`.",
             f"- Samples (seed {SEED}): PhiUSIIL test part {PHIUSIIL_SAMPLE[0]:,} phishing + {PHIUSIIL_SAMPLE[1]:,} "
             f"genuine; PhishTrap names not in PhiUSIIL training {PHISHTRAP_SAMPLE[0]:,} + {PHISHTRAP_SAMPLE[1]:,}.",
             f"- Code version: {runner.code_version()}.", "",
             "| Test set | Model | Caught (TP) | Missed (FN) | False alarms (FP) | Recall | False-alarm rate | "
             "Precision | ROC AUC |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for set_name, by_model in results.items():
        for model_name, r in by_model.items():
            legit = r["fp"] + r["tn"]
            lines.append(f"| {set_name} | {model_name} | {r['tp']:,} | {r['fn']:,} | {r['fp']:,} | {f3(r['recall'])} | "
                         f"{f3(r['fp'] / legit if legit else None)} | {f3(r['precision'])} | {f3(r['roc_auc'])} |")
    lines += ["", f"- LLM time per name: median {statistics.median(seconds) * 1000:.0f} ms, "
                  f"slowest {max(seconds) * 1000:.0f} ms (the first one includes loading the model).",
              f"- LLM gave no usable answer for {no_answer:,} of {len(rows):,} names (counted as no warning; "
              "in the app the old model answers instead).",
              f"- Same answer when asked again: {same} of {len(first)} names.",
              f"- Every name with both chances: `{items.relative_to(ROOT)}`.",
              f"- Run time: {time.time() - start:.0f} s.", ""]
    report = ROOT / "evaluation" / "reports" / f"llm_vs_old_model_{slug}.md"
    report.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else config.LLM_MODEL)
