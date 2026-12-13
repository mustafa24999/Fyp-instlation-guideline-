r"""
Build the LLM training data from PhiUSIIL (Mustafa, 8 Dec 2026).

    .venv\Scripts\python ai\llm\make_llm_dataset.py ai\data\PhiUSIIL_Phishing_URL_Dataset.csv

Uses EXACTLY the same website names and the same 70 % / 30 % split as the current AI model
(ai/train_url_model.py: load_domains + split_train_test, fixed seed 42). Only the 70 % training part is used here;
the 30 % test part is never shown to the LLM, so the evaluation stays fair.

The training part has about 3 genuine names for every phishing one. To stop the LLM from learning "always say
safe", it gets the same number of each (all phishing names + the same number of genuine names, picked with a
fixed seed). A small part (2,000 names) is kept aside to check the training in Colab.

Output (ai/data/llm/, not in git): train.jsonl and check.jsonl, one chat per line:
  {"messages": [{"role": "system", ...}, {"role": "user", "content": "Website name: ..."},
                {"role": "assistant", "content": "phishing"}]}
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ai"))
sys.path.insert(0, str(ROOT / "backend"))
from train_url_model import SEED, load_domains, split_train_test  # noqa: E402
from threatsift.llm_prompt import ANSWERS, SYSTEM, question  # noqa: E402

CHECK_SIZE = 2000


def chat(name: str, phishing: int) -> dict:
    return {"messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": question(name)},
                         {"role": "assistant", "content": ANSWERS[0] if phishing else ANSWERS[1]}]}


def main(csv_path: str):
    df = load_domains(Path(csv_path))
    train, _test = split_train_test(df)                    # the test part is not used at all here
    phish = train[train["phishing"] == 1]
    genuine = train[train["phishing"] == 0].sample(n=len(phish), random_state=SEED)
    both = pd.concat([phish, genuine])
    both = both.sample(frac=1.0, random_state=SEED).reset_index(drop=True)   # mix them, same order every time
    check, fit = both.iloc[:CHECK_SIZE], both.iloc[CHECK_SIZE:]
    out = ROOT / "ai" / "data" / "llm"
    out.mkdir(parents=True, exist_ok=True)
    for name, part in (("train.jsonl", fit), ("check.jsonl", check)):
        with open(out / name, "w", encoding="utf-8") as f:
            for reg, y in zip(part["registered"], part["phishing"]):
                f.write(json.dumps(chat(reg, int(y))) + "\n")
    summary = {"training_names_available": int(len(train)), "phishing_used": int(len(phish)),
               "genuine_used": int(len(genuine)), "train_rows": int(len(fit)), "check_rows": int(len(check)),
               "test_names_never_used": int(len(_test)), "seed": SEED}
    (out / "dataset_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main(sys.argv[1])
