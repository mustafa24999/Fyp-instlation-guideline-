r"""
Cross-dataset test: the AI model (trained on PhiUSIIL) on a different, newer dataset, PhishTrap.

    .venv\Scripts\python evaluation\eval_phishtrap.py <phishtrap_full.csv> <PhiUSIIL_Phishing_URL_Dataset.csv>

Why: a model can look good on the test part of its own dataset and still do worse on data collected another
way (Mia et al., 2024, arXiv:2411.09813). PhishTrap was collected by someone else, from other sources, in 2026.

Dataset: PhishTrap, saidutta69 on Hugging Face, MIT licence,
https://huggingface.co/datasets/saidutta69/PhishTrap (file data/phishtrap_full.csv, rebuilt daily from live
feeds, so the exact copy used is identified by its SHA-256 in the report). Label 1 = phishing (Phishing.Database,
OpenPhish, PhishStats), 0 = legitimate (Tranco top 10,000).

Steps:
  1. every link is reduced to its registered domain with the app's own parse() (the model only reads that);
     IP links and broken links are skipped; a domain that appears with both labels is dropped; one row per domain
  2. names that are also in the PhiUSIIL TRAINING part are marked: the model has already seen their answer,
     so the main result is given for the NEW names only (the fair test)
  3. the model is run two ways:
       - "model alone": the forest itself, as in training (no whitelist, no brand list)
       - "as in the app": LocalAIModel.probability, where official brand sites and the built-in whitelist
         are not judged (they get 0)
  4. measured at the model's own cut-off (model.report_from) plus ROC AUC

Nothing is visited and nothing leaves the computer: the links are only read as text.
Output: evaluation/reports/phishtrap_ai_results.md and evaluation/data/phishtrap_links.csv (url, should_warn)
so the whole system can also be run on it with eval_urls.py.
"""
from __future__ import annotations

import csv
import sys
import time
from datetime import datetime
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai"))
import train_url_model as training  # noqa: E402  (this also puts backend/ on the path)
from threatsift.ai_features import domain_features  # noqa: E402
from threatsift.ai_model import LocalAIModel, name_to_judge  # noqa: E402
from threatsift.url_analysis import InvalidURL, _is_ip, parse  # noqa: E402

import metrics  # noqa: E402  (evaluation/metrics.py)
import runner  # noqa: E402  (code_version, sha256_of)

REPORT = ROOT / "evaluation" / "reports" / "phishtrap_ai_results.md"
LINKS_OUT = ROOT / "evaluation" / "data" / "phishtrap_links.csv"


def load_phishtrap(path: Path):
    """One row per registered domain, the same cleaning as ai/train_url_model.load_domains."""
    raw = pd.read_csv(path, usecols=["url", "label", "source", "first_seen"])
    rows, invalid, ip = [], 0, 0
    for url, label, source, first_seen in zip(raw["url"], raw["label"], raw["source"], raw["first_seen"]):
        try:
            p = parse(str(url))
        except InvalidURL:
            invalid += 1
            continue
        if _is_ip(p.host) or not p.domain:
            ip += 1
            continue
        rows.append((str(url), p.domain, p.suffix, p.registered, int(label), str(source), str(first_seen)))
    df = pd.DataFrame(rows, columns=["url", "label_text", "suffix", "registered", "phishing", "source", "first_seen"])
    both = df.groupby("registered")["phishing"].nunique()
    conflicting = set(both[both > 1].index)
    df = df[~df["registered"].isin(conflicting)].drop_duplicates("registered").reset_index(drop=True)
    prep = {"rows in csv": len(raw), "broken links": invalid, "ip or no domain": ip,
            "domains with both labels (dropped)": len(conflicting), "unique domains": len(df)}
    return df, prep


def hosting_links(path: Path, model) -> pd.DataFrame:
    """Links on a hosting platform (get-free-badge.vercel.app): the old way judged the platform's name
    ("vercel"), the app now judges the part the site's maker chose ("get-free-badge"). One row per site name;
    a name that appears with both labels is dropped."""
    raw = pd.read_csv(path, usecols=["url", "label"])
    rows = []
    for url, label in zip(raw["url"], raw["label"]):
        try:
            p = parse(str(url))
        except InvalidURL:
            continue
        if _is_ip(p.host) or not p.domain:
            continue
        shown = name_to_judge(p)[2]
        if shown == p.registered:                      # not on a hosting platform
            continue
        old = model.forest.predict_proba(domain_features(p.domain, p.suffix, model.tld_list,
                                                         model.trigrams.score(p.domain)))
        rows.append((shown, int(label) == 1, old, model.probability(str(url)) or 0.0))
    df = pd.DataFrame(rows, columns=["site", "is_phishing", "p_old", "p_new"])
    both = df.groupby("site")["is_phishing"].nunique()
    return df[~df["site"].isin(set(both[both > 1].index))].drop_duplicates("site").reset_index(drop=True)


def measure(is_phishing, probabilities, cutoff) -> dict:
    counts = metrics.confusion(is_phishing, [p >= cutoff for p in probabilities])
    rates = metrics.rates(counts)
    return {**counts, **rates, "roc_auc": metrics.roc_auc(is_phishing, probabilities)}


def table(results: dict) -> list[str]:
    def f(x):
        return "n/a" if x is None else f"{x:.3f}"
    lines = ["| Names | Phishing | Legitimate | Caught (TP) | Missed (FN) | False alarms (FP) | Recall | "
             "False-alarm rate | Precision | ROC AUC |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for name, r in results.items():
        legit = r["fp"] + r["tn"]
        far = r["fp"] / legit if legit else None
        lines.append(f"| {name} | {r['tp'] + r['fn']:,} | {legit:,} | {r['tp']:,} | {r['fn']:,} | {r['fp']:,} | "
                     f"{f(r['recall'])} | {f(far)} | {f(r['precision'])} | {f(r['roc_auc'])} |")
    return lines


def main(phishtrap_csv: str, phiusiil_csv: str):
    start = time.time()
    df, prep = load_phishtrap(Path(phishtrap_csv))
    train_df, _ = training.split_train_test(training.load_domains(Path(phiusiil_csv)))
    seen = set(train_df["registered"])
    df["seen_in_training"] = df["registered"].isin(seen)

    model = LocalAIModel.load()
    cutoff = model.report_from
    alone, in_app = [], []
    for url, label_text, suffix in zip(df["url"], df["label_text"], df["suffix"]):
        features = domain_features(label_text, suffix, model.tld_list, model.trigrams.score(label_text))
        alone.append(model.forest.predict_proba(features))
        in_app.append(model.probability(url) or 0.0)
    df["p_alone"], df["p_app"] = alone, in_app
    df["is_phishing"] = df["phishing"] == 1

    def part(mask, column):
        sub = df[mask]
        return measure(sub["is_phishing"].tolist(), sub[column].tolist(), cutoff)

    everyone = df["phishing"] >= 0
    new = ~df["seen_in_training"]
    results = {"New names only, model alone (main result)": part(new, "p_alone"),
               "New names only, as in the app": part(new, "p_app"),
               "All names, model alone": part(everyone, "p_alone"),
               "All names, as in the app": part(everyone, "p_app")}

    # Where the phishing names live: on a hosting platform's sub-name (workers.dev, vercel.app ...) or their own domain
    phish_new = df[new & df["is_phishing"]]
    by_suffix = phish_new.assign(caught=phish_new["p_alone"] >= cutoff).groupby("suffix")["caught"].agg(["count", "mean"])
    by_suffix = by_suffix.sort_values("count", ascending=False).head(15)

    with LINKS_OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "should_warn", "group", "source"])
        for url, phishing, seen_before, source in zip(df["url"], df["phishing"], df["seen_in_training"], df["source"]):
            w.writerow([url, "yes" if phishing else "no", "seen_in_phiusiil_training" if seen_before else "new", source])

    host = hosting_links(Path(phishtrap_csv), model)
    hosting_results = {"Old way: the platform's name is judged": measure(host["is_phishing"].tolist(),
                                                                        host["p_old"].tolist(), cutoff),
                       "Now: the part the site's maker chose is judged": measure(host["is_phishing"].tolist(),
                                                                                 host["p_new"].tolist(), cutoff)}
    host_fp = host[~host["is_phishing"] & (host["p_new"] >= cutoff)]["site"].head(12).tolist()

    legit_seen = int((df["seen_in_training"] & ~df["is_phishing"]).sum())
    phish_seen = int((df["seen_in_training"] & df["is_phishing"]).sum())
    lines = [f"# AI model on PhishTrap (cross-dataset test, {datetime.now():%d %b %Y %H:%M})", "",
             f"- Dataset file: `{Path(phishtrap_csv).name}`, SHA-256 `{runner.sha256_of(Path(phishtrap_csv))}`",
             "- PhishTrap (saidutta69, Hugging Face, MIT licence): phishing from Phishing.Database, OpenPhish, "
             "PhishStats; legitimate from the Tranco top 10,000.",
             f"- Phishing first seen {df[df.is_phishing].first_seen.min()} to {df[df.is_phishing].first_seen.max()}; "
             f"legitimate first seen {df[~df.is_phishing].first_seen.min()} to {df[~df.is_phishing].first_seen.max()}.",
             f"- Model: `{model.meta['created']}`, cut-off {cutoff} (points only when P(phishing) >= {cutoff}). "
             f"Code version: {runner.code_version()}.", "",
             "## Preparation", ""] + [f"- {k}: {v:,}" for k, v in prep.items()] + [
             f"- already in the PhiUSIIL training part (the model knows their answer): {legit_seen:,} legitimate, "
             f"{phish_seen:,} phishing; they are left out of the main result", "",
             "## Results", ""] + table(results) + [
             "", "\"Model alone\" = the forest itself, as measured in training. \"As in the app\" = official brand "
             "sites and the built-in whitelist (1,071 well-known sites) are not judged, as in ThreatSift.", "",
             "## Links on hosting platforms (vercel.app, workers.dev, blogspot.com ...)", "",
             "The Public Suffix List's private section (shipped with tldextract) lists the names under which anyone "
             "can make a website. For such links the model used to judge only the platform's name, so every site on "
             "vercel.app got the same answer. It now judges the part the site's maker chose. One row per site name; "
             "the model itself is unchanged.", ""] + table(hosting_results) + [
             "", "Genuine names still flagged (examples): " + (", ".join(f"`{x}`" for x in host_fp) or "none"), "",
             "## New phishing names by ending (model alone)", "", "| Ending | Phishing names | Share caught |",
             "| --- | --- | --- |"] + [f"| {s} | {int(r['count']):,} | {r['mean']:.2f} |" for s, r in by_suffix.iterrows()] + [
             "", "For comparison, on its own PhiUSIIL test set the model caught 0.355 of phishing names with a "
             "false-alarm rate of 0.017 (ai/reports/url_model_results.md).", "",
             f"Run time: {time.time() - start:.0f} s. Link list for the whole system: `{LINKS_OUT.relative_to(ROOT)}`.", ""]
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
