# PhiUSIIL test set: rebuilt and checked

Made by `evaluation/make_phiusiil_holdout.py`; do not edit by hand (run the script again instead).

- Run: 2026-11-04 00:36, code commit `1a507de`
- Dataset file: `PhiUSIIL_Phishing_URL_Dataset.csv`, 56,854,345 bytes, SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`
- scikit-learn: 1.9.1 at training time, 1.9.1 now
- Compared with `ai/reports/url_model_metrics.json`, saved by the training run.

| Value | At training time | This run | Same? |
| --- | --: | --: | --- |
| rows in csv | 235,795 | 235,795 | yes |
| invalid urls | 0 | 0 | yes |
| ip or no domain | 608 | 608 | yes |
| conflicting domains removed | 120 | 120 | yes |
| unique domains | 175,232 | 175,232 | yes |
| training rows | 122,662 | 122,662 | yes |
| test rows | 52,570 | 52,570 | yes |
| true negative | 38,920 | 38,920 | yes |
| false positive | 679 | 679 | yes |
| false negative | 8,369 | 8,369 | yes |
| true positive | 4,602 | 4,602 | yes |
| accuracy | 0.8279 | 0.8279 | yes |
| precision | 0.8714 | 0.8714 | yes |
| recall | 0.3548 | 0.3548 | yes |
| f1 | 0.5043 | 0.5043 | yes |
| roc_auc | 0.8044 | 0.8044 | yes |

**Result: the same.** The rebuilt test set is the one the AI model was tested on after training, so the model never learned from these domains.

- Written `evaluation/data/phiusiil_holdout.csv`: 52,570 links, SHA-256 `a7af381178db1d1ea14bf06946c698d1caaeb2b8b808be97a8fa512d10a6f0a4`
- Written `evaluation/data/phiusiil_vt_sample.csv`: 200 links, SHA-256 `203443a42ced57b2863672b2b305fb356c922acde706a3e9e6e01e3273aa9e2b`

## What the links look like (test set)

| Group | Links | With a path | Plain http | No 'www.' |
| --- | --: | --: | --: | --: |
| phishing | 12,971 | 2,702 | 10,137 | 3,754 |
| legitimate | 39,599 | 0 | 0 | 0 |
