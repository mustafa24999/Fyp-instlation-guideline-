# LLM against the old AI model (08 Dec 2026 23:34)

- LLM: Ollama model `threatsift-llm`; old model: `2026-10-24` (Random Forest).
- Both judge the registered website name only, model alone; warning when the chance >= 0.5.
- PhiUSIIL file SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`; PhishTrap file SHA-256 `b81a8ff94d96ab489daeffae6e992e7cf1a71b9684de85871d052e89489907b2`.
- Samples (seed 42): PhiUSIIL test part 1,000 phishing + 3,000 genuine; PhishTrap names not in PhiUSIIL training 1,000 + 1,000.
- Code version: a1de97b + uncommitted changes.

| Test set | Model | Caught (TP) | Missed (FN) | False alarms (FP) | Recall | False-alarm rate | Precision | ROC AUC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PhiUSIIL test part | Old model (Random Forest) | 354 | 646 | 49 | 0.354 | 0.016 | 0.878 | 0.799 |
| PhiUSIIL test part | LLM (threatsift-llm) | 767 | 233 | 639 | 0.767 | 0.213 | 0.546 | 0.870 |
| PhishTrap, new names | Old model (Random Forest) | 409 | 591 | 163 | 0.409 | 0.163 | 0.715 | 0.676 |
| PhishTrap, new names | LLM (threatsift-llm) | 842 | 158 | 466 | 0.842 | 0.466 | 0.644 | 0.758 |

- LLM time per name: median 44 ms, slowest 233 ms (the first one includes loading the model).
- LLM gave no usable answer for 0 of 6,000 names (counted as no warning; in the app the old model answers instead).
- Same answer when asked again: 200 of 200 names.
- Every name with both chances: `evaluation\reports\llm_vs_old_model_threatsift-llm_items.csv`.
- Run time: 289 s.

## At the app's cut-off (0.9, added 9 Dec 2026)

The app gives LLM points only when the chance is 0.9 or more (`llm_model.REPORT_FROM`, chosen on the 2,000 CHECK
names from the training part, never on these test names). Counted again from the items file above, same names,
nothing re-run (the old model keeps its own 0.5 cut-off):

| Test set | Model | Cut-off | Caught (TP) | False alarms (FP) | Recall | False-alarm rate | Precision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PhiUSIIL test part | Old model (Random Forest) | 0.5 | 354 | 49 | 0.354 | 0.016 | 0.878 |
| PhiUSIIL test part | LLM (threatsift-llm) | 0.9 | 424 | 57 | 0.424 | 0.019 | 0.881 |
| PhishTrap, new names | Old model (Random Forest) | 0.5 | 409 | 163 | 0.409 | 0.163 | 0.715 |
| PhishTrap, new names | LLM (threatsift-llm) | 0.9 | 513 | 218 | 0.513 | 0.218 | 0.702 |

ROC AUC does not depend on the cut-off, so it is the same as in the first table.
