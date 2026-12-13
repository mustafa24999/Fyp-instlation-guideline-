# LLM against the old AI model (08 Dec 2026 22:04)

- LLM: Ollama model `qwen2.5:1.5b`; old model: `2026-10-24` (Random Forest).
- Both judge the registered website name only, model alone; warning when the chance >= 0.5.
- PhiUSIIL file SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`; PhishTrap file SHA-256 `b81a8ff94d96ab489daeffae6e992e7cf1a71b9684de85871d052e89489907b2`.
- Samples (seed 42): PhiUSIIL test part 1,000 phishing + 3,000 genuine; PhishTrap names not in PhiUSIIL training 1,000 + 1,000.
- Code version: 1bd8797 + uncommitted changes.

| Test set | Model | Caught (TP) | Missed (FN) | False alarms (FP) | Recall | False-alarm rate | Precision | ROC AUC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PhiUSIIL test part | Old model (Random Forest) | 354 | 646 | 49 | 0.354 | 0.016 | 0.878 | 0.799 |
| PhiUSIIL test part | LLM (qwen2.5:1.5b) | 992 | 8 | 2,837 | 0.992 | 0.946 | 0.259 | 0.656 |
| PhishTrap, new names | Old model (Random Forest) | 409 | 591 | 163 | 0.409 | 0.163 | 0.715 | 0.676 |
| PhishTrap, new names | LLM (qwen2.5:1.5b) | 992 | 8 | 809 | 0.992 | 0.809 | 0.551 | 0.699 |

- LLM time per name: median 38 ms, slowest 389 ms (the first one includes loading the model).
- LLM gave no usable answer for 0 of 6,000 names (counted as no warning; in the app the old model answers instead).
- Same answer when asked again: 200 of 200 names.
- Every name with both chances: `evaluation\reports\llm_vs_old_model_qwen2.5_1.5b_items.csv`.
- Run time: 257 s.
