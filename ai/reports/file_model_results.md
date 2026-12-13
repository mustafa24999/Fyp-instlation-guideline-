# File model results (08 Dec 2026 22:49)

- Dataset: EMBER2024 `Win64_test.zip`, SHA-256 `52a5a05c1bfa5bb021bb8b44c2e0afcf8983dfa1c6c0a9d76db393e5c682ce10` (Hugging Face joyce8/EMBER2024, Apache 2.0). Numbers only, no programs.
- 518 numbers per program (threatsift/file_features.py, counted as in EMBER).
- Split by time: learn from weeks 1-8 (160,000 programs), test on the 4 newer weeks (80,000 programs, never seen).
- Random Forest: 60 trees, max depth 14, min 5 per leaf, seed 42; warning when P(malware) >= 0.5.

| Caught (TP) | Missed (FN) | False alarms (FP) | Correct safe (TN) | Accuracy | Recall | Precision | False-alarm rate | ROC AUC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 36,890 | 3,110 | 1,250 | 38,750 | 0.9455 | 0.9222 | 0.9672 | 0.0312 | 0.9897 |

Most used numbers: byte_116 (0.037), byte_32 (0.036), byte_158 (0.033), byte_157 (0.026), byte_123 (0.023), byte_0 (0.023), byte_169 (0.020), byte_153 (0.016), byte_159 (0.016), byte_149 (0.016)

Model file: `backend\threatsift\models\file_model.json.gz` (2.0 MB). Run time 107 s.
