# URL model results (2026-10-24)

Dataset: PhiUSIIL Phishing URL Dataset (Prasad & Chandra, 2024), UCI dataset 967, CC BY 4.0, paper doi:10.1016/j.cose.2023.103545

## Data preparation

- rows in csv: 235,795
- invalid urls: 0
- ip or no domain: 608
- conflicting domains removed: 120
- unique domains: 175,232
- training rows: 122,662  |  test rows: 52,570

## Results on the unseen 30 % test set

| Measure | Value |
| --- | --- |
| accuracy | 0.8279 |
| precision | 0.8714 |
| recall | 0.3548 |
| f1 | 0.5043 |
| roc_auc | 0.8044 |

| | Predicted legitimate | Predicted phishing |
| --- | --- | --- |
| Actually legitimate | 38,920 | 679 |
| Actually phishing | 8,369 | 4,602 |

## Most important features

| Feature | Importance |
| --- | --- |
| trigram_phishing_score | 0.3448 |
| tld_cf | 0.0517 |
| tld_top | 0.0508 |
| digit_count | 0.0481 |
| tld_org | 0.0446 |
| label_length | 0.0442 |
| digit_ratio | 0.0424 |
| tld_ga | 0.0380 |
| tld_xyz | 0.0353 |
| tld_ml | 0.0333 |
| suffix_length | 0.0330 |
| char_entropy | 0.0290 |

Exported model matches scikit-learn to within 1.32e-07.
