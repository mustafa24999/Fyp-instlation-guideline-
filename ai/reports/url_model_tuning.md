# URL model tuning (2026-11-24)

Data: the TRAINING 70 % of PhiUSIIL only (122,662 names), 5-fold cross-validation. The test 30 % was not used.

Rule fixed before the run: false alarms on at most 2% of legitimate names, model file at most 8.0 MB; then the highest recall wins; on equal recall the smaller model.

## First model (24 Oct 2026) under the same test

| class weight | trees | depth | min leaf | cut-off | recall | false-alarm rate | precision | ROC AUC | file MB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| none | 60 | 14 | 5 | 0.5 | 0.3552 | 0.0184 | 0.8636 | 0.8039 | 0.38 |

## Chosen

| class weight | trees | depth | min leaf | cut-off | recall | false-alarm rate | precision | ROC AUC | file MB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| none | 60 | 28 | 5 | 0.55 | 0.3684 | 0.0186 | 0.8667 | 0.8124 | 1.95 |

## Every setting at its best allowed cut-off

| class weight | trees | depth | min leaf | cut-off | recall | false-alarm rate | precision | ROC AUC | file MB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| none | 60 | 14 | 5 | 0.5 | 0.3552 | 0.0184 | 0.8636 | 0.8039 | 0.38 |
| none | 60 | 14 | 10 | 0.5 | 0.3492 | 0.0179 | 0.8648 | 0.8034 | 0.28 |
| none | 60 | 20 | 5 | 0.55 | 0.3498 | 0.0155 | 0.8811 | 0.8103 | 1.03 |
| none | 60 | 20 | 10 | 0.55 | 0.346 | 0.0149 | 0.8838 | 0.8094 | 0.64 |
| none | 60 | 28 | 5 | 0.55 | 0.3684 | 0.0186 | 0.8667 | 0.8124 | 1.95 |
| none | 60 | 28 | 10 | 0.55 | 0.3581 | 0.0174 | 0.8708 | 0.8119 | 1.08 |
| none | 150 | 14 | 5 | 0.5 | 0.3504 | 0.0176 | 0.8669 | 0.8046 | 0.9 |
| none | 150 | 14 | 10 | 0.5 | 0.3477 | 0.0177 | 0.8657 | 0.8037 | 0.69 |
| none | 150 | 20 | 5 | 0.55 | 0.3508 | 0.0151 | 0.8842 | 0.8107 | 2.57 |
| none | 150 | 20 | 10 | 0.55 | 0.3449 | 0.0147 | 0.885 | 0.81 | 1.59 |
| none | 150 | 28 | 5 | 0.55 | 0.3679 | 0.0188 | 0.8652 | 0.8128 | 4.82 |
| none | 150 | 28 | 10 | 0.55 | 0.3585 | 0.0172 | 0.8725 | 0.8123 | 2.78 |

Run time: 332 s.
