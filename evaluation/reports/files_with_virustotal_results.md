# File evaluation: safe test set

Made by `evaluation/eval_files.py`; do not edit by hand (run the script again instead).

- Run: 2026-10-24 02:18, code commit `f4c9aa1`, Python 3.15.1, Windows-11-10.0.26200-SP0
- Input: `evaluation/data/files_manifest.csv`, SHA-256 `b5128e3e4fafb85a09bf3130789245dce13ffaf9006aaacea6df1724bf5ead23`
- Items: 32 (14 should warn, 18 should not)
- AI model file SHA-256 `c941702532d88c695d92405df9fb67e29434ad22e955ef060e7818a19b492e19` (loaded in 45 ms)
- Positive = should warn. ThreatSift warns when the verdict is Suspicious or Malicious (score >= 3).

> **The AI model only judges links, so set-ups 1 and 2 are expected to be the same for files.**

> **Speed: files on disk are timed including reading the file (as in the app); EICAR is scanned from memory.**

## Main results (warning = Suspicious or Malicious, score >= 3)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 10 | 4 | 0 | 18 | 0.875 | 1.000 | 0.714 | 0.833 | 0.000 |
| rules + AI | 10 | 4 | 0 | 18 | 0.875 | 1.000 | 0.714 | 0.833 | 0.000 |
| rules + AI + VirusTotal | 11 | 3 | 0 | 18 | 0.906 | 1.000 | 0.786 | 0.880 | 0.000 |

ROC AUC (how well the 0-10 score ranks threats above safe items; 0.5 = guessing): rules only 0.964, rules + AI 0.964, rules + AI + VirusTotal 1.000

## Strict results (warning = Malicious only, score >= 7)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 1 | 13 | 0 | 18 | 0.594 | 1.000 | 0.071 | 0.133 | 0.000 |
| rules + AI | 1 | 13 | 0 | 18 | 0.594 | 1.000 | 0.071 | 0.133 | 0.000 |
| rules + AI + VirusTotal | 2 | 12 | 0 | 18 | 0.625 | 1.000 | 0.143 | 0.250 | 0.000 |

## Verdicts

| Set-up | Should warn: Safe / Suspicious / Malicious | Should not warn: Safe / Suspicious / Malicious |
| --- | --- | --- |
| rules only | 4 / 9 / 1 | 18 / 0 / 0 |
| rules + AI | 4 / 9 / 1 | 18 / 0 / 0 |
| rules + AI + VirusTotal | 3 / 9 / 2 | 18 / 0 / 0 |

## By group

| Group | Should warn? | Items | Warned: rules only | Warned: rules + AI | Warned: rules + AI + VirusTotal |
| --- | --- | --: | --: | --: | --: |
| normal (made here) | no | 8 | 0 | 0 | 0 |
| trick (made here) | yes | 12 | 9 | 9 | 9 |
| normal (Windows) | no | 10 | 0 | 0 | 0 |
| test virus (EICAR) | yes | 2 | 1 | 1 | 2 |

## By trick

| Trick | Should warn? | Items | Warned: rules only | Warned: rules + AI | Warned: rules + AI + VirusTotal |
| --- | --- | --: | --: | --: | --: |
| double extension | yes | 2 | 2 | 2 | 2 |
| hidden right-to-left mark | yes | 1 | 1 | 1 | 1 |
| wrong extension | yes | 2 | 2 | 2 | 2 |
| packed program | yes | 1 | 1 | 1 | 1 |
| program inside ZIP | yes | 2 | 2 | 2 | 2 |
| password-protected ZIP | yes | 1 | 1 | 1 | 1 |
| macro document | yes | 3 | 0 | 0 | 0 |
| known test virus | yes | 1 | 1 | 1 | 1 |
| known test virus, innocent name | yes | 1 | 0 | 0 | 1 |

## Speed (time per check, first scan of each item)

| Set-up | Median (ms) | 95th percentile (ms) | Slowest (ms) |
| --- | --: | --: | --: |
| rules only | 5.8 | 56.3 | 118.2 |
| rules + AI | 5.1 | 62.4 | 118.9 |
| rules + AI + VirusTotal | 561.1 | 1548.4 | 1922.0 |

## Same input = same result (each item scanned twice)

| Set-up | Same result on the second scan |
| --- | --- |
| rules only | 32 of 32 |
| rules + AI | 32 of 32 |
| rules + AI + VirusTotal | not checked (VirusTotal answers can change) |

## VirusTotal answers

| Answer | Items |
| --- | --: |
| not_found | 16 |
| used | 11 |
| cached | 5 |

## Warning signs that fired (number of items)

| Indicator | rules only: threats / safe items | rules + AI: threats / safe items | rules + AI + VirusTotal: threats / safe items |
| --- | --: | --: | --: |
| DOUBLE_EXTENSION | 4 / 0 | 4 / 0 | 4 / 0 |
| ARCHIVE_HAS_EXECUTABLE | 3 / 0 | 3 / 0 | 3 / 0 |
| EXT_MISMATCH | 3 / 0 | 3 / 0 | 3 / 0 |
| OLE2_MACRO_PRESENT | 3 / 0 | 3 / 0 | 3 / 0 |
| VT_MALICIOUS_COUNT | 0 / 0 | 0 / 0 | 2 / 0 |
| ARCHIVE_ENCRYPTED | 1 / 0 | 1 / 0 | 1 / 0 |
| ENTROPY_HIGH | 1 / 0 | 1 / 0 | 1 / 0 |

## What changed from 'rules only' to 'rules + AI'

- nothing changed

## What changed from 'rules + AI' to 'rules + AI + VirusTotal'

- `eicar.com` (should warn): Suspicious 3.5 -> Malicious 7.5
- `eicar.txt` (should warn): Safe 0 -> Suspicious 4.0

## Missed threats: rules only (4)

- `form.docm`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `budget.xlsm`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `salary_slip.doc`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `eicar.txt`: 0 Safe (no warning signs)

## False alarms: rules only (0)

- none

## Missed threats: rules + AI (4)

- `form.docm`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `budget.xlsm`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `salary_slip.doc`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `eicar.txt`: 0 Safe (no warning signs)

## False alarms: rules + AI (0)

- none

## Missed threats: rules + AI + VirusTotal (3)

- `form.docm`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `budget.xlsm`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)
- `salary_slip.doc`: 2.5 Safe (OLE2_MACRO_PRESENT 2.5)

## False alarms: rules + AI + VirusTotal (0)

- none
