# Link evaluation: malaysia_urls

Made by `evaluation/eval_urls.py`; do not edit by hand (run the script again instead).

- Run: 2026-12-13 15:46, code commit `9443ff2 + uncommitted changes`, Python 3.15.1, Windows-11-10.0.26300-SP0
- Input: `evaluation/data/malaysia_urls.csv`, SHA-256 `0b60f39bfbfa498971c857e4ef0f0194cd048b42ca093e82ec542f17b63cd303`
- Items: 110 (37 should warn, 73 should not)
- AI model file SHA-256 `c941702532d88c695d92405df9fb67e29434ad22e955ef060e7818a19b492e19` (loaded in 544 ms)
- Positive = should warn. ThreatSift warns when the verdict is Suspicious or Malicious (score >= 3).

> **Set-up 3 (rules + AI + VirusTotal) was not run for this report.**

## Main results (warning = Suspicious or Malicious, score >= 3)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 33 | 4 | 0 | 73 | 0.964 | 1.000 | 0.892 | 0.943 | 0.000 |
| rules + AI | 33 | 4 | 0 | 73 | 0.964 | 1.000 | 0.892 | 0.943 | 0.000 |

ROC AUC (how well the 0-10 score ranks threats above safe items; 0.5 = guessing): rules only 0.980, rules + AI 0.988

## Strict results (warning = Malicious only, score >= 7)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 0 | 37 | 0 | 73 | 0.664 | n/a | 0.000 | 0.000 | 0.000 |
| rules + AI | 3 | 34 | 0 | 73 | 0.691 | 1.000 | 0.081 | 0.150 | 0.000 |

## Verdicts

| Set-up | Should warn: Safe / Suspicious / Malicious | Should not warn: Safe / Suspicious / Malicious |
| --- | --- | --- |
| rules only | 4 / 33 / 0 | 73 / 0 / 0 |
| rules + AI | 4 / 30 / 3 | 73 / 0 / 0 |

## By group

| Group | Should warn? | Items | Warned: rules only | Warned: rules + AI |
| --- | --- | --: | --: | --: |
| official | no | 29 | 0 | 0 |
| legit | no | 44 | 0 | 0 |
| trick | yes | 37 | 33 | 33 |

## By trick

| Trick | Should warn? | Items | Warned: rules only | Warned: rules + AI |
| --- | --- | --: | --: | --: |
| home page | no | 67 | 0 | 0 |
| login path added for testing (page may not exist) | no | 6 | 0 | 0 |
| real site name used as a subdomain | yes | 3 | 3 | 3 |
| brand name plus a word | yes | 7 | 7 | 7 |
| brand name plus a Malay word | yes | 5 | 5 | 5 |
| two letters swapped | yes | 1 | 1 | 1 |
| one letter missing | yes | 1 | 1 | 1 |
| one letter added | yes | 1 | 1 | 1 |
| one letter changed | yes | 1 | 1 | 1 |
| 'rn' looks like 'm' | yes | 1 | 1 | 1 |
| '1' instead of 'l' | yes | 1 | 1 | 1 |
| '0' instead of 'o' | yes | 1 | 1 | 1 |
| look-alike Cyrillic letter (displays as maybank2u.com) | yes | 1 | 1 | 1 |
| look-alike Cyrillic letter (displays as shopee.com) | yes | 1 | 1 | 1 |
| 'corn' looks like 'com' | yes | 1 | 1 | 1 |
| IP address instead of a name (documentation range) | yes | 2 | 2 | 2 |
| '@' trick (the browser goes to the address after @) | yes | 1 | 1 | 1 |
| many subdomains | yes | 1 | 1 | 1 |
| very long link | yes | 1 | 1 | 1 |
| page on a free website builder (Google Sites) | yes | 1 | 0 | 0 |
| free hosting (Firebase) | yes | 1 | 1 | 1 |
| free hosting (Cloudflare Pages) | yes | 1 | 1 | 1 |
| free blog (Blogspot) | yes | 1 | 1 | 1 |
| brand nickname not in the brand list (M2U) | yes | 1 | 0 | 0 |
| aid-payment lure with no brand name | yes | 2 | 0 | 0 |

## Speed (time per check, first scan of each item)

| Set-up | Median (ms) | 95th percentile (ms) | Slowest (ms) |
| --- | --: | --: | --: |
| rules only | 6.8 | 13.6 | 57.7 |
| rules + AI | 9.5 | 17.8 | 42.7 |

## Same input = same result (each item scanned twice)

| Set-up | Same result on the second scan |
| --- | --- |
| rules only | 110 of 110 |
| rules + AI | 110 of 110 |

## Warning signs that fired (number of items)

| Indicator | rules only: threats / safe items | rules + AI: threats / safe items |
| --- | --: | --: |
| FIRST_TIME_SITE | 33 / 26 | 33 / 26 |
| AI_MODEL_RISK | 0 / 0 | 26 / 0 |
| BRAND_IN_SUBDOMAIN | 21 / 0 | 21 / 0 |
| SUSPICIOUS_KEYWORD_IN_PATH | 6 / 6 | 6 / 6 |
| LOOKALIKE_DOMAIN | 9 / 0 | 9 / 0 |
| SUBDOMAIN_COUNT_HIGH | 4 / 0 | 4 / 0 |
| RAW_IP_HOST | 3 / 0 | 3 / 0 |
| IDN_PUNYCODE_USE | 2 / 0 | 2 / 0 |
| NO_HTTPS | 2 / 0 | 2 / 0 |
| URL_LENGTH_HIGH | 1 / 0 | 1 / 0 |

## What changed from 'rules only' to 'rules + AI'

- `https://www.cimbclicks.com.my.verify-account.info/` (should warn): Suspicious 4.5 -> Malicious 7.2
- `https://www.xn--mybank2u-16g.com/` (should warn): Suspicious 5.5 -> Malicious 8.3
- `https://xn--shpee-kye.com/` (should warn): Suspicious 5.5 -> Malicious 7.8

## Missed threats: rules only (4)

- `https://sites.google.com/view/maybank2u-secure-login`: 2.0 Safe (SUSPICIOUS_KEYWORD_IN_PATH 2)
- `https://m2u-rewards.com/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `https://bantuan-rahmah-tunai.com/daftar`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `https://sumbangan-tunai-rahmah.net/semak`: 0.5 Safe (FIRST_TIME_SITE 0.5)

## False alarms: rules only (0)

- none

## Missed threats: rules + AI (4)

- `https://sites.google.com/view/maybank2u-secure-login`: 2.0 Safe (SUSPICIOUS_KEYWORD_IN_PATH 2)
- `https://m2u-rewards.com/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `https://bantuan-rahmah-tunai.com/daftar`: 2.4 Safe (AI_MODEL_RISK 1.9; FIRST_TIME_SITE 0.5)
- `https://sumbangan-tunai-rahmah.net/semak`: 2.1 Safe (AI_MODEL_RISK 1.6; FIRST_TIME_SITE 0.5)

## False alarms: rules + AI (0)

- none
