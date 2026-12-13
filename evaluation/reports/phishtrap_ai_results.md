# AI model on PhishTrap (cross-dataset test, 25 Nov 2026 16:41)

- Dataset file: `phishtrap_full.csv`, SHA-256 `b81a8ff94d96ab489daeffae6e992e7cf1a71b9684de85871d052e89489907b2`
- PhishTrap (saidutta69, Hugging Face, MIT licence): phishing from Phishing.Database, OpenPhish, PhishStats; legitimate from the Tranco top 10,000.
- Phishing first seen 2026-11-21 to 2026-11-23; legitimate first seen 2026-07-31 to 2026-11-23.
- Model: `2026-10-24`, cut-off 0.5 (points only when P(phishing) >= 0.5). Code version: d56d150.

## Preparation

- rows in csv: 19,956
- broken links: 0
- ip or no domain: 212
- domains with both labels (dropped): 85
- unique domains: 12,475
- already in the PhiUSIIL training part (the model knows their answer): 923 legitimate, 235 phishing; they are left out of the main result

## Results

| Names | Phishing | Legitimate | Caught (TP) | Missed (FN) | False alarms (FP) | Recall | False-alarm rate | Precision | ROC AUC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| New names only, model alone (main result) | 4,698 | 6,619 | 1,904 | 2,794 | 1,075 | 0.405 | 0.162 | 0.639 | 0.676 |
| New names only, as in the app | 4,698 | 6,619 | 1,916 | 2,782 | 941 | 0.408 | 0.142 | 0.671 | 0.719 |
| All names, model alone | 4,933 | 7,542 | 1,998 | 2,935 | 1,106 | 0.405 | 0.147 | 0.644 | 0.694 |
| All names, as in the app | 4,933 | 7,542 | 2,011 | 2,922 | 964 | 0.408 | 0.128 | 0.676 | 0.734 |

"Model alone" = the forest itself, as measured in training. "As in the app" = official brand sites and the built-in whitelist (1,071 well-known sites) are not judged, as in ThreatSift.

## Links on hosting platforms (vercel.app, workers.dev, blogspot.com ...)

The Public Suffix List's private section (shipped with tldextract) lists the names under which anyone can make a website. For such links the model used to judge only the platform's name, so every site on vercel.app got the same answer. It now judges the part the site's maker chose. One row per site name; the model itself is unchanged.

| Names | Phishing | Legitimate | Caught (TP) | Missed (FN) | False alarms (FP) | Recall | False-alarm rate | Precision | ROC AUC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Old way: the platform's name is judged | 3,277 | 124 | 373 | 2,904 | 81 | 0.114 | 0.653 | 0.822 | 0.205 |
| Now: the part the site's maker chose is judged | 3,277 | 124 | 2,284 | 993 | 30 | 0.697 | 0.242 | 0.987 | 0.806 |

Genuine names still flagged (examples): `dscw154.akamai.net`, `a.akamaiedge.net`, `photosdata-pa.googleapis.com`, `z01.azurefd.net`, `android-context-data.googleapis.com`, `g.akamaiedge.net`, `d.akamaiedge.net`, `xpaywalletcdn-prod.azureedge.net`, `b02.azurefd.net`, `xgapromomanager-pa.googleapis.com`, `securitydomain-pa.googleapis.com`, `mobilemaps-pa-gz.googleapis.com`

## New phishing names by ending (model alone)

| Ending | Phishing names | Share caught |
| --- | --- | --- |
| com | 1,922 | 0.25 |
| top | 182 | 1.00 |
| xyz | 164 | 1.00 |
| net | 130 | 0.27 |
| cc | 110 | 0.63 |
| cn | 96 | 0.67 |
| org | 81 | 0.05 |
| com.br | 79 | 0.00 |
| info | 78 | 0.58 |
| my.id | 74 | 0.28 |
| tk | 71 | 0.68 |
| shop | 62 | 0.82 |
| ru | 57 | 0.37 |
| ga | 54 | 1.00 |
| ml | 52 | 1.00 |

For comparison, on its own PhiUSIIL test set the model caught 0.355 of phishing names with a false-alarm rate of 0.017 (ai/reports/url_model_results.md).

Run time: 11 s. Link list for the whole system: `evaluation\data\phishtrap_links.csv`.
