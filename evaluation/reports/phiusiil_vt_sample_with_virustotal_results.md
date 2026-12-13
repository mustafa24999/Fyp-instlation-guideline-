# Link evaluation: phiusiil_vt_sample

Made by `evaluation/eval_urls.py`; do not edit by hand (run the script again instead).

- Run: 2026-11-05 00:41, code commit `70e2fa1`, Python 3.15.1, Windows-11-10.0.26200-SP0
- Input: `evaluation/data/phiusiil_vt_sample.csv`, SHA-256 `203443a42ced57b2863672b2b305fb356c922acde706a3e9e6e01e3273aa9e2b`
- Items: 200 (100 should warn, 100 should not)
- AI model file SHA-256 `c941702532d88c695d92405df9fb67e29434ad22e955ef060e7818a19b492e19` (loaded in 45 ms)
- Positive = should warn. ThreatSift warns when the verdict is Suspicious or Malicious (score >= 3).

> **PhiUSIIL: the phishing and legitimate links of this dataset look different (see 'What the links look like' in reports/phiusiil_holdout_check.md), so the rules that look at the path or at http can have an easier job here than on real links.**

> **This sample has as many phishing as legitimate links, unlike the full test set: compare the set-ups with each other on it, not with the numbers of the full test set.**

## Main results (warning = Suspicious or Malicious, score >= 3)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 6 | 94 | 0 | 100 | 0.530 | 1.000 | 0.060 | 0.113 | 0.000 |
| rules + AI | 35 | 65 | 0 | 100 | 0.675 | 1.000 | 0.350 | 0.519 | 0.000 |
| rules + AI + VirusTotal | 78 | 22 | 1 | 99 | 0.885 | 0.987 | 0.780 | 0.872 | 0.010 |

ROC AUC (how well the 0-10 score ranks threats above safe items; 0.5 = guessing): rules only 0.920, rules + AI 0.929, rules + AI + VirusTotal 0.993

## Strict results (warning = Malicious only, score >= 7)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 0 | 100 | 0 | 100 | 0.500 | n/a | 0.000 | 0.000 | 0.000 |
| rules + AI | 0 | 100 | 0 | 100 | 0.500 | n/a | 0.000 | 0.000 | 0.000 |
| rules + AI + VirusTotal | 12 | 88 | 0 | 100 | 0.560 | 1.000 | 0.120 | 0.214 | 0.000 |

## Verdicts

| Set-up | Should warn: Safe / Suspicious / Malicious | Should not warn: Safe / Suspicious / Malicious |
| --- | --- | --- |
| rules only | 94 / 6 / 0 | 100 / 0 / 0 |
| rules + AI | 65 / 35 / 0 | 100 / 0 / 0 |
| rules + AI + VirusTotal | 22 / 66 / 12 | 99 / 1 / 0 |

## By group

| Group | Should warn? | Items | Warned: rules only | Warned: rules + AI | Warned: rules + AI + VirusTotal |
| --- | --- | --: | --: | --: | --: |
| legitimate | no | 100 | 0 | 0 | 1 |
| phishing | yes | 100 | 6 | 35 | 78 |

## Speed (time per check, first scan of each item)

| Set-up | Median (ms) | 95th percentile (ms) | Slowest (ms) |
| --- | --: | --: | --: |
| rules only | 5.2 | 6.8 | 46.4 |
| rules + AI | 5.4 | 6.9 | 9.5 |
| rules + AI + VirusTotal | 625.6 | 1379.0 | 2529.3 |

## Same input = same result (each item scanned twice)

| Set-up | Same result on the second scan |
| --- | --- |
| rules only | 200 of 200 |
| rules + AI | 200 of 200 |
| rules + AI + VirusTotal | not checked (VirusTotal answers can change) |

## VirusTotal answers

| Answer | Items |
| --- | --: |
| used | 199 |
| timeout | 1 |

## Warning signs that fired (number of items)

| Indicator | rules only: threats / safe items | rules + AI: threats / safe items | rules + AI + VirusTotal: threats / safe items |
| --- | --: | --: | --: |
| FIRST_TIME_SITE | 100 / 100 | 100 / 100 | 100 / 100 |
| VT_MALICIOUS_COUNT | 0 / 0 | 0 / 0 | 86 / 4 |
| NO_HTTPS | 76 / 0 | 76 / 0 | 76 / 0 |
| AI_MODEL_RISK | 0 / 0 | 35 / 2 | 35 / 2 |
| SUSPICIOUS_KEYWORD_IN_PATH | 4 / 0 | 4 / 0 | 4 / 0 |
| URL_LENGTH_HIGH | 4 / 0 | 4 / 0 | 4 / 0 |
| BRAND_IN_SUBDOMAIN | 2 / 0 | 2 / 0 | 2 / 0 |
| SUBDOMAIN_COUNT_HIGH | 2 / 0 | 2 / 0 | 2 / 0 |
| IDN_PUNYCODE_USE | 1 / 0 | 1 / 0 | 1 / 0 |

## What changed from 'rules only' to 'rules + AI'

- `https://www.3659dd.cc` (should warn): Safe 0.5 -> Suspicious 3.1
- `http://www.keeblera.gq` (should warn): Safe 1.5 -> Suspicious 3.7
- `http://www.com-identifier-servicelog.name` (should warn): Safe 1.5 -> Suspicious 4.1
- `http://www.shar-m.com` (should warn): Safe 1.5 -> Suspicious 3.1
- `http://www.tom91jerry.ws` (should warn): Safe 1.5 -> Suspicious 3.2
- `http://www.torrentproxy.co` (should warn): Safe 1.5 -> Suspicious 3.4
- `https://fshitnl-kxi-9.cf/choiceone.co/` (should warn): Safe 0.5 -> Suspicious 3.4
- `http://www.qwartwl.cf` (should warn): Safe 1.5 -> Suspicious 4.4
- `http://www.proxy.sx` (should warn): Safe 1.5 -> Suspicious 3.1
- `http://www.cheaptrainticket.cogbiz-infotech.com` (should warn): Safe 1.5 -> Suspicious 3.1
- `http://www.4everproxy.com` (should warn): Safe 1.5 -> Suspicious 4.0
- `http://www.brieny.cf` (should warn): Safe 1.5 -> Suspicious 3.9
- `https://vinted.55321254.xyz/fmkbph1b/lqdrmr/8` (should warn): Safe 0.5 -> Suspicious 3.5
- `http://www.xgdsgj.com` (should warn): Safe 1.5 -> Suspicious 3.8
- `http://www.sumai.tech` (should warn): Safe 1.5 -> Suspicious 3.0
- `http://www.confirm-identity.site` (should warn): Safe 1.5 -> Suspicious 4.1
- `http://www.dbspakistan.com` (should warn): Safe 1.5 -> Suspicious 3.1
- `http://www.03d640d743dac.org` (should warn): Safe 1.5 -> Suspicious 3.4
- `http://www.pra-accessibility.com` (should warn): Safe 1.5 -> Suspicious 3.0
- `http://www.ackopekheson.cf` (should warn): Safe 1.5 -> Suspicious 3.9
- `http://errorurgent2432587112.click/` (should warn): Safe 1.5 -> Suspicious 4.4
- `https://login.dkb-information.de/6ad3fb4e21da832010747035f20b2dbc/anmeldung/tanherausforderung/requests/?event=031320190&token=eb023816da65b6fc66d3b839b3d1d818` (should warn): Safe 1.5 -> Suspicious 3.3
- `http://www.milvpn.xyz` (should warn): Safe 1.5 -> Suspicious 3.8
- `http://theplague.the-premint.xyz` (should warn): Safe 1.5 -> Suspicious 3.9
- `http://www.is-into-anime.com` (should warn): Safe 1.5 -> Suspicious 3.0
- `http://www.rendfiles.top` (should warn): Safe 1.5 -> Suspicious 3.8
- `http://www.yds-inc.com` (should warn): Safe 1.5 -> Suspicious 3.3
- `http://www.omgwowxisc.cf` (should warn): Safe 1.5 -> Suspicious 4.4
- `http://www.samiram-mame.gq` (should warn): Safe 1.5 -> Suspicious 3.6

## What changed from 'rules + AI' to 'rules + AI + VirusTotal'

- `https://www.3659dd.cc` (should warn): Suspicious 3.1 -> Malicious 7.1
- `http://www.com-identifier-servicelog.name` (should warn): Suspicious 4.1 -> Malicious 8.1
- `http://www.stoorvogelsoftware.nl` (should warn): Safe 1.5 -> Suspicious 5.5
- `https://www.mynetbank.application.online.stafflodge.com/` (should warn): Safe 2.0 -> Suspicious 6.0
- `https://wewebwork.co.nz/` (should warn): Safe 0.5 -> Suspicious 4.5
- `http://www.dubya.net` (should warn): Safe 1.5 -> Suspicious 3.5
- `http://www.agricolapatagonia.com` (should warn): Safe 1.5 -> Suspicious 5.5
- `https://wengers.in/wp-admin/css/colors/modern/nex/account/login.php` (should warn): Safe 2.5 -> Suspicious 4.5
- `https://ecoxygene.net/cdn/chpost/n/` (should warn): Safe 0.5 -> Suspicious 3.5
- `http://www.cheaptrainticket.cogbiz-infotech.com` (should warn): Suspicious 3.1 -> Malicious 7.1
- `http://www.ns1.chopbell.net` (should warn): Safe 1.5 -> Suspicious 5.5
- `http://ec48p71.rawtennis.com/kfos2/yxjpzwxszub0d2luc3rlchnhcmnolmnvbq==` (should warn): Safe 1.5 -> Suspicious 5.5
- `https://catur.com/` (should warn): Safe 0.5 -> Suspicious 4.5
- `https://julek.redi1r.pl/olgas/email@example.com` (should warn): Safe 0.5 -> Suspicious 4.5
- `http://sync-rectificationerrors.org` (should warn): Safe 1.5 -> Suspicious 4.5
- `https://ciftcubuk.susoy.com.tr/31.210.86.210/@hmyh/globalsources/?email=3mail@b.c` (should warn): Safe 1.5 -> Suspicious 5.5
- `http://www.confirm-identity.site` (should warn): Suspicious 4.1 -> Malicious 8.1
- `https://www.cars-database.com` (should not warn): Safe 0.5 -> Suspicious 3.0
- `https://iplogger.com/2lm0c5` (should warn): Safe 0.5 -> Suspicious 3.5
- `https://shorturly.com/jbe` (should warn): Safe 0.5 -> Suspicious 4.5
- `http://jcxiubsdc34iudf.bio/login.php` (should warn): Suspicious 6.3 -> Malicious 9.3
- `https://service-erneuerung-dhl.de/` (should warn): Suspicious 5.4 -> Malicious 9.4
- `http://www.104-168-132-128.nip.io` (should warn): Safe 1.5 -> Suspicious 4.5
- `http://meta-masken.com` (should warn): Safe 1.5 -> Suspicious 5.5
- `http://www.advanceorthocenter.com` (should warn): Safe 1.5 -> Suspicious 5.0
- `https://fladestateins.com/4ecc9875-1bec-4eb4-b4b8-859e345aa26a` (should warn): Safe 0.5 -> Suspicious 3.5
- `http://exodus.mevanoinvestments.com` (should warn): Safe 1.5 -> Suspicious 5.5
- `http://www.blog.toptogear.com` (should warn): Safe 1.5 -> Suspicious 5.5
- `http://www.highlineadsl.com` (should warn): Safe 1.5 -> Suspicious 5.5
- `http://www.wpvn.softsolutionbox.net` (should warn): Safe 1.5 -> Suspicious 3.5
- ... and 26 more (see the items CSV)

## Missed threats: rules only (94)

- `https://www.3659dd.cc`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://www.keeblera.gq`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.com-identifier-servicelog.name`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.absichern.eu`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.stoorvogelsoftware.nl`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.shar-m.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://www.mynetbank.application.online.stafflodge.com/`: 2.0 Safe (SUBDOMAIN_COUNT_HIGH 1.5; FIRST_TIME_SITE 0.5)
- `http://www.tom91jerry.ws`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.gagle.us`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.torrentproxy.co`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://fshitnl-kxi-9.cf/choiceone.co/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `https://wewebwork.co.nz/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://www.qwartwl.cf`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.chiro-connect.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.dubya.net`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.agricolapatagonia.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://wengers.in/wp-admin/css/colors/modern/nex/account/login.php`: 2.5 Safe (SUSPICIOUS_KEYWORD_IN_PATH 2; FIRST_TIME_SITE 0.5)
- `https://ecoxygene.net/cdn/chpost/n/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://www.parked.wulinon.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.proxy.sx`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.cheaptrainticket.cogbiz-infotech.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.ns1.chopbell.net`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.antivirhand.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.ophi.net`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.4everproxy.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.surfband.info`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://ec48p71.rawtennis.com/kfos2/yxjpzwxszub0d2luc3rlchnhcmnolmnvbq==`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.brieny.cf`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.reevesandcompany.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://catur.com/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- ... and 64 more (see the items CSV)

## False alarms: rules only (0)

- none

## Missed threats: rules + AI (65)

- `http://www.absichern.eu`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.stoorvogelsoftware.nl`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://www.mynetbank.application.online.stafflodge.com/`: 2.0 Safe (SUBDOMAIN_COUNT_HIGH 1.5; FIRST_TIME_SITE 0.5)
- `http://www.gagle.us`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://wewebwork.co.nz/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://www.chiro-connect.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.dubya.net`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.agricolapatagonia.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://wengers.in/wp-admin/css/colors/modern/nex/account/login.php`: 2.5 Safe (SUSPICIOUS_KEYWORD_IN_PATH 2; FIRST_TIME_SITE 0.5)
- `https://ecoxygene.net/cdn/chpost/n/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://www.parked.wulinon.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.ns1.chopbell.net`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.antivirhand.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.ophi.net`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.surfband.info`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://ec48p71.rawtennis.com/kfos2/yxjpzwxszub0d2luc3rlchnhcmnolmnvbq==`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.reevesandcompany.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://catur.com/`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `https://julek.redi1r.pl/olgas/email@example.com`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://sync-rectificationerrors.org`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://ciftcubuk.susoy.com.tr/31.210.86.210/@hmyh/globalsources/?email=3mail@b.c`: 1.5 Safe (URL_LENGTH_HIGH 1; FIRST_TIME_SITE 0.5)
- `http://www.vizeciyim.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.hidebuzz.us`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://iplogger.com/2lm0c5`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `https://shorturly.com/jbe`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://www.104-168-132-128.nip.io`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://meta-masken.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.advanceorthocenter.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://fladestateins.com/4ecc9875-1bec-4eb4-b4b8-859e345aa26a`: 0.5 Safe (FIRST_TIME_SITE 0.5)
- `http://exodus.mevanoinvestments.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- ... and 35 more (see the items CSV)

## False alarms: rules + AI (0)

- none

## Missed threats: rules + AI + VirusTotal (22)

- `http://www.absichern.eu`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.gagle.us`: 2.0 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5; VT_MALICIOUS_COUNT 0.5)
- `http://www.chiro-connect.com`: 2.0 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5; VT_MALICIOUS_COUNT 0.5)
- `http://www.parked.wulinon.com`: 2.5 Safe (NO_HTTPS 1; VT_MALICIOUS_COUNT 1; FIRST_TIME_SITE 0.5)
- `http://www.antivirhand.com`: 2.5 Safe (NO_HTTPS 1; VT_MALICIOUS_COUNT 1; FIRST_TIME_SITE 0.5)
- `http://www.ophi.net`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.surfband.info`: 2.0 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5; VT_MALICIOUS_COUNT 0.5)
- `http://www.reevesandcompany.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.vizeciyim.com`: 2.5 Safe (NO_HTTPS 1; VT_MALICIOUS_COUNT 1; FIRST_TIME_SITE 0.5)
- `http://www.hidebuzz.us`: 2.0 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5; VT_MALICIOUS_COUNT 0.5)
- `http://www.ulsm.pt`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.gnf.fi`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.akmedic.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.sa-geek.org`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `https://estiempodeirpormasenerowebperucom.com`: 1.5 Safe (VT_MALICIOUS_COUNT 1; FIRST_TIME_SITE 0.5)
- `http://www.handyman.macleannsw.com`: 2.5 Safe (NO_HTTPS 1; VT_MALICIOUS_COUNT 1; FIRST_TIME_SITE 0.5)
- `http://www.bern.su`: 2.0 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5; VT_MALICIOUS_COUNT 0.5)
- `http://www.partonobrasil.com.br`: 2.5 Safe (NO_HTTPS 1; VT_MALICIOUS_COUNT 1; FIRST_TIME_SITE 0.5)
- `https://www.a-q-f.com/openpc/directlogin.do`: 1.5 Safe (VT_MALICIOUS_COUNT 1; FIRST_TIME_SITE 0.5)
- `http://www.macssolutions.co.uk`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)
- `http://www.rhfcoin.com`: 2.0 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5; VT_MALICIOUS_COUNT 0.5)
- `http://www.etuku.com`: 1.5 Safe (NO_HTTPS 1; FIRST_TIME_SITE 0.5)

## False alarms: rules + AI + VirusTotal (1)

- `https://www.cars-database.com`: 3.0 Suspicious (VT_MALICIOUS_COUNT 2.5; FIRST_TIME_SITE 0.5)
