# Link evaluation: phiusiil_holdout

Made by `evaluation/eval_urls.py`; do not edit by hand (run the script again instead).

- Run: 2026-11-24 10:02, code commit `e59845a`, Python 3.15.1, Windows-11-10.0.26200-SP0
- Input: `evaluation/data/phiusiil_holdout.csv`, SHA-256 `a7af381178db1d1ea14bf06946c698d1caaeb2b8b808be97a8fa512d10a6f0a4`
- Items: 52570 (12971 should warn, 39599 should not)
- AI model file SHA-256 `c941702532d88c695d92405df9fb67e29434ad22e955ef060e7818a19b492e19` (loaded in 51 ms)
- Positive = should warn. ThreatSift warns when the verdict is Suspicious or Malicious (score >= 3).

> **PhiUSIIL: the phishing and legitimate links of this dataset look different (see 'What the links look like' in reports/phiusiil_holdout_check.md), so the rules that look at the path or at http can have an easier job here than on real links.**

> **Set-up 3 (rules + AI + VirusTotal) was not run for this report.**

## Main results (warning = Suspicious or Malicious, score >= 3)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 449 | 12522 | 20 | 39579 | 0.761 | 0.957 | 0.035 | 0.067 | 0.001 |
| rules + AI | 4271 | 8700 | 34 | 39565 | 0.834 | 0.992 | 0.329 | 0.494 | 0.001 |

ROC AUC (how well the 0-10 score ranks threats above safe items; 0.5 = guessing): rules only 0.917, rules + AI 0.936

## Strict results (warning = Malicious only, score >= 7)

| Set-up | TP | FN | FP | TN | Accuracy | Precision | Recall | F1 | False-alarm rate |
| --- | --: | --: | --: | --: | --: | --: | --: | --: | --: |
| rules only | 3 | 12968 | 0 | 39599 | 0.753 | 1.000 | 0.000 | 0.000 | 0.000 |
| rules + AI | 25 | 12946 | 0 | 39599 | 0.754 | 1.000 | 0.002 | 0.004 | 0.000 |

## Verdicts

| Set-up | Should warn: Safe / Suspicious / Malicious | Should not warn: Safe / Suspicious / Malicious |
| --- | --- | --- |
| rules only | 12522 / 446 / 3 | 39579 / 20 / 0 |
| rules + AI | 8700 / 4246 / 25 | 39565 / 34 / 0 |

## By group

| Group | Should warn? | Items | Warned: rules only | Warned: rules + AI |
| --- | --- | --: | --: | --: |
| legitimate | no | 39599 | 20 | 34 |
| phishing | yes | 12971 | 449 | 4271 |

## Speed (time per check, first scan of each item)

| Set-up | Median (ms) | 95th percentile (ms) | Slowest (ms) |
| --- | --: | --: | --: |
| rules only | 6.7 | 9.3 | 51.2 |
| rules + AI | 8.7 | 19.5 | 85.8 |

## Same input = same result (each item scanned twice)

| Set-up | Same result on the second scan |
| --- | --- |
| rules only | 52570 of 52570 |
| rules + AI | 52570 of 52570 |

## Warning signs that fired (number of items)

| Indicator | rules only: threats / safe items | rules + AI: threats / safe items |
| --- | --: | --: |
| FIRST_TIME_SITE | 12962 / 39561 | 12962 / 39561 |
| NO_HTTPS | 10137 / 0 | 10137 / 0 |
| AI_MODEL_RISK | 0 / 0 | 4617 / 679 |
| URL_LENGTH_HIGH | 511 / 0 | 511 / 0 |
| SUSPICIOUS_KEYWORD_IN_PATH | 371 / 0 | 371 / 0 |
| SUBDOMAIN_COUNT_HIGH | 196 / 0 | 196 / 0 |
| BRAND_IN_SUBDOMAIN | 90 / 8 | 90 / 8 |
| LOOKALIKE_DOMAIN | 39 / 12 | 39 / 12 |
| IDN_PUNYCODE_USE | 41 / 0 | 41 / 0 |
| URL_SHORTENER | 3 / 0 | 3 / 0 |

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
- `http://hunkataiwansupll.liferetarindh.online/` (should warn): Safe 1.5 -> Suspicious 3.1
- ... and 3828 more (see the items CSV)

## Missed threats: rules only (12522)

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
- ... and 12492 more (see the items CSV)

## False alarms: rules only (20)

- `https://www.lazada.co.th`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.pravatar.cc`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.office-furniture.com.au`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.capbridge.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.office.co.uk`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.microsort.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.dgdigital.in`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.askislam.org`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.mexpress.be`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.rnpdigital.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.the-office.com`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.telegraf.rs`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.tvdigital.de`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.microsoft-watch.com`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.express.de`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.cloud.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.telegram.dog`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.akademia.ro`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.group-office.com`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.doulmousi.asfalisinet.my-pro-office.gr`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)

## Missed threats: rules + AI (8700)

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
- ... and 8670 more (see the items CSV)

## False alarms: rules + AI (34)

- `https://www.lazada.co.th`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.equalpaydaychi.xyz`: 3.0 Suspicious (AI_MODEL_RISK 2.5; FIRST_TIME_SITE 0.5)
- `https://www.e-shop-4u.eu`: 3.1 Suspicious (AI_MODEL_RISK 2.6; FIRST_TIME_SITE 0.5)
- `https://www.88844ferry.com`: 3.3 Suspicious (AI_MODEL_RISK 2.8; FIRST_TIME_SITE 0.5)
- `https://www.pravatar.cc`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.office-furniture.com.au`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.6581-8580.com`: 3.2 Suspicious (AI_MODEL_RISK 2.7; FIRST_TIME_SITE 0.5)
- `https://www.capbridge.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.112112ww.com`: 3.4 Suspicious (AI_MODEL_RISK 2.9; FIRST_TIME_SITE 0.5)
- `https://www.spaceprof.xyz`: 3.0 Suspicious (AI_MODEL_RISK 2.5; FIRST_TIME_SITE 0.5)
- `https://www.office.co.uk`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.microsort.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.dgdigital.in`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.askislam.org`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.mexpress.be`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.groupe-2v-services.com`: 3.4 Suspicious (AI_MODEL_RISK 2.9; FIRST_TIME_SITE 0.5)
- `https://www.stiftung-20-juli-1944.de`: 3.3 Suspicious (AI_MODEL_RISK 2.8; FIRST_TIME_SITE 0.5)
- `https://www.iatuc0e2xz.ga`: 3.1 Suspicious (AI_MODEL_RISK 2.6; FIRST_TIME_SITE 0.5)
- `https://www.rnpdigital.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.the-office.com`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.telegraf.rs`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.tvdigital.de`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.microsoft-watch.com`: 5.1 Suspicious (BRAND_IN_SUBDOMAIN 2.5; AI_MODEL_RISK 2.1; FIRST_TIME_SITE 0.5)
- `https://www.express.de`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.probloggertips.xyz`: 3.0 Suspicious (AI_MODEL_RISK 2.5; FIRST_TIME_SITE 0.5)
- `https://www.6717000.com`: 3.4 Suspicious (AI_MODEL_RISK 2.9; FIRST_TIME_SITE 0.5)
- `https://www.cloud.com`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- `https://www.test-ipv6.com`: 3.0 Suspicious (AI_MODEL_RISK 2.5; FIRST_TIME_SITE 0.5)
- `https://www.telegram.dog`: 3.0 Suspicious (BRAND_IN_SUBDOMAIN 2.5; FIRST_TIME_SITE 0.5)
- `https://www.akademia.ro`: 3.5 Suspicious (LOOKALIKE_DOMAIN 3; FIRST_TIME_SITE 0.5)
- ... and 4 more (see the items CSV)
