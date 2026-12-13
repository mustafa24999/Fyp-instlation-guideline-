# Step 5: evaluation (Chapter 5)

Everything here only **reads** links and files. No link is visited, nothing is run, and no real malware is
used. Every number in `reports/` comes from running these scripts. Each report records the date, the code
commit, and the SHA-256 of the AI model and of the input list, so any result can be traced and repeated.

## Files
| File | What it does |
|---|---|
| `metrics.py` | TP/FP/TN/FN, accuracy, precision, recall, F1, false-alarm rate, ROC AUC, timing. Plain Python; worked examples in `tests/test_evaluation.py` |
| `runner.py` | Runs the three set-ups of feature 7 on a fresh temporary database, times each scan, checks "same input = same result", writes the CSV and the summary |
| `build_file_set.py` | Makes the safe file test set: `data/files/` and `data/files_manifest.csv` |
| `eval_files.py` | Evaluates the file test set |
| `eval_urls.py` | Evaluates a labelled list of links (default: `data/malaysia_urls.csv`) |
| `make_phiusiil_holdout.py` | Rebuilds the PhiUSIIL test set (the 30 % the AI model never learned from), checks it is the same as at training time, and writes it as link lists |
| `eval_phishtrap.py` | Cross-dataset test: the AI model on PhishTrap (newer phishing, other sources, MIT). Writes `reports/phishtrap_ai_results.md` and `data/phishtrap_links.csv` |
| `data/malaysia_urls.csv` | The Malaysian link list (see below). Edit it in Notepad, or in Excel saved as "CSV UTF-8" |
| `data/malaysia_real_scams.csv` | The real Malaysian scam list: empty until Mustafa fills it from official alerts (see below) |
| `freeze_list.py` | Freezes a hand-checked list (records its SHA-256); `eval_urls.py` then refuses a frozen list that changed |
| `reports/` | `<name>_results.md` (summary tables) and `<name>_items.csv` (every item under every set-up) |

## How to run
```
.venv\Scripts\python evaluation\build_file_set.py
.venv\Scripts\python evaluation\eval_files.py
.venv\Scripts\python evaluation\eval_urls.py
```
Add `--with-virustotal` to `eval_files.py` or `eval_urls.py` to include set-up 3. The script asks for your
API key (typing is hidden; the key is not saved). It takes about 15 seconds per item, because the free key
allows 4 lookups a minute. Those results go to separate `..._with_virustotal_...` files, so a quick run
without VirusTotal never overwrites them.

### PhiUSIIL test set (needs the dataset CSV)
```
.venv\Scripts\python -m pip install -r ai\requirements-train.txt
.venv\Scripts\python evaluation\make_phiusiil_holdout.py <path to PhiUSIIL_Phishing_URL_Dataset.csv>
.venv\Scripts\python evaluation\eval_urls.py evaluation\data\phiusiil_holdout.csv
.venv\Scripts\python evaluation\eval_urls.py evaluation\data\phiusiil_vt_sample.csv --with-virustotal
```
The first script stops, and writes no lists, if anything differs from what the training run saved; the
report `reports/phiusiil_holdout_check.md` shows every check side by side. The full test set (52,570 links)
takes a while, because every link is scanned twice in two set-ups. The VirusTotal sample is 100 phishing and
100 legitimate links, so it takes about 52 minutes.

## The three set-ups (feature 7)
1. **rules only**: the fixed-weight checks (including "never opened this site before")
2. **rules + AI**: plus the local AI model (judges links only, at most +3.0)
3. **rules + AI + VirusTotal**: plus VirusTotal (only a link or a SHA-256 hash is sent)

Each set-up starts with a new, empty database in a temporary folder. Your real ThreatSift history is never
touched, and every website counts as "first time" (the worst case for false alarms).

## Test sets
### Safe file set (32 items, `data/files_manifest.csv`)
- 8 normal files made by the script, plus 10 normal files that come with Windows (read where they are).
- 12 trick files made by the script: double extensions, the hidden right-to-left mark, wrong extensions,
  a packed-looking program, programs inside ZIPs, a password-protected ZIP, and three macro documents.
  Their "programs" are placeholders that start with `MZ` and cannot run.
- The EICAR test file under two names (`eicar.com`, `eicar.txt`), kept in memory only.
- Each row says whether ThreatSift should warn and why. The three macro documents are labelled "should warn"
  (macros are a common way to deliver malware). If you disagree, change the label in `build_file_set.py`.

### Malaysian link list (110 links, `data/malaysia_urls.csv`)
- 29 official sites of the Malaysian brands in `brands.py`: should not warn.
- 44 well-known genuine Malaysian sites that are not in the brand list (6 bank sites also with a `/login`
  path added): should not warn.
- 37 made-up trick links, one known trick each: should warn. They were invented for this test and never
  visited; any match with a real registered name is accidental. The IP addresses are from ranges reserved
  for documentation, so they belong to no one.
- Left out on purpose: "same name, other ending" (e.g. maybank2u.com), because brands often own those names
  so the right answer is unknown; and shortened links (bit.ly ...), because their destination is unknown.
- All 110 rows were checked on 13 Dec 2026 (by script and reading, approved by Mustafa; see `reports/malaysia_list_check.md`) and set to `checked = yes`.
- Real scam links do NOT go in this list: they go in the separate real-scam list below, so this list stays as
  it was when the rules were written.

### Real Malaysian scam list (`data/malaysia_real_scams.csv`, empty until Mustafa fills it)
This is the independent test: links we did not invent, frozen before any rule is changed.

**1. Fill it in.** One row per link, from an official alert page (for example PDRM, Bank Negara Malaysia,
CyberSecurity Malaysia, a bank's own scam-alert page or MCMC).

| Column | What to write |
|---|---|
| `url` | the link exactly as published. **Never open it or click it**; Excel may turn it into a clickable link, so be careful. |
| `should_warn` | `yes` for a scam. A genuine link mentioned on the same page may be added with `no`. |
| `group` | `reported` |
| `technique` | optional: what kind of trick it is (look-alike, Malay lure, free hosting, ...) |
| `source` | the alert page's name and address, e.g. `PDRM CCID alert, https://...` |
| `source_date` | the date the alert was published, e.g. `2026-10-30` |
| `checked` | `no` while filling in; `yes` only after you have checked that row by hand against its source |

If a published link is "defanged" (e.g. `hxxp://` or `example[.]com`), write it back in its normal form
(`http://`, `example.com`) so ThreatSift reads it as a link.

**2. Freeze it**, once every row has `checked` = `yes` and before any rule changes:
```
.venv\Scripts\python evaluation\freeze_list.py evaluation\data\malaysia_real_scams.csv
```
This refuses an empty list, a row that is not checked, or a row with no source or date. It writes
`data/malaysia_real_scams.frozen.json` (the list's SHA-256 fingerprint, number of rows, date and code commit).
**Commit both files straight away.** The commit date then shows the list was fixed before the rules changed.

**3. Run the baseline**, still before any rule change:
```
.venv\Scripts\python evaluation\eval_urls.py evaluation\data\malaysia_real_scams.csv
```
The report says "FROZEN list" with the freeze date. If the list has been edited after freezing, the script stops
instead of giving a result. To truly change a frozen list you must delete the `.frozen.json` on purpose and say
so in the report.

**4. Only then change rules**, using the old made-up list to try ideas. When finished, run step 3 once more and
compare the two reports. The new list is never used to try ideas, only to measure.

### PhiUSIIL test set (`make_phiusiil_holdout.py`)
- Made with the training script's own functions (`load_domains`, `split_train_test`, seed 42), so it is exactly
  the 30 % test set of `ai/train_url_model.py`. One link per test domain: the domain's first link in the CSV.
- Checked against `ai/reports/url_model_metrics.json`: the data-preparation counts, the set sizes, and the AI
  model's confusion matrix, accuracy, precision, recall, F1 and ROC AUC must all be the same.
- `data/phiusiil_holdout.csv`: every test domain. `data/phiusiil_vt_sample.csv`: the first 100 phishing and the
  first 100 legitimate links in the test set's (already shuffled) order. Both are re-made from the dataset and
  are not kept in git, like the dataset itself.
- Dataset: PhiUSIIL Phishing URL Dataset, Prasad & Chandra (2024), UCI Machine Learning Repository, CC BY 4.0,
  https://archive.ics.uci.edu/dataset/967

## Still to do
- PhiUSIIL: run the commands above once the dataset CSV is downloaded.
- Set-up 3 runs with VirusTotal: Mustafa runs them himself and types his key into the hidden prompt.

## Limits to state in the report
- Results made before commit `d2ed2a0` (16 Nov 2026) are from before the built-in whitelist; each report names
  its code commit. The Malaysian list's genuine sites are well-known sites, so 18 of them are also on the
  whitelist (it comes from the Tranco ranking, not from this list).
- The made-up tricks show **which tricks are caught**. They are not a sample of real phishing, so their
  detection rate is not a real-world detection rate.
- There is no compressed installer among the normal files (Windows' OneDriveSetup.exe is over the 50 MB
  limit). Compressed installers look random inside, so ENTROPY_HIGH could warn on them; this is not measured.
- Windows files differ between PCs and after updates; the manifest records their SHA-256.
- VirusTotal answers change over time, so set-up 3 results are a dated snapshot.
- PhiUSIIL's phishing and legitimate links look different (path, http, www.); the check report counts this.
  The rules that look at those things can have an easier job on this dataset than on real links.
- The VirusTotal sample is balanced (as many phishing as legitimate links), so its precision and false-alarm
  numbers cannot be compared with the full test set's; compare the three set-ups with each other on it.
