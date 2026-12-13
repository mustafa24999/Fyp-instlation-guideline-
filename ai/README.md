# Step 4: the local AI model

ThreatSift ships a trained model in `backend/threatsift/models/url_model.json.gz`. The app runs it in
plain Python (`backend/threatsift/ai_model.py`), so scikit-learn is **not** needed to use ThreatSift.

## What it does
- Looks only at a link's **registered domain** (e.g. `secure-paypal-verify.com`), never the page.
- A Random Forest (60 trees, fixed seed 42) gives a phishing probability P.
- If P >= 0.5 it adds `round(3.0 x P, 1)` points (at most 3.0) as its own reason. It can never make a
  link Malicious on its own; the rules stay the main evidence.
- The official domains of the brands in `url_analysis.BRANDS` are not judged (they are known to be real).
- On a hosting platform (get-free-badge.vercel.app, my-shop.blogspot.com) it judges the part the site's maker
  chose, not the platform's name (since 24 Nov 2026; `ai_model.name_to_judge`, using the Public Suffix List's
  private section that tldextract ships, so nothing is downloaded). On PhishTrap this raised the share of
  phishing caught on such platforms from 0.11 to 0.70, with fewer false alarms (81 -> 30 of 124).

## Results
See `reports/url_model_results.md` (numbers from the held-out 30 % test set).

## Tuning (24 Nov 2026)
`tune_url_model.py` tries 24 forest settings and 9 cut-offs with 5-fold cross-validation on the TRAINING 70 %
only (the test 30 % is not read). Rule fixed before the run: at most 2 % false alarms, file at most 8 MB, then the
highest recall. Best: 60 trees, depth 28, cut-off 0.55, recall 0.368 vs 0.355 for the shipped settings.
The gain was too small to ship, so the model was NOT changed. Results: `reports/url_model_tuning.md`.
The cut-off is now read from the model file (meta `report_from`); the shipped file has none, so it stays 0.5.

## Re-training
1. Download the dataset CSV from the UCI page: https://archive.ics.uci.edu/dataset/967
   (PhiUSIIL Phishing URL Dataset, Prasad & Chandra 2024, CC BY 4.0).
2. `.venv\Scripts\python -m pip install -r ai\requirements-train.txt`
3. `.venv\Scripts\python ai\train_url_model.py path\to\PhiUSIIL_Phishing_URL_Dataset.csv`

## Used by the evaluation (step 5)
`evaluation/make_phiusiil_holdout.py` calls this script's own `load_domains` and `split_train_test`, so the
whole of ThreatSift is tested on exactly the same 30 % test set, and it checks the result against
`reports/url_model_metrics.json`. `load_domains` also keeps each domain's original link (column `url`) for that;
the model does not use it.

## Why only the domain name?
In this dataset every legitimate URL is a bare `https://www.<site>` home page, while 28 % of the phishing
URLs have a path and 59 % have no `www`. A model trained on whole URLs would learn "has a path = phishing"
and flag normal links. Using only the registered domain avoids that shortcut; paths, sub-domains and http
are already scored by the rule checks.

## References
- Prasad, A. and Chandra, S. (2024) 'PhiUSIIL: A diverse security profile empowered phishing URL detection
  framework based on similarity index and incremental learning', *Computers & Security*, article 103545.
  https://doi.org/10.1016/j.cose.2023.103545
- PhiUSIIL Phishing URL (Website) dataset, UCI Machine Learning Repository: https://archive.ics.uci.edu/dataset/967
