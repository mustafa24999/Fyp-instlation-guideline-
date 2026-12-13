# Malaysian link list: how the rows were checked (13 Dec 2026)

Mustafa approved setting `checked = yes` on all 110 rows of `evaluation/data/malaysia_urls.csv` after this check.
This was a check by script plus a reading of every row by Claude, NOT a row-by-row hand check by Mustafa.
No link in the list was opened.

| Group | Rows | Check | Result |
|---|---|---|---|
| official | 29 | the domain is in the official list in `backend/threatsift/brands.py`; DNS lookup | 29/29 in the list, 29/29 exist |
| legit | 44 | the domain is a known Malaysian organisation, NOT a brand-list domain; DNS lookup; 18 are also in the Tranco top list | 44/44 exist, none is a brand domain |
| trick | 37 | should_warn = yes; the attacker's domain is not an official brand domain and not in the Tranco list | 37/37 correct |

Four trick rows were looked at by hand because the script flagged them: two IP links (documentation ranges
203.0.113.x / 198.51.100.x, which belong to no one), the '@' link (goes to 203.0.113.7), and the Google Sites page
(an attacker page on a free builder; google.com itself is genuine). All four labels are correct.
Every trick link is made up for this test; some made-up domains may be registered by someone, which does not
change the test (the label says what the link pattern should do).
