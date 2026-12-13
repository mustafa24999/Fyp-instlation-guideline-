# ThreatSift system test (end to end)

Run 09 Dec 2026 03:25 by `evaluation/system_test.py` (throwaway data folder, VirusTotal off). 33 passed, 0 failed.

| Step | What was checked | Result | Detail |
| --- | --- | --- | --- |
| 0 | engine starts and loads the AI model | PASS | (2.5 s) |
| 0 | window and tray start | PASS |  |
| 0 | AI models report their real state | PASS | link AI answering: LLM in Ollama; file AI loaded |
| 1 | intercepted look-alike link: pop-up shown, then scanned | PASS | score 3.5 Suspicious |
| 1 | 'Don't open' saved in the database, nothing opened | PASS |  |
| 1 | result window offers the real site (Did you mean) | PASS |  |
| 2 | 'Go to the real site' opens maybank2u.com.my, not the fake link | PASS | ['https://maybank2u.com.my'] |
| 3 | same link scanned again gives the same score (no random calculation) | PASS | score 3.5 |
| 4 | UNITEN first visit: Safe with the first-time point | PASS | score 0.5 |
| 4 | 'Open' opens the link in the browser and is saved | PASS |  |
| 4 | after opening it once, the site is no longer new (site history works) | PASS | score 0 |
| 5 | ZIP with a hidden .exe, scanned in the app: Malicious, names the file inside | PASS | score 7.0 |
| 5 | a file scanned in the app is only checked: no Open button, nothing opened | PASS |  |
| 6 | packed fake setup.exe: the file AI adds its points | PASS | score 5.7 Suspicious, file AI +2.7 |
| 7 | normal PDF scanned in the app: Safe | PASS | score 0.0 |
| 8 | QR picture: its hidden link is read and scanned (same score as typed) | PASS | https://www.maybnak2u.com.my/ 3.5 |
| 9 | dashboard link box: scan saved as manual | PASS | score 5.9 |
| 10 | Activity graph counts = database counts | PASS | {'Safe': 3, 'Suspicious': 5, 'Malicious': 1} |
| 10 | 'Scans checked' card = number of scans | PASS | 9 scans |
| 11 | clicking the Malicious bar opens History with only Malicious scans | PASS | 1 rows shown |
| 12 | CSV export has one row per scan | PASS | 9 rows |
| 13 | evidence report has the score and reasons, and no scripts or outside links | PASS | 3427 characters |
| 14 | System page: scan_record rows = scans in history | PASS | {'scan_record': 9, 'triggered_indicator': 14, 'virustotal_cache': 0, 'site_history': 1, 'config_setting': 0} |
| 14 | System page shows the engine running on this PC | PASS |  |
| 14 | 'Your saved data' viewer reads the same rows | PASS | 9 rows |
| 15 | AI switched off: no AI points in a real scan | PASS |  |
| 15 | AI switched on again: AI points come back | PASS |  |
| 15 | VirusTotal off: scans say VirusTotal is off | PASS |  |
| 15 | Links switched off: the link goes straight to the browser, no pop-up, no scan | PASS |  |
| 15 | Mode Off: link opens without a scan | PASS |  |
| 15 | Mode 'Scan automatically': a Safe link opens by itself, no windows | PASS |  |
| 15 | Mode 'Scan automatically': a risky link still shows the result window | PASS | 6.0 |
| 16 | one link check is fast (under the 3 s target) | PASS | 258 ms |
