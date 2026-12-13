# Real Windows checks (8 Dec 2026)

These checks used the REAL app on Mustafa's laptop (desktop icon copy, real history database, VirusTotal switched
on with Mustafa's own key). Claude did them with computer use and PowerShell. Every result below was read back from
the real scan history (`%APPDATA%\ThreatSift\threatsift.db`, opened read only) or from the Edge window title.
The automatic end-to-end test (`system_test_results.md`) covers the same flows in a throwaway copy; this file shows
they also work with real Windows, a real browser and the real VirusTotal service.

| # | What was done | What happened | Evidence | Result |
|---|---|---|---|---|
| 1 | A link was opened from outside the browser (`Start-Process https://www.uniten.edu.my/`) | Windows started ThreatSift (`--open-url`), the pop-up "Link from another app" appeared; Scan first gave **0.5 Safe** (first-time site), VirusTotal: checked; Open sent it to Edge | history row 11:02:47, `link_intercept`, user_action `opened`, vt_status `used`; Edge title "UNITEN - The Energy University" | PASS |
| 2 | The fake link `https://www.maybnak2u.com.my/` was opened the same way (scanned only, the fake site was never opened) | Pop-up appeared; Scan first gave **5.7 Suspicious**, "This link imitates Maybank's website", Did you mean `maybank2u.com.my`; "Go to the real site" was clicked | history row 11:03:58, `link_intercept`, user_action `cancelled` (the fake link was not opened), vt_status `not_found`; Edge title "Maybank2u \| Maybank Malaysia" | PASS |
| 3 | VirusTotal with the real key: a known test link (WICAR anti-virus test page, scanned only, never opened) | **5.5 Suspicious**: VirusTotal 18 of 93 engines malicious (+4.0), plus no https and first-time site | engine answer, vt status `cached` (saved answer from the first try a minute earlier) | PASS |
| 4 | VirusTotal with the real key: the EICAR anti-virus test file (bytes kept in memory, only its SHA-256 sent) | **7.5 Malicious**: VirusTotal 64 of 73 engines malicious (+4.0), plus extension does not match the content (+3.5) | engine answer, vt status `used` | PASS |
| 5 | Downloads switch turned on in Settings > Protection (it said "On - new files are checked when they arrive"), then the safe test file `invoice.zip` was copied into Downloads as `threatsift_test_invoice.zip` | The pop-up "New file in Downloads" appeared by itself; Scan first gave **7.0 Malicious**: a file inside hides its real type (`invoice.pdf.exe`, +4.0) and the archive holds a program (+3.0); Don't open it was clicked; the copy was then deleted | history row 11:11:07, source `downloads`, user_action `cancelled`, vt_status `not_found` | PASS |

Notes
- Settings at the time: VirusTotal on (`vt_enabled` true, key saved encrypted), links and files on, Downloads
  watcher off at first (switched on for check 5 with Mustafa's OK, and left on), mode "Ask me first".
- Windows already sends http/https to ThreatSift (Default apps choice made by Mustafa), so check 1 and 2 are real
  interceptions, not the `--open-url` shortcut used on 24 Oct.
- VirusTotal answer "not_found" for maybnak2u means VirusTotal has no record of that link; the key worked (a bad key
  gives "error"). The score came from the local rules and the AI model.
- Checks 3 and 4 added three scans (source `manual`) to the real history: the WICAR link twice (the first
  try's answer was read wrongly by the check script, so it was run again) and EICAR once.

Right-click menu (partly checked)
- The menu entry is registered (`HKCU\Software\Classes\*\shell\ThreatSift`, "Scan with ThreatSift", command
  `pythonw ThreatSift.pyw --scan "%1"`), and Settings says it is On.
- That exact command was run on `evaluation\data\files\report.pdf`: the result window opened with **0.0 Safe**
  (Don't open was clicked).
- Mustafa's right-clicks (19:16 to 19:35, also with Shift) never showed "Scan with ThreatSift" in File Explorer,
  although Windows' own list of the file's menu items (Shell.Application `Verbs()`) includes it. File Explorer was
  not running as administrator and new windows were tried. So the menu item is NOT confirmed on this Windows build
  (26300); state it as a known problem. Two tries (a default name value, a copy under `AllFilesystemObjects`) did
  not help and were removed again.

"Open with" (checked)
- Mustafa chose ThreatSift for `report.pdf` with "Open with > Choose another app": history row 11:37:59 (19:37 local),
  source `file_intercept`, **0.0 Safe**, Don't open. So opening a file through ThreatSift works.
- It was listed as "Python" (Windows took the name of pythonw.exe). Fixed: `intercept.register` now gives both
  ThreatSift entries the name ThreatSift (test `test_open_with_list_names_the_app_threatsift`); after re-registering,
  Windows (AssocQueryString FRIENDLYAPPNAME) answers "ThreatSift" for both.
