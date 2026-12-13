r"""End-to-end system test of ThreatSift (8 Dec 2026; updated 9 Dec 2026): every part working together.

A throwaway copy of the WHOLE app runs here: the real engine (FastAPI + rules + AI model + SQLite) in a temporary
data folder on port 8837, and the real desktop Controller, window and pages. VirusTotal stays off (no key here).
Only two things are replaced, so nothing on this PC is opened or changed:
  - the pop-up and the result window "click" a chosen button (no person needed),
  - "open in the browser" only records what WOULD be opened.
Every step checks that the parts agree: engine answer -> database -> dashboard / history / System page / report.
9 Dec 2026: the file-type handler, the right-click menu and the Downloads watcher were removed from ThreatSift, so
files are now scanned inside the app (steps 5-7). Scores are compared with the link's own first scan instead of a
fixed number, because the link AI answering (the LLM in Ollama, or the backup model when Ollama is off) changes it.
.venv\Scripts\python evaluation\system_test.py evaluation\reports     (writes system_test_results.md there)"""
import csv, os, re, shutil, sys, tempfile, time
from pathlib import Path

DATA = tempfile.mkdtemp(prefix="ts-systest-")
os.environ["THREATSIFT_DATA_DIR"] = DATA
os.environ["THREATSIFT_PORT"] = "8837"
root = Path(__file__).resolve().parents[1]          # the ThreatSift folder
sys.path[:0] = [str(root / "backend"), str(root / "desktop")]
from PyQt6.QtWidgets import QApplication, QLabel
app = QApplication(sys.argv)
from threatsift_app import app as appmod, intercept
from threatsift_app.client import EngineClient
from threatsift_app.engine_host import EngineHost
from threatsift_app.pages import write_history_csv

out = Path(sys.argv[1]); out.mkdir(exist_ok=True)
FILES = root / "evaluation" / "data" / "files"
rows, problems = [], []


def pump(s=1.0):
    end = time.time() + s
    while time.time() < end:
        app.processEvents(); time.sleep(0.02)


def wait_for(cond, s=15):
    end = time.time() + s
    while time.time() < end:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.05)
    return False


def check(step, what, ok, detail=""):
    rows.append((step, what, "PASS" if ok else "FAIL", detail))
    print(("PASS " if ok else "FAIL ") + f"[{step}] {what} {detail}")
    if not ok:
        problems.append(f"[{step}] {what} {detail}")


# ---- the stand-ins: what the "user" clicks, and what would be opened ----------------------------------------
plan = {"prompt": "scan", "result": "cancel"}       # the next button the "user" presses
opened, prompts, results, open_buttons = [], [], [], []


class Prompt:
    SCAN, OPEN, CANCEL = "scan", "open", "cancel"
    def __init__(self, kind, target, source, registered=""):
        prompts.append((kind, target, source)); self.choice, self.always_scan = plan["prompt"], False
    def raise_(self): pass
    def activateWindow(self): pass
    def exec(self): return 0


class Result:
    OPEN, CANCEL, CLOSE, OFFICIAL = "open", "cancel", "close", "official"
    def __init__(self, result, can_open, **_):
        results.append(result); self.choice = plan["result"]; self.can_open = can_open
        open_buttons.append(can_open)
        self.official_url = result.get("details", {}).get("did_you_mean")
    def raise_(self): pass
    def activateWindow(self): pass
    def exec(self): return 0


appmod.InterceptPrompt, appmod.ResultDialog = Prompt, Result
intercept.open_url = lambda url, prev: opened.append(url)
appmod.intercept.open_url = intercept.open_url

# ---- start the whole app ------------------------------------------------------------------------------------
t0 = time.time()
host = EngineHost(8837)
check("0", "engine starts and loads the AI model", host.start(), f"({time.time() - t0:.1f} s)")
client = EngineClient(host.base_url)
ctl = appmod.Controller(client, show_window=False)
win = ctl.win; win.resize(1280, 900); win.show(); pump(2)
check("0", "window and tray start", win.isVisible())
ai = client.system()["ai_models"]
llm = ai.get("llm") or {}
check("0", "AI models report their real state", ai["file"].get("loaded") and ai["backup"].get("loaded"),
      "link AI answering: " + ("LLM in Ollama" if llm.get("running") and llm.get("installed") else "backup model")
      + "; file AI loaded")


def history():
    return client.history(500)


def latest():
    return history()[0]


def scans():
    return len(history())


def scan_in_app(start):
    """Start a scan the way the user does in the window, then wait for its result window (it opens just AFTER the
    scan is saved, so waiting only for the database would read the previous result)."""
    shown = len(results)
    start()
    return wait_for(lambda: len(results) > shown, 20)


# ---- 1 link from another app: pop-up -> Scan -> result -> Don't open -----------------------------------------
n0 = scans()
plan.update(prompt="scan", result="cancel")
ctl.handle("URL", "https://www.maybnak2u.com.my/", "link_intercept")
wait_for(lambda: scans() == n0 + 1 and latest()["user_action"])
r = latest()
fake_score = r["score"]                     # every later scan of this link must give exactly this score
check("1", "intercepted look-alike link: pop-up shown, then scanned", prompts[-1][2] == "link_intercept"
      and r["verdict"] == "Suspicious", f"score {r['score']} {r['verdict']}")
check("1", "'Don't open' saved in the database, nothing opened", r["user_action"] == "cancelled" and not opened)
check("1", "result window offers the real site (Did you mean)", results[-1]["details"].get("did_you_mean", "").find("maybank2u.com.my") >= 0)

# ---- 2 Go to the real site ------------------------------------------------------------------------------------
plan.update(result="official")
ctl.handle("URL", "https://www.maybnak2u.com.my/", "link_intercept")
wait_for(lambda: opened)
check("2", "'Go to the real site' opens maybank2u.com.my, not the fake link", opened and "maybank2u.com.my" in opened[-1]
      and "maybnak2u" not in opened[-1], str(opened[-1:]))
check("3", "same link scanned again gives the same score (no random calculation)", latest()["score"] == fake_score,
      f"score {latest()['score']}")

# ---- 4 safe first-time site: Open -> site history -> next scan no longer 'first time' ------------------------
opened.clear(); plan.update(prompt="scan", result="open")
ctl.handle("URL", "https://www.uniten.edu.my/", "link_intercept")
wait_for(lambda: opened)
first = latest()
check("4", "UNITEN first visit: Safe with the first-time point", first["verdict"] == "Safe" and first["score"] == 0.5,
      f"score {first['score']}")
check("4", "'Open' opens the link in the browser and is saved", opened == ["https://www.uniten.edu.my/"])
wait_for(lambda: latest()["user_action"] == "opened")
again = client.scan_url("https://www.uniten.edu.my/", "manual")
check("4", "after opening it once, the site is no longer new (site history works)", again["score"] == 0.0
      and "FIRST_TIME_SITE" not in [i["name"] for i in again["indicators"]], f"score {again['score']}")

# ---- 5 file scanned inside the app (Browse files / dropped on the window) ---------------------------------------
opened.clear(); plan.update(result="cancel")
scan_in_app(lambda: ctl.handle("FILE", str(FILES / "invoice.zip"), "manual"))
r = latest()
check("5", "ZIP with a hidden .exe, scanned in the app: Malicious, names the file inside",
      r["source"] == "manual" and r["verdict"] == "Malicious"
      and any(i["name"] == "ARCHIVE_HAS_EXECUTABLE" for i in results[-1]["indicators"]), f"score {r['score']}")
check("5", "a file scanned in the app is only checked: no Open button, nothing opened",
      open_buttons[-1] is False and not opened)

# ---- 6 Windows program scanned inside the app: the file AI judges it ------------------------------------------
scan_in_app(lambda: ctl.handle("FILE", str(FILES / "setup.exe"), "manual"))
r = latest()
file_ai = [i for i in results[-1]["indicators"] if i["name"] == "AI_FILE_RISK"]   # the full result window answer
check("6", "packed fake setup.exe: the file AI adds its points", bool(file_ai) and r["verdict"] != "Safe",
      f"score {r['score']} {r['verdict']}, file AI +{file_ai[0]['weight'] if file_ai else 0}")

# ---- 7 normal PDF scanned inside the app ------------------------------------------------------------------------
scan_in_app(lambda: ctl.handle("FILE", str(FILES / "report.pdf"), "manual"))
r = latest()
check("7", "normal PDF scanned in the app: Safe", r["source"] == "manual" and r["verdict"] == "Safe",
      f"score {r['score']}")

# ---- 8 QR code picture --------------------------------------------------------------------------------------
# The QR picture is drawn here with OpenCV (as in tests/test_qr.py) into the throwaway data folder. It used to be a
# file in evaluation/data/files, but that folder is rebuilt by build_file_set.py, which never made it.
import cv2
qr_img = cv2.QRCodeEncoder.create().encode("https://www.maybnak2u.com.my/")
qr_img = cv2.resize(qr_img, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
qr_img = cv2.copyMakeBorder(qr_img, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
qr_path = Path(DATA) / "qr_lookalike_link.png"
cv2.imencode(".png", qr_img)[1].tofile(str(qr_path))
scan_in_app(lambda: ctl.scan_qr_picture(str(qr_path)))
r = latest()
check("8", "QR picture: its hidden link is read and scanned (same score as typed)", r["source"] == "qr"
      and r["score"] == fake_score,
      f"{r['target']} {r['score']}")

# ---- 9 manual scan from the dashboard's link box -------------------------------------------------------------
n0 = scans()
win.go(0); pump(1)
win.dashboard.url.setText("https://lhdn-refund.com/claim"); win.dashboard.go.click()
wait_for(lambda: scans() == n0 + 1)
r = latest()
check("9", "dashboard link box: scan saved as manual", r["source"] == "manual" and r["verdict"] == "Suspicious",
      f"score {r['score']}")

# ---- 10 dashboard numbers and Activity graph agree with the database -----------------------------------------
pump(2); ctl.refresh(); pump(2)
hist = history()
db_counts = {v: sum(1 for h in hist if h["verdict"] == v) for v in ("Safe", "Suspicious", "Malicious")}
check("10", "Activity graph counts = database counts", win.dashboard.graph.counts == db_counts, str(db_counts))
check("10", "'Scans checked' card = number of scans", win.dashboard.total._value == len(hist), f"{len(hist)} scans")
# ---- 11 Activity bar click -> History filtered --------------------------------------------------------------
win.dashboard.graph.bar_clicked.emit("Malicious"); pump(1.5)
table = win.history.table
shown = [table.item(i, 0).text() if table.item(i, 0) else "" for i in range(table.rowCount()) if not table.isRowHidden(i)]
check("11", "clicking the Malicious bar opens History with only Malicious scans",
      win.stack.currentIndex() == 1 and len(shown) == db_counts["Malicious"], f"{len(shown)} rows shown")

# ---- 12 History export to CSV --------------------------------------------------------------------------------
csv_path = Path(DATA) / "history.csv"
write_history_csv(hist, str(csv_path))
with open(csv_path, encoding="utf-8-sig") as fh:
    csv_rows = list(csv.reader(fh))
check("12", "CSV export has one row per scan", len(csv_rows) - 1 == len(hist), f"{len(csv_rows) - 1} rows")

# ---- 13 evidence report -------------------------------------------------------------------------------------
fake = next(h for h in hist if "maybnak2u" in h["target"])
html = client.report_html(fake["scan_id"])
check("13", "evidence report has the score and reasons, and no scripts or outside links",
      f"{fake_score:.1f}" in html and "maybnak2u" in html and "<script" not in html.lower()
      and not re.search(r'(src|href)="https?://', html), f"{len(html)} characters")

# ---- 14 System page agrees with the database ------------------------------------------------------------------
system = client.system()
tables = system["database"]["rows"]
check("14", "System page: scan_record rows = scans in history",
      tables.get("scan_record") == len(hist), f"{tables}")
win.go(3); pump(2.5)
from PyQt6.QtWidgets import QLabel as L
texts = [l.text() for l in win.system.findChildren(L)]
check("14", "System page shows the engine running on this PC", "Running on this PC" in texts)
data = client.system_table("scan_record")
check("14", "'Your saved data' viewer reads the same rows", data["total"] == len(hist), f"{data['total']} rows")

# ---- 15 Settings switches change what really happens ---------------------------------------------------------
page = win.settings; win.go(2); pump(1.5)
page.ai_on.setChecked(False); pump(2.5)
r = client.scan_url("https://x7k2q9qz.top", "manual")
check("15", "AI switched off: no AI points in a real scan", "AI_MODEL_RISK" not in [i["name"] for i in r["indicators"]]
      and page.state_words["ai"].text().startswith("Off"))
page.ai_on.setChecked(True); pump(2.5)
r = client.scan_url("https://x7k2q9qz.top", "manual")
check("15", "AI switched on again: AI points come back", "AI_MODEL_RISK" in [i["name"] for i in r["indicators"]])
check("15", "VirusTotal off: scans say VirusTotal is off", r["virustotal"]["status"] == "disabled"
      and page.state_words["vt"].text().startswith("Off"))

opened.clear(); prompts.clear(); n0 = scans()
page.links.setChecked(False); pump(2.5)
ctl.handle("URL", "https://example.com/", "link_intercept"); pump(1)
check("15", "Links switched off: the link goes straight to the browser, no pop-up, no scan",
      opened == ["https://example.com/"] and not prompts and scans() == n0)
page.links.setChecked(True); pump(2.5)

opened.clear(); n0 = scans()
next(b for b in page.mode.buttons() if b.property("mode") == "off").click(); pump(3)
ctl.handle("URL", "https://example.com/", "link_intercept"); pump(1)
check("15", "Mode Off: link opens without a scan",
      opened == ["https://example.com/"] and scans() == n0)
next(b for b in page.mode.buttons() if b.property("mode") == "auto").click(); pump(3)

opened.clear(); results.clear()
ctl.handle("URL", "https://www.wikipedia.org/", "link_intercept")
wait_for(lambda: opened)
check("15", "Mode 'Scan automatically': a Safe link opens by itself, no windows", opened == ["https://www.wikipedia.org/"]
      and not results)
plan.update(result="cancel")
ctl.handle("URL", "http://192.168.4.20/paypal/verify", "link_intercept")
wait_for(lambda: results)
check("15", "Mode 'Scan automatically': a risky link still shows the result window", bool(results)
      and results[-1]["verdict"] != "Safe", f"{results[-1]['score'] if results else ''}")

# ---- 16 speed --------------------------------------------------------------------------------------------------
t = time.perf_counter(); client.scan_url("https://www.maybnak2u.com.my/", "manual"); ms = (time.perf_counter() - t) * 1000
check("16", "one link check is fast (under the 3 s target)", ms < 3000, f"{ms:.0f} ms")

host.stop()
with open(out / "system_test_results.md", "w", encoding="utf-8") as fh:
    fh.write(f"# ThreatSift system test (end to end)\n\nRun {time.strftime('%d %b %Y %H:%M')} by "
             "`evaluation/system_test.py` (throwaway data folder, VirusTotal off). "
             f"{sum(r[2] == 'PASS' for r in rows)} passed, {len(problems)} failed.\n\n")
    fh.write("| Step | What was checked | Result | Detail |\n| --- | --- | --- | --- |\n")
    for step, what, res, detail in rows:
        fh.write(f"| {step} | {what} | {res} | {detail.replace('|', '/')} |\n")
print(f"\n{sum(r[2] == 'PASS' for r in rows)} passed, {len(problems)} failed")
for p_ in problems:
    print("  ", p_)
