"""Desktop app tests (run headless). Windows-only registry code is tested where it is pure logic."""
import os
import sys
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "desktop"))

PyQt6 = pytest.importorskip("PyQt6")
from PyQt6.QtWidgets import QApplication  # noqa: E402

from threatsift_app import engine_host, intercept  # noqa: E402
from threatsift_app.pages import local_time  # noqa: E402
from threatsift_app.dialogs import InterceptPrompt, ResultDialog, headline, split_domain  # noqa: E402

app = QApplication.instance() or QApplication([])


def pump(seconds):
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents()
        time.sleep(0.02)


def pump_until(condition, limit=15.0):
    """Process events until condition() is true (scans run in the background) or the time limit passes."""
    end = time.time() + limit
    while time.time() < end and not condition():
        app.processEvents()
        time.sleep(0.02)
    pump(0.3)   # let the follow-up calls (saving the user's choice) finish


def track_jobs(monkeypatch, appmod):
    """Remember every background job a real Controller starts, so the test can wait for them at the end."""
    jobs = []
    real = appmod.run_async
    monkeypatch.setattr(appmod, "run_async", lambda *a, **kw: jobs.append(real(*a, **kw)) or jobs[-1])
    return jobs


def close_controller(ctl, jobs):
    """End a test's Controller cleanly, BEFORE its engine stops: wait for every background job (a job still
    running after the test asked a stopped engine for data and crashed a later test, 9 Dec 2026), deliver
    their answers, then close and delete the window on this (the UI) thread instead of leaving it to chance."""
    from PyQt6 import sip
    end = time.time() + 15
    while time.time() < end and not all(j.done() for j in jobs):
        app.processEvents()
        time.sleep(0.02)
    pump(0.2)                                   # deliver the last answers to the window
    ctl.win.close()
    sip.delete(ctl.win)


# ----------------------------------------------------------------- opening approved items
@pytest.mark.parametrize("cmd,expected", [
    # Chrome and Edge take everything after --single-argument exactly as written: no quote marks may be added
    ('"C:\\Chrome\\chrome.exe" --single-argument %1', '"C:\\Chrome\\chrome.exe" --single-argument X'),
    ('"C:\\Acrobat.exe" "%1"', '"C:\\Acrobat.exe" "X"'),
    ('"C:\\Word.exe" /n "%L"', '"C:\\Word.exe" /n "X"'),
    ('"C:\\app.exe"', '"C:\\app.exe" "X"'),
])
def test_fill_command(cmd, expected):
    assert intercept.fill_command(cmd, "X") == expected


def test_real_edge_command_gets_the_link_without_quote_marks():
    """Edge's command on Mustafa's laptop (24 Oct 2026). With quotes, Edge opened '"https://..."' as the address."""
    edge = '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --single-argument %1'
    assert intercept.fill_command(edge, "https://www.maybank2u.com.my").endswith(
        '--single-argument https://www.maybank2u.com.my')


def test_launch_command_points_at_launcher():
    cmd = intercept.launch_command()
    assert "ThreatSift.pyw" in cmd or getattr(sys, "frozen", False)


def test_file_types_right_click_and_downloads_watcher_are_gone():
    """Mustafa, 9 Dec 2026: "remove these features we dont need them" (Risky file types, Right-click menu,
    Downloads folder). Files are scanned inside the app; only links come from Windows."""
    for gone in ("DownloadsWatcher", "set_explorer_menu", "open_file", "FILE_PROGID", "RISKY_EXTENSIONS"):
        assert not hasattr(intercept, gone), gone
    from threatsift_app import app as appmod
    with pytest.raises(SystemExit):
        appmod.parse_args(["--open-file", "x.pdf"])


def test_old_file_parts_are_cleaned_up(monkeypatch):
    """What older versions wrote for files is deleted: the file handler, its "Open with" entries, the right-click
    entry. The link handler is left alone."""
    monkeypatch.setattr(intercept, "IS_WINDOWS", True)
    deleted = []
    monkeypatch.setattr(intercept, "_delete_tree", deleted.append)
    if not hasattr(intercept, "winreg"):
        pytest.skip("needs the Windows registry")
    monkeypatch.setattr(intercept.winreg, "OpenKey", lambda *a: (_ for _ in ()).throw(OSError()))
    intercept.remove_old_file_parts()
    assert rf"{intercept.CLASSES}\ThreatSift.File" in deleted
    assert rf"{intercept.CLASSES}\*\shell\ThreatSift" in deleted
    assert not any(intercept.URL_PROGID in d for d in deleted)


def test_non_windows_registration_is_a_safe_no_op():
    if intercept.IS_WINDOWS:
        pytest.skip("real registry")
    assert "only available on Windows" in intercept.register()
    assert intercept.status()["links"] is False


@pytest.mark.skipif(not intercept.IS_WINDOWS, reason="needs Windows")
def test_link_status_follows_what_windows_really_uses(monkeypatch):
    # 8 Dec 2026: Windows opened links with ThreatSift (new UserChoiceLatest key) but the old UserChoice key still
    # said Edge, so the dashboard showed "Off". The status must follow Windows' own answer.
    monkeypatch.setattr(intercept, "windows_choice", lambda name: intercept.URL_PROGID if name == "https" else None)
    monkeypatch.setattr(intercept, "_get", lambda *a, **k: "MSEdgeHTM")      # the old key says Edge
    assert intercept.status()["links"] is True


@pytest.mark.skipif(not intercept.IS_WINDOWS, reason="needs Windows")
def test_windows_choice_asks_windows():
    assert intercept.windows_choice(".threatsift-no-such-ending") is None
    assert intercept.windows_choice(".txt")          # every Windows PC has a program for .txt


@pytest.mark.skipif(not intercept.IS_WINDOWS, reason="needs the Windows registry")
def test_register_writes_only_values_windows_accepts(monkeypatch):
    """Every value register() writes must be one Windows accepts ("Turn on now" crashed on a REG_NONE value given as
    text, 24 Oct 2026). Each value goes to a throwaway test key, so ThreatSift's real registration is not touched."""
    import winreg
    test_key = r"Software\ThreatSift-test-register"
    written = []

    def write_to_test_key(path, name, value, kind=None):
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, test_key, 0, winreg.KEY_WRITE) as k:
            winreg.SetValueEx(k, name, 0, kind if kind is not None else winreg.REG_SZ, value)
        written.append(path)

    monkeypatch.setattr(intercept, "_set", write_to_test_key)
    try:
        intercept.register()
    finally:
        intercept._delete_tree(test_key)
    assert any(p.endswith(r"\URLAssociations") for p in written)     # the link part ran to the end


def test_open_with_list_names_the_app_threatsift(monkeypatch):
    """Mustafa, 8 Dec 2026: in "Open with" ThreatSift was listed as "Python", because Windows took the name of the
    program that runs it (pythonw.exe). The ThreatSift link entry must give Windows its own name."""
    written = {}
    monkeypatch.setattr(intercept, "_set", lambda path, name, value, kind=None: written.update({(path, name): value}))
    intercept.register()
    base = rf"{intercept.CLASSES}\{intercept.URL_PROGID}"
    assert written.get((base + r"\Application", "ApplicationName")) == "ThreatSift"
    assert written.get((base + r"\shell\open", "FriendlyAppName")) == "ThreatSift"


def test_unregister_option_cleans_windows_and_stops(monkeypatch):
    """The uninstaller runs 'ThreatSift.exe --unregister' so no link is left pointing at a deleted program."""
    from threatsift_app import app as appmod
    calls = []
    monkeypatch.setattr(appmod.intercept, "unregister", lambda: calls.append("unregister"))
    monkeypatch.setattr(appmod.intercept, "set_autostart", lambda enabled: calls.append(("autostart", enabled)))
    assert appmod.main(["--unregister"]) == 0
    assert calls == ["unregister", ("autostart", False)]


def test_failed_windows_setup_is_shown_not_silent(tmp_path, monkeypatch):
    from threatsift_app import app as appmod
    monkeypatch.setenv("THREATSIFT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(appmod.intercept, "IS_WINDOWS", True)
    monkeypatch.setattr(appmod.intercept, "remember_handlers", lambda previous: {})
    opened = []
    monkeypatch.setattr(appmod.intercept, "open_default_apps_settings", lambda: opened.append(True))

    def broken_register():
        raise TypeError("pretend the registry refused a value")
    monkeypatch.setattr(appmod.intercept, "register", broken_register)

    class FakeController:        # only the parts setup_windows uses
        prefs, win = {}, None
        def __init__(self): self.errors = []
        def save_prefs(self, update): pass
        def error(self, message): self.errors.append(message)

    fake = FakeController()
    appmod.Controller.setup_windows(fake)
    assert fake.errors and "could not finish the Windows setup" in fake.errors[0]     # the user is told
    assert opened == []                                                              # no half-done Windows page
    assert "pretend the registry refused" in (tmp_path / "error.log").read_text(encoding="utf-8")


# ----------------------------------------------------------------- started from the desktop icon (no console)
# The desktop icon and run_app.bat use pythonw.exe, which has no console: sys.stdout and sys.stderr are None.

def test_engine_settings_work_without_a_console(tmp_path, monkeypatch):
    from threatsift.api import create_app
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    engine_host.server_config(create_app(tmp_path), 8799)     # crashed here before (crash.log, 24 Oct 2026)


def test_error_log_works_without_a_console(tmp_path, monkeypatch):
    from threatsift_app.workers import log_error
    monkeypatch.setenv("THREATSIFT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sys, "stderr", None)
    try:
        raise ValueError("test error for the log")
    except ValueError:
        log_error(*sys.exc_info())
    assert "test error for the log" in (tmp_path / "error.log").read_text(encoding="utf-8")


# ----------------------------------------------------------------- turning protection on
STATS = {"window": 50, "counts": {"Safe": 0, "Suspicious": 0, "Malicious": 0},
         "by_type": {"URL": {"Safe": 0, "Suspicious": 0, "Malicious": 0}, "FILE": {"Safe": 0, "Suspicious": 0, "Malicious": 0}}}


def test_settings_offers_turn_on_only_where_windows_still_needs_it(monkeypatch):
    """The Turn on buttons moved from the dashboard into Settings > Protection (8 Dec 2026)."""
    from threatsift_app.pages import SettingsPage
    monkeypatch.setattr(intercept, "IS_WINDOWS", True)
    page = SettingsPage()
    clicks = []
    page.register_windows.connect(lambda: clicks.append("turn on"))
    page.load({"links": True}, {}, {"links": False})
    assert not page.turn_on["links"].isHidden()
    page.turn_on["links"].click()
    assert clicks == ["turn on"]
    page.load({"links": True}, {}, {"links": True})
    assert page.turn_on["links"].isHidden()                          # on now: no button
    page.load({"links": False}, {}, {"links": False})
    assert page.turn_on["links"].isHidden()                          # switched off: the user's choice
    assert set(page.turn_on) == {"links"}                            # files have no Turn on any more


def test_dashboard_has_no_protection_card():
    """Mustafa, 8 Dec 2026: the dashboard showed parts as working that were not; the list moved to Settings."""
    from threatsift_app.pages import Dashboard
    d = Dashboard()
    d.refresh(STATS, [])
    assert "Protection" not in label_texts(d) and not hasattr(d, "protection_card")


# Every row in Settings > Protection, in every state: the status must say what is REALLY happening.
WORKING_WIN = {"links": True, "autostart": True}
WORKING_SETTINGS = {"ai_enabled": True, "ai_model": {"loaded": True}, "vt_enabled": True, "vt_api_key_set": True}


def test_protection_status_on_only_when_it_really_works(monkeypatch):
    from threatsift_app.pages import ON, protection_status
    monkeypatch.setattr(intercept, "IS_WINDOWS", True)
    prefs = {"intercept_mode": "ask", "links": True}
    status = protection_status(prefs, WORKING_SETTINGS, WORKING_WIN)
    assert {k: v[0] for k, v in status.items()} == {k: ON for k in ("links", "ai", "vt", "startup")}


def test_protection_status_off_when_switched_off(monkeypatch):
    from threatsift_app.pages import OFF, protection_status
    monkeypatch.setattr(intercept, "IS_WINDOWS", True)
    prefs = {"intercept_mode": "ask", "links": False}
    settings = {**WORKING_SETTINGS, "ai_enabled": False, "vt_enabled": False}
    win = {**WORKING_WIN, "autostart": False}
    status = protection_status(prefs, settings, win)
    assert all(state == OFF for state, _ in status.values()), status


def test_protection_status_says_why_a_switched_on_part_is_not_working(monkeypatch):
    from threatsift_app.pages import NOT_WORKING, protection_status
    monkeypatch.setattr(intercept, "IS_WINDOWS", True)
    prefs = {"intercept_mode": "ask", "links": True}
    # Windows still sends links to another program; no key; no model
    win = {**WORKING_WIN, "links": False}
    settings = {**WORKING_SETTINGS, "vt_api_key_set": False, "ai_model": {"loaded": False}}
    status = protection_status(prefs, settings, win)
    for part in ("links", "ai", "vt"):
        assert status[part][0] == NOT_WORKING, part
    assert "Windows still opens links" in status["links"][1]
    assert "no API key" in status["vt"][1] and "could not be loaded" in status["ai"][1]
    # "When a link is opened: Off" stops links even with the switch on
    status = protection_status({**prefs, "intercept_mode": "off"}, WORKING_SETTINGS, WORKING_WIN)
    assert status["links"][0] == NOT_WORKING and "set to Off" in status["links"][1]


def test_virustotal_and_ai_switches_save_at_once():
    """Mustafa, 8 Dec 2026: he switched VirusTotal off and it stayed on, because the switch only counted when the
    key's Save button was clicked. Now each switch sends its new value straight away, and loading sends nothing."""
    from threatsift_app.pages import SettingsPage
    page = SettingsPage()
    vt, ai = [], []
    page.vt_switch.connect(vt.append); page.ai_switch.connect(ai.append)
    page.load({}, WORKING_SETTINGS, WORKING_WIN)
    assert page.vt_on.isChecked() and page.ai_on.isChecked() and vt == [] and ai == []
    page.vt_on.setChecked(False); page.ai_on.setChecked(False)
    assert vt == [False] and ai == [False]


def test_settings_rows_show_the_status_words(monkeypatch):
    from threatsift_app import theme
    from threatsift_app.pages import SettingsPage
    monkeypatch.setattr(intercept, "IS_WINDOWS", True)
    page = SettingsPage()
    page.load({"links": True}, {"vt_enabled": True, "vt_api_key_set": False, "ai_model": {"loaded": True}},
              {"links": False})
    assert page.state_words["links"].text().startswith("Not working yet")
    assert page.state_words["vt"].text().startswith("Not working") and not page.state_dots["vt"].pulse
    assert page.state_words["ai"].text().startswith("On") and page.state_dots["ai"].pulse
    assert page.state_dots["ai"].colour == theme.VERDICT["Safe"][0]                 # green = on
    assert page.state_dots["vt"].colour == theme.VERDICT["Suspicious"][0]           # amber = on but not working


def test_saved_times_are_shown_in_local_time():
    """The database keeps UTC; Malaysia is 8 hours ahead, so 19:07 on 8 Dec is 03:07 on 9 Dec there."""
    import datetime as dt
    malaysia = dt.timezone(dt.timedelta(hours=8))
    assert local_time("2026-12-08 19:07:58", malaysia) == "2026-12-09 03:07:58"
    assert local_time(None) is None and local_time("not a time") == "not a time"     # anything else is left alone


def label_texts(widget):
    return [lab.text() for lab in widget.findChildren(__import__("PyQt6.QtWidgets", fromlist=["QLabel"]).QLabel)]


def test_fake_site_is_never_labelled_real_website():
    """The scanned link's own site was labelled 'REAL WEBSITE' next to 'This link imitates Maybank' (24 Oct 2026)."""
    prompt = InterceptPrompt("URL", "https://www.maybnak2u.com.my/", "link_intercept", "maybnak2u.com.my")
    result = ResultDialog({**RESULT, "details": {"registered_domain": "maybnak2u.com.my",
                                                 "did_you_mean": "https://maybank2u.com.my"}}, can_open=True)
    for window in (prompt, result):
        texts = label_texts(window)
        assert "REAL WEBSITE" not in texts and "THIS LINK GOES TO" in texts


AI_MODELS = {"switched_on": True,
             "llm": {"name": "threatsift-llm", "running": True, "installed": True, "report_from": 0.9},
             "file": {"loaded": True, "dataset": "EMBER2024", "programs_train": 160000, "programs_test": 80000,
                      "accuracy": 0.9455, "false_alarm_rate": 0.0312, "report_from": 0.5},
             "backup": {"loaded": True, "dataset": "PhiUSIIL", "train_rows": 122662, "report_from": 0.5}}


def system_info(ai_models):
    return {"engine": {"version": "2.0.0", "address": "127.0.0.1:8765"},
            "database": {"type": "SQLite", "file": "C:\\data\\threatsift.db", "size_bytes": 40960,
                         "rows": {"scan_record": 1, "triggered_indicator": 1, "virustotal_cache": 0,
                                  "site_history": 0, "config_setting": 1},
                         "oldest_scan": None, "newest_scan": None, "virustotal_cache_fresh": 0,
                         "virustotal_cache_expired": 0, "scans_with_ai_points": 0, "average_ai_points": None},
            "ai_models": ai_models}


def test_system_page_shows_each_ai_model_and_whether_it_works():
    """9 Dec 2026 (Mustafa): the old 'Local AI model' and 'Built-in whitelist' cards are gone; one 'AI models'
    card says, for the LLM, the file AI and the backup model, whether each one is really working."""
    from threatsift_app.pages import SystemPage
    page = SystemPage()
    page.load(system_info(AI_MODELS))
    texts = " ".join(label_texts(page))
    assert "AI models" in texts and "Built-in whitelist" not in texts and "Local AI model" not in texts
    assert "Running in Ollama on this PC" in texts and "threatsift-llm" in texts
    assert "160,000 real Windows programs" in texts and "94.55%" in texts and "3.12%" in texts
    assert "122,662 website names" in texts and "only when the LLM cannot answer" in texts
    page.load(system_info({**AI_MODELS, "llm": {**AI_MODELS["llm"], "running": False, "installed": False}}))
    texts = " ".join(label_texts(page))
    assert "Not running: start Ollama" in texts
    page.load(system_info({**AI_MODELS, "llm": {**AI_MODELS["llm"], "installed": False}}))
    assert "threatsift-llm is not installed" in " ".join(label_texts(page))
    page.load(system_info({**AI_MODELS, "switched_on": False}))
    assert "Switched off in Settings" in " ".join(label_texts(page))


def test_system_page_shows_database_and_model():
    from threatsift_app.pages import SystemPage
    page = SystemPage()
    page.load({"engine": {"version": "2.0.0", "address": "127.0.0.1:8765"},
               "database": {"type": "SQLite", "file": "C:\\data\\threatsift.db", "size_bytes": 40960,
                            "rows": {"scan_record": 11, "triggered_indicator": 25, "virustotal_cache": 4,
                                     "site_history": 0, "config_setting": 3},
                            "oldest_scan": "2026-10-23T00:14:33Z", "newest_scan": "2026-10-24T04:11:02Z",
                            "virustotal_cache_fresh": 3, "virustotal_cache_expired": 1,
                            "scans_with_ai_points": 7, "average_ai_points": 2.2},
               "ai_models": AI_MODELS})
    texts = " ".join(label_texts(page))
    assert "40 KB" in texts and "given in 7 of 11 scans, on average +2.2" in texts
    # the engine status moved here from the sidebar (7 Dec 2026): it is the first card, with the green dot
    assert "Running on this PC" in texts and "127.0.0.1:8765 (this PC only" in texts
    from threatsift_app.widgets import PulseDot
    assert page.engine_grid.itemAt(0).widget().findChild(PulseDot) is not None
    from PyQt6.QtWidgets import QScrollArea
    first_card = page.findChild(QScrollArea).widget().layout().itemAt(0).widget()
    assert "Engine" in label_texts(first_card)
    assert "3 kept, 1 older than 24 hours" in texts


def test_system_page_scoring_whitelist_and_table_viewer():
    from threatsift_app.pages import SystemPage
    page = SystemPage()
    asked = []
    page.table_wanted.connect(asked.append)
    page.load({"engine": {"version": "2.0.0", "address": "127.0.0.1:8765"},
               "database": {"type": "SQLite", "file": "C:\\data\\threatsift.db", "size_bytes": 40960,
                            "rows": {"scan_record": 1, "triggered_indicator": 1, "virustotal_cache": 0,
                                     "site_history": 0, "config_setting": 1},
                            "oldest_scan": None, "newest_scan": None, "virustotal_cache_fresh": 0,
                            "virustotal_cache_expired": 0, "scans_with_ai_points": 0, "average_ai_points": None},
               "ai_models": AI_MODELS,
               "scoring": {"safe_below": 3.0, "malicious_from": 7.0, "max": 10.0, "ai_max": 3.0,
                           "ai_from": 0.9, "file_ai_from": 0.5,
                           "vt_one": 1.5, "vt_from": 2, "vt_up_to": 15,
                           "rules": [{"name": "RAW_IP_HOST", "weight": 3.0, "kind": "link",
                                      "text": "The link uses a number address (IP) instead of a website name"},
                                     {"name": "DOUBLE_EXTENSION", "weight": 4.0, "kind": "file",
                                      "text": "The file name hides its real type (e.g. invoice.pdf.exe)"}]}})
    texts = " ".join(label_texts(page))
    assert "+3.0" in texts and "+4.0" in texts and "up to +3.0" in texts and "Malicious 7 and above" in texts
    assert "90%" in texts and "Windows programs" in texts and "links only" not in texts
    assert asked == ["scan_record"]                     # the viewer asks for its rows after each refresh
    page.show_table({"table": "scan_record", "columns": ["scan_id", "target_value", "ai_score"],
                     "rows": [["a1", "x" * 300, None]], "total": 5})
    assert page.data.rowCount() == 1 and page.data.columnCount() == 3
    assert page.data.item(0, 1).text().endswith("…") and len(page.data.item(0, 1).toolTip()) == 300
    assert page.data.item(0, 2).text() == "—"
    assert "5 rows, showing the newest 1" in page.data_note.text()
    # times are saved in UTC; the viewer shows them in this PC's time (Mustafa, 9 Dec 2026)
    page.show_table({"table": "scan_record", "columns": ["scan_id", "created_at"], "time_columns": ["created_at"],
                     "rows": [["a1", "2026-12-08 19:07:58"]], "total": 1})
    assert page.data.item(0, 1).text() == local_time("2026-12-08 19:07:58")
    assert "your PC's time" in page.data_note.text()
    page.table_pick.buttons["config_setting"].click()
    assert asked[-1] == "config_setting"
    page.show_table({"table": "scan_record", "columns": ["x"], "rows": [], "total": 0})   # late answer: ignored
    assert page.data.columnCount() == 2                 # still the last table shown (scan_id, created_at)


def test_start_question_only_when_links_are_wanted_but_not_on(monkeypatch):
    from threatsift_app import app as appmod
    monkeypatch.setattr(appmod.intercept, "IS_WINDOWS", True)
    assert appmod.should_offer_setup({"links": True}, {"links": False})
    assert not appmod.should_offer_setup({"links": True}, {"links": True})                       # already on
    assert not appmod.should_offer_setup({"links": False}, {"links": False})                     # off in Settings
    assert not appmod.should_offer_setup({"links": True, "ask_setup": False}, {"links": False})  # don't ask again


def test_start_question_buttons(monkeypatch):
    from threatsift_app import app as appmod

    def answer(box):             # instead of waiting for the user: tick "Don't ask again", click "Turn on now"
        box.checkBox().setChecked(True)
        next(b for b in box.buttons() if b.text() == "Turn on now").click()
        return 0

    class FakeController:        # only the parts offer_setup uses
        win = None
        def __init__(self): self.calls = []
        def save_prefs(self, update): self.calls.append(("save", update))
        def setup_windows(self): self.calls.append(("setup",))

    monkeypatch.setattr(appmod.QMessageBox, "exec", answer)
    fake = FakeController()
    appmod.Controller.offer_setup(fake)
    assert fake.calls == [("save", {"ask_setup": False}), ("setup",)]


# ----------------------------------------------------------------- dialogs
RESULT = {"scan_id": "x", "target": "http://paypal.com.secure.account.example.net/login", "score": 8.6,
          "verdict": "Malicious", "details": {"registered_domain": "example.net"},
          "virustotal": {"status": "disabled", "message": "VirusTotal check is turned off."},
          "indicators": [{"name": "BRAND_IN_SUBDOMAIN", "category": "URL Domain", "weight": 2.5,
                          "description": "mentions paypal", "evidence": "paypal"}]}


def test_headline_uses_proper_brand_name():
    assert headline(RESULT) == "This link pretends to be PayPal"
    assert headline({**RESULT, "verdict": "Safe", "indicators": []}) == "No warning signs found"


def test_headline_prefers_a_rule_over_the_ai_opinion():
    ai = {"name": "AI_MODEL_RISK", "category": "AI model", "weight": 2.7, "description": "", "evidence": ""}
    assert headline({**RESULT, "indicators": [ai] + RESULT["indicators"]}) == "This link pretends to be PayPal"
    assert headline({**RESULT, "verdict": "Suspicious", "indicators": [ai]}) == "This website name looks like phishing"


def test_registered_domain_is_highlighted_and_escaped():
    out = split_domain("http://a.example.net/<x>", "example.net")
    assert "&lt;x&gt;" in out and "font-weight:700'>example.net</span>" in out


def test_result_dialog_buttons_depend_on_context():
    texts = lambda d: {b.text() for b in d.findChildren(__import__("PyQt6.QtWidgets", fromlist=["QPushButton"]).QPushButton)}
    assert "Don't open it (recommended)" in texts(ResultDialog(RESULT, can_open=True))
    assert "Close" in texts(ResultDialog(RESULT, can_open=False))
    safe = {**RESULT, "verdict": "Safe", "score": 0.0, "indicators": []}
    assert "Open" in texts(ResultDialog(safe, can_open=True))


def test_prompt_records_choice():
    p = InterceptPrompt("URL", RESULT["target"], "link_intercept", "example.net")
    p._done(InterceptPrompt.SCAN)
    assert p.choice == "scan"


def test_result_window_has_no_view_safely_button():
    from PyQt6.QtWidgets import QPushButton
    for can_open in (True, False):
        texts = [b.text() for b in ResultDialog(RESULT, can_open).findChildren(QPushButton)]
        assert "View safely" not in texts


def test_main_window_pages_without_safe_view():
    from threatsift_app import app as appmod
    assert not hasattr(appmod, "SafeViewPage")
    import threatsift_app.pages as pages
    assert not hasattr(pages, "SafeViewPage") and not hasattr(pages, "hexdump")


def test_history_csv_export(tmp_path):
    import csv
    from threatsift_app.pages import CSV_COLUMNS, write_history_csv
    rows = [{"scan_id": "s1", "target_type": "URL", "target": "https://www.maybnak2u.com.my/", "score": 5.7,
             "verdict": "Suspicious", "source": "qr", "user_action": "cancelled", "vt_status": "disabled",
             "ai_points": 2.2, "created_at": "2026-11-24T07:58:01.123456Z",
             "reasons": [{"name": "LOOKALIKE_DOMAIN", "weight": 3.0}, {"name": "FIRST_TIME_SITE", "weight": 0.5}]},
            {"scan_id": "s2", "target_type": "FILE", "target": "=HYPERLINK(\"x\")", "score": 0.0, "verdict": "Safe",
             "source": "manual", "user_action": None, "vt_status": "disabled", "ai_points": None,
             "created_at": "2026-11-24T08:00:00Z", "reasons": []}]
    out = tmp_path / "scans.csv"
    write_history_csv(rows, str(out))
    got = list(csv.reader(out.open(encoding="utf-8-sig")))
    assert got[0] == CSV_COLUMNS and len(got) == 3
    first = dict(zip(CSV_COLUMNS, got[1]))
    assert first["when (UTC)"] == "2026-11-24 07:58:01" and first["score"] == "5.7"
    assert first["reasons"] == "LOOKALIKE_DOMAIN (+3.0); FIRST_TIME_SITE (+0.5)"
    assert first["came from"] == "Link · QR code" and first["you chose"] == "Didn't open" and first["AI points"] == "2.2"
    second = dict(zip(CSV_COLUMNS, got[2]))
    assert second["link or file"].startswith("'=")          # Excel shows it as text, never runs it as a formula
    assert second["you chose"] == "—" and second["AI points"] == ""


# ----------------------------------------------------------------- end-to-end controller flow
def test_controller_flow_auto_and_ask(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATSIFT_DATA_DIR", str(tmp_path))
    from threatsift_app import app as appmod, dialogs
    from threatsift_app.client import EngineClient
    from threatsift_app.engine_host import EngineHost
    host = EngineHost(8823)
    assert host.start()
    try:
        client = EngineClient(host.base_url)
        opened, shown = [], []
        monkeypatch.setattr(appmod.intercept, "open_url", lambda url, prev: opened.append(url))

        class FakeResult:
            OPEN, CANCEL, CLOSE, OFFICIAL = "open", "cancel", "close", "official"
            def __init__(self, result, can_open, **_):
                shown.append(result["verdict"]); self.choice = "cancel"
            def raise_(self): pass
            def activateWindow(self): pass
            def exec(self): return 0
        monkeypatch.setattr(appmod, "ResultDialog", FakeResult)
        jobs = track_jobs(monkeypatch, appmod)
        ctl = appmod.Controller(client, show_window=False)
        ctl.save_prefs({"intercept_mode": "auto"})          # the same path the Settings page uses
        pump_until(lambda: ctl.prefs.get("intercept_mode") == "auto")

        ctl.handle("URL", "https://www.wikipedia.org", "link_intercept")      # safe -> opens, no dialog
        ctl.handle("URL", "http://paypal.com.secure.account.example.net/login/verify", "link_intercept")
        pump_until(lambda: opened and shown)
        assert opened == ["https://www.wikipedia.org"]
        assert shown == ["Malicious"]
        pump_until(lambda: all(h["user_action"] for h in client.history()))
        hist = {h["target"]: h["user_action"] for h in client.history()}
        assert hist["https://www.wikipedia.org"] == "opened"
        assert hist["http://paypal.com.secure.account.example.net/login/verify"] == "cancelled"
        close_controller(ctl, jobs)
    finally:
        host.stop()


def test_go_to_real_site_works_from_history(tmp_path, monkeypatch):
    """Regression (24 Nov 2026): a result opened from Scan history ignored "Go to the real site", so the
    window closed and nothing opened. It must open the real site, and leave the saved choice unchanged."""
    monkeypatch.setenv("THREATSIFT_DATA_DIR", str(tmp_path))
    from threatsift_app import app as appmod
    from threatsift_app.client import EngineClient
    from threatsift_app.engine_host import EngineHost
    host = EngineHost(8829)
    assert host.start()
    try:
        client = EngineClient(host.base_url)
        opened, shown = [], []
        monkeypatch.setattr(appmod.intercept, "open_url", lambda url, prev: opened.append(url))

        class FakeResult:                    # the user presses "Go to the real site"
            OPEN, CANCEL, CLOSE, OFFICIAL = "open", "cancel", "close", "official"
            def __init__(self, result, can_open, **_):
                shown.append(can_open); self.choice = "official"
                self.official_url = result["details"].get("did_you_mean")
            def exec(self): return 0
        monkeypatch.setattr(appmod, "ResultDialog", FakeResult)
        jobs = track_jobs(monkeypatch, appmod)
        ctl = appmod.Controller(client, show_window=False)
        scan = client.scan_url("https://www.maybnak2u.com.my/", "manual")
        ctl.show_history_item(scan["scan_id"])                 # double-click in Scan history
        pump_until(lambda: opened)
        assert shown == [False] and opened == ["https://maybank2u.com.my"]
        assert client.history()[0]["user_action"] is None      # the saved scan is not changed
        close_controller(ctl, jobs)
    finally:
        host.stop()


HOLD_LOCK = """
import sys, time
sys.path.insert(0, r'{desktop}')
from pathlib import Path
from threatsift_app.app import claim_only_copy
lock = claim_only_copy(Path(r'{folder}'))
print('GOT' if lock else 'BUSY', flush=True)
time.sleep({hold})
"""


def test_only_one_copy_starts_when_two_start_together(tmp_path):
    """25 Nov 2026: the desktop icon was double-clicked twice and two copies ran (two tray icons, the Downloads
    check twice). Two programs started at the same moment: exactly one may get the lock."""
    import subprocess
    desktop = Path(__file__).resolve().parents[1] / "desktop"
    code = HOLD_LOCK.format(desktop=desktop, folder=tmp_path, hold=3)
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen"}
    both = [subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, env=env)
            for _ in range(2)]
    answers = sorted(p.communicate(timeout=60)[0].strip() for p in both)
    assert answers == ["BUSY", "GOT"]


def test_lock_of_a_crashed_copy_is_taken_over(tmp_path):
    """A copy that crashed (or was ended in Task Manager) must not block ThreatSift from starting again."""
    import subprocess
    from threatsift_app.app import claim_only_copy
    desktop = Path(__file__).resolve().parents[1] / "desktop"
    code = HOLD_LOCK.format(desktop=desktop, folder=tmp_path, hold=0) + "import os; os._exit(1)\n"  # no unlock
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                         env={**os.environ, "QT_QPA_PLATFORM": "offscreen"})
    assert out.stdout.strip() == "GOT" and (tmp_path / "running.lock").exists()
    lock = claim_only_copy(tmp_path)
    assert lock is not None
    assert claim_only_copy(tmp_path) is None            # while this test holds it, nobody else gets it
    lock.unlock()


def test_app_imports_without_test_paths():
    """The launcher only adds desktop/ to the path; the app must find the engine by itself."""
    import subprocess
    desktop = Path(__file__).resolve().parents[1] / "desktop"
    code = f"import sys; sys.path[:] = [p for p in sys.path if 'backend' not in p]; sys.path.insert(0, r'{desktop}'); import threatsift_app.app"
    out = subprocess.run([sys.executable, "-c", code], cwd=desktop, capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": "", "QT_QPA_PLATFORM": "offscreen"})
    assert out.returncode == 0, out.stderr


def test_dashboard_fits_a_small_window():
    """25 Nov 2026: in a small window the dashboard was cut off on the right, because the page could not get
    narrower than about 1,366 px. Narrow: the cards go one under the other and the page fits; wide: as before."""
    from PyQt6.QtWidgets import QBoxLayout, QScrollArea
    from threatsift_app.pages import Dashboard
    d = Dashboard()
    page = d.findChild(QScrollArea).widget()
    d._fit_width(600)
    QApplication.processEvents()
    assert d.wide is False and page.minimumSizeHint().width() < 600
    assert d.drop_lay.direction() == QBoxLayout.Direction.TopToBottom
    d._fit_width(1300)
    assert d.wide is True
    assert d.drop_lay.direction() == QBoxLayout.Direction.LeftToRight


def test_sizes_follow_the_template():
    """30 Nov 2026 redesign (dashboard-3 template): buttons, text boxes and sidebar items are h-8 (32 px) and a
    badge is h-5 (20 px), as in the template's code."""
    from PyQt6.QtWidgets import QLineEdit, QPushButton, QVBoxLayout, QWidget
    from threatsift_app import theme
    from threatsift_app.widgets import VerdictPill
    box = QWidget(); box.setStyleSheet(theme.QSS); lay = QVBoxLayout(box)
    button, edit, nav, pill = QPushButton("Scan link"), QLineEdit(), QPushButton("History"), VerdictPill("Safe", 1.0)
    nav.setObjectName("nav")
    for w in (button, edit, nav, pill):
        lay.addWidget(w)
    box.show(); QApplication.processEvents()
    assert button.height() == edit.height() == nav.height() == theme.CONTROL_H == 32
    assert pill.height() == 20
    box.close()


def test_switch_is_a_checkbox_with_a_sliding_knob():
    """The Settings switches must keep working exactly like the tick boxes they replaced."""
    from threatsift_app.widgets import Switch
    s = Switch(); got = []
    s.toggled.connect(got.append)
    s.setChecked(True)                       # not on screen yet: the knob jumps straight to "on"
    assert s.isChecked() and s.pos_ == 1.0 and got == [True]
    s.show(); s.click(); QApplication.processEvents()
    assert not s.isChecked() and got == [True, False]
    s.close()


def test_sidebar_collapses_to_icons_and_back():
    from unittest.mock import MagicMock
    from threatsift_app import theme
    from threatsift_app.app import MainWindow
    ctl = MagicMock(); ctl.client.base_url = "http://127.0.0.1:8765"
    win = MainWindow(ctl)
    win.toggle_sidebar()
    win.side_anim.setCurrentTime(win.side_anim.duration())       # jump to the end of the 200 ms animation
    assert win.side.width() == theme.SIDEBAR_ICONS_W
    assert all(b.text() == "" and b.toolTip() for b in win.nav.buttons()) and win.find.isHidden()
    win.toggle_sidebar()
    win.side_anim.setCurrentTime(win.side_anim.duration())
    assert win.side.width() == theme.SIDEBAR_W and [b.text() for b in win.nav.buttons()] == win.pages


def test_dashboard_placeholders_go_when_data_arrives():
    from threatsift_app.pages import Dashboard
    from threatsift_app.widgets import Skeleton
    d = Dashboard()
    assert d.findChildren(Skeleton)                                  # pulsing placeholders while loading
    d.refresh({"window": 50, "counts": {}, "by_type": {}}, [])   # no scans yet
    assert all(s.isHidden() for s in d.findChildren(Skeleton))       # gone, even with no scans at all
    assert "No scans yet. Paste a link or drop a file to start." in label_texts(d)


def test_history_fits_a_small_window():
    """30 Nov 2026 (redesign): in a small window the History search box and last columns were cut off on the
    right. Narrow: tabs and search go on a second row and "You chose" is hidden; wide: one row, all columns."""
    from PyQt6.QtGui import QFontDatabase
    from PyQt6.QtWidgets import QBoxLayout, QScrollArea
    from threatsift_app import theme
    from threatsift_app.pages import HistoryPage
    for f in (Path(__file__).resolve().parents[1] / "desktop/threatsift_app/fonts").glob("*.ttf"):
        QFontDatabase.addApplicationFont(str(f))           # measure with the app's real fonts and styles,
    h = HistoryPage(); h.setStyleSheet(theme.QSS)          # set on this page only, so other tests are not affected
    h.set_rows([{"scan_id": "1", "target": "https://forms.cloud.microsoft/pages/responsepage.aspx?id=" + "x" * 80,
                 "target_type": "URL", "verdict": "Suspicious", "score": 3.1, "source": "link_intercept",
                 "user_action": "cancelled", "created_at": "2026-11-28T00:00:00Z"}])
    page = h.findChild(QScrollArea).widget()
    # shown and resized like a real window: Qt only re-measures nested layouts for a visible window
    h.resize(600, 800); h.show()
    for _ in range(3):
        QApplication.processEvents()
    assert h.bar.direction() == QBoxLayout.Direction.TopToBottom and h.table.isColumnHidden(3)
    assert page.minimumSizeHint().width() < 600
    h.resize(1300, 800)
    QApplication.processEvents()
    assert h.bar.direction() == QBoxLayout.Direction.LeftToRight and not h.table.isColumnHidden(3)
    h.close()


def test_settings_shows_a_saved_virustotal_key_is_kept():
    """Mustafa (25 Nov 2026) thought the key was deleted: the box is empty after a restart. The box must say a key
    is saved, Save must empty the box, and saving with an empty box must not send a key (the saved one stays)."""
    from threatsift_app.pages import SettingsPage
    page = SettingsPage()
    page.load({}, {"vt_api_key_set": True}, {})
    assert "saved" in page.key.placeholderText().lower() and page.key.text() == ""
    page.load({}, {"vt_api_key_set": False}, {})
    assert "saved" not in page.key.placeholderText().lower()
    got = []
    page.vt_save.connect(lambda on, key: got.append((on, key)))
    page.key.setText("  new-test-key  ")
    page._save_vt()
    page._save_vt()                                    # pressed again with the box now empty
    assert got == [(False, "new-test-key"), (False, "")] and page.key.text() == ""


def test_settings_has_start_with_windows_option():
    from threatsift_app.pages import SettingsPage
    page = SettingsPage()
    got = []
    page.autostart.connect(got.append)
    page.load({}, {}, {"autostart": True})
    assert page.startup.isChecked() and got == []       # loading must not re-trigger the registry write
    page.startup.setChecked(False)
    assert got == [False]


def test_icon_file_exists_for_shortcut():
    assert (Path(__file__).resolve().parents[1] / "desktop" / "ThreatSift.ico").exists()


def test_activity_graph_switches_between_links_and_files():
    from threatsift_app.pages import Dashboard
    d = Dashboard()
    stats = {"window": 50, "counts": {"Safe": 3, "Suspicious": 1, "Malicious": 1},
             "by_type": {"URL": {"Safe": 2, "Suspicious": 0, "Malicious": 1}, "FILE": {"Safe": 1, "Suspicious": 1, "Malicious": 0}}}
    d.refresh(stats, [])
    assert d.graph.counts == stats["counts"] and d.tabs.buttons["URL"].text().endswith("3")
    d.tabs.buttons["FILE"].click()
    assert d.graph.counts == stats["by_type"]["FILE"] and d.total._value == 2


def test_graph_bar_click_filters_history():
    from threatsift_app.pages import HistoryPage
    h = HistoryPage()
    rows = [{"scan_id": str(i), "target": t, "target_type": k, "verdict": v, "score": 1, "source": "manual",
             "user_action": None, "created_at": "2026-10-23T00:00:00Z"}
            for i, (t, k, v) in enumerate([("a.com", "URL", "Malicious"), ("b.exe", "FILE", "Malicious"), ("c.com", "URL", "Safe")])]
    h.set_rows(rows)
    h.set_filter("Malicious", "URL")
    assert h.table.rowCount() == 1 and h.table.item(0, 1).text() == "a.com"


@pytest.mark.parametrize("score, safe, suspicious, malicious, active", [
    (0.5, 0.5 / 3, 0.0, 0.0, "Safe"),
    (5.7, 1.0, 2.7 / 4, 0.0, "Suspicious"),
    (8.6, 1.0, 1.0, 1.6 / 3, "Malicious"),
    (10.0, 1.0, 1.0, 1.0, "Malicious")])
def test_score_bars_fill_safe_then_suspicious_then_malicious(score, safe, suspicious, malicious, active):
    from threatsift_app.widgets import ScoreBars
    bars = ScoreBars()
    bars.set_value(score)
    got = [bars.fill(n) for n in ("Safe", "Suspicious", "Malicious")]
    assert got == pytest.approx([safe, suspicious, malicious]) and bars.active() == active


@pytest.mark.parametrize("score, colour_name", [(7.0, "Malicious"), (3.0, "Suspicious"), (0.0, "Safe")])
def test_verdict_bar_is_never_drawn_empty(score, colour_name):
    # invoice.zip scored exactly 7.0 (Malicious) and its red bar was empty.
    from PyQt6.QtGui import QColor
    from threatsift_app import theme
    from threatsift_app.widgets import ScoreBars
    bars = ScoreBars(); bars.resize(540, bars.height()); bars.set_value(score)
    img = bars.grab().toImage()
    space = bars.bar_space([n for n, _, _ in ScoreBars.BANDS].index(colour_name))
    x = int(space.center().x())
    bottom = space.bottom() - 5                          # just above the bottom of the bar
    pixel = QColor(img.pixel(int(x * img.width() / bars.width()), int(bottom * img.height() / bars.height())))
    want = QColor(theme.VERDICT[colour_name][0])
    assert abs(pixel.red() - want.red()) < 40 and abs(pixel.green() - want.green()) < 40


def test_result_window_bars_end_at_the_score():
    d = ResultDialog(RESULT, can_open=False)
    d.ring.set(RESULT["score"], RESULT["verdict"])          # jump to the end of the count-up
    assert d.scale.value == RESULT["score"] and d.scale.active() == RESULT["verdict"]


def test_fade_in_removes_its_effect_when_done():
    # A reason card that kept its opacity effect showed as an empty gap after scrolling the result window.
    from PyQt6.QtWidgets import QWidget
    from threatsift_app.widgets import fade_in
    w = QWidget(); w.show()
    fade_in(w, delay_ms=50, ms=60)
    assert w.graphicsEffect() is not None              # fading
    pump(0.5)
    assert w.graphicsEffect() is None                  # painted as a normal widget again
    w.close()


def test_selected_table_row_has_its_own_colours():
    # Without these rules Windows 11 drew faded text and pink bars on the clicked history row.
    from threatsift_app.theme import QSS, TEXT
    assert "QTableWidget::item:selected" in QSS and f"color: {TEXT}" in QSS.split("::item:selected")[1].split("}")[0]
    assert "outline: 0" in QSS                                       # no white focus box around one cell


def test_result_dialog_escape_means_dont_open():
    d = ResultDialog(RESULT, can_open=True)
    d.reject()
    assert d.choice == "cancel"


def test_closing_result_window_before_animations_finish_is_safe():
    """Regression: a delayed fade-in must not fire on a window that was already closed."""
    import gc
    from PyQt6 import sip
    d = ResultDialog(RESULT, can_open=True)
    d.show(); pump(0.05)
    d.close(); sip.delete(d); gc.collect()
    pump(0.8)          # the reasons' fade-in timers would have fired here


def test_scan_qr_button_and_pasted_qr_picture(tmp_path, monkeypatch):
    """The "Scan QR code" button and Ctrl+V: the link inside the QR code is checked, a pasted picture's
    temporary file is deleted afterwards, and a picture without a QR code gives a clear message."""
    cv2 = pytest.importorskip("cv2")
    np = pytest.importorskip("numpy")
    monkeypatch.setenv("THREATSIFT_DATA_DIR", str(tmp_path))
    from PyQt6.QtGui import QImage
    from threatsift_app import app as appmod
    from threatsift_app.client import EngineClient
    from threatsift_app.engine_host import EngineHost

    qr = cv2.resize(cv2.QRCodeEncoder.create().encode("https://rnaybank2u.com.my/login"), None, fx=8, fy=8,
                    interpolation=cv2.INTER_NEAREST)
    qr = cv2.copyMakeBorder(qr, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    pic = tmp_path / "poster.png"; cv2.imencode(".png", qr)[1].tofile(str(pic))
    blank = tmp_path / "blank.png"; cv2.imencode(".png", np.full((200, 200, 3), 255, np.uint8))[1].tofile(str(blank))

    host = EngineHost(8827)
    assert host.start()
    try:
        shown, errors = [], []

        class FakeResult:
            OPEN, CANCEL, CLOSE, OFFICIAL = "open", "cancel", "close", "official"
            def __init__(self, result, can_open, **_):
                shown.append(result); self.choice = "close"
            def raise_(self): pass
            def activateWindow(self): pass
            def exec(self): return 0
        monkeypatch.setattr(appmod, "ResultDialog", FakeResult)
        jobs = track_jobs(monkeypatch, appmod)
        ctl = appmod.Controller(EngineClient(host.base_url), show_window=False)
        ctl.error = errors.append

        assert ctl.win.dashboard.qr_button.text() == "Scan QR code"
        ctl.win.dashboard.scan_qr.emit(str(pic))                       # what the button sends
        pump_until(lambda: shown)
        assert shown[-1]["target"] == "https://rnaybank2u.com.my/login"
        assert shown[-1]["details"]["found_in_qr"] == "poster.png" and pic.exists()   # the user's own file stays

        QApplication.clipboard().setImage(QImage(str(pic)))            # a copied picture, then Ctrl+V
        made = []
        real_mkdtemp = __import__("tempfile").mkdtemp
        monkeypatch.setattr("tempfile.mkdtemp", lambda **kw: made.append(real_mkdtemp(**kw)) or made[-1])
        ctl.paste_qr()
        pump_until(lambda: len(shown) == 2)
        assert shown[-1]["target"] == "https://rnaybank2u.com.my/login"
        assert shown[-1]["details"]["found_in_qr"] == "pasted QR picture.png"
        assert made and not Path(made[0]).exists()                     # the temporary copy was deleted
        assert EngineClient(host.base_url).history()[0]["source"] == "qr"

        ctl.scan_qr_picture(str(blank))
        pump_until(lambda: errors)
        assert "No QR code" in errors[-1] and len(shown) == 2
        close_controller(ctl, jobs)
    finally:
        host.stop()


def test_ctrl_v_in_link_box_sends_a_picture_to_the_qr_check_but_keeps_text():
    # The link box has the focus when the window opens; Ctrl+V of a copied picture there did nothing.
    from PyQt6.QtCore import Qt as QtCore_Qt
    from PyQt6.QtGui import QImage
    from PyQt6.QtTest import QTest
    from threatsift_app.pages import Dashboard
    d = Dashboard(); d.show(); d.url.setFocus(); pump(0.05)
    got = []
    d.paste_picture.connect(lambda: got.append("picture"))
    img = QImage(40, 40, QImage.Format.Format_RGB32); img.fill(0xFFFFFF)
    QApplication.clipboard().setImage(img)
    QTest.keyClick(d.url, QtCore_Qt.Key.Key_V, QtCore_Qt.KeyboardModifier.ControlModifier)
    assert got == ["picture"] and d.url.text() == ""
    QApplication.clipboard().setText("https://example.com")
    QTest.keyClick(d.url, QtCore_Qt.Key.Key_V, QtCore_Qt.KeyboardModifier.ControlModifier)
    assert got == ["picture"] and d.url.text() == "https://example.com"       # text is pasted as normal
    d.close()


def test_client_image_without_qr_falls_back_to_a_file_check(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATSIFT_DATA_DIR", str(tmp_path))
    from threatsift_app.client import EngineClient
    from threatsift_app.engine_host import EngineHost
    pic = tmp_path / "holiday.png"
    pic.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)        # a picture with no QR code in it
    host = EngineHost(8826)
    assert host.start()
    try:
        client = EngineClient(host.base_url)
        r = client.scan_image(str(pic))
        assert r["target_type"] == "FILE" and r["target"] == "holiday.png"
        assert "evidence report" in client.report_html(r["scan_id"])
    finally:
        host.stop()


def test_links_switched_off_pass_straight_through(monkeypatch):
    """Settings > Protection, 8 Dec 2026: with Links switched off, a link Windows still sends to ThreatSift opens in
    the browser at once: no question, no scan. Switched on, it is stopped as before."""
    from threatsift_app import app as appmod
    ctl = appmod.Controller.__new__(appmod.Controller)        # only the parts handle() needs, no window or engine
    ctl._busy = set()
    opened, asked = [], []
    ctl._open = lambda kind, target, result: opened.append(target)

    class FakePrompt:                                         # stands for the "Scan / Open / Cancel" question
        OPEN, CANCEL = "open", "cancel"
        def __init__(self, kind, target, *_):
            asked.append(target); self.choice, self.always_scan = "cancel", False
        def raise_(self): pass
        def activateWindow(self): pass
        def exec(self): return 0
    monkeypatch.setattr(appmod, "InterceptPrompt", FakePrompt)
    ctl.prefs = {"intercept_mode": "ask", "links": False}
    ctl.handle("URL", "https://example.com/", "link_intercept")
    assert opened == ["https://example.com/"] and asked == []
    ctl.prefs = {"intercept_mode": "ask", "links": True}
    ctl.handle("URL", "https://example.com/", "link_intercept")
    assert asked == ["https://example.com/"] and len(opened) == 1      # stopped and asked, not opened


def test_activity_graph_rows_open_their_verdict():
    """8 Dec 2026: the Activity graph is three horizontal rows (Safe, Suspicious, Malicious). A click on a row opens
    that row's scans; a row with no scans does nothing."""
    from PyQt6.QtCore import QPoint, QPointF, Qt
    from PyQt6.QtGui import QMouseEvent
    from threatsift_app.widgets import ActivityGraph
    g = ActivityGraph(); g.resize(600, 240)
    g.set_counts({"Safe": 5, "Suspicious": 2, "Malicious": 0})
    got = []
    g.bar_clicked.connect(got.append)
    for i in range(3):
        y = g._row_top(i) + g.LABEL_H + g.BAR_H / 2                   # the middle of row i's bar
        g.mousePressEvent(QMouseEvent(QMouseEvent.Type.MouseButtonPress, QPointF(100, y),
                                      QPointF(g.mapToGlobal(QPoint(100, int(y)))), Qt.MouseButton.LeftButton,
                                      Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier))
    assert got == ["Safe", "Suspicious"]                               # Malicious has 0 scans: no click
    assert g._row_top(2) + g.ROW_H <= g.height()                        # the last row fits inside the widget


def test_score_bars_stand_together_on_the_base_line():
    """8 Dec 2026: the result window's bars are drawn like a bar-chart icon: three thick bars close together,
    all inside the window, standing on the same line."""
    from threatsift_app.widgets import ScoreBars
    bars = ScoreBars(); bars.resize(540, bars.height())
    spaces = [bars.bar_space(i) for i in range(3)]
    assert spaces[0].left() > 0 and spaces[2].right() < bars.width()
    assert len({round(s.bottom(), 3) for s in spaces}) == 1                       # one base line
    assert all(spaces[i + 1].left() - spaces[i].right() < spaces[i].width() for i in range(2))   # close together


# --- VirusTotal's full answer in the result window (Mustafa, 8 Dec 2026) ------------------------------------
from PyQt6.QtWidgets import QPushButton  # noqa: E402
VT_ANSWER = {"status": "used", "malicious": 2, "suspicious": 1, "harmless": 1, "undetected": 2, "engines": 6,
             "message": "Checked with VirusTotal.",
             "flagged": [{"engine": "ESET", "category": "malicious", "label": "phishing site"},
                         {"engine": "Kaspersky", "category": "malicious", "label": "phishing"},
                         {"engine": "Sophos", "category": "suspicious", "label": "suspicious"}]}


def all_text(widget):
    from PyQt6.QtWidgets import QLabel
    return " ".join(l.text() for l in widget.findChildren(QLabel))


def test_virustotal_answer_is_drawn_as_a_chart_with_plain_words():
    from threatsift_app.widgets import VTChart
    dlg = ResultDialog({**RESULT, "virustotal": VT_ANSWER}, can_open=False)
    chart = dlg.findChild(VTChart)
    assert [(name, n) for name, n, _ in chart.rows] == [("Dangerous", 2), ("Suspicious", 1), ("Safe", 1),
                                                         ("No opinion", 2)]
    words = all_text(dlg)
    assert "2 of 6 security companies on VirusTotal say this is dangerous" in words
    assert "ESET" in words and "Kaspersky" in words and "phishing" in words


def test_unknown_link_is_sent_to_virustotal_and_the_window_updates():
    from threatsift_app.widgets import VTChart
    asked = []
    unknown = {**RESULT, "score": 2.5, "verdict": "Safe",
               "virustotal": {"status": "not_found", "message": "VirusTotal has no record of this item."}}
    dlg = ResultDialog(unknown, can_open=True, on_virustotal=lambda upload, done, fail: asked.append((upload, done)))
    assert asked and asked[0][0] is False                       # asked at once, without a click
    assert "sent it to VirusTotal" in all_text(dlg)
    vt_reason = {"name": "VT_MALICIOUS_COUNT", "category": "Threat Intel", "weight": 1.0,
                 "description": "2 of 6 antivirus engines on VirusTotal flag this as malicious.", "evidence": "2"}
    asked[0][1]({**unknown, "score": 3.5, "verdict": "Suspicious", "indicators": [vt_reason] + unknown["indicators"],
                 "virustotal": {**VT_ANSWER, "status": "analysed"}})
    assert dlg.findChild(VTChart) is not None
    assert dlg.ring.score == 3.5 and dlg.ring.verdict == "Suspicious"
    words = all_text(dlg)
    assert "score changed from 2.5 to 3.5" in words and "SUSPICIOUS" in words
    assert "Don't open it (recommended)" in [b.text() for b in dlg.findChildren(QPushButton)]


def test_unknown_file_is_uploaded_only_after_the_user_agrees(monkeypatch):
    asked = []
    unknown = {**RESULT, "target_type": "FILE", "target": "notes.txt", "details": {"sha256": "ab"},
               "virustotal": {"status": "not_found", "message": "VirusTotal has no record of this item."}}
    dlg = ResultDialog(unknown, can_open=True, on_virustotal=lambda upload, done, fail: asked.append(upload))
    assert asked == []                                          # nothing leaves the PC by itself
    button = next(b for b in dlg.findChildren(QPushButton) if b.text() == "Upload to VirusTotal")
    monkeypatch.setattr(dlg, "agree_to_upload", lambda: False)
    button.click()
    assert asked == []                                          # the user said no
    monkeypatch.setattr(dlg, "agree_to_upload", lambda: True)
    button.click()
    assert asked == [True]


def test_virustotal_answer_after_the_window_closed_is_ignored():
    asked = []
    unknown = {**RESULT, "virustotal": {"status": "not_found", "message": "x"}}
    dlg = ResultDialog(unknown, can_open=True, on_virustotal=lambda upload, done, fail: asked.append(done))
    dlg.reject()
    asked[0]({**unknown, "virustotal": VT_ANSWER})              # arrives late: must not fail or change anything
    assert dlg.choice == ResultDialog.CANCEL


def test_controller_sends_the_file_only_for_an_upload(monkeypatch):
    """The window's VirusTotal request goes to the engine; the file's path is passed ONLY for an upload."""
    from threatsift_app import app as appmod
    ctl = appmod.Controller.__new__(appmod.Controller)
    calls, got = [], []

    class FakeClient:
        def fresh_virustotal(self, scan_id, path=None):
            calls.append((scan_id, path)); return {"scan_id": scan_id, "score": 1.0}
    ctl.client = FakeClient()
    ctl.refresh = lambda: None
    monkeypatch.setattr(appmod, "run_async", lambda fn, *a, on_done=None, on_error=None: on_done(fn(*a)))
    ask = ctl.virustotal_asker({"scan_id": "s1"}, file_path=r"C:\temp\notes.txt")
    ask(False, got.append, None)
    ask(True, got.append, None)
    assert calls == [("s1", None), ("s1", r"C:\temp\notes.txt")] and len(got) == 2


def test_who_warned_says_how_many_more_were_not_listed():
    many = {**VT_ANSWER, "malicious": 18, "suspicious": 1, "engines": 93}     # 19 warned, 3 names kept
    assert "and 16 more" in all_text(ResultDialog({**RESULT, "virustotal": many}, can_open=False))


def test_virustotal_card_comes_before_the_reasons():
    """Mustafa, 9 Dec 2026: VirusTotal's answer is shown above "Why this score"."""
    dlg = ResultDialog({**RESULT, "virustotal": VT_ANSWER}, can_open=False)
    body = dlg._body.layout()
    order = [body.itemAt(i) for i in range(body.count())]
    vt_at = next(i for i, it in enumerate(order) if it.widget() is dlg.vt_card)
    reasons_at = next(i for i, it in enumerate(order) if it.layout() is dlg.reasons)
    assert vt_at < reasons_at


def test_window_says_where_the_score_came_from():
    vt_led = ResultDialog({**RESULT, "virustotal": VT_ANSWER, "score_from": "VirusTotal"}, can_open=False)
    assert "Score from VirusTotal" in all_text(vt_led)
    local = ResultDialog({**RESULT, "score_from": "ThreatSift"}, can_open=False)
    assert "Score from ThreatSift's own checks" in all_text(local)


def test_late_virustotal_answer_updates_where_the_score_came_from():
    asked = []
    unknown = {**RESULT, "score": 2.5, "verdict": "Safe", "score_from": "ThreatSift",
               "virustotal": {"status": "not_found", "message": "x"}}
    dlg = ResultDialog(unknown, can_open=True, on_virustotal=lambda upload, done, fail: asked.append(done))
    asked[0]({**unknown, "score": 7.3, "verdict": "Malicious", "score_from": "VirusTotal",
              "virustotal": {**VT_ANSWER, "status": "analysed"}})
    assert "Score from VirusTotal" in all_text(dlg)


def test_virustotal_card_shows_how_its_answer_becomes_a_score():
    """Mustafa, 9 Dec 2026: the VirusTotal chart and the score must clearly match. The card says how many
    companies said dangerous and the VirusTotal score that gives, with its verdict, in the verdict's colour."""
    from threatsift_app import theme
    from threatsift_app.dialogs import vt_score_line
    many = {**VT_ANSWER, "malicious": 18, "engines": 93}
    dlg = ResultDialog({**RESULT, "virustotal": many}, can_open=False)
    assert "18 dangerous → VirusTotal score 10.0 of 10 (Malicious)" in all_text(dlg)
    words, colour = vt_score_line(many)
    assert colour == theme.VERDICT["Malicious"][0]
    assert vt_score_line({**VT_ANSWER, "malicious": 1})[0] == "1 dangerous → VirusTotal score 1.5 of 10 (Safe)"
    assert vt_score_line({**VT_ANSWER, "malicious": 0})[0] == "0 dangerous → VirusTotal score 0.0 of 10 (Safe)"
