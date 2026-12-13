import time

from conftest import FakeVirusTotal

PHISH = "http://paypal.com.secure.account.example.net/login/verify?user=1"


def test_health_needs_no_token(make_client):
    c = make_client()
    c.headers.pop("X-ThreatSift-Token")
    assert c.get("/health").json()["status"] == "ok"


def test_token_required(make_client):
    c = make_client()
    c.headers["X-ThreatSift-Token"] = "wrong"
    assert c.post("/scan/url", json={"url": "https://google.com"}).status_code == 401


def test_phishing_url_is_malicious_and_stored(make_client):
    c = make_client()
    r = c.post("/scan/url", json={"url": PHISH, "source": "link_intercept"}).json()
    assert r["verdict"] == "Malicious" and r["score"] >= 7
    assert r["virustotal"]["status"] == "disabled"
    detail = c.get(f"/history/{r['scan_id']}").json()
    assert detail["source"] == "link_intercept"
    assert {i["name"] for i in detail["indicators"]} == {i["name"] for i in r["indicators"]}


def test_clean_url_is_safe_and_familiar_after_opening(make_client):
    c = make_client()
    r = c.post("/scan/url", json={"url": "https://www.smalltownlibrary.org"}).json()   # not on the whitelist
    assert (r["score"], r["verdict"]) == (0.5, "Safe")                      # only "first time you've seen it"
    assert [i["name"] for i in r["indicators"]] == ["FIRST_TIME_SITE"]
    c.post(f"/history/{r['scan_id']}/action", json={"action": "opened"})
    again = c.post("/scan/url", json={"url": "https://books.smalltownlibrary.org/wiki/Phishing"}).json()
    assert (again["score"], again["indicators"]) == (0.0, [])
    assert again["details"]["times_opened_before"] == 1


def test_cancelled_links_do_not_become_familiar(make_client):
    c = make_client()
    r = c.post("/scan/url", json={"url": "https://example.org"}).json()
    c.post(f"/history/{r['scan_id']}/action", json={"action": "cancelled"})
    again = c.post("/scan/url", json={"url": "https://example.org"}).json()
    assert "FIRST_TIME_SITE" in {i["name"] for i in again["indicators"]}


def test_official_brand_sites_are_never_first_time(make_client):
    r = make_client().post("/scan/url", json={"url": "https://www.maybank2u.com.my"}).json()
    assert r["indicators"] == [] and r["score"] == 0.0


def test_bad_url_gives_400(make_client):
    assert make_client().post("/scan/url", json={"url": "ftp://x"}).status_code == 400


def test_upload_and_path_scans(make_client, tmp_path):
    c = make_client()
    exe = b"MZ" + b"\x00" * 500
    r = c.post("/scan/file", files={"file": ("invoice.pdf", exe)}).json()
    assert "EXT_MISMATCH" in {i["name"] for i in r["indicators"]} and r["verdict"] == "Suspicious"
    p = tmp_path / "invoice.pdf"
    p.write_bytes(exe)
    r2 = c.post("/scan/path", json={"path": str(p), "source": "downloads"}).json()
    assert r2["details"]["sha256"] == r["details"]["sha256"]
    assert c.post("/scan/path", json={"path": str(tmp_path / "missing.txt")}).status_code == 404


def test_action_history_and_stats(make_client):
    c = make_client()
    a = c.post("/scan/url", json={"url": PHISH}).json()
    c.post("/scan/url", json={"url": "https://www.google.com"})
    assert c.post(f"/history/{a['scan_id']}/action", json={"action": "cancelled"}).status_code == 200
    hist = c.get("/history").json()
    assert len(hist) == 2 and any(h["user_action"] == "cancelled" for h in hist)
    stats = c.get("/stats").json()
    assert stats["counts"] == {"Safe": 1, "Suspicious": 0, "Malicious": 1}
    assert stats["by_type"]["URL"] == stats["counts"]                       # both scans were links
    assert stats["by_type"]["FILE"] == {"Safe": 0, "Suspicious": 0, "Malicious": 0}


def test_vt_key_is_encrypted_at_rest(make_client):
    c = make_client()
    c.put("/settings", json={"vt_enabled": True, "vt_api_key": "my-secret-key"})
    stored = c.app_state.db.get_setting("vt_api_key")
    assert "my-secret-key" not in stored
    assert c.get("/settings").json()["vt_api_key_set"] is True


def test_virustotal_score_leads_and_is_cached(make_client):
    vt = FakeVirusTotal(malicious=12)
    c = make_client(vt)
    c.put("/settings", json={"vt_enabled": True, "vt_api_key": "k"})
    r1 = c.post("/scan/url", json={"url": "https://www.google.com"}).json()
    # 12 companies say dangerous: VirusTotal score 3.0 + 7 x 10/13 = 8.4, higher than the local 0.0
    assert r1["virustotal"]["status"] == "used" and r1["score"] == 8.4 and r1["score_from"] == "VirusTotal"
    r2 = c.post("/scan/url", json={"url": "https://www.google.com"}).json()
    assert r2["virustotal"]["status"] == "cached" and vt.calls == 1


def test_virustotal_timeout_degrades_gracefully(make_client):
    c = make_client(FakeVirusTotal(delay=5))
    c.put("/settings", json={"vt_enabled": True, "vt_api_key": "k"})
    start = time.monotonic()
    r = c.post("/scan/url", json={"url": PHISH}).json()
    assert time.monotonic() - start < 3.0              # NFR01
    assert r["virustotal"]["status"] == "timeout" and r["verdict"] == "Malicious"


def test_virustotal_rate_limit(make_client):
    vt = FakeVirusTotal(malicious=0)
    c = make_client(vt)
    c.put("/settings", json={"vt_enabled": True, "vt_api_key": "k"})
    statuses = [c.post("/scan/url", json={"url": f"https://site{i}.com"}).json()["virustotal"]["status"]
                for i in range(6)]
    assert statuses[:4] == ["used"] * 4 and statuses[4:] == ["rate_limited"] * 2


def test_bad_inputs_are_handled(make_client):
    c = make_client()
    assert c.post("/scan/url", json={}).status_code == 422
    assert c.post("/scan/url", json={"url": "http://x.com/" + "a" * 8200}).status_code == 422
    r = c.post("/scan/url", json={"url": "http://example.com/'; DROP TABLE scan_record;--"})
    assert r.status_code == 200 and c.get("/history").status_code == 200


def test_prefs_roundtrip_and_validation(make_client):
    c = make_client()
    assert c.get("/prefs").json()["intercept_mode"] == "ask"
    r = c.put("/prefs", json={"intercept_mode": "auto", "links": False}).json()
    assert r["intercept_mode"] == "auto" and r["links"] is False
    # the file-type and Downloads settings were removed (9 Dec 2026): they are no longer accepted
    assert c.put("/prefs", json={"downloads": False}).status_code == 400
    assert c.put("/prefs", json={"intercept_mode": "sometimes"}).status_code == 400
    assert c.put("/prefs", json={"colour": "red"}).status_code == 400


def test_system_overview_counts_and_needs_the_token(make_client):
    c = make_client()
    token = c.headers.pop("X-ThreatSift-Token")
    assert c.get("/system").status_code == 401                     # read only, but still private
    c.headers["X-ThreatSift-Token"] = token
    before = c.get("/system").json()
    assert before["database"]["type"] == "SQLite" and before["database"]["rows"]["scan_record"] == 0
    c.post("/scan/url", json={"url": "http://192.168.4.20/login"})
    after = c.get("/system").json()["database"]
    assert after["rows"]["scan_record"] == 1 and after["rows"]["triggered_indicator"] >= 1
    assert after["newest_scan"] and after["size_bytes"] > 0


def test_system_table_viewer_shows_real_rows_and_hides_the_key(make_client):
    c = make_client()
    c.post("/scan/url", json={"url": "http://192.168.4.20/login"})
    c.put("/settings", json={"vt_api_key": "test-key-not-real-0000"})
    scans = c.get("/system/table/scan_record").json()
    assert scans["total"] == 1 and "target_value" in scans["columns"]
    assert scans["rows"][0][scans["columns"].index("target_value")] == "http://192.168.4.20/login"
    assert scans["time_columns"] == ["created_at"]          # saved in UTC; the app shows them in the PC's own time
    settings = c.get("/system/table/config_setting").json()
    values = dict((r[0], r[1]) for r in settings["rows"])
    assert values["vt_api_key"] == "(hidden: stored encrypted)"                 # never the stored text
    assert "test-key-not-real" not in str(settings)
    assert c.get("/system/table/sqlite_master").status_code == 404              # only the five app tables
    token = c.headers.pop("X-ThreatSift-Token")
    assert c.get("/system/table/scan_record").status_code == 401
    c.headers["X-ThreatSift-Token"] = token


def test_system_overview_shows_the_real_weights(make_client):
    from threatsift import config
    info = make_client().get("/system").json()
    rules = {r["name"]: r for r in info["scoring"]["rules"]}
    assert {n: r["weight"] for n, r in rules.items()} == config.WEIGHTS        # exactly what the engine uses
    assert rules["RAW_IP_HOST"]["kind"] == "link" and rules["DOUBLE_EXTENSION"]["kind"] == "file"
    assert info["scoring"]["safe_below"] == 3.0 and info["scoring"]["malicious_from"] == 7.0
    assert "whitelist" not in info and "ai_model" not in info      # cards removed from the System page (9 Dec 2026)


def test_history_rows_carry_reasons_for_the_export(make_client):
    c = make_client()
    c.post("/scan/url", json={"url": "http://192.168.4.20/login"})
    row = c.get("/history").json()[0]
    assert {"name": "RAW_IP_HOST", "weight": 3.0} in row["reasons"] and "ai_points" in row


def test_every_rule_has_plain_words():
    from threatsift import config
    assert set(config.RULE_TEXT) == set(config.WEIGHTS)


class FakeOllamaTags:
    """Stands for Ollama's list of installed models (GET /api/tags); fail=True = Ollama is not running."""
    def __init__(self, names=(), fail=False):
        self.names, self.fail = names, fail

    def __call__(self, request):
        import httpx
        if self.fail:
            raise httpx.ConnectError("Ollama is not running")
        return httpx.Response(200, json={"models": [{"name": n} for n in self.names]})


def ai_models_with(tmp_path, ollama):
    import httpx
    from fastapi.testclient import TestClient
    from threatsift.ai_model import load_default_model
    from threatsift.api import create_app
    from threatsift.llm_model import LLMModel
    tmp_path.mkdir()
    app = create_app(tmp_path, ai_model=LLMModel(load_default_model(), transport=httpx.MockTransport(ollama)))
    with TestClient(app) as c:
        return c.get("/system", headers={"X-ThreatSift-Token": app.state.token}).json()["ai_models"]


def test_system_overview_shows_every_ai_model_and_if_it_really_works(tmp_path):
    """9 Dec 2026: the System page shows the LLM (live: is Ollama answering, is the model installed), the file AI
    and the backup link model, instead of only the old model."""
    on = ai_models_with(tmp_path / "a", FakeOllamaTags(["threatsift-llm:latest", "qwen2.5:1.5b"]))
    assert on["switched_on"] is True
    assert on["llm"] == {"name": "threatsift-llm", "running": True, "installed": True, "report_from": 0.9}
    assert on["file"]["loaded"] and on["file"]["programs_train"] == 160000 and on["file"]["report_from"] == 0.5
    assert on["backup"]["loaded"] and on["backup"]["train_rows"] == 122662
    off = ai_models_with(tmp_path / "b", FakeOllamaTags(fail=True))
    assert off["llm"]["running"] is False and off["llm"]["installed"] is False
    missing = ai_models_with(tmp_path / "c", FakeOllamaTags(["qwen2.5:1.5b"]))
    assert missing["llm"]["running"] is True and missing["llm"]["installed"] is False


def test_prefs_remember_dont_ask_again(make_client):
    c = make_client()
    assert c.get("/prefs").json()["ask_setup"] is True             # the start question is on by default
    assert c.put("/prefs", json={"ask_setup": False}).json()["ask_setup"] is False
    assert c.get("/prefs").json()["ask_setup"] is False


def test_evidence_report(make_client):
    c = make_client()
    r = c.post("/scan/url", json={"url": "http://paypal.com.secure-account.example.net/login?<script>x</script>"}).json()
    page = c.get(f"/history/{r['scan_id']}/report")
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    html = page.text
    assert r["verdict"] in html and f"{r['score']:.1f} / 10" in html
    assert "997" in html and "semakmule.rmp.gov.my" in html
    assert "<script>x" not in html and "&lt;script&gt;" in html          # the link is shown, never run
    assert all(i["description"].split("'")[0] in html for i in r["indicators"])
    assert c.get("/history/nope/report").status_code == 404


def test_saved_scan_has_the_same_link_details_as_a_fresh_scan(make_client):
    # Opened from History, the window showed the full link under "This link goes to" and no "Did you mean".
    c = make_client()
    fresh = c.post("/scan/url", json={"url": "https://www.maybnak2u.com.my/"}).json()
    saved = c.get(f"/history/{fresh['scan_id']}").json()
    for key in ("registered_domain", "host", "displayed_host", "did_you_mean"):
        assert saved["details"][key] == fresh["details"][key]
    assert saved["details"]["did_you_mean"] == "https://maybank2u.com.my"
    plain = c.post("/scan/url", json={"url": "https://example.org/page"}).json()
    assert "did_you_mean" not in c.get(f"/history/{plain['scan_id']}").json()["details"]


def test_saved_scans_use_plain_words_not_codes(make_client):
    # The report once said "Real website: maybnak2u.com.my" (the fake site) and "VirusTotal not_found".
    c = make_client(FakeVirusTotal(malicious=3))
    c.put("/settings", json={"vt_enabled": True, "vt_api_key": "k"})
    r = c.post("/scan/url", json={"url": "https://www.maybnak2u.com.my/"}).json()
    html = c.get(f"/history/{r['scan_id']}/report").text
    assert "Real website" not in html and "This link goes to" in html and "maybnak2u.com.my" in html
    assert "Checked with VirusTotal. 3 antivirus engines flagged it." in html
    item = c.get(f"/history/{r['scan_id']}").json()
    assert item["virustotal"] == {"status": "used", "malicious": 3,
                                  "message": "Checked with VirusTotal. 3 antivirus engines flagged it."}
    from threatsift.threat_intel import STATUS_TEXT, status_text
    assert status_text("not_found") == "VirusTotal had no record of this item."
    assert all("_" not in text for text in STATUS_TEXT.values())          # no codes leak into the sentences


# ----------------------------------------------------------------- the built-in whitelist (genuine.py)
def test_whitelisted_site_is_never_first_time_or_judged_by_the_ai(tmp_path):
    from fastapi.testclient import TestClient
    from threatsift.ai_model import load_default_model
    from threatsift.api import create_app
    from threatsift.genuine import GENUINE_SITES
    assert "wikipedia.org" in GENUINE_SITES and "smalltownlibrary.org" not in GENUINE_SITES
    app = create_app(tmp_path, ai_model=load_default_model())
    with TestClient(app) as c:
        c.headers["X-ThreatSift-Token"] = app.state.token
        known = c.post("/scan/url", json={"url": "https://www.wikipedia.org"}).json()
        assert (known["score"], known["indicators"], known["details"]["well_known"]) == (0.0, [], True)
        # the checks on the link's form still run on a whitelisted site
        http = c.post("/scan/url", json={"url": "http://www.wikipedia.org/login"}).json()
        assert {i["name"] for i in http["indicators"]} == {"NO_HTTPS", "SUSPICIOUS_KEYWORD_IN_PATH"}
        other = c.post("/scan/url", json={"url": "https://www.smalltownlibrary.org"}).json()
        assert other["details"]["well_known"] is False and other["score"] == 0.5


def test_whitelist_file_is_cited_and_holds_no_hosting_or_shortener_names():
    from threatsift.genuine import GENUINE_SITES, LIST_FILE, list_source
    from threatsift.url_analysis import URL_SHORTENERS
    assert "Tranco list" in list_source() and "tranco-list.eu" in list_source()
    assert len(GENUINE_SITES) > 1000 and {"google.com", "maybank2u.com.my", "hasil.gov.my"} <= GENUINE_SITES
    # places where anyone can publish a page must never be whitelisted
    assert not GENUINE_SITES & {"blogspot.com", "web.app", "pages.dev", "github.io", "amazonaws.com", "windows.net"}
    assert not GENUINE_SITES & URL_SHORTENERS
    lines = [l for l in LIST_FILE.read_text(encoding="utf-8").splitlines() if not l.startswith("#")]
    assert lines == sorted(set(lines)) and all(l == l.strip().lower() for l in lines)


def test_a_missing_whitelist_file_means_an_empty_list(tmp_path):
    from threatsift.genuine import load_genuine_sites
    assert load_genuine_sites(tmp_path / "nothing.txt") == frozenset()
