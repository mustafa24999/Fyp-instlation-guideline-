"""VirusTotal's full answer (Mustafa, 8 Dec 2026): the user should see what VirusTotal says without going to the
website. A link VirusTotal does not know is sent to VirusTotal to be scanned; a file is uploaded only when the user
clicks. The score follows VirusTotal's answer with the same rule as a normal scan (9 Dec 2026: the higher of the
VirusTotal score and the local checks' score)."""
import pytest

from conftest import FakeVirusTotalKnown, FakeVirusTotalScanner


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    from threatsift import config
    monkeypatch.setattr(config, "VT_POLL_SECONDS", 0)       # the real app waits between checks; tests do not


def turn_on_vt(c):
    c.put("/settings", json={"vt_enabled": True, "vt_api_key": "k"})


def test_full_virustotal_answer_comes_with_the_scan(make_client):
    c = make_client(FakeVirusTotalKnown())
    turn_on_vt(c)
    vt = c.post("/scan/url", json={"url": "https://bad-example.com/login"}).json()["virustotal"]
    assert (vt["malicious"], vt["suspicious"], vt["harmless"], vt["undetected"], vt["engines"]) == (2, 1, 1, 2, 6)
    assert [f["engine"] for f in vt["flagged"]] == ["ESET", "Kaspersky", "Sophos"]     # dangerous first, then A-Z
    assert vt["flagged"][1] == {"engine": "Kaspersky", "category": "malicious", "label": "phishing"}


def test_saved_answer_keeps_the_full_answer(make_client):
    vt_fake = FakeVirusTotalKnown()
    c = make_client(vt_fake)
    turn_on_vt(c)
    c.post("/scan/url", json={"url": "https://bad-example.com/login"})
    again = c.post("/scan/url", json={"url": "https://bad-example.com/login"}).json()["virustotal"]
    assert again["status"] == "cached" and again["harmless"] == 1 and len(again["flagged"]) == 3
    assert len(vt_fake.requests) == 1


def test_unknown_link_is_sent_to_virustotal_and_the_score_follows_its_answer(make_client):
    fake = FakeVirusTotalScanner()
    c = make_client(fake)
    turn_on_vt(c)
    first = c.post("/scan/url", json={"url": "https://never-seen-before.com/"}).json()
    assert first["virustotal"]["status"] == "not_found"
    fresh = c.post(f"/history/{first['scan_id']}/virustotal", json={}).json()
    assert ("POST", "/urls") in fake.requests
    assert fresh["virustotal"]["status"] == "analysed" and fresh["virustotal"]["malicious"] == 2
    assert fresh["score"] == max(first["score"], 3.0)                        # 2 engines = VirusTotal score 3.0
    assert any(i["name"] == "VT_MALICIOUS_COUNT" for i in fresh["indicators"])
    saved = c.get(f"/history/{first['scan_id']}").json()                      # the saved scan is updated too
    assert saved["score"] == fresh["score"] and saved["vt_status"] == "analysed"
    assert saved["virustotal_details"]["flagged"][0]["engine"] == "ESET"
    later = c.post("/scan/url", json={"url": "https://never-seen-before.com/"}).json()
    assert later["virustotal"]["status"] == "cached" and later["virustotal"]["malicious"] == 2


def test_virustotal_that_takes_too_long_leaves_the_score_alone(make_client, monkeypatch):
    from threatsift import config
    monkeypatch.setattr(config, "VT_ANALYSIS_WAIT_SECONDS", 0.2)
    c = make_client(FakeVirusTotalScanner(never_finishes=True))
    turn_on_vt(c)
    first = c.post("/scan/url", json={"url": "https://slow-example.com/"}).json()
    fresh = c.post(f"/history/{first['scan_id']}/virustotal", json={}).json()
    assert fresh["virustotal"]["status"] == "timeout" and fresh["score"] == first["score"]


def test_file_is_uploaded_only_when_asked(make_client, tmp_path):
    fake = FakeVirusTotalScanner()
    c = make_client(fake)
    turn_on_vt(c)
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello, just some notes")
    first = c.post("/scan/path", json={"path": str(f)}).json()
    assert first["virustotal"]["status"] == "not_found"
    assert not any(m == "POST" for m, _ in fake.requests)                     # nothing uploaded by the scan
    fresh = c.post(f"/history/{first['scan_id']}/virustotal", json={"path": str(f)}).json()
    assert fake.uploaded and b"hello, just some notes" in fake.uploaded[0]
    assert fresh["virustotal"]["status"] == "analysed"


def test_upload_refuses_a_file_that_changed_after_the_scan(make_client, tmp_path):
    fake = FakeVirusTotalScanner()
    c = make_client(fake)
    turn_on_vt(c)
    f = tmp_path / "notes.txt"
    f.write_bytes(b"first version")
    first = c.post("/scan/path", json={"path": str(f)}).json()
    f.write_bytes(b"something else now")
    r = c.post(f"/history/{first['scan_id']}/virustotal", json={"path": str(f)})
    assert r.status_code == 400 and not fake.uploaded


def test_fresh_virustotal_check_needs_the_switch_and_a_key(make_client):
    c = make_client(FakeVirusTotalScanner())
    first = c.post("/scan/url", json={"url": "https://never-seen-before.com/"}).json()
    r = c.post(f"/history/{first['scan_id']}/virustotal", json={})
    assert r.status_code == 400


def test_old_saved_answer_without_the_full_counts_is_asked_again(make_client):
    """Answers saved before 8 Dec 2026 kept only two numbers; the chart would show '0 safe'. Ask VirusTotal again."""
    from threatsift import config
    fake = FakeVirusTotalKnown()
    c = make_client(fake)
    turn_on_vt(c)
    c.app_state.db.vt_put("url:https://old-answer.com/", {"malicious": 18, "suspicious": 0, "engines": 93},
                          config.VT_CACHE_HOURS)
    vt = c.post("/scan/url", json={"url": "https://old-answer.com/"}).json()["virustotal"]
    assert vt["status"] == "used" and vt["harmless"] == 1 and len(fake.requests) == 1


def test_scan_and_saved_scan_say_where_the_score_came_from(make_client):
    c = make_client(FakeVirusTotalKnown())                     # 2 engines say dangerous -> VirusTotal score 3.0
    first = c.post("/scan/url", json={"url": "https://bad-example.com/"}).json()
    assert first["score_from"] == "ThreatSift"                   # VirusTotal is off: the local checks decide
    turn_on_vt(c)
    on = c.post("/scan/url", json={"url": "https://bad-example.com/"}).json()
    assert on["score"] == max(first["score"], 3.0)               # the higher score wins; nothing is added
    expected = "VirusTotal" if 3.0 >= first["score"] else "ThreatSift"
    assert on["score_from"] == expected
    assert c.get(f"/history/{on['scan_id']}").json()["score_from"] == expected
