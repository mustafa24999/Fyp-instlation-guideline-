"""Step 4: the local AI model. Runs without scikit-learn (the trees are stored as plain lists)."""
import pytest

from threatsift import config
from threatsift.ai_features import all_feature_names, domain_features
from threatsift.ai_model import OFFICIAL_DOMAINS, load_default_model

MODEL = load_default_model()
pytestmark = pytest.mark.skipif(MODEL is None, reason="model file missing")


def test_model_file_matches_its_features():
    names = all_feature_names(MODEL.tld_list)
    feats = domain_features("example", "com", MODEL.tld_list, 0.0)
    assert len(feats) == len(names)
    used = {f for t in MODEL.forest.trees for f in t["feature"] if f >= 0}
    assert max(used) < len(names)


def test_same_link_same_answer():
    url = "https://maybank2u-secure-login.xyz"
    assert len({MODEL.probability(url) for _ in range(5)}) == 1


@pytest.mark.parametrize("url", ["https://www.wikipedia.org", "https://github.com/anthropics",
                                 "https://www.uniten.edu.my", "https://www.youtube.com/watch?v=abc"])
def test_ordinary_sites_get_no_ai_points(url):
    assert MODEL.score_url(url) is None


def test_official_brand_domains_are_not_judged():
    assert "maybank2u.com.my" in OFFICIAL_DOMAINS
    assert MODEL.probability("https://www.maybank2u.com.my/home") == 0.0


def test_ip_links_are_left_to_the_rules():
    assert MODEL.probability("http://192.168.4.20/login") is None


@pytest.mark.parametrize("url", ["http://apple-id-unlock.cf", "https://maybank2u-secure-login.xyz"])
def test_phishing_style_names_get_bounded_points(url):
    ind = MODEL.score_url(url)
    assert ind is not None and ind.category == "AI model"
    assert round(MODEL.report_from * config.AI_MAX_POINTS, 1) <= ind.weight <= config.AI_MAX_POINTS
    assert "likely to be phishing" in ind.description


def test_ai_alone_can_never_make_a_link_malicious(tmp_path):
    from fastapi.testclient import TestClient
    from threatsift.api import create_app
    app = create_app(tmp_path, ai_model=MODEL)
    with TestClient(app) as c:
        _check_bounded(c, app)


def _check_bounded(c, app):
    c.headers["X-ThreatSift-Token"] = app.state.token
    r = c.post("/scan/url", json={"url": "https://x7k2q9qz.top"}).json()
    ai = [i for i in r["indicators"] if i["name"] == "AI_MODEL_RISK"]
    assert ai and r["score"] <= config.AI_MAX_POINTS + 1.0 and r["verdict"] != "Malicious"
    assert c.get("/settings").json()["ai_model"]["loaded"] is True
    assert c.get(f"/history/{r['scan_id']}").json()["indicators"][0]["name"] in {i["name"] for i in r["indicators"]}


# ---- links on hosting platforms (24 Nov 2026) ----
from threatsift.ai_model import name_to_judge  # noqa: E402
from threatsift.url_analysis import parse  # noqa: E402


@pytest.mark.parametrize("url, expected", [
    ("http://get-free-badge.vercel.app/login", ("get-free-badge", "app", "get-free-badge.vercel.app")),
    ("https://my-shop.blogspot.com", ("my-shop", "com", "my-shop.blogspot.com")),
    ("https://paypal-verify.com/x", ("paypal-verify", "com", "paypal-verify.com")),      # normal site: unchanged
    ("https://www.pythonanywhere.com", ("pythonanywhere", "com", "pythonanywhere.com")),  # the platform's own page
    ("https://vercel.app", ("vercel", "app", "vercel.app")),
])
def test_on_a_hosting_platform_the_makers_part_is_judged(url, expected):
    assert name_to_judge(parse(url)) == expected


def test_two_sites_on_one_platform_get_their_own_answer():
    """Before the fix both were judged as 'vercel' and always got the same answer."""
    a = MODEL.probability("https://get-free-verified-badge-srvice-ten-form.vercel.app")
    b = MODEL.probability("https://portfolio.vercel.app")
    assert a != b
    ind = MODEL.score_url("https://get-free-verified-badge-srvice-ten-form.vercel.app")
    assert ind is not None and "get-free-verified-badge-srvice-ten-form.vercel.app" in ind.description


def test_ai_switch_in_settings_really_stops_the_model(tmp_path):
    """Settings > Protection > Local AI model (8 Dec 2026): switched off, the model is not asked at all, so no AI
    points; switched on again, the same link gets exactly the same AI points as before (same input, same score)."""
    from fastapi.testclient import TestClient
    from threatsift.api import create_app
    app = create_app(tmp_path, ai_model=MODEL)
    with TestClient(app) as c:
        c.headers["X-ThreatSift-Token"] = app.state.token
        assert c.get("/settings").json()["ai_enabled"] is True                       # on by default

        def ai_points():
            r = c.post("/scan/url", json={"url": "https://x7k2q9qz.top"}).json()
            return [i["weight"] for i in r["indicators"] if i["name"] == "AI_MODEL_RISK"]
        before = ai_points()
        assert before
        assert c.put("/settings", json={"ai_enabled": False}).json()["ai_enabled"] is False
        assert ai_points() == []
        c.put("/settings", json={"ai_enabled": True})
        assert ai_points() == before
