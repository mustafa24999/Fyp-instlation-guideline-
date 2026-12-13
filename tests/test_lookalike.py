"""Feature 1 ("Did you mean ...?") and feature 3 (Malaysia scam pack)."""
import pytest

from threatsift.brands import MALAYSIAN, OFFICIAL_DOMAINS, brand_for_domain
from threatsift.lookalike import edit_distance, find_lookalike, skeleton
from threatsift.url_analysis import URLAnalysisService


@pytest.mark.parametrize("label,suffix,shown,official", [
    ("rnaybank2u", "com.my", None, "maybank2u.com.my"),     # rn looks like m
    ("maybnak2u", "com.my", None, "maybank2u.com.my"),      # two letters swapped
    ("paypa1", "com", None, "paypal.com"),                  # 1 for l
    ("xn--pypal-4ve", "com", "pаypal", "paypal.com"),       # Cyrillic a
    ("tngdigitai", "com.my", None, "tngdigital.com.my"),
    ("facebok", "com", None, "facebook.com"),
])
def test_lookalikes_are_caught(label, suffix, shown, official):
    hit = find_lookalike(label, suffix, shown)
    assert hit is not None and hit.official == official


@pytest.mark.parametrize("label,suffix", [
    ("apply", "com"), ("stream", "com"), ("github", "com"), ("wikipedia", "org"),
    ("google", "com.my"), ("maybank2u", "com"), ("shopee", "sg"), ("maybank2u", "com.my"),
])
def test_ordinary_and_regional_sites_are_not_flagged(label, suffix):
    assert find_lookalike(label, suffix) is None


def test_helpers():
    assert skeleton("rnaybank") == "maybank"
    assert edit_distance("maybank", "maybnak") == 1
    assert edit_distance("abc", "xyz") == 3


def test_rule_offers_the_real_site():
    found = {i.name: i for i in URLAnalysisService().analyse("https://rnaybank2u.com.my/login")}
    assert found["LOOKALIKE_DOMAIN"].evidence == "maybank2u.com.my"
    assert "Maybank" in found["LOOKALIKE_DOMAIN"].description


def test_malaysia_pack():
    assert {"maybank", "cimb", "touchngo", "poslaju", "lhdn", "jpj"} <= MALAYSIAN
    assert brand_for_domain("hasil.gov.my").startswith("LHDN")
    assert "maybank2u.com.my" in OFFICIAL_DOMAINS
    names = {i.name for i in URLAnalysisService().analyse("http://lhdn-refund.example.top/claim")}
    assert "BRAND_IN_SUBDOMAIN" in names
    assert URLAnalysisService().analyse("https://www.hasil.gov.my") == []


def test_brand_mention_never_calls_the_fake_site_real():
    # It once said "the real website is lhdn-refund.com", which reads as if the fake site were LHDN's.
    ind = next(i for i in URLAnalysisService().analyse("https://lhdn-refund.com/claim") if i.name == "BRAND_IN_SUBDOMAIN")
    assert "actually goes to lhdn-refund.com" in ind.description and "real website" not in ind.description


def test_brand_site_name_inside_another_domain():
    names = {i.name for i in URLAnalysisService().analyse("https://maybank2u-secure.com/verify")}
    assert "BRAND_IN_SUBDOMAIN" in names


def test_engine_adds_did_you_mean(make_client):
    c = make_client()
    r = c.post("/scan/url", json={"url": "https://rnaybank2u.com.my/login"}).json()
    assert r["details"]["did_you_mean"] == "https://maybank2u.com.my"


# ----------------------------------------------------------------- copies of built-in whitelist sites
def lookalike_of(url):
    return next((i for i in URLAnalysisService().analyse(url) if i.name == "LOOKALIKE_DOMAIN"), None)


def test_copies_of_whitelisted_sites_are_caught():
    typo = lookalike_of("https://wikipedla.org/")                  # one letter changed, name of 9 letters
    assert typo.evidence == "wikipedia.org" and "the well-known website wikipedia.org" in typo.description
    digits = lookalike_of("https://stackoverfl0w.com/")            # 0 instead of o
    assert digits.evidence == "stackoverflow.com" and "look-alike numbers" in digits.description
    assert lookalike_of("https://www.maybnak2u.com.my/").description.startswith(
        "'maybnak2u.com.my' looks like Maybank's real website")     # brands keep their own wording


def test_whitelist_copies_use_the_strict_limits():
    assert lookalike_of("https://www.wikipedia.org/") is None      # the genuine site itself
    assert lookalike_of("https://wikipedia.com/") is None          # same name, other ending
    assert lookalike_of("https://wikipedlaa.org/") is None         # two changes: too far for a whitelist name
    assert lookalike_of("https://githuv.com/") is None             # "github" has 6 letters: too short for typos
    assert lookalike_of("https://www.uniten.edu.my/") is None      # an ordinary site near no whitelist name


def test_result_headline_names_the_copied_site():
    from threatsift_app.dialogs import headline
    ind = lookalike_of("https://wikipedla.org/")
    result = {"verdict": "Suspicious", "indicators": [{"name": ind.name, "evidence": ind.evidence}]}
    assert headline(result) == "This link imitates wikipedia.org's website"
