import pytest

from threatsift.url_analysis import InvalidURL, URLAnalysisService, decode_host

svc = URLAnalysisService()


def names(url):
    return {i.name for i in svc.analyse(url)}


@pytest.mark.parametrize("url", ["https://www.google.com", "https://en.wikipedia.org/wiki/Phishing",
                                 "https://www.maybank2u.com.my/home", "github.com/anthropics"])
def test_clean_urls_raise_nothing(url):
    assert names(url) == set()


def test_long_url():
    assert "URL_LENGTH_HIGH" in names("https://example.com/" + "a" * 80)


def test_raw_ip_host():
    assert "RAW_IP_HOST" in names("http://192.168.10.5/login")
    assert "RAW_IP_HOST" in names("http://3232235777/")          # decimal form of an IP


def test_many_subdomains():
    assert "SUBDOMAIN_COUNT_HIGH" in names("https://paypal.com.secure.account.example.net/")
    assert "SUBDOMAIN_COUNT_HIGH" not in names("https://www.mail.google.com/")


def test_keywords_are_whole_words():
    assert "SUSPICIOUS_KEYWORD_IN_PATH" in names("https://example.com/account/verify?step=password")
    assert "SUSPICIOUS_KEYWORD_IN_PATH" not in names("https://example.com/blogin-review")


def test_http_only_when_scheme_given():
    assert "NO_HTTPS" in names("http://example.com")
    assert "NO_HTTPS" not in names("example.com")   # pasted without a scheme


def test_shortener():
    assert "URL_SHORTENER" in names("https://bit.ly/3abcd")


def test_punycode_is_flagged_and_decoded():
    found = svc.analyse("https://xn--pypal-4ve.com/")
    assert "IDN_PUNYCODE_USE" in {i.name for i in found}
    assert decode_host("xn--pypal-4ve.com") == "pаypal.com"


def test_brand_outside_its_own_domain():
    assert "BRAND_IN_SUBDOMAIN" in names("https://paypal.secure-check.net/")
    assert "BRAND_IN_SUBDOMAIN" in names("https://netflix-account-update.vercel.app/")
    assert "BRAND_IN_SUBDOMAIN" not in names("https://www.paypal.com/signin")
    assert "BRAND_IN_SUBDOMAIN" not in names("https://applebees.com/")


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com/file", "javascript:alert(1)", "http://"])
def test_invalid_urls_rejected(bad):
    with pytest.raises(InvalidURL):
        svc.analyse(bad)


# Regression (9 Dec 2026): a pasted 64-character SHA-256 was scanned as if it were a website name and the AI
# called it 99% phishing (3.5 Suspicious). Text with no dot is not a website address, unless it is an IP number.
@pytest.mark.parametrize("bad", [
    "4568fe55a743c8d68d4018d92a51487ce444b6093da237af550e2cfd4ce52019",
    "hello",
    "https://intranet/login",
])
def test_text_that_is_not_a_website_address_is_rejected(bad):
    with pytest.raises(InvalidURL, match="not a website address"):
        svc.analyse(bad)


def test_ip_numbers_without_dots_are_still_scanned():
    assert "RAW_IP_HOST" in names("http://3232235777/")
    assert "RAW_IP_HOST" in names("http://0xC0A80001/")


def test_same_input_same_output():
    url = "http://paypal.com.secure.login.example.net/verify"
    assert svc.analyse(url) == svc.analyse(url)
