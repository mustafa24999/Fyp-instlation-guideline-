"""
URLAnalysisService: static checks on a URL string.

The target URL is never visited. Everything here works on the text of the URL
alone (report FR03), which is why it runs offline and in milliseconds.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, unquote

import tldextract

from . import config
from .indicators import Indicator, make

# tldextract normally downloads the public-suffix list. An empty URL list makes
# it use the copy bundled with the package, so analysis works with no internet.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "logon", "verify", "verification", "account", "password",
    "passwd", "update", "secure", "security", "confirm", "banking", "unlock",
    "suspended", "wallet", "billing", "invoice", "payment", "webscr", "authenticate",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "v.gd", "t.ly", "lnkd.in",
}

# Brands and their official domains live in brands.py (includes the Malaysia scam pack).
from .brands import BRANDS, display_name  # noqa: E402,F401
from .lookalike import find_lookalike  # noqa: E402


@dataclass
class ParsedURL:
    original: str
    scheme: str
    host: str          # lower-case host, punycode as received
    subdomain: str
    domain: str
    suffix: str
    registered: str    # e.g. "paypal.com"
    path_and_query: str
    had_scheme: bool


class InvalidURL(ValueError):
    pass


def parse(url: str) -> ParsedURL:
    url = (url or "").strip()
    if not url:
        raise InvalidURL("The URL is empty.")
    had_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    other_scheme = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(?!\d)", url)   # javascript:, mailto:, data: ...
    if not had_scheme and other_scheme:
        raise InvalidURL(f"Only http and https links can be scanned (got '{other_scheme.group(1)}:').")
    parts = urlsplit(url if had_scheme else "http://" + url)
    if parts.scheme.lower() not in ("http", "https"):
        raise InvalidURL(f"Only http and https links can be scanned (got '{parts.scheme}').")
    try:
        parts.port  # raises ValueError for a malformed port
    except ValueError:
        raise InvalidURL("The URL has an invalid port number.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise InvalidURL("The URL has no host name.")
    # A website address always has a dot (example.com). Without one it is only a word or a code, for example a
    # pasted SHA-256 (9 Dec 2026: one was scored as a website). IP numbers written without dots stay allowed.
    if "." not in host and not _is_ip(host):
        raise InvalidURL(f"'{host[:40]}' is not a website address. Paste a link such as https://example.com.")
    ext = _EXTRACT(host)
    registered = ".".join(p for p in (ext.domain, ext.suffix) if p)
    return ParsedURL(
        original=url, scheme=parts.scheme, host=host, subdomain=ext.subdomain,
        domain=ext.domain, suffix=ext.suffix, registered=registered or host,
        path_and_query=unquote(parts.path + ("?" + parts.query if parts.query else "")),
        had_scheme=had_scheme,
    )


def _is_ip(host: str) -> bool:
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Dotless decimal/hex forms such as http://3232235777/ or http://0xC0A80001/
    return bool(re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host))


def decode_host(host: str) -> str:
    """Convert punycode labels (xn--...) to the characters they display as."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


class URLAnalysisService:
    """Runs every URL indicator and returns the ones that fired."""

    def analyse(self, url: str) -> list[Indicator]:
        p = parse(url)
        found: list[Indicator] = []

        # 1. Long URL
        if len(p.original) > config.URL_LENGTH_LIMIT:
            found.append(make("URL_LENGTH_HIGH", "URL Lexical",
                              f"The link is unusually long ({len(p.original)} characters). Long links are often "
                              "used to hide the real destination.", str(len(p.original))))

        # 2. Raw IP address instead of a domain name
        ip_host = _is_ip(p.host)
        if ip_host:
            found.append(make("RAW_IP_HOST", "URL Domain",
                              f"The link points to a bare IP address ({p.host}) instead of a website name. "
                              "Legitimate services almost always use a name.", p.host))

        # 3. Many subdomains (e.g. paypal.com.secure.login.example.net)
        labels = [l for l in p.subdomain.split(".") if l and l != "www"] if not ip_host else []
        if len(labels) >= config.SUBDOMAIN_LIMIT:
            found.append(make("SUBDOMAIN_COUNT_HIGH", "URL Domain",
                              f"The address has {len(labels)} sub-parts before the real website name "
                              f"({p.registered}). This is a common trick to make a fake link look official.",
                              p.subdomain))

        # 4. Credential / urgency keywords in the path or query
        words = set(re.split(r"[^a-z0-9]+", p.path_and_query.lower()))
        hits = sorted(words & SUSPICIOUS_KEYWORDS)
        if hits:
            found.append(make("SUSPICIOUS_KEYWORD_IN_PATH", "URL Path",
                              f"The link contains words often used on fake login pages: {', '.join(hits[:4])}.",
                              ", ".join(hits)))

        # 5. Plain HTTP (only when the user/app actually gave the scheme)
        if p.had_scheme and p.scheme == "http":
            found.append(make("NO_HTTPS", "URL Protocol",
                              "The link uses an unencrypted connection (http, not https). Anything typed on the "
                              "page could be read by others.", "http"))

        # 6. URL shortener hides the destination
        if p.registered in URL_SHORTENERS or p.host in URL_SHORTENERS:
            found.append(make("URL_SHORTENER", "URL Protocol",
                              f"The link uses a shortening service ({p.registered}), so the real destination "
                              "is hidden.", p.registered))

        # 7. Punycode / look-alike characters
        if any(label.startswith("xn--") for label in p.host.split(".")):
            shown = decode_host(p.host)
            found.append(make("IDN_PUNYCODE_USE", "URL Lexical",
                              f"The website name uses special international characters and displays as "
                              f"'{shown}'. This can imitate a real site with look-alike letters.", shown))

        # 8. Brand name used outside the brand's own domain
        if not ip_host:
            sub_words = set(re.split(r"[^a-z0-9]+", (p.subdomain + "." + p.domain).lower()))
            for brand, real_domains in BRANDS.items():
                # whole words only, so "applebees.com" does not match "apple". The brand's own site names
                # count too, so "maybank2u-secure.com" is caught through "maybank2u".
                names = {brand} | {d.split(".")[0] for d in real_domains if len(d.split(".")[0]) >= 5}
                hit = next((n for n in sorted(names) if n in sub_words), None)
                if hit and p.registered not in real_domains:
                    found.append(make("BRAND_IN_SUBDOMAIN", "URL Domain",
                                      f"The link mentions '{hit}' but it actually goes to {p.registered}, "
                                      f"which does not belong to {display_name(brand)}.", brand))
                    break

        # 9. Look-alike of an official brand domain ("Did you mean ...?")
        if not ip_host:
            shown = decode_host(p.domain) if p.domain.startswith("xn--") else None
            look = find_lookalike(p.domain, p.suffix, shown)
            if look:
                # a brand from brands.py is named; a site from the built-in whitelist is "the well-known website"
                whose = f"{look.brand}'s real website" if look.brand else "the well-known website"
                found.append(make("LOOKALIKE_DOMAIN", "URL Domain",
                                  f"'{p.registered}' looks like {whose} {look.official}: {look.how}. "
                                  f"Fake sites copy real names this way.", look.official))
        return found
