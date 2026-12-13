"""
The local AI model (build step 4), run in plain Python.

The Random Forest is trained once by ai/train_url_model.py and saved as a list of decision
trees in models/url_model.json.gz. Running it is just walking each tree from the root to a leaf
(if feature <= threshold go left, else go right) and averaging the leaves' phishing
probabilities. There is no randomness at run time: the same link always gets the same answer.

How it adds to the score (engine.py):
  * only when P(phishing) reaches the model's cut-off. The cut-off is saved in the model file
    (meta "report_from"), chosen by ai/tune_url_model.py on the training data; an older model file
    without it uses 0.5;
  * points = round(AI_MAX_POINTS x P, 1), so at most 3.0, never enough on its own to make
    a link Malicious (7.0); the rule checks stay the main evidence;
  * it appears as its own reason with its points, like every other indicator.
"""
from __future__ import annotations

import gzip
import json
import struct
from pathlib import Path

from . import config
from .ai_features import TrigramScorer, domain_features
from .indicators import Indicator
from .brands import OFFICIAL_DOMAINS
from .genuine import GENUINE_SITES
from .url_analysis import InvalidURL, _is_ip, parse

import tldextract

MODEL_FILE = Path(__file__).resolve().parent / "models" / "url_model.json.gz"
REPORT_FROM = 0.5            # cut-off for an older model file that does not store its own
# The brands' own official domains (brands.py, shared with the brand-impersonation rule) are known to be
# genuine, so the model is not asked about them. Example: maybank2u.com.my would otherwise score 0.64.
# The same goes for the websites on the built-in whitelist (genuine.py).


# Hosting platforms let anyone make a website under their name, e.g. get-free-badge.vercel.app or
# my-shop.blogspot.com. The Public Suffix List has a "private section" that lists exactly these names (people
# can make sites under them); tldextract ships a copy of the list, so nothing is downloaded and the answer never
# changes. On such a platform the model must judge the part the site's maker chose ("get-free-badge"), not the
# platform's own name ("vercel"): otherwise every site on vercel.app gets the same answer.
_WITH_HOSTING = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def name_to_judge(p) -> tuple[str, str, str]:
    """(name, ending, shown name) the model looks at for a parsed link.

    Normal site: ("paypal-verify", "com", "paypal-verify.com").
    Site on a hosting platform: ("get-free-badge", "app", "get-free-badge.vercel.app"). The ending stays the
    normal one ("app"), the same kind of ending the model learned from.
    The platform's own pages (vercel.app, www.vercel.app) are judged the normal way.
    """
    hosting = _WITH_HOSTING(p.host)
    if hosting.suffix != p.suffix and hosting.domain not in ("", "www"):
        return hosting.domain, p.suffix, f"{hosting.domain}.{hosting.suffix}"
    return p.domain, p.suffix, p.registered


def _f32(x: float) -> float:
    """scikit-learn compares features as 32-bit floats; do the same so results match exactly."""
    return struct.unpack("f", struct.pack("f", x))[0]


class ForestModel:
    """A trained Random Forest stored as plain lists (one dict per tree)."""

    def __init__(self, trees: list[dict]):
        self.trees = trees

    def predict_proba(self, features: list[float]) -> float:
        x = [_f32(v) for v in features]
        total = 0.0
        for t in self.trees:
            node = 0
            left, right, feat, thr = t["left"], t["right"], t["feature"], t["threshold"]
            while left[node] != -1:                       # -1 marks a leaf
                node = left[node] if x[feat[node]] <= thr[node] else right[node]
            total += t["p"][node]
        return total / len(self.trees)


class LocalAIModel:
    """Implements engine.AIModel. Links: this Random Forest. Windows programs: the file AI (file_model.py)."""

    def __init__(self, data: dict):
        self.meta = data["meta"]
        self.report_from = float(self.meta.get("report_from", REPORT_FROM))   # the cut-off for adding points
        self.tld_list = data["tld_list"]
        self.trigrams = TrigramScorer(data["trigrams"]["legit"], data["trigrams"]["phish"])
        self.forest = ForestModel(data["trees"])
        self.file_model = None                 # set by load_default_model (the file AI, if its file is there)

    @classmethod
    def load(cls, path: Path = MODEL_FILE) -> "LocalAIModel":
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return cls(json.load(fh))

    def probability(self, url: str) -> float | None:
        try:
            p = parse(url)
        except InvalidURL:
            return None
        if _is_ip(p.host) or not p.domain:              # bare IPs are already scored by RAW_IP_HOST
            return None
        if p.registered in OFFICIAL_DOMAINS or p.registered in GENUINE_SITES:
            return 0.0                                  # a known genuine website is not judged by its name
        name, ending, _ = name_to_judge(p)              # on a hosting platform: the part the site's maker chose
        features = domain_features(name, ending, self.tld_list, self.trigrams.score(name))
        return self.forest.predict_proba(features)

    def score_url(self, url: str) -> Indicator | None:
        prob = self.probability(url)
        if prob is None or prob < self.report_from:
            return None
        points = round(config.AI_MAX_POINTS * prob, 1)
        site = name_to_judge(parse(url))[2]
        return Indicator(
            name="AI_MODEL_RISK", category="AI model", weight=points,
            description=(f"ThreatSift's local AI model rates the website name '{site}' {prob:.0%} likely to be "
                         f"phishing, based on {self.meta['train_rows']:,} labelled website names it learned from."),
            evidence=f"{prob:.4f}")

    def score_file(self, data: bytes, facts) -> Indicator | None:
        """Files go to the file AI (Windows programs only); without it, files are checked by the rules only."""
        return self.file_model.score_file(data, facts) if self.file_model else None


def load_default_model() -> LocalAIModel | None:
    """The shipped model (with the file AI attached), or None if the file is missing or damaged (the app then
    runs on rules only)."""
    from .file_model import load_file_model
    try:
        model = LocalAIModel.load()
    except (OSError, ValueError, KeyError):
        return None
    model.file_model = load_file_model()
    return model
