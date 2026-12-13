"""
Features for the local AI model (build step 4).

The model looks ONLY at the registered domain of a link, e.g. "paypal-verify-login" + "com".
It deliberately ignores the scheme (http/https), "www.", sub-domains and the path, because:
  * in the training data (PhiUSIIL, 2024) every legitimate URL is a bare "https://www.<site>"
    home page, so those parts would teach the model shortcuts instead of real phishing signs;
  * the rule checks in url_analysis.py already score sub-domains, paths, keywords and http.

The same function is used for training (ai/train_url_model.py) and inside the app, so the
numbers the model was trained on are exactly the numbers it sees later.
"""
from __future__ import annotations

import math
from collections import Counter

from .brands import BRANDS
from .url_analysis import SUSPICIOUS_KEYWORDS

VOWELS = set("aeiou")

FEATURE_NAMES = [
    "label_length",          # characters in the domain name, e.g. 19 for "paypal-verify-login"
    "digit_count",
    "digit_ratio",
    "hyphen_count",
    "vowel_ratio",           # vowels / letters; random strings have few vowels
    "max_consonant_run",     # longest run of consonants, e.g. 5 in "xkcdqz"
    "max_digit_run",
    "char_entropy",          # Shannon entropy of the characters (bits)
    "unique_char_ratio",
    "keyword_hits",          # phishing words inside the name: login, secure, verify ...
    "brand_in_label",        # a brand name inside someone else's domain, e.g. "paypal" in paypal-help.net
    "trigram_phishing_score",  # do the name's 3-letter chunks look more like phishing or legitimate names?
    "is_punycode",           # xn-- (look-alike letters)
    "suffix_parts",          # 1 for .com, 2 for .com.my
    "suffix_length",
]


def _longest_run(text: str, predicate) -> int:
    best = run = 0
    for ch in text:
        run = run + 1 if predicate(ch) else 0
        best = max(best, run)
    return best


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def trigrams(label: str) -> list[str]:
    """'paypal' -> ['^pa', 'pay', 'ayp', 'ypa', 'pal', 'al$'] (^ and $ mark the start and end)."""
    s = f"^{label.lower()}$"
    return [s[i:i + 3] for i in range(len(s) - 2)]


class TrigramScorer:
    """
    Average log-likelihood ratio of a name's 3-letter chunks (a naive Bayes score):
    above 0 = the chunks are more common in phishing names, below 0 = more common in legitimate ones.
    The two count tables come from the training data and are stored in the model file.
    """

    def __init__(self, legit: dict[str, int], phish: dict[str, int]):
        self.legit, self.phish = legit, phish
        self.legit_total, self.phish_total = sum(legit.values()), sum(phish.values())
        self.vocab = len(set(legit) | set(phish))

    def score(self, label: str) -> float:
        grams = trigrams(label)
        if not grams:
            return 0.0
        total = 0.0
        for g in grams:   # +1 smoothing so an unseen chunk does not divide by zero
            total += math.log((self.phish.get(g, 0) + 1) / (self.phish_total + self.vocab))
            total -= math.log((self.legit.get(g, 0) + 1) / (self.legit_total + self.vocab))
        return round(total / len(grams), 6)


def count_trigrams(labels) -> dict[str, int]:
    return dict(Counter(g for label in labels for g in trigrams(label)))


def domain_features(label: str, suffix: str, tld_list: list[str], trigram_score: float) -> list[float]:
    """
    label  = the registered domain without its suffix ("maybank2u" for maybank2u.com.my)
    suffix = the public suffix ("com.my")
    tld_list = the top-level domains the model knows (stored in the model file); each one
               becomes a 0/1 column, and anything else falls into "other".
    trigram_score = TrigramScorer.score(label)
    """
    label = label.lower()
    suffix = suffix.lower()
    letters = [c for c in label if c.isalpha()]
    n = len(label) or 1
    brand_hit = any(b in label and f"{label}.{suffix}" not in domains for b, domains in BRANDS.items())
    values = [
        len(label),
        sum(c.isdigit() for c in label),
        sum(c.isdigit() for c in label) / n,
        label.count("-"),
        (sum(c in VOWELS for c in letters) / len(letters)) if letters else 0.0,
        _longest_run(label, lambda c: c.isalpha() and c not in VOWELS),
        _longest_run(label, str.isdigit),
        round(_entropy(label), 6),
        len(set(label)) / n,
        sum(k in label for k in SUSPICIOUS_KEYWORDS),
        1.0 if brand_hit else 0.0,
        trigram_score,
        1.0 if label.startswith("xn--") else 0.0,
        len(suffix.split(".")) if suffix else 0,
        len(suffix),
    ]
    last = suffix.rsplit(".", 1)[-1] if suffix else ""
    values += [1.0 if last == t else 0.0 for t in tld_list]
    values.append(0.0 if last in tld_list else 1.0)       # "other" TLD
    return [float(v) for v in values]


def all_feature_names(tld_list: list[str]) -> list[str]:
    return FEATURE_NAMES + [f"tld_{t}" for t in tld_list] + ["tld_other"]
