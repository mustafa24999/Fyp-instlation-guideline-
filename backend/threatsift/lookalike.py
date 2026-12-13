"""
"Did you mean ...?" - catches website names made to look like a real brand's site.

Three deterministic tricks are checked against every official domain in brands.py:
  1. Look-alike letters:   rn -> m, vv -> w, 0 -> o, 1 -> l, 3 -> e, 5 -> s, and Cyrillic letters that look
                           Latin (e.g. the Cyrillic "a" in "pаypal")   ->  "paypa1.com" looks like paypal.com
  2. One or two typing changes (Damerau-Levenshtein distance: a letter added, removed, changed or two
                           letters swapped)                           ->  "maybnak2u.com.my" looks like maybank2u.com.my

Not used on purpose: "same name, different ending" (maybank2u.com vs maybank2u.com.my). Brands own many
endings for real (google.com.my, maybank.com.sg), so it would raise false alarms that cannot be checked.
Typing changes are only matched for names of 6+ letters: one changed letter in a short or everyday name
(apple -> apply, steam -> stream, tnb -> tnc) would match too many innocent sites.

The built-in whitelist (genuine.py, about 1,000 well-known websites) is checked too, with stricter limits,
because more names mean more chances that an innocent site is one letter away from one of them:
  * look-alike letters and numbers: whitelist names of 4+ letters;
  * typing changes: whitelist names of 8+ letters and ONE change only.
These limits were chosen on 16 Nov 2026 on the PhiUSIIL TRAINING split only (never the test split): with
6+ letters and two changes the typing rule matched 172 of 92,398 genuine names and 88 of 30,264 phishing
names; with 8+ letters and one change it matched 19 genuine and 28 phishing names.
"""
from __future__ import annotations

from dataclasses import dataclass

from .brands import BRANDS, OFFICIAL_DOMAINS, display_name
from .genuine import GENUINE_SITES

# Cyrillic and Greek letters that look like Latin ones, as they appear after punycode is decoded
_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ԁ": "d",
    "ѕ": "s", "һ": "h", "к": "k", "м": "m", "т": "t", "в": "b", "ο": "o", "α": "a", "ρ": "p", "ν": "v",
})
_DIGIT_SWAPS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a"})
_MIN_LEN_FOR_TYPOS = 6
_WHITELIST_MIN_LEN_FOR_LOOKALIKES = 4      # whitelist names: look-alike letters / numbers
_WHITELIST_MIN_LEN_FOR_TYPOS = 8           # whitelist names: one typing change


def _whitelist_names() -> dict[str, str]:
    """{"whatsapp": "whatsapp.com", ...} for whitelist sites that are not already a brand's official site.
    The name is the part before the first dot; when two sites share a name, the first in a-z order is kept."""
    names: dict[str, str] = {}
    for site in sorted(GENUINE_SITES - OFFICIAL_DOMAINS):
        name = site.partition(".")[0]
        if name and name not in names:
            names[name] = site
    return names


_WHITELIST = _whitelist_names()            # worked out once, when the app starts


def skeleton(label: str) -> str:
    """The name with look-alike characters replaced: 'rnaybank2u' -> 'maybank2u', 'paypa1' -> 'paypal'."""
    s = label.lower().translate(_CONFUSABLE)
    return s.replace("rn", "m").replace("vv", "w").replace("cl", "d")


def _skeleton_digits(label: str) -> str:
    return skeleton(label).translate(_DIGIT_SWAPS)


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Damerau-Levenshtein (optimal string alignment): changes needed to turn a into b, capped at limit+1."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


@dataclass
class Lookalike:
    official: str          # the real domain, e.g. "maybank2u.com.my"
    brand: str             # e.g. "Maybank"; empty for a whitelist site that is not in the brand list
    how: str               # plain-language trick, e.g. "the letters 'rn' look like 'm'"


def find_lookalike(label: str, suffix: str, displayed_label: str | None = None) -> Lookalike | None:
    """
    label  = registered name without suffix as received ("xn--pypal-4ve" or "paypa1")
    suffix = its public suffix ("com")
    displayed_label = the same name after punycode decoding ("pаypal"), if different
    """
    registered = f"{label}.{suffix}".lower()
    if registered in OFFICIAL_DOMAINS or registered in GENUINE_SITES or not label:
        return None                                    # a known genuine site is never a "copy"
    shown = (displayed_label or label).lower()
    candidates = []
    for key, domains in BRANDS.items():
        for official in sorted(domains):
            o_label, _, o_suffix = official.partition(".")
            if shown == o_label:
                continue                               # same name, other ending: see the note at the top
            if skeleton(shown) == o_label:
                candidates.append((1, official, key, "it uses look-alike letters (for example 'rn' for 'm' or a "
                                                    "foreign letter that looks the same)"))
            elif _skeleton_digits(shown) == o_label.translate(_DIGIT_SWAPS):
                candidates.append((1, official, key, "it swaps letters for look-alike numbers (for example '1' "
                                                    "for 'l' or '0' for 'o')"))
            elif len(o_label) >= _MIN_LEN_FOR_TYPOS:
                d = edit_distance(shown, o_label, limit=2)
                allowed = 1 if len(o_label) < 9 else 2
                if 0 < d <= allowed:
                    candidates.append((1 + d, official, key, f"it differs from the real name by {d} "
                                                            f"letter{'s' if d > 1 else ''}"))
    if candidates:
        _, official, key, how = min(candidates)      # the closest match; ties broken alphabetically
        return Lookalike(official=official, brand=display_name(key), how=how)
    return _whitelist_lookalike(shown)                # no brand matched: try the built-in whitelist


def _whitelist_lookalike(shown: str) -> Lookalike | None:
    """The same tricks against the whitelist's website names, with the stricter limits explained at the top."""
    if shown in _WHITELIST:
        return None                                    # same name, other ending
    plain, with_digits = skeleton(shown), _skeleton_digits(shown)
    candidates = []
    for name, site in _WHITELIST.items():
        if abs(len(name) - len(shown)) > 2:
            continue                                   # too different in length to be a copy (and saves time)
        if len(name) >= _WHITELIST_MIN_LEN_FOR_LOOKALIKES and plain == name:
            candidates.append((1, site, "it uses look-alike letters (for example 'rn' for 'm' or a foreign "
                                        "letter that looks the same)"))
        elif len(name) >= _WHITELIST_MIN_LEN_FOR_LOOKALIKES and with_digits == name.translate(_DIGIT_SWAPS):
            candidates.append((1, site, "it swaps letters for look-alike numbers (for example '1' for 'l' or "
                                        "'0' for 'o')"))
        elif len(name) >= _WHITELIST_MIN_LEN_FOR_TYPOS and edit_distance(shown, name, limit=1) == 1:
            candidates.append((2, site, "it differs from the real name by 1 letter"))
    if not candidates:
        return None
    _, site, how = min(candidates)
    return Lookalike(official=site, brand="", how=how)
