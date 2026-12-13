"""
The measures used in Chapter 5 (build step 5), written out in plain Python so every number can be
explained and checked by hand (tests/test_evaluation.py has small worked examples).

"Positive" means the item SHOULD get a warning (a phishing link or a risky file).
ThreatSift "warns" when its verdict is Suspicious or Malicious (score 3.0 or more). The strict version
counts only Malicious (score 7.0 or more) as a warning.

    true positive  (TP)  should warn, and ThreatSift warned
    false negative (FN)  should warn, but ThreatSift said Safe        -> a missed threat
    false positive (FP)  should not warn, but ThreatSift warned       -> a false alarm
    true negative  (TN)  should not warn, and ThreatSift said Safe
"""
from __future__ import annotations

import math
import statistics
from collections import Counter


def confusion(should_warn: list[bool], warned: list[bool]) -> dict[str, int]:
    """Count TP, FP, TN and FN by comparing the expected answer with ThreatSift's answer, item by item."""
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for expected, got in zip(should_warn, warned, strict=True):
        if expected and got:
            counts["tp"] += 1
        elif expected and not got:
            counts["fn"] += 1
        elif not expected and got:
            counts["fp"] += 1
        else:
            counts["tn"] += 1
    return counts


def _divide(top: int, bottom: int) -> float | None:
    """top / bottom, or None when bottom is 0 (the measure does not exist, e.g. precision with no warnings)."""
    return top / bottom if bottom else None


def rates(c: dict[str, int]) -> dict[str, float | None]:
    """The usual measures from a confusion count. None = cannot be worked out (division by zero)."""
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    return {
        "accuracy": _divide(tp + tn, tp + fp + tn + fn),   # share of all items answered correctly
        "precision": _divide(tp, tp + fp),                 # of the warnings given, the share that were right
        "recall": _divide(tp, tp + fn),                    # of the threats, the share that got a warning
        "f1": _divide(2 * tp, 2 * tp + fp + fn),           # balance of precision and recall (same as 2PR/(P+R))
        "false_alarm_rate": _divide(fp, fp + tn),          # of the safe items, the share that got a warning
    }


def roc_auc(should_warn: list[bool], scores: list[float]) -> float | None:
    """
    Area under the ROC curve: the chance that a randomly chosen threat gets a HIGHER score than a randomly
    chosen safe item (a tie counts as half). 1.0 = threats always score higher, 0.5 = no better than guessing.

    Worked out by counting, not with a library: every threat earns 1 point for each safe item with a lower
    score and half a point for each safe item with the same score; AUC = points / (threats x safe items).
    To do this quickly, we walk through the score values from lowest to highest and keep a running count of
    the safe items already passed (they all have a lower score than the current value).
    """
    threat_scores = [s for s, w in zip(scores, should_warn, strict=True) if w]
    safe_scores = [s for s, w in zip(scores, should_warn, strict=True) if not w]
    if not threat_scores or not safe_scores:
        return None
    threats_at = Counter(threat_scores)        # score value -> how many threats have it
    safe_at = Counter(safe_scores)             # score value -> how many safe items have it
    points = 0.0
    safe_lower = 0                             # safe items with a lower score than the current value
    for score in sorted(set(threats_at) | set(safe_at)):         # every score value, lowest first
        points += threats_at[score] * (safe_lower + 0.5 * safe_at[score])
        safe_lower += safe_at[score]
    return points / (len(threat_scores) * len(safe_scores))


def latency_summary(ms: list[float]) -> dict[str, float]:
    """Typical (median), 95th percentile and slowest time per check, in milliseconds.

    95th percentile (nearest-rank method): sort the times; 95 % of the checks took this long or less.
    """
    if not ms:
        raise ValueError("no timings to summarise")
    ordered = sorted(ms)
    p95_position = math.ceil(0.95 * len(ordered)) - 1      # e.g. 20 timings -> the 19th smallest (index 18)
    return {"median_ms": statistics.median(ordered), "p95_ms": ordered[p95_position], "max_ms": ordered[-1]}
