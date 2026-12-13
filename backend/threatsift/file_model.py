"""
FileAIModel: the local AI for Windows programs (Mustafa, 8 Dec 2026).

A Random Forest trained by ai/train_file_model.py on EMBER2024 (numbers describing 160,000 real Windows programs,
malware and safe; tested on 80,000 newer ones). It reads the 518 numbers of file_features.py from the file's
bytes and gives a chance (0-1) that the program is malware. It runs in pure Python on this PC; nothing is sent.

Only Windows programs (files that start with "MZ") are judged: the model never learned anything else.
Points as for the link AI: round(3.0 x chance, 1), only when the chance is 50 % or more.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path

from . import config
from .ai_model import ForestModel
from .file_features import features, is_windows_program
from .indicators import Indicator

MODEL_FILE = Path(__file__).resolve().parent / "models" / "file_model.json.gz"


class FileAIModel:
    def __init__(self, data: dict):
        self.meta = data["meta"]
        self.forest = ForestModel(data["trees"])
        self.report_from = self.meta.get("report_from", 0.5)

    @classmethod
    def load(cls, path: Path = MODEL_FILE) -> "FileAIModel":
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return cls(json.load(fh))

    def probability(self, data: bytes) -> float | None:
        """Chance (0-1) that this Windows program is malware; None for any other kind of file."""
        if not is_windows_program(data):
            return None
        return self.forest.predict_proba(features(data))

    def score_file(self, data: bytes, facts) -> Indicator | None:
        prob = self.probability(data)
        if prob is None or prob < self.report_from:
            return None
        learned = self.meta.get("metrics", {}).get("programs_train", 0)
        return Indicator(
            name="AI_FILE_RISK", category="AI model", weight=round(config.AI_MAX_POINTS * prob, 1),
            description=(f"ThreatSift's local AI model, which learned from {learned:,} real Windows programs "
                         f"(malware and safe), rates this program {prob:.0%} likely to be malware."),
            evidence=f"{prob:.4f}")


def load_file_model(path: Path = MODEL_FILE) -> FileAIModel | None:
    """The shipped file model, or None if the file is missing or damaged (files are then checked by rules only)."""
    try:
        return FileAIModel.load(path)
    except (OSError, ValueError, KeyError):
        return None
