"""
The Indicator record shared by every analysis service.

An indicator is one warning sign that fired, e.g. "the URL uses a raw IP
address". It carries the points it adds to the score and a plain-language
sentence for the user (FR08), so every verdict can be explained line by line.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict

from . import config


@dataclass(frozen=True)
class Indicator:
    name: str          # e.g. "RAW_IP_HOST" (matches report Table 4.1)
    category: str      # e.g. "URL Domain", "File", "Threat Intel", "AI model"
    weight: float      # points added on the 0-10 scale
    description: str   # plain-language reason shown to the user
    evidence: str = "" # the value that triggered it, e.g. "192.168.4.20"

    def to_dict(self) -> dict:
        return asdict(self)


def make(name: str, category: str, description: str, evidence: str = "") -> Indicator:
    """Build an indicator using the weight configured for its name."""
    return Indicator(name=name, category=category, weight=config.WEIGHTS[name],
                     description=description, evidence=evidence)
