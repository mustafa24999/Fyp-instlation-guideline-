"""
VerificationEngine: runs the layers and turns them into one verdict.

    local score      = rule points + AI points, clamped to 0..10
    VirusTotal score = from how many companies say "dangerous" (threat_intel.vt_score), only when it answered
    score            = the higher of the two (9 Dec 2026: VirusTotal leads when it warns; a new fake that
                       VirusTotal does not know yet still gets the local warning)
    Safe < 3 <= Suspicious < 7 <= Malicious

The same input always gives the same score (no randomness), and every point
comes from a listed indicator, so each verdict can be explained.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from . import config
from .db import Database, ScanRecord
from .file_analysis import FileAnalysisService, FileFacts
from .indicators import Indicator
from .threat_intel import ThreatIntelService, VTResult, vt_indicator
from .brands import OFFICIAL_DOMAINS
from .genuine import GENUINE_SITES
from .indicators import make
from .url_analysis import URLAnalysisService, _is_ip, decode_host, parse


class AIModel(Protocol):
    """Interface the local AI model will implement in build step 4."""
    def score_url(self, url: str) -> Indicator | None: ...
    def score_file(self, data: bytes, facts: FileFacts) -> Indicator | None: ...


@dataclass
class Verdict:
    scan_id: str
    target_type: str
    target: str
    score: float
    verdict: str
    indicators: list[Indicator]
    vt: VTResult
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id, "target_type": self.target_type, "target": self.target,
            "score": self.score, "verdict": self.verdict,
            "indicators": [i.to_dict() for i in self.indicators],
            "virustotal": self.vt.to_dict(),
            "score_from": score_from(self.indicators),
            "details": self.details,
        }


VT_REASON = "VT_MALICIOUS_COUNT"


def _two_scores(indicators) -> tuple[float, float]:
    """(local score, VirusTotal score). Local = every reason except VirusTotal's, added up and kept in 0..10."""
    local = sum(i.weight for i in indicators if i.name != VT_REASON)
    local = round(min(max(local, config.SCORE_MIN), config.SCORE_MAX), 1)
    vt = max((i.weight for i in indicators if i.name == VT_REASON), default=0.0)
    return local, vt


def combine(indicators: list[Indicator]) -> tuple[float, str]:
    """The final score: the higher of the local checks' score and VirusTotal's score."""
    local, vt = _two_scores(indicators)
    score = max(local, vt)
    return score, config.verdict_for(score)


def score_from(indicators) -> str:
    """Who decided the score: "VirusTotal" when its score is at least as high as the local one, else "ThreatSift"."""
    local, vt = _two_scores(indicators)
    return "VirusTotal" if vt > 0 and vt >= local else "ThreatSift"


def link_details(parsed, indicators) -> dict:
    """What the result window shows about a link: the site it really goes to, how it is displayed, and the
    real site for "Did you mean ...?". Used for a fresh scan and for a saved scan opened from History, so both
    windows look the same. `indicators` can be fresh Indicators or saved ones from the database."""
    details = {"registered_domain": parsed.registered, "host": parsed.host,
               "displayed_host": decode_host(parsed.host)}
    look = next((i for i in indicators if i.name == "LOOKALIKE_DOMAIN"), None)
    if look:
        details["did_you_mean"] = f"https://{look.evidence}"      # the real site, offered in the result window
    return details


class VerificationEngine:
    def __init__(self, db: Database, secret_box, intel: ThreatIntelService | None = None,
                 ai_model: AIModel | None = None):
        self.db = db
        self.secret_box = secret_box
        self.urls = URLAnalysisService()
        self.files = FileAnalysisService()
        self.intel = intel or ThreatIntelService(db)
        self.ai = ai_model

    def ai_switched_on(self) -> bool:
        """True when the AI model is loaded AND the user has not switched it off in Settings (on by default).
        Switching it off only stops asking the model; the model file itself is never changed."""
        return self.ai is not None and self.db.get_setting("ai_enabled", "true") == "true"

    async def scan_url(self, url: str, source: str = "manual") -> Verdict:
        parsed = parse(url)                       # raises InvalidURL for bad input
        indicators = self.urls.analyse(url)
        opened_before = 0 if _is_ip(parsed.host) else self.db.times_opened(parsed.registered)
        # A known website (an official brand site, or one on the built-in whitelist) is never "new".
        known = parsed.registered in OFFICIAL_DOMAINS or parsed.registered in GENUINE_SITES
        if opened_before == 0 and not _is_ip(parsed.host) and not known:
            indicators.append(make("FIRST_TIME_SITE", "Your history",
                                   f"You have never opened {parsed.registered} through ThreatSift before. Scam "
                                   "sites are almost always new to the person receiving them.", parsed.registered))
        if self.ai_switched_on():
            ai = self.ai.score_url(url)
            if ai:
                indicators.append(ai)
        enabled, key = self.intel.settings(self.secret_box)
        vt = await self.intel.lookup_url(parsed.original, enabled, key)
        details = link_details(parsed, indicators)
        details["times_opened_before"] = opened_before
        details["well_known"] = known
        return self._finish("URL", parsed.original, None, indicators, vt, source, details)

    def record_action(self, scan_id: str, action: str) -> bool:
        """Save what the user chose; an opened link also goes into the personal site history."""
        if not self.db.set_action(scan_id, action):
            return False
        if action == "opened":
            rec = self.db.get_scan(scan_id)
            if rec and rec.target_type == "URL":
                try:
                    p = parse(rec.target_value)
                    if not _is_ip(p.host):
                        self.db.mark_opened(p.registered)
                except Exception:
                    pass
        return True

    async def scan_file(self, data: bytes, filename: str, source: str = "manual") -> Verdict:
        indicators, facts = self.files.analyse(data, filename)
        if self.ai_switched_on():
            ai = self.ai.score_file(data, facts)
            if ai:
                indicators.append(ai)
        enabled, key = self.intel.settings(self.secret_box)
        vt = await self.intel.lookup_hash(facts.sha256, enabled, key)
        return self._finish("FILE", facts.filename, facts.sha256, indicators, vt, source, facts.to_dict())

    async def scan_qr(self, path: str, source: str = "qr") -> Verdict:
        """Read the QR code in a picture and score the link inside it (the link is not visited)."""
        from .qr import QRNotFound, decode_qr, first_link
        texts = decode_qr(path)
        if not texts:
            raise QRNotFound("No QR code was found in this picture.")
        link = first_link(texts)
        if not link:
            raise QRNotFound(f"The QR code contains text, not a web link: {texts[0][:120]}")
        verdict = await self.scan_url(link, source)
        verdict.details["found_in_qr"] = Path(path).name
        return verdict

    async def scan_path(self, path: str, source: str = "manual") -> Verdict:
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"No such file: {path}")
        if p.stat().st_size > config.MAX_FILE_BYTES:
            from .file_analysis import FileTooLarge
            raise FileTooLarge(f"File is larger than {config.MAX_FILE_BYTES // (1024 * 1024)} MB (NFR08).")
        return await self.scan_file(p.read_bytes(), p.name, source)

    async def fresh_virustotal(self, scan_id: str, path: str | None = None) -> Verdict:
        """Get VirusTotal's answer for a saved scan NOW: a link is sent to VirusTotal to be scanned; a file is
        uploaded (only when the user clicked "Upload", and only if it is still the same file that was scanned).
        The score is then worked out again with the same VirusTotal rule as a normal scan."""
        rec = self.db.get_scan(scan_id)
        if rec is None:
            raise LookupError("Scan not found.")
        enabled, key = self.intel.settings(self.secret_box)
        if not enabled or not key:
            raise ValueError("Turn on VirusTotal and save an API key in Settings first.")
        if rec.target_type == "URL":
            vt = await self.intel.analyse_url(rec.target_value, key)
        else:
            if not path or not Path(path).is_file():
                raise ValueError("The file is needed to upload it to VirusTotal.")
            data = Path(path).read_bytes()
            if hashlib.sha256(data).hexdigest() != rec.target_hash:
                raise ValueError("This file has changed since it was scanned, so it was not uploaded.")
            vt = await self.intel.upload_file(data, Path(path).name, rec.target_hash, key)
        # the reasons found by the scan stay; only the VirusTotal reason is replaced by the new answer
        indicators = [Indicator(i.name, i.category, i.weight, i.description, i.evidence)
                      for i in rec.indicators if i.name != "VT_MALICIOUS_COUNT"]
        if not vt.has_data:          # no answer (timeout or error): keep the saved score as it is
            return Verdict(scan_id, rec.target_type, rec.target_value, rec.risk_score, rec.verdict,
                           [Indicator(i.name, i.category, i.weight, i.description, i.evidence)
                            for i in rec.indicators], vt, self._saved_details(rec))
        extra = vt_indicator(vt)
        if extra:
            indicators.append(extra)
        indicators.sort(key=lambda i: i.weight, reverse=True)
        score, label = combine(indicators)
        self.db.update_virustotal(scan_id, score, label, vt.status, vt.malicious, extra.to_dict() if extra else None)
        return Verdict(scan_id, rec.target_type, rec.target_value, score, label, indicators, vt,
                       self._saved_details(rec))

    @staticmethod
    def _saved_details(rec) -> dict:
        if rec.target_type == "URL":
            try:
                return link_details(parse(rec.target_value), rec.indicators)
            except Exception:
                return {}
        return {"sha256": rec.target_hash, "filename": rec.target_value}

    def _finish(self, target_type, target, sha256, indicators, vt: VTResult, source, details) -> Verdict:
        extra = vt_indicator(vt)
        if extra:
            indicators.append(extra)
        indicators.sort(key=lambda i: i.weight, reverse=True)
        score, label = combine(indicators)
        ai_points = next((i.weight for i in indicators if i.category == "AI model"), None)
        record = self.db.save_scan(ScanRecord(
            target_type=target_type, target_value=target[:2048], target_hash=sha256, risk_score=score,
            verdict=label, vt_status=vt.status, vt_malicious=vt.malicious, ai_score=ai_points, source=source,
        ), [i.to_dict() for i in indicators])
        return Verdict(record.scan_id, target_type, target, score, label, indicators, vt, details)
