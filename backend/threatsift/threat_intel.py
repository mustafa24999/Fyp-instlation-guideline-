"""
ThreatIntelService: optional VirusTotal enrichment (FR06, FR11).

Privacy: only the URL string or the file's SHA-256 hash is sent, never the file.
Quota:   results are cached for 24 hours and at most 4 requests/minute are made.
Speed:   a hard 2.5 s deadline keeps the whole scan inside NFR01's 3 seconds.
Fresh scans (8 Dec 2026): a link VirusTotal has never seen is sent to VirusTotal to be scanned (only the link),
         and a file is uploaded ONLY when the user clicks "Upload to VirusTotal" (the whole file is sent, so the
         app asks first). Both run after the result window is shown and may take up to a few minutes.
If anything goes wrong the scan still completes with the local verdict, and the
status explains why VirusTotal was not used.
"""
from __future__ import annotations

import asyncio
import base64
import time
from collections import deque
from dataclasses import dataclass, field

import httpx

from . import config
from .indicators import Indicator


@dataclass
class VTResult:
    # used | cached | analysed | not_found | disabled | no_key | rate_limited | timeout | error
    status: str
    malicious: int | None = None
    suspicious: int | None = None
    engines: int | None = None
    message: str = ""
    harmless: int | None = None          # engines that said "safe"
    undetected: int | None = None        # engines that found nothing (no opinion)
    flagged: list = field(default_factory=list)   # [{"engine", "category", "label"}] that said malicious/suspicious

    def to_dict(self) -> dict:
        """VirusTotal's answer as the result window gets it."""
        return {"status": self.status, "malicious": self.malicious, "suspicious": self.suspicious,
                "harmless": self.harmless, "undetected": self.undetected, "engines": self.engines,
                "flagged": self.flagged, "message": self.message}

    @property
    def has_data(self) -> bool:
        return self.malicious is not None


class ThreatIntelService:
    def __init__(self, db, transport: httpx.AsyncBaseTransport | None = None):
        self.db = db
        self.transport = transport          # tests inject a fake VirusTotal here
        self._calls: deque[float] = deque()  # timestamps of recent API calls

    # -- settings stored in the database -----------------------------------------
    def settings(self, secret_box) -> tuple[bool, str | None]:
        enabled = self.db.get_setting("vt_enabled", "false") == "true"
        stored = self.db.get_setting("vt_api_key")
        key = secret_box.decrypt(stored) if stored else None
        return enabled, key

    # -- lookups --------------------------------------------------------------------
    async def lookup_url(self, url: str, enabled: bool, api_key: str | None) -> VTResult:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        return await self._lookup(f"url:{url}", f"/urls/{url_id}", enabled, api_key)

    async def lookup_hash(self, sha256: str, enabled: bool, api_key: str | None) -> VTResult:
        return await self._lookup(f"file:{sha256}", f"/files/{sha256}", enabled, api_key)

    async def _lookup(self, cache_key: str, path: str, enabled: bool, api_key: str | None) -> VTResult:
        if not enabled:
            return VTResult("disabled", message="VirusTotal check is turned off.")
        if not api_key:
            return VTResult("no_key", message="No VirusTotal API key has been set.")

        cached = self.db.vt_get(cache_key)
        if cached is not None and not cached.get("not_found") and "harmless" not in cached:
            cached = None            # saved before 8 Dec 2026 with only two numbers: ask again for the full answer
        if cached is not None:
            if cached.get("not_found"):      # a saved "never seen" answer: say so, so a fresh scan can be offered
                return VTResult("not_found", 0, 0, 0, "VirusTotal has no record of this item.")
            return from_summary("cached", cached, "VirusTotal result from the last 24 hours.")

        if not self._take_rate_slot():
            return VTResult("rate_limited", message="VirusTotal free limit reached (4 per minute); "
                                                    "local result shown.")
        try:
            # httpx timeouts apply per connection phase; wait_for caps the TOTAL time.
            resp = await asyncio.wait_for(self._get(path, api_key), timeout=config.VT_TIMEOUT_SECONDS)
        except (httpx.TimeoutException, asyncio.TimeoutError):
            return VTResult("timeout", message="VirusTotal did not answer in time; local result shown.")
        except httpx.HTTPError as exc:
            return VTResult("error", message=f"Could not reach VirusTotal ({type(exc).__name__}).")

        if resp.status_code == 404:
            summary = {"malicious": 0, "suspicious": 0, "engines": 0, "not_found": True}
            self.db.vt_put(cache_key, summary, config.VT_CACHE_HOURS)
            return VTResult("not_found", 0, 0, 0, "VirusTotal has no record of this item.")
        if resp.status_code == 401:
            return VTResult("error", message="VirusTotal rejected the API key.")
        if resp.status_code == 429:
            return VTResult("rate_limited", message="VirusTotal quota exceeded; local result shown.")
        if resp.status_code != 200:
            return VTResult("error", message=f"VirusTotal answered HTTP {resp.status_code}.")

        attrs = resp.json().get("data", {}).get("attributes", {})
        summary = summarise(attrs.get("last_analysis_stats", {}), attrs.get("last_analysis_results", {}))
        self.db.vt_put(cache_key, summary, config.VT_CACHE_HOURS)
        return from_summary("used", summary, "Checked with VirusTotal.")

    # -- fresh scans (run after the result window is shown) ---------------------------
    async def analyse_url(self, url: str, api_key: str) -> VTResult:
        """Ask VirusTotal to scan a link it has not seen. Only the link is sent."""
        return await self._analyse(f"url:{url}", "/urls", {"data": {"url": url}}, api_key)

    async def upload_file(self, data: bytes, filename: str, sha256: str, api_key: str) -> VTResult:
        """Send the WHOLE file to VirusTotal. Only called when the user clicked "Upload to VirusTotal"."""
        if len(data) > config.VT_UPLOAD_MAX_BYTES:
            return VTResult("error", message="This file is too big to upload to VirusTotal from ThreatSift "
                                             f"(limit {config.VT_UPLOAD_MAX_BYTES // (1024 * 1024)} MB).")
        return await self._analyse(f"file:{sha256}", "/files", {"files": {"file": (filename, data)}}, api_key)

    async def _analyse(self, cache_key: str, path: str, body: dict, api_key: str) -> VTResult:
        """Send the item, then ask for the answer every VT_POLL_SECONDS until VirusTotal says it is finished."""
        deadline = time.monotonic() + config.VT_ANALYSIS_WAIT_SECONDS
        async with httpx.AsyncClient(base_url=config.VT_BASE_URL, transport=self.transport,
                                     timeout=30, headers={"x-apikey": api_key}) as client:
            try:
                await self._wait_for_slot(deadline)
                sent = await client.post(path, **body)
                if sent.status_code == 401:
                    return VTResult("error", message="VirusTotal rejected the API key.")
                if sent.status_code != 200:
                    return VTResult("error", message=f"VirusTotal answered HTTP {sent.status_code}.")
                analysis_id = sent.json()["data"]["id"]
                while True:
                    await asyncio.sleep(config.VT_POLL_SECONDS)
                    if time.monotonic() > deadline:
                        break
                    await self._wait_for_slot(deadline)
                    got = await client.get(f"/analyses/{analysis_id}")
                    attrs = got.json().get("data", {}).get("attributes", {}) if got.status_code == 200 else {}
                    if attrs.get("status") == "completed":
                        summary = summarise(attrs.get("stats", {}), attrs.get("results", {}))
                        self.db.vt_put(cache_key, summary, config.VT_CACHE_HOURS)
                        return from_summary("analysed", summary, "VirusTotal scanned it just now.")
            except TimeoutError:            # waited too long for a free slot inside the 4-per-minute limit
                pass
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                return VTResult("error", message=f"Could not get an answer from VirusTotal ({type(exc).__name__}).")
        return VTResult("timeout", message="VirusTotal did not finish in time. Try again in a few minutes.")

    async def _wait_for_slot(self, deadline: float) -> None:
        """Stay inside the free limit (4 calls a minute) by waiting for a free slot instead of failing."""
        while not self._take_rate_slot():
            if time.monotonic() > deadline:
                raise TimeoutError("no free VirusTotal slot")
            await asyncio.sleep(min(5, config.VT_POLL_SECONDS) or 0.01)

    async def _get(self, path: str, api_key: str) -> httpx.Response:
        async with httpx.AsyncClient(base_url=config.VT_BASE_URL, transport=self.transport,
                                     timeout=config.VT_TIMEOUT_SECONDS) as client:
            return await client.get(path, headers={"x-apikey": api_key})

    def _take_rate_slot(self) -> bool:
        now = time.monotonic()
        while self._calls and now - self._calls[0] > 60:
            self._calls.popleft()
        if len(self._calls) >= config.VT_REQUESTS_PER_MINUTE:
            return False
        self._calls.append(now)
        return True


def summarise(stats: dict, results: dict) -> dict:
    """VirusTotal's answer in the few numbers and names the app shows: how many engines said malicious,
    suspicious, harmless (safe) or found nothing, and which engines warned (dangerous ones first, then A-Z)."""
    counts = {k: int(stats.get(k, 0) or 0) for k in ("malicious", "suspicious", "harmless", "undetected")}
    flagged = sorted(({"engine": r.get("engine_name") or name, "category": r.get("category"),
                       "label": r.get("result") or r.get("category")}
                      for name, r in results.items() if r.get("category") in ("malicious", "suspicious")),
                     key=lambda f: (f["category"] != "malicious", f["engine"].lower()))
    engines = int(sum(v for v in stats.values() if isinstance(v, int)))
    return {**counts, "engines": engines, "flagged": flagged[:config.VT_FLAGGED_SHOWN]}


def from_summary(status: str, summary: dict, message: str) -> VTResult:
    return VTResult(status, summary.get("malicious"), summary.get("suspicious"), summary.get("engines"), message,
                    summary.get("harmless"), summary.get("undetected"), summary.get("flagged", []))


# Plain words for a VirusTotal status saved in the history. Only the status code is stored with a scan, so the
# history window and the evidence report use these instead of showing codes such as "not_found".
STATUS_TEXT = {
    "used": "Checked with VirusTotal.",
    "cached": "Checked with VirusTotal (a saved answer from the last 24 hours).",
    "analysed": "VirusTotal scanned it when ThreatSift asked.",
    "not_found": "VirusTotal had no record of this item.",
    "disabled": "The VirusTotal check was turned off.",
    "no_key": "No VirusTotal API key was set.",
    "rate_limited": "The VirusTotal limit was reached, so only the local checks were used.",
    "timeout": "VirusTotal did not answer in time, so only the local checks were used.",
    "error": "VirusTotal could not be reached, so only the local checks were used.",
}


def status_text(status: str | None, malicious: int | None = None) -> str:
    """One sentence for a saved scan, e.g. 'Checked with VirusTotal. 3 antivirus engines flagged it.'"""
    text = STATUS_TEXT.get(status or "", "Not checked with VirusTotal.")
    if malicious:
        text += f" {malicious} antivirus engine{'s' if malicious != 1 else ''} flagged it."
    return text


def vt_score(dangerous: int) -> float:
    """VirusTotal's answer as a 0-10 score, from how many companies say "dangerous" (see config.py):
    0 -> 0.0, 1 -> 1.5, then a straight line from 2 companies = 3.0 to 15 companies = 10.0 (never more)."""
    if dangerous <= 0:
        return 0.0
    if dangerous < config.VT_GOOD_FROM:
        return config.VT_ONE_ENGINE_SCORE
    if dangerous >= config.VT_GOOD_UP_TO:
        return config.SCORE_MAX
    # how far along the 2..15 range this count is (0 = start, 1 = end), mapped onto 3.0..10.0
    along = (dangerous - config.VT_GOOD_FROM) / (config.VT_GOOD_UP_TO - config.VT_GOOD_FROM)
    return round(config.SAFE_BELOW + along * (config.SCORE_MAX - config.SAFE_BELOW), 1)


def vt_indicator(result: VTResult) -> Indicator | None:
    """VirusTotal's answer as a reason whose weight is the VirusTotal score. The engine does NOT add it to the
    other points: the higher of the two scores wins (engine.combine)."""
    if not result.has_data or not result.malicious:
        return None
    score = vt_score(result.malicious)
    return Indicator("VT_MALICIOUS_COUNT", "Threat Intel", score,
                     f"{result.malicious} of {result.engines or '?'} security companies on VirusTotal say this is "
                     f"dangerous, which gives a VirusTotal score of {score:.1f}.", str(result.malicious))
