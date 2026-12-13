"""EngineClient: the desktop app's only way to reach the analysis engine (REST + token, FR10)."""
from __future__ import annotations

import httpx

from threatsift import config


class EngineError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class EngineClient:
    def __init__(self, base_url: str | None = None, token: str | None = None):
        self.base_url = base_url or f"http://{config.HOST}:{config.PORT}"
        self._token = token
        # One client for the whole app (thread-safe, reuses the connection). trust_env=False: the engine is
        # on 127.0.0.1, so a proxy configured on the PC must never be used for these calls.
        self._http = httpx.Client(trust_env=False, timeout=10.0)

    @property
    def token(self) -> str:
        if self._token is None:
            path = config.data_dir() / "api_token.txt"
            self._token = path.read_text(encoding="utf-8").strip() if path.exists() else ""
        return self._token

    def report_html(self, scan_id: str) -> str:
        """The evidence report page for one scan (feature 6)."""
        try:
            r = self._http.get(f"{self.base_url}/history/{scan_id}/report", headers={config.TOKEN_HEADER: self.token})
        except httpx.HTTPError as exc:
            raise EngineError(f"The ThreatSift engine is not reachable ({type(exc).__name__}).") from exc
        if r.status_code >= 400:
            raise EngineError("Could not make the report for this scan.", r.status_code)
        return r.text

    def _call(self, method: str, path: str, **kw):
        try:
            r = self._http.request(method, self.base_url + path, headers={config.TOKEN_HEADER: self.token},
                                   timeout=kw.pop("timeout", 10.0), **kw)
        except httpx.HTTPError as exc:
            raise EngineError(f"The ThreatSift engine is not reachable ({type(exc).__name__}).") from exc
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise EngineError(str(detail), r.status_code)
        return r.json()

    # scanning
    def scan_image(self, path: str, source: str = "manual") -> dict:
        """A picture: score the link in its QR code if it has one, otherwise check it as a normal file."""
        try:
            return self._call("POST", "/scan/qr", json={"path": path, "source": source}, timeout=30.0)
        except EngineError as exc:
            if exc.status in (422, 501) and "not a web link" not in str(exc):
                return self.scan_path(path, source)        # no QR code (or no QR reader): ordinary file check
            raise

    def scan_qr(self, path: str, source: str = "manual") -> dict:
        """Only the QR code: unlike scan_image there is no fall-back to a file check, so a picture without a
        QR code gives a clear error (used by the "Scan QR code" button and Ctrl+V)."""
        try:
            return self._call("POST", "/scan/qr", json={"path": path, "source": source}, timeout=30.0)
        except EngineError as exc:
            if exc.status == 422:
                raise EngineError("No QR code with a web link was found in this picture. Try a clearer or "
                                  "bigger picture of the QR code.", 422) from exc
            raise

    def scan_url(self, url: str, source: str = "manual") -> dict:
        return self._call("POST", "/scan/url", json={"url": url, "source": source})

    def scan_path(self, path: str, source: str = "manual") -> dict:
        return self._call("POST", "/scan/path", json={"path": path, "source": source}, timeout=30.0)

    # history and stats
    def history(self, limit: int = 200) -> list[dict]:
        return self._call("GET", f"/history?limit={limit}")

    def scan(self, scan_id: str) -> dict:
        return self._call("GET", f"/history/{scan_id}")

    def fresh_virustotal(self, scan_id: str, path: str | None = None) -> dict:
        """Ask VirusTotal now (scan an unknown link, or upload a file the user chose). VirusTotal can take a few
        minutes, so this waits longer than other calls; it always runs in the background."""
        return self._call("POST", f"/history/{scan_id}/virustotal", json={"path": path}, timeout=240.0)

    def record_action(self, scan_id: str, action: str) -> None:
        self._call("POST", f"/history/{scan_id}/action", json={"action": action})

    def stats(self) -> dict:
        """{"window": 50, "counts": {...}, "by_type": {"URL": {...}, "FILE": {...}}}"""
        return self._call("GET", "/stats")

    # settings
    def settings(self) -> dict:
        return self._call("GET", "/settings")

    def update_settings(self, **kw) -> dict:
        return self._call("PUT", "/settings", json=kw)

    def system(self) -> dict:
        """Database and AI model overview for the System page (read only)."""
        return self._call("GET", "/system")

    def system_table(self, name: str, limit: int = 200) -> dict:
        """The saved rows of one database table, newest first (System page, read only)."""
        return self._call("GET", f"/system/table/{name}", params={"limit": limit})

    def prefs(self) -> dict:
        return self._call("GET", "/prefs")

    def update_prefs(self, **kw) -> dict:
        return self._call("PUT", "/prefs", json=kw)
