"""
FastAPI application: the local REST API used by the desktop app and the
interception layer (NFR06). Interactive docs: http://127.0.0.1:8765/docs

Every route except /health needs the X-ThreatSift-Token header (FR10).
"""
from __future__ import annotations

import secrets
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import __version__, config
from .db import VIEWABLE_TABLES, Database
from .engine import VerificationEngine, link_details, score_from
from .file_analysis import FileTooLarge
from .security import SecretBox, load_or_create_token
from .threat_intel import ThreatIntelService, status_text
from .url_analysis import InvalidURL, parse

Source = Literal["manual", "link_intercept", "file_intercept", "downloads", "explorer", "qr"]


class URLRequest(BaseModel):
    url: str = Field(..., max_length=8192, examples=["http://paypal.com.secure-login.example.net/verify"])
    source: Source = "manual"


class PathRequest(BaseModel):
    path: str
    source: Source = "manual"


class ActionRequest(BaseModel):
    action: Literal["opened", "cancelled"]


class FreshVTRequest(BaseModel):
    path: str | None = None      # only for a file: the file on this PC to upload (the user clicked "Upload")


class SettingsUpdate(BaseModel):
    vt_enabled: bool | None = None
    ai_enabled: bool | None = None        # the Local AI model switch in Settings (on by default)
    vt_api_key: str | None = Field(None, description="Empty string removes the key")


def create_app(data_dir: Path | None = None, intel_transport=None, ai_model=None) -> FastAPI:
    folder = data_dir or config.data_dir()
    db = Database(folder / "threatsift.db")
    box = SecretBox(folder)
    token = load_or_create_token(folder)
    engine = VerificationEngine(db, box, ThreatIntelService(db, intel_transport), ai_model)

    app = FastAPI(title="ThreatSift Engine", version=__version__,
                  description="Local static analysis of URLs and files. Listens on 127.0.0.1 only.")
    app.state.db, app.state.engine, app.state.token = db, engine, token

    def require_token(x_threatsift_token: str | None = Header(None)):
        if not x_threatsift_token or not secrets.compare_digest(x_threatsift_token, token):
            raise HTTPException(401, "Missing or wrong X-ThreatSift-Token header.")

    auth = [Depends(require_token)]

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "ThreatSift Engine", "version": __version__}

    @app.post("/scan/url", dependencies=auth)
    async def scan_url(req: URLRequest):
        try:
            return (await engine.scan_url(req.url, req.source)).to_dict()
        except InvalidURL as exc:
            raise HTTPException(400, str(exc))

    @app.post("/scan/path", dependencies=auth)
    async def scan_path(req: PathRequest):
        """Scan a file on this computer by its path (used by the desktop app and interception)."""
        try:
            return (await engine.scan_path(req.path, req.source)).to_dict()
        except FileNotFoundError as exc:
            raise HTTPException(404, str(exc))
        except FileTooLarge as exc:
            raise HTTPException(413, str(exc))

    @app.post("/scan/file", dependencies=auth)
    async def scan_file(file: UploadFile = File(...), source: Source = Form("manual")):
        data = await file.read(config.MAX_FILE_BYTES + 1)
        try:
            return (await engine.scan_file(data, file.filename or "upload", source)).to_dict()
        except FileTooLarge as exc:
            raise HTTPException(413, str(exc))

    @app.post("/scan/qr", dependencies=auth)
    async def scan_qr(req: PathRequest):
        """Feature 5: read the QR code in a picture on this PC and score its link."""
        from .qr import QRNotAvailable, QRNotFound
        if not Path(req.path).is_file():
            raise HTTPException(404, f"No such file: {req.path}")
        try:
            return (await engine.scan_qr(req.path, "qr" if req.source == "manual" else req.source)).to_dict()
        except QRNotAvailable as exc:
            raise HTTPException(501, str(exc))
        except QRNotFound as exc:
            raise HTTPException(422, str(exc))
        except InvalidURL as exc:
            raise HTTPException(422, f"The QR code's link is not valid: {exc}")

    @app.get("/history", dependencies=auth)
    def history(limit: int = 50):
        limit = max(1, min(limit, 500))
        return [{"scan_id": r.scan_id, "target_type": r.target_type, "target": r.target_value,
                 "score": r.risk_score, "verdict": r.verdict, "source": r.source,
                 "user_action": r.user_action, "vt_status": r.vt_status, "ai_points": r.ai_score,
                 "reasons": [{"name": i.name, "weight": i.weight} for i in r.indicators],   # for the CSV export
                 "created_at": r.created_at.isoformat() + "Z"} for r in db.recent_scans(limit)]

    @app.get("/history/{scan_id}", dependencies=auth)
    def history_item(scan_id: str):
        r = db.get_scan(scan_id)
        if not r:
            raise HTTPException(404, "Scan not found.")
        details = {"sha256": r.target_hash}
        if r.target_type == "URL":
            try:      # rebuilt from the saved link and reasons, the same way a fresh scan builds them
                details = link_details(parse(r.target_value), r.indicators)
            except InvalidURL:
                pass
        return {"scan_id": r.scan_id, "details": details, "score_from": score_from(r.indicators), "target_type": r.target_type, "target": r.target_value,
                "sha256": r.target_hash, "score": r.risk_score, "verdict": r.verdict, "source": r.source,
                "user_action": r.user_action, "vt_status": r.vt_status, "vt_malicious": r.vt_malicious,
                # the same shape as a fresh scan, in plain words (not codes such as "not_found")
                "virustotal": {"status": r.vt_status, "malicious": r.vt_malicious,
                               "message": status_text(r.vt_status, r.vt_malicious)},
                # VirusTotal's full answer (engine counts and names), while it is still saved (24 hours)
                "virustotal_details": db.vt_get(("url:" if r.target_type == "URL" else "file:")
                                                + (r.target_value if r.target_type == "URL" else (r.target_hash or ""))),
                "created_at": r.created_at.isoformat() + "Z",
                "indicators": [{"name": i.name, "category": i.category, "weight": i.weight,
                                "description": i.description, "evidence": i.evidence} for i in r.indicators]}

    @app.get("/history/{scan_id}/report", dependencies=auth, response_class=HTMLResponse)
    def evidence_report(scan_id: str):
        """Feature 6: a printable evidence page for one scan."""
        from .report import build_report
        r = db.get_scan(scan_id)
        if not r:
            raise HTTPException(404, "Scan not found.")
        return HTMLResponse(build_report(r))

    @app.post("/history/{scan_id}/virustotal", dependencies=auth)
    async def fresh_virustotal(scan_id: str, req: FreshVTRequest):
        """Ask VirusTotal now: scan a link it has not seen, or upload a file the user chose to upload."""
        try:
            return (await engine.fresh_virustotal(scan_id, req.path)).to_dict()
        except LookupError as exc:
            raise HTTPException(404, str(exc))
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/history/{scan_id}/action", dependencies=auth)
    def record_action(scan_id: str, req: ActionRequest):
        if not engine.record_action(scan_id, req.action):
            raise HTTPException(404, "Scan not found.")
        return {"scan_id": scan_id, "user_action": req.action}

    @app.get("/stats", dependencies=auth)
    def stats():
        """Counts for the activity graph: last 50 scans overall, and last 50 links / last 50 files separately."""
        n = config.HISTORY_GRAPH_WINDOW
        return {"window": n, "counts": db.verdict_counts(n),
                "by_type": {"URL": db.verdict_counts(n, "URL"), "FILE": db.verdict_counts(n, "FILE")}}

    @app.get("/settings", dependencies=auth)
    def get_settings():
        return {"vt_enabled": db.get_setting("vt_enabled", "false") == "true",
                "vt_api_key_set": db.get_setting("vt_api_key") is not None,
                "ai_enabled": db.get_setting("ai_enabled", "true") == "true",
                "thresholds": {"safe_below": config.SAFE_BELOW, "malicious_from": config.MALICIOUS_FROM},
                "ai_model": ({"loaded": True, "trained_on": ai_model.meta["train_rows"],
                              "test_metrics": ai_model.meta["metrics_on_test"]}
                             if getattr(ai_model, "meta", None) else {"loaded": False}),
                "weights": config.WEIGHTS}

    @app.put("/settings", dependencies=auth)
    def put_settings(req: SettingsUpdate):
        if req.vt_enabled is not None:
            db.set_setting("vt_enabled", "true" if req.vt_enabled else "false")
        if req.ai_enabled is not None:
            db.set_setting("ai_enabled", "true" if req.ai_enabled else "false")
        if req.vt_api_key is not None:
            key = req.vt_api_key.strip()
            db.set_setting("vt_api_key", box.encrypt(key) if key else None)
        return get_settings()

    def ai_models() -> dict:
        """For the System page: each local AI model and whether it really works right now (9 Dec 2026)."""
        backup = getattr(ai_model, "fallback", ai_model)          # the Random Forest for website names
        file_ai = getattr(backup, "file_model", None)             # the EMBER2024 model for Windows programs
        llm = None
        if hasattr(ai_model, "status"):                           # the LLM in Ollama (live check)
            llm = {"name": config.LLM_MODEL, **ai_model.status(), "report_from": ai_model.report_from}
        file_info = {"loaded": False}
        if file_ai is not None:
            m = file_ai.meta.get("metrics", {})
            file_info = {"loaded": True, "dataset": "EMBER2024", "programs_train": m.get("programs_train"),
                         "programs_test": m.get("programs_test"), "accuracy": m.get("accuracy"),
                         "false_alarm_rate": m.get("false_alarm_rate"), "report_from": file_ai.report_from}
        backup_info = {"loaded": False}
        if getattr(backup, "meta", None):
            backup_info = {"loaded": True, "dataset": "PhiUSIIL", "train_rows": backup.meta.get("train_rows"),
                           "report_from": getattr(backup, "report_from", 0.5)}
        return {"switched_on": engine.ai_switched_on(), "llm": llm, "file": file_info, "backup": backup_info}

    @app.get("/system", dependencies=auth)
    def system():
        """For the System page: what the database holds, how the score is worked out and which AI models work.
        Read only."""
        size = db.path.stat().st_size if db.path.exists() else 0
        models = ai_models()
        url_rules = {"URL_LENGTH_HIGH", "RAW_IP_HOST", "SUBDOMAIN_COUNT_HIGH", "SUSPICIOUS_KEYWORD_IN_PATH",
                     "NO_HTTPS", "URL_SHORTENER", "IDN_PUNYCODE_USE", "BRAND_IN_SUBDOMAIN", "LOOKALIKE_DOMAIN",
                     "FIRST_TIME_SITE"}
        scoring = {   # straight from config.py, so the page always shows the weights the engine really uses
            "safe_below": config.SAFE_BELOW, "malicious_from": config.MALICIOUS_FROM, "max": config.SCORE_MAX,
            "rules": [{"name": n, "weight": w, "text": config.RULE_TEXT.get(n, n),
                       "kind": "link" if n in url_rules else "file"} for n, w in config.WEIGHTS.items()],
            "ai_max": config.AI_MAX_POINTS, "ai_from": getattr(ai_model, "report_from", None),
            "file_ai_from": models["file"].get("report_from"),
            "vt_one": config.VT_ONE_ENGINE_SCORE, "vt_from": config.VT_GOOD_FROM, "vt_up_to": config.VT_GOOD_UP_TO}
        return {"engine": {"version": __version__, "address": f"{config.HOST}:{config.PORT}"},
                "database": {"type": "SQLite", "file": str(db.path), "size_bytes": size, **db.overview()},
                "ai_models": models, "scoring": scoring}

    @app.get("/system/table/{name}", dependencies=auth)
    def system_table(name: str, limit: int = 200):
        """The saved rows of one database table, newest first (System page). Read only; the key stays hidden."""
        try:
            return db.table_rows(name, max(1, min(limit, 1000)))
        except KeyError:
            raise HTTPException(404, "No such table. Choose one of: " + ", ".join(VIEWABLE_TABLES))

    # ---- desktop-app preferences (interception mode, routes, remembered handlers) ----
    DEFAULT_PREFS = {"intercept_mode": "ask", "links": True, "previous_handlers": {},
                     "ask_setup": True}      # ask at start to turn on link protection (False = "don't ask again")

    @app.get("/prefs", dependencies=auth)
    def get_prefs():
        import json
        stored = json.loads(db.get_setting("app_prefs", "{}"))
        return {**DEFAULT_PREFS, **stored}

    @app.put("/prefs", dependencies=auth)
    def put_prefs(update: dict):
        import json
        prefs = get_prefs()
        unknown = set(update) - set(DEFAULT_PREFS)
        if unknown:
            raise HTTPException(400, f"Unknown preference(s): {', '.join(sorted(unknown))}")
        if "intercept_mode" in update and update["intercept_mode"] not in ("ask", "auto", "off"):
            raise HTTPException(400, "intercept_mode must be ask, auto or off.")
        prefs.update(update)
        db.set_setting("app_prefs", json.dumps(prefs))
        return prefs

    return app
