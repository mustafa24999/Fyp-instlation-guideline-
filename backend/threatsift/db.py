"""
Local SQLite storage (report Section 4.6, four entities).

  ScanRecord          one row per scan (the audit record and history)
  TriggeredIndicator  the reasons behind each scan (one-to-many)
  VirusTotalCache     VirusTotal answers kept for 24 hours
  ConfigSetting       settings such as the encrypted VirusTotal key
  SiteHistory         websites the user has chosen to open (FYP2: "first time you've seen this site")
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import (Boolean, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, select,
                        func)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scan_record"
    scan_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target_type: Mapped[str] = mapped_column(String(4))             # "URL" | "FILE"
    target_value: Mapped[str] = mapped_column(String(2048))         # the URL, or the file name
    target_hash: Mapped[str | None] = mapped_column(String(64))     # SHA-256 for files
    risk_score: Mapped[float] = mapped_column(Float)                # 0-10
    verdict: Mapped[str] = mapped_column(String(12))                # Safe | Suspicious | Malicious
    vt_status: Mapped[str] = mapped_column(String(20), default="disabled")
    vt_malicious: Mapped[int | None] = mapped_column(Integer)
    ai_score: Mapped[float | None] = mapped_column(Float)           # filled from build step 4
    source: Mapped[str] = mapped_column(String(20), default="manual")
    user_action: Mapped[str | None] = mapped_column(String(10))     # opened | cancelled
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    indicators: Mapped[list["TriggeredIndicator"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="TriggeredIndicator.weight.desc()")


class TriggeredIndicator(Base):
    __tablename__ = "triggered_indicator"
    indicator_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_record.scan_id"))
    name: Mapped[str] = mapped_column(String(40))
    category: Mapped[str] = mapped_column(String(20))
    weight: Mapped[float] = mapped_column(Float)
    evidence: Mapped[str] = mapped_column(String(300), default="")
    description: Mapped[str] = mapped_column(Text)
    scan: Mapped[ScanRecord] = relationship(back_populates="indicators")


class VirusTotalCache(Base):
    __tablename__ = "virustotal_cache"
    cache_key: Mapped[str] = mapped_column(String(2100), primary_key=True)   # "url:<url>" | "file:<sha256>"
    response_json: Mapped[str] = mapped_column(Text)
    malicious_count: Mapped[int] = mapped_column(Integer, default=0)
    suspicious_count: Mapped[int] = mapped_column(Integer, default=0)
    cached_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)


class SiteHistory(Base):
    """One row per website (registered domain) the user has opened through ThreatSift. Stays on this PC."""
    __tablename__ = "site_history"
    registered_domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    times_opened: Mapped[int] = mapped_column(Integer, default=0)
    first_opened: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_opened: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ConfigSetting(Base):
    __tablename__ = "config_setting"
    setting_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    setting_value: Mapped[str] = mapped_column(Text)


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.engine = create_engine(f"sqlite:///{path}", future=True)
        Base.metadata.create_all(self.engine)
        self._session = sessionmaker(self.engine, expire_on_commit=False)

    def session(self) -> Session:
        return self._session()

    # ---- scans --------------------------------------------------------------
    def save_scan(self, record: ScanRecord, indicators: list[dict]) -> ScanRecord:
        """Insert the scan and all its indicators in one transaction."""
        with self.session() as s, s.begin():
            for ind in indicators:
                record.indicators.append(TriggeredIndicator(
                    name=ind["name"], category=ind["category"], weight=ind["weight"],
                    evidence=str(ind.get("evidence", ""))[:300], description=ind["description"]))
            s.add(record)
        return record

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self.session() as s:
            rec = s.get(ScanRecord, scan_id)
            if rec:
                _ = list(rec.indicators)  # load before the session closes
            return rec

    def recent_scans(self, limit: int = 50) -> list[ScanRecord]:
        with self.session() as s:
            rows = s.scalars(select(ScanRecord).order_by(ScanRecord.created_at.desc()).limit(limit)).all()
            for r in rows:
                _ = list(r.indicators)
            return list(rows)

    def verdict_counts(self, window: int, target_type: str | None = None) -> dict[str, int]:
        """Safe / Suspicious / Malicious counts over the latest `window` scans (optionally only URL or FILE)."""
        with self.session() as s:
            q = select(ScanRecord.verdict)
            if target_type:
                q = q.where(ScanRecord.target_type == target_type)
            latest = q.order_by(ScanRecord.created_at.desc()).limit(window).subquery()
            rows = s.execute(select(latest.c.verdict, func.count()).group_by(latest.c.verdict)).all()
        counts = {"Safe": 0, "Suspicious": 0, "Malicious": 0}
        counts.update({v: n for v, n in rows})
        return counts

    def update_virustotal(self, scan_id: str, score: float, verdict: str, vt_status: str, vt_malicious: int | None,
                          vt_indicator: dict | None) -> None:
        """A fresh VirusTotal answer arrived after the scan was saved: replace the old VirusTotal reason (if any)
        with the new one and store the new score. The other reasons stay exactly as they were."""
        with self.session() as s, s.begin():
            rec = s.get(ScanRecord, scan_id)
            for ind in [i for i in rec.indicators if i.name == "VT_MALICIOUS_COUNT"]:
                rec.indicators.remove(ind)
            if vt_indicator:
                rec.indicators.append(TriggeredIndicator(
                    name=vt_indicator["name"], category=vt_indicator["category"], weight=vt_indicator["weight"],
                    evidence=str(vt_indicator.get("evidence", ""))[:300], description=vt_indicator["description"]))
            rec.risk_score, rec.verdict, rec.vt_status, rec.vt_malicious = score, verdict, vt_status, vt_malicious

    def set_action(self, scan_id: str, action: str) -> bool:
        with self.session() as s, s.begin():
            rec = s.get(ScanRecord, scan_id)
            if not rec:
                return False
            rec.user_action = action
            return True

    # ---- personal site history ----------------------------------------------
    def times_opened(self, registered: str) -> int:
        with self.session() as s:
            row = s.get(SiteHistory, registered)
            return row.times_opened if row else 0

    def mark_opened(self, registered: str) -> None:
        with self.session() as s, s.begin():
            row = s.get(SiteHistory, registered)
            if row is None:
                s.add(SiteHistory(registered_domain=registered, times_opened=1))
            else:
                row.times_opened += 1
                row.last_opened = utcnow()

    # ---- VirusTotal cache ---------------------------------------------------
    def vt_get(self, key: str) -> dict | None:
        with self.session() as s:
            row = s.get(VirusTotalCache, key)
            if row is None or row.expires_at <= utcnow():
                return None
            return json.loads(row.response_json)

    def vt_put(self, key: str, summary: dict, hours: int) -> None:
        with self.session() as s, s.begin():
            row = s.get(VirusTotalCache, key) or VirusTotalCache(cache_key=key)
            row.response_json = json.dumps(summary)
            row.malicious_count = int(summary.get("malicious", 0))
            row.suspicious_count = int(summary.get("suspicious", 0))
            row.cached_at = utcnow()
            row.expires_at = row.cached_at + timedelta(hours=hours)
            s.merge(row)

    # ---- overview for the System page (read only) ------------------------------
    def overview(self) -> dict:
        """Counts and dates that show what the database holds. Nothing is changed."""
        with self.session() as s:
            def count(table, *conditions):
                q = select(func.count()).select_from(table)
                for c in conditions:
                    q = q.where(c)
                return s.execute(q).scalar_one()

            oldest, newest = s.execute(select(func.min(ScanRecord.created_at), func.max(ScanRecord.created_at))).one()
            now = utcnow()
            return {
                "rows": {"scan_record": count(ScanRecord), "triggered_indicator": count(TriggeredIndicator),
                         "virustotal_cache": count(VirusTotalCache), "site_history": count(SiteHistory),
                         "config_setting": count(ConfigSetting)},
                "oldest_scan": oldest.isoformat() + "Z" if oldest else None,
                "newest_scan": newest.isoformat() + "Z" if newest else None,
                "virustotal_cache_fresh": count(VirusTotalCache, VirusTotalCache.expires_at > now),
                "virustotal_cache_expired": count(VirusTotalCache, VirusTotalCache.expires_at <= now),
                "scans_with_ai_points": count(ScanRecord, ScanRecord.ai_score.is_not(None)),
                "average_ai_points": s.execute(select(func.avg(ScanRecord.ai_score))).scalar_one(),
            }

    # ---- settings -----------------------------------------------------------
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.session() as s:
            row = s.get(ConfigSetting, key)
            return row.setting_value if row else default

    def set_setting(self, key: str, value: str | None) -> None:
        with self.session() as s, s.begin():
            row = s.get(ConfigSetting, key)
            if value is None:
                if row:
                    s.delete(row)
            elif row:
                row.setting_value = value
            else:
                s.add(ConfigSetting(setting_key=key, setting_value=value))

    # ---- read-only table viewer (System page) -------------------------------
    def table_rows(self, table: str, limit: int = 200) -> dict:
        """The saved rows of one table, newest first, for the System page. Nothing is changed.

        Only the five tables in VIEWABLE_TABLES can be read. The VirusTotal key is never shown: its row says
        "(hidden: stored encrypted)" instead of the encrypted text. Times are sent exactly as saved (UTC);
        "time_columns" names them so the app can show them in the PC's own time."""
        model, newest_first = VIEWABLE_TABLES[table]           # unknown name -> KeyError (the API answers 404)
        columns = [c.name for c in model.__table__.columns]
        time_columns = [c.name for c in model.__table__.columns if isinstance(c.type, DateTime)]
        with self.session() as s:
            total = s.execute(select(func.count()).select_from(model)).scalar_one()
            rows = s.scalars(select(model).order_by(newest_first).limit(limit)).all()
            out = []
            for row in rows:
                values = []
                for name in columns:
                    value = getattr(row, name)
                    if isinstance(value, datetime):
                        value = value.isoformat(sep=" ", timespec="seconds")
                    values.append(value)
                if model is ConfigSetting and row.setting_key in HIDDEN_SETTINGS:
                    values[columns.index("setting_value")] = "(hidden: stored encrypted)"
                out.append(values)
        return {"table": table, "columns": columns, "time_columns": time_columns, "rows": out, "total": total}


# Tables the System page may show, and how to sort them (newest first). Settings whose value is never shown.
VIEWABLE_TABLES = {
    "scan_record": (ScanRecord, ScanRecord.created_at.desc()),
    "triggered_indicator": (TriggeredIndicator, TriggeredIndicator.indicator_id.desc()),
    "virustotal_cache": (VirusTotalCache, VirusTotalCache.cached_at.desc()),
    "site_history": (SiteHistory, SiteHistory.last_opened.desc()),
    "config_setting": (ConfigSetting, ConfigSetting.setting_key),
}
HIDDEN_SETTINGS = {"vt_api_key"}
