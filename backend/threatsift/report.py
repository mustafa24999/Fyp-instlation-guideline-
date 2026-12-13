"""
One-click evidence report (feature 6): a single self-contained HTML page for one scan, with the item,
score, reasons and time, plus where to report a scam in Malaysia. It can be printed or saved as PDF from
any browser and attached to a police, bank or NSRC report.
"""
from __future__ import annotations

import datetime as dt
from html import escape

from . import __version__
from .db import ScanRecord
from .threat_intel import status_text
from .url_analysis import parse

COLOURS = {"Safe": "#15803d", "Suspicious": "#b45309", "Malicious": "#be123c"}
SOURCES = {"manual": "Checked by hand", "link_intercept": "Link clicked in another app",
           "file_intercept": "File being opened", "downloads": "New file in Downloads",
           "explorer": "Right-click scan", "qr": "Link inside a QR code"}
ACTIONS = {"opened": "Opened it", "cancelled": "Did not open it", None: "No choice recorded"}


def _local(ts: dt.datetime) -> str:
    """Stored times are UTC; show them in the PC's local time with the offset, e.g. 2026-10-24 08:31 (UTC+08:00)."""
    local = ts.replace(tzinfo=dt.timezone.utc).astimezone()
    offset = local.strftime("%z")
    return f"{local:%Y-%m-%d %H:%M:%S} (UTC{offset[:3]}:{offset[3:]})"


def build_report(rec: ScanRecord) -> str:
    colour = COLOURS.get(rec.verdict, "#334155")
    rows = [("Checked at", _local(rec.created_at)), ("Type", "Web link" if rec.target_type == "URL" else "File"),
            ("Item", rec.target_value)]
    if rec.target_type == "URL":
        try:
            # the site the link leads to, which may be the fake one - never call it the "real website"
            rows.append(("This link goes to", parse(rec.target_value).registered))
        except Exception:
            pass
    if rec.target_hash:
        rows.append(("SHA-256 fingerprint", rec.target_hash))
    rows += [("How it reached ThreatSift", SOURCES.get(rec.source, rec.source)),
             ("User's choice", ACTIONS.get(rec.user_action, rec.user_action)),
             ("VirusTotal", status_text(rec.vt_status, rec.vt_malicious))]
    facts = "".join(f"<tr><th>{escape(k)}</th><td>{escape(str(v))}</td></tr>" for k, v in rows)
    reasons = "".join(
        f"<tr><td class='pts'>+{i.weight:.1f}</td><td class='type'>{escape(i.category)}</td><td>{escape(i.description)}</td></tr>"
        for i in rec.indicators) or "<tr><td colspan='3'>No warning signs were found.</td></tr>"
    now = _local(dt.datetime.now(dt.timezone.utc).replace(tzinfo=None))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ThreatSift evidence report - {escape(rec.verdict)} {rec.risk_score:.1f}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; color: #0f172a; background: #fff; max-width: 820px; margin: 32px auto; padding: 0 20px; }}
  h1 {{ font-size: 24px; margin: 0 0 4px; }} h2 {{ font-size: 16px; margin: 28px 0 8px; }}
  .muted {{ color: #475569; font-size: 13px; }}
  .verdict {{ display: inline-block; margin: 16px 0; padding: 10px 18px; border-radius: 10px; color: #fff;
             background: {colour}; font-size: 20px; font-weight: 700; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
  th, td {{ text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
  th {{ color: #334155; font-weight: 600; }} td {{ overflow-wrap: anywhere; }}
  table.facts th {{ width: 30%; }}
  table.reasons th.pts, td.pts {{ font-weight: 700; white-space: nowrap; width: 64px; }}
  table.reasons .type {{ width: 120px; color: #334155; }}
  .box {{ border: 1px solid #cbd5e1; border-radius: 10px; padding: 12px 16px; font-size: 14px; }}
  @media print {{ body {{ margin: 0; }} }}
</style></head><body>
<h1>ThreatSift evidence report</h1>
<div class="muted">Generated {escape(now)} by ThreatSift {escape(__version__)}. Scan ID {escape(rec.scan_id)}.</div>
<div class="verdict">{escape(rec.verdict)} &middot; {rec.risk_score:.1f} / 10</div>
<div class="muted">Scale: Safe below 3, Suspicious 3 to below 7, Malicious 7 and above. The item was checked on this
computer without being opened or visited.</div>
<h2>What was checked</h2><table class="facts">{facts}</table>
<h2>Why ThreatSift gave this score</h2>
<table class="reasons"><tr><th class="pts">Points</th><th class="type">Type</th><th>Reason</th></tr>{reasons}</table>
<h2>Where to report a scam in Malaysia</h2>
<div class="box">
  <p><b>Lost money or gave away banking details?</b> Call the National Scam Response Centre at <b>997</b> (24 hours)
  as soon as possible, ideally within 24 hours, so accounts and transactions can be blocked. Then contact your bank.</p>
  <p><b>Make a police report</b> at the nearest police station (Commercial Crime Investigation Department) and bring
  this page.</p>
  <p><b>Check a bank account or phone number</b> used by the scammer at PDRM Semak Mule:
  https://semakmule.rmp.gov.my/</p>
</div>
<p class="muted">ThreatSift is a decision aid. A Safe result does not guarantee an item is harmless, and a warning is
not proof of a crime.</p>
</body></html>
"""
