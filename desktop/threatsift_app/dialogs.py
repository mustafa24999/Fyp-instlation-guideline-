"""
The two pop-ups from the design (report Figure 4.8):
  InterceptPrompt - "Check this link before it opens?"  Scan first / Open anyway / Cancel
  ResultDialog    - score ring, verdict, plain-language reasons, Don't open / Open anyway
"""
from __future__ import annotations

import html
from pathlib import Path

from PyQt6.QtCore import QEasingCurve, QParallelAnimationGroup, QPropertyAnimation, Qt
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import (QDialog, QFrame, QSizePolicy, QHBoxLayout, QLabel, QMessageBox, QPushButton,
                             QScrollArea, QVBoxLayout, QWidget)

from . import theme
from .widgets import (BusyBar, Dot, ReasonRow, ScoreBars, ScoreRing, Switch, VerdictPill, VTChart, fade_in, hbox, label,
                      pop_in, size_sm)

SOURCE_TEXT = {"qr": "Link inside a QR code", "link_intercept": "Link from another app", "file_intercept": "File being opened",
               "downloads": "New file in Downloads", "explorer": "Right-click scan", "manual": "Manual scan"}


def split_domain(url: str, registered: str) -> str:
    """Return the URL as rich text with the real registered domain highlighted."""
    safe = html.escape(url)
    reg = html.escape(registered)
    i = safe.lower().rfind(reg.lower())
    if not registered or i < 0:
        return safe
    return (safe[:i] + f"<span style='background:{theme.RAISED}; color:{theme.TEXT}; font-weight:700'>{safe[i:i + len(reg)]}</span>"
            + safe[i + len(reg):])


# ------------------------------------------------------------------ prompt
class InterceptPrompt(QDialog):
    SCAN, OPEN, CANCEL = "scan", "open", "cancel"

    def __init__(self, kind: str, target: str, source: str, registered: str = "", parent=None):
        super().__init__(parent)
        self.choice = self.CANCEL
        self.always_scan = False
        self.setWindowTitle("ThreatSift")
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
        self.setFixedWidth(384)                           # the template's Sheet: max-w-sm, p-4, gap-4
        lay = QVBoxLayout(self)
        lay.setContentsMargins(theme.CARD_PAD, theme.CARD_PAD, theme.CARD_PAD, theme.CARD_PAD)
        lay.setSpacing(theme.GAP)

        chip = QLabel(SOURCE_TEXT.get(source, "Opened item"))
        chip.setStyleSheet(theme.badge_style(None))          # a small outline badge, like the template's Badge
        chip.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)      # a badge never stretches
        row = QHBoxLayout(); row.addWidget(chip); row.addStretch(1)
        lay.addLayout(row)
        what = "link" if kind == "URL" else "file"
        head = QVBoxLayout(); head.setSpacing(2)        # SheetHeader: title (text-base, medium) + description
        head.addWidget(label(f"Check this {what} before it opens?", "h2", wrap=True))
        head.addWidget(label("ThreatSift paused it. Nothing has been loaded yet." if kind == "URL"
                             else "ThreatSift paused it. The file has not been run.", "muted", wrap=True))
        lay.addLayout(head)

        box = QFrame(); box.setObjectName("inset")
        box.setStyleSheet(f"QFrame#inset {{ background:{theme.BG}; border:1px solid {theme.LINE}; border-radius:{theme.RADIUS}px; }}")
        bl = QVBoxLayout(box); bl.setContentsMargins(12, 12, 12, 12); bl.setSpacing(6)
        # "THIS LINK GOES TO", never "REAL WEBSITE": for a fake link this is the fake site (24 Oct 2026)
        bl.addWidget(label("THIS LINK GOES TO" if kind == "URL" else "FILE", "caps"))
        big = label(registered if kind == "URL" else Path(target).name, "mono")
        big.setStyleSheet(f"font-family:{theme.MONO}; font-size:{theme.TEXT_BASE}px; font-weight:500;")
        big.setWordWrap(True)
        bl.addWidget(big)
        full = QLabel(split_domain(target, registered) if kind == "URL" else html.escape(target))
        full.setTextFormat(Qt.TextFormat.RichText)
        full.setWordWrap(True)
        full.setStyleSheet(f"font-family:{theme.MONO}; font-size:12px; color:{theme.MUTED};")
        bl.addWidget(full)
        lay.addWidget(box)

        # SheetFooter: the buttons one under the other, 8 px apart; the safest choice first and focused
        foot = QVBoxLayout(); foot.setSpacing(8)
        scan = QPushButton("Scan first"); scan.setObjectName("primary"); scan.setDefault(True)
        scan.clicked.connect(lambda: self._done(self.SCAN))
        opn = QPushButton("Open anyway"); opn.clicked.connect(lambda: self._done(self.OPEN))
        cancel = QPushButton("Cancel"); cancel.setObjectName("ghost"); cancel.clicked.connect(lambda: self._done(self.CANCEL))
        for b in (scan, opn, cancel):
            foot.addWidget(b)
        lay.addLayout(foot)
        # a switch, like the Settings page (it works exactly like a tick box)
        self.always = Switch()
        lay.addLayout(hbox(label(f"Always scan {what}s without asking", "muted"), None, self.always))

    def showEvent(self, e):
        super().showEvent(e)
        pop_in(self)                    # fades in, like the template's pop-ups

    def _done(self, choice: str):
        self.choice = choice
        self.always_scan = self.always.isChecked()
        self.accept()


# ------------------------------------------------------------------ result
HEADLINES = {
    "BRAND_IN_SUBDOMAIN": "This link pretends to be {ev}",
    "RAW_IP_HOST": "This link hides behind a bare IP address",
    "IDN_PUNYCODE_USE": "This link uses look-alike letters",
    "EXT_MISMATCH": "This file is not what its name says",
    "ENTROPY_HIGH": "This program looks packed or encrypted",
    "OLE2_MACRO_PRESENT": "This document contains macros",
    "VT_MALICIOUS_COUNT": "Antivirus engines flag this item",
    "AI_MODEL_RISK": "This website name looks like phishing",
    "AI_FILE_RISK": "This program looks like malware",
    "PDF_ACTIVE_CONTENT": "This PDF contains code that can run",
    "SCRIPT_FILE": "This file runs as soon as you open it",
    "LOOKALIKE_DOMAIN": "This link imitates {ev}'s website",
    "DOUBLE_EXTENSION": "This file hides its real type",
    "ARCHIVE_HAS_EXECUTABLE": "This archive contains a program",
}
from threatsift.brands import brand_for_domain, display_name  # noqa: E402  (one brand list for the whole app)
from threatsift.config import verdict_for  # noqa: E402
from threatsift.threat_intel import vt_score  # noqa: E402  (the same VirusTotal score the engine uses)
DEFAULT_HEADLINE = {"Safe": "No warning signs found", "Suspicious": "Some warning signs found",
                    "Malicious": "Strong warning signs found"}


def vt_score_line(vt: dict) -> tuple[str, str]:
    """The line that joins VirusTotal's chart to the score (Mustafa, 9 Dec 2026), and its verdict colour, e.g.
    ("18 dangerous → VirusTotal score 10.0 of 10 (Malicious)", red)."""
    bad = int(vt.get("malicious") or 0)
    score = vt_score(bad)
    verdict = verdict_for(score)
    return f"{bad} dangerous → VirusTotal score {score:.1f} of 10 ({verdict})", theme.VERDICT[verdict][0]


def headline(result: dict) -> str:
    inds = result.get("indicators", [])
    # Prefer a specific rule ("pretends to be PayPal") over the AI models' general opinion.
    ai = ("AI_MODEL_RISK", "AI_FILE_RISK")
    ranked = [i for i in inds if i["name"] in HEADLINES and i["name"] not in ai] + \
             [i for i in inds if i["name"] in ai]
    if result["verdict"] != "Safe" and ranked:
        top = ranked[0]
        if top["name"] in HEADLINES:
            ev = ""
            if top["name"] == "BRAND_IN_SUBDOMAIN":
                ev = display_name(top.get("evidence", ""))
            elif top["name"] == "LOOKALIKE_DOMAIN":
                # a brand's name ("Maybank"), or the website itself for a built-in whitelist site ("whatsapp.com")
                ev = brand_for_domain(top.get("evidence", "")) or top.get("evidence", "")
            return HEADLINES[top["name"]].format(ev=ev or "a known brand")
    return DEFAULT_HEADLINE[result["verdict"]]


ADVICE = {
    "Safe": "You can open it. Still be careful where you type passwords or card details.",
    "Suspicious": "Some warning signs were found. Only open it if you were expecting it and trust the sender.",
    "Malicious": "Strong warning signs were found. This looks like a scam or malware, so don't open it.",
}
ICON = {"Safe": "✓", "Suspicious": "!", "Malicious": "✕"}
HEADER_BG = theme.VERDICT_HEADER          # top-to-bottom header colours per verdict (kept in theme.py)


class ResultDialog(QDialog):
    """
    Scan result pop-up (report Figure 4.8). Layout follows a simple reading order:
    1 verdict and what to do, 2 the score, where it sits on the 0-10 scale and who decided it,
    3 VirusTotal's answer (above the reasons, Mustafa 9 Dec 2026), 3b the reasons, 4 technical details (hidden until asked for), 5 the actions - the safest one is the biggest,
    is focused by default, and is also what Esc does.
    """
    OPEN, CANCEL, CLOSE, OFFICIAL = "open", "cancel", "close", "official"

    def __init__(self, result: dict, can_open: bool, parent=None, on_save_report=None, on_virustotal=None):
        """on_virustotal(upload, on_done, on_error): asks VirusTotal NOW in the background (a link it has not seen
        is sent to be scanned; a file is uploaded only when upload=True, after the user agreed). on_done gets the
        updated scan result. Without it the window just shows the VirusTotal answer it was given."""
        super().__init__(parent)
        self.choice = self.CLOSE
        self.can_open = can_open
        self.result = result
        self.on_virustotal = on_virustotal
        self.is_open = True               # False once closed: a late VirusTotal answer is then ignored
        verdict, score = result["verdict"], float(result["score"])
        is_url = result.get("target_type", "URL" if "://" in result.get("target", "") else "FILE") == "URL"
        self.setWindowTitle(f"ThreatSift · {verdict} {'link' if is_url else 'file'}")
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, can_open)
        self.setFixedWidth(600)
        colour, tint, ink = theme.VERDICT[verdict]
        outer = QVBoxLayout(self); outer.setContentsMargins(0, 0, 0, 0); outer.setSpacing(0)

        # 1-2 header: verdict, advice, score ring and scale
        head = self.head = QFrame(); head.setObjectName("head")
        pad = theme.CARD_PAD
        hv = QVBoxLayout(head); hv.setContentsMargins(pad + 8, pad + 4, pad + 8, pad); hv.setSpacing(pad)
        chip = self.chip = QLabel()
        chip.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        qr_from = result.get("details", {}).get("found_in_qr")
        kind = label(f"LINK FROM QR CODE IN {qr_from.upper()}" if qr_from else ("LINK CHECK" if is_url else "FILE CHECK"),
                     "caps")
        hv.addLayout(hbox(chip, kind, None, spacing=12))
        row = QHBoxLayout(); row.setSpacing(24)
        self.ring = ScoreRing(136)
        row.addWidget(self.ring, 0, Qt.AlignmentFlag.AlignTop)
        text_box = QWidget(); text_box.setFixedWidth(600 - 2 * (pad + 8) - 136 - 24)   # fixed width: wrapped text gets its full height
        col = QVBoxLayout(text_box); col.setContentsMargins(0, 0, 0, 0); col.setSpacing(8)
        title = self.title_lab = label(headline(result), "h1", wrap=True)
        title.setStyleSheet("font-size:24px; font-weight:600;")
        col.addWidget(title)
        advice = self.advice_lab = label(ADVICE[verdict], wrap=True)
        advice.setStyleSheet(f"font-size:14px; color:{theme.TEXT_2};")
        col.addWidget(advice)
        col.addSpacing(4)
        who = result["details"].get("registered_domain") if is_url else Path(result["target"]).name
        # the site the link really leads to, which may be the fake one: the real one is under "DID YOU MEAN"
        col.addWidget(label("THIS LINK GOES TO" if is_url else "FILE NAME", "caps"))
        ident = self.ident_lab = label(who or result["target"], wrap=True)
        col.addWidget(ident)
        col.addStretch(1)
        for lab in (title, advice, ident):        # wrapped labels: reserve the height they need at this width
            lab.ensurePolished()
            lab.setMinimumHeight(lab.heightForWidth(text_box.width()))
        row.addWidget(text_box, 1)
        hv.addLayout(row)
        self.scale = ScoreBars()          # three bars like the Activity graph, filled as the ring counts up
        hv.addWidget(self.scale)
        self.source_lab = label("", "muted")          # who decided the score: VirusTotal or the local checks
        hv.addWidget(self.source_lab)
        self._show_source(result.get("score_from", "ThreatSift"))
        self.ring.value_changed = self.scale.set_value
        self.ring.set(score, verdict, animate=True)
        self._paint_verdict(verdict)
        outer.addWidget(head)

        # 3-4 body: reasons, VirusTotal, technical details
        body = QWidget(); body.setObjectName("root")
        bl = QVBoxLayout(body); bl.setContentsMargins(pad + 8, pad, pad + 8, pad); bl.setSpacing(12)
        inds = result["indicators"]
        self.official_url = result.get("details", {}).get("did_you_mean")
        if self.official_url:                       # "Did you mean ...?" - offer the real site instead
            real = self.official_url.split("://", 1)[-1]
            card_ = QFrame(); card_.setObjectName("dym")
            card_.setStyleSheet(f"QFrame#dym {{ background:{theme.INFO_TINT}; border:1px solid {theme.INFO};"
                                f" border-radius:{theme.RADIUS}px; }}")
            cl = QHBoxLayout(card_); cl.setContentsMargins(12, 12, 12, 12); cl.setSpacing(12)
            col_ = QVBoxLayout(); col_.setSpacing(2)
            col_.addWidget(label("DID YOU MEAN", "caps"))
            real_lab = label(real); real_lab.setStyleSheet(f"font-family:{theme.MONO}; font-size:{theme.TEXT_SM}px; font-weight:500; color:{theme.INFO_INK};")
            col_.addWidget(real_lab)
            cl.addLayout(col_, 1)
            go = QPushButton("Go to the real site"); go.setObjectName("primary")
            go.setCursor(Qt.CursorShape.PointingHandCursor)
            go.setToolTip(f"Open {real} instead of the link you clicked")
            go.clicked.connect(lambda: self._done(self.OFFICIAL))
            cl.addWidget(go)
            bl.addWidget(card_)
            fade_in(card_, delay_ms=200)
        # VirusTotal's answer: a chart with plain words, or what is happening (Mustafa, 8 Dec 2026),
        # placed ABOVE the reasons (Mustafa, 9 Dec 2026)
        self.is_url = is_url
        self.vt_card = QFrame(); self.vt_card.setObjectName("vtcard")
        self.vt_card.setStyleSheet(f"QFrame#vtcard {{ background:{theme.PANEL_2}; border:1px solid {theme.LINE};"
                                   f" border-radius:{theme.RADIUS}px; }}")
        self.vt_box = QVBoxLayout(self.vt_card); self.vt_box.setContentsMargins(12, 12, 12, 12); self.vt_box.setSpacing(8)
        bl.addWidget(self.vt_card)
        vt = result.get("virustotal") or {}
        if result.get("virustotal_details"):          # a saved scan: the full answer, while VirusTotal's is saved
            vt = {**vt, **result["virustotal_details"]}
        self._show_vt(vt)
        if is_url and vt.get("status") == "not_found" and on_virustotal:
            self._ask_virustotal(upload=False)        # a link VirusTotal never saw: ask it to scan it now
        self.reasons = QVBoxLayout(); self.reasons.setSpacing(12)      # filled again if VirusTotal changes the score
        bl.addLayout(self.reasons)
        if inds:
            self._fill_reasons(inds, score)
        else:
            bl.addWidget(label("What ThreatSift checked", "h2"))
            bl.addWidget(label("None of ThreatSift's warning signs were found in the "
                               + ("address, domain, path and connection." if is_url else
                                  "file type, contents, structure and macros.")
                               + " This does not guarantee it is safe, so stay careful.", "muted", wrap=True))
        seen = result.get("details", {}).get("times_opened_before")
        if is_url and seen:
            bl.addWidget(label(f"You have opened this website {seen} time{'s' if seen != 1 else ''} before through "
                               "ThreatSift.", "muted", wrap=True))

        self.details_btn = QPushButton("Show technical details  ▾"); self.details_btn.setObjectName("ghost")
        self.details_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.details_btn.setStyleSheet("QPushButton#ghost { border:none; padding:6px 0; text-align:left; font-size:13px; }")
        self.details = QFrame(); self.details.setObjectName("inset")
        dl = QVBoxLayout(self.details); dl.setContentsMargins(12, 12, 12, 12); dl.setSpacing(6)
        dl.addWidget(label("FULL LINK" if is_url else "FILE", "caps"))
        full = QLabel(split_domain(result["target"], result["details"].get("registered_domain", "")) if is_url
                      else html.escape(result["target"]))
        full.setTextFormat(Qt.TextFormat.RichText); full.setWordWrap(True)
        full.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        full.setStyleSheet(f"font-family:{theme.MONO}; font-size:12px; color:{theme.MUTED};")
        dl.addWidget(full)
        sha = result["details"].get("sha256") or result.get("sha256")
        if sha:
            dl.addWidget(label("SHA-256", "caps"))
            h = label(sha, "mono", wrap=True); h.setStyleSheet(f"font-family:{theme.MONO}; font-size:11px; color:{theme.MUTED};")
            dl.addWidget(h)
        copy = size_sm(QPushButton("Copy " + ("link" if is_url else "SHA-256" if sha else "name")))
        copy.clicked.connect(lambda: (QGuiApplication.clipboard().setText(result["target"] if is_url or not sha else sha),
                                      copy.setText("Copied ✓")))
        dl.addLayout(hbox(copy, None))
        self.details.hide()
        self.details_btn.clicked.connect(self._toggle_details)
        row_ = hbox(self.details_btn, None)
        if on_save_report and result.get("scan_id"):          # feature 6: evidence report
            save = QPushButton("Save evidence report"); save.setObjectName("ghost")
            save.setCursor(Qt.CursorShape.PointingHandCursor)
            save.setToolTip("A printable page with the score, reasons and time, to attach to a bank or police report")
            save.setStyleSheet(f"QPushButton#ghost {{ border:none; padding:6px 0; font-size:13px; color:{theme.INFO_INK}; }}")
            save.clicked.connect(lambda: on_save_report(result["scan_id"], self))
            row_.addWidget(save)
        bl.addLayout(row_); bl.addWidget(self.details)
        bl.addStretch(1)
        scroll = QScrollArea(); scroll.setWidget(body); scroll.setWidgetResizable(True)
        scroll.viewport().setObjectName("vp")
        scroll.viewport().setStyleSheet(f"QWidget#vp {{ background:{theme.BG}; }}")   # scoped: don't paint the labels
        self._scroll, self._body = scroll, body
        outer.addWidget(scroll, 1)

        # 5 actions: the safest action first and focused
        foot = QFrame(); foot.setObjectName("foot")
        foot.setStyleSheet(f"QFrame#foot {{ background:{theme.BG}; border-top:1px solid {theme.LINE_PAGE}; }}")
        # SheetFooter: buttons one under the other (h-8), 8 px apart, safest first and focused
        self.foot_layout = QVBoxLayout(foot); self.foot_layout.setContentsMargins(pad + 8, pad, pad + 8, pad)
        self.foot_layout.setSpacing(8)
        self._fill_footer(verdict)
        outer.addWidget(foot)
        self.foot = foot

        # show every reason without scrolling when the screen is tall enough; scroll only on small screens
        screen = QGuiApplication.primaryScreen()
        avail = int(screen.availableGeometry().height() * 0.92) if screen else 900
        body.setFixedWidth(600 - 12); body.adjustSize()
        body.setMinimumWidth(0); body.setMaximumWidth(16777215)
        room = avail - head.sizeHint().height() - foot.sizeHint().height()
        scroll.setMinimumHeight(max(120, min(body.sizeHint().height() + 4, room)))
        self.setMaximumHeight(avail)

    # ------------------------------------------------------------ parts that can change after a VirusTotal answer
    def _paint_verdict(self, verdict: str):
        """Header colours, verdict badge, title and advice for this verdict."""
        colour, tint, ink = theme.VERDICT[verdict]
        top_bg, bottom_bg = HEADER_BG[verdict]
        self.head.setStyleSheet(f"QFrame#head {{ background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {top_bg},"
                                f" stop:1 {bottom_bg}); border-bottom:1px solid {tint}; }}")
        self.chip.setText(f"{ICON[verdict]}  {verdict.upper()}")
        self.chip.setStyleSheet(f"background:{colour}; color:{top_bg}; border:1px solid {colour}; border-radius:10px;"
                                f" min-height:16px; max-height:16px; padding:1px 8px;"
                                f" font-size:{theme.TEXT_XS}px; font-weight:600; letter-spacing:1px;")   # Badge: 20 px
        self.ident_lab.setStyleSheet(f"font-family:{theme.MONO}; font-size:{theme.TEXT_BASE}px; font-weight:500;"
                                     f" color:{ink};")
        self.setWindowTitle(f"ThreatSift · {verdict} {'link' if self.result.get('target_type', 'URL') == 'URL' else 'file'}")

    def _show_source(self, source: str):
        """The small line under the score bars saying who decided the score."""
        self.source_lab.setText("Score from VirusTotal" if source == "VirusTotal"
                                else "Score from ThreatSift's own checks")

    def _fill_reasons(self, inds: list, score: float):
        clear(self.reasons)
        n = len(inds)
        self.reasons.addLayout(hbox(label("Why this score", "h2"), None,
                                    label(f"{n} warning sign{'s' if n != 1 else ''} · score {score:.1f} of 10", "muted")))
        for i, ind in enumerate(inds):
            r = ReasonRow(float(ind["weight"]), ind["description"], ind.get("category", ""))
            self.reasons.addWidget(r)
            fade_in(r, delay_ms=250 + 70 * i)

    def _fill_footer(self, verdict: str):
        fl = self.foot_layout
        clear(fl)
        can_open = self.can_open
        if can_open:
            if verdict == "Safe":
                main = QPushButton("Open"); main.setObjectName("primary"); main.clicked.connect(lambda: self._done(self.OPEN))
                other = QPushButton("Don't open"); other.clicked.connect(lambda: self._done(self.CANCEL))
            else:
                main = QPushButton("Don't open it (recommended)")
                main.setObjectName("danger" if verdict == "Malicious" else "primary")
                main.clicked.connect(lambda: self._done(self.CANCEL))
                other = QPushButton("Open anyway"); other.setObjectName("ghost")
                other.setToolTip("ThreatSift found warning signs. Open only if you are sure.")
                other.clicked.connect(lambda: self._done(self.OPEN))
            fl.addWidget(main)
            fl.addWidget(other)
        else:
            main = QPushButton("Close"); main.setObjectName("primary"); main.clicked.connect(lambda: self._done(self.CLOSE))
            fl.addWidget(main)
        for i in range(fl.count()):
            b = fl.itemAt(i).widget()
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setAutoDefault(False)
        main.setDefault(True); main.setFocus()

    # ------------------------------------------------------------ VirusTotal
    def _show_vt(self, vt: dict, note: str = ""):
        """Fill the VirusTotal card: the chart when VirusTotal answered, otherwise what is going on."""
        clear(self.vt_box)
        status = vt.get("status") or ""
        engines = int(vt.get("engines") or 0)
        self.vt_box.addLayout(hbox(label("What VirusTotal says", "h2"), None,
                                   label(f"{engines} security companies checked it" if engines else "", "muted")))
        if status in ("used", "cached", "analysed") and engines:
            bad, odd = int(vt.get("malicious") or 0), int(vt.get("suspicious") or 0)
            if bad:
                summary = f"{bad} of {engines} security companies on VirusTotal say this is dangerous."
            elif odd:
                summary = f"{odd} of {engines} security companies on VirusTotal think this looks suspicious."
            else:
                summary = f"None of the {engines} security companies on VirusTotal found anything wrong."
            head = label(summary, wrap=True); head.setStyleSheet(f"font-size:{theme.TEXT_SM}px; font-weight:600;")
            self.vt_box.addWidget(head)
            words, colour = vt_score_line(vt)            # how this answer becomes VirusTotal's 0-10 score
            line = label(words, wrap=True)
            line.setStyleSheet(f"font-size:{theme.TEXT_SM}px; font-weight:600; color:{colour};")
            self.vt_box.addWidget(line)
            self.vt_box.addWidget(VTChart(vt))
            flagged = vt.get("flagged") or []
            if flagged:
                who = ", ".join(f"{f['engine']} ({f.get('label') or f.get('category')})" for f in flagged)
                more = bad + odd - len(flagged)          # only the first 10 names are kept
                self.vt_box.addWidget(label(f"Who warned: {who}" + (f", and {more} more." if more > 0 else "."),
                                            "muted", wrap=True))
            when = {"analysed": "VirusTotal scanned it just now, when ThreatSift asked.",
                    "cached": "This is VirusTotal's answer from the last 24 hours."}.get(status, "")
            self.vt_box.addWidget(label((when + " " if when else "") + "Each security company uses its own tools, so "
                                        "they do not always agree. More warnings means more risk.", "muted", wrap=True))
        elif status == "not_found" and not self.is_url:
            self.vt_box.addWidget(label("VirusTotal has never seen this file, so it has no answer yet. Only the file's "
                                        "fingerprint (SHA-256) was sent, never the file.", "muted", wrap=True))
            if self.on_virustotal:
                up = QPushButton("Upload to VirusTotal"); up.setCursor(Qt.CursorShape.PointingHandCursor)
                up.setToolTip("Sends the WHOLE file to VirusTotal so its security companies can scan it")
                up.clicked.connect(self._upload_clicked)
                self.vt_box.addLayout(hbox(up, None))
        else:
            self.vt_box.addWidget(label(vt.get("message") or "Not checked with VirusTotal.", "muted", wrap=True))
        if note:
            n = label(note, wrap=True); n.setStyleSheet(f"font-size:{theme.TEXT_SM}px; color:{theme.INFO_INK};")
            self.vt_box.addWidget(n)

    def _show_vt_waiting(self, words: str):
        clear(self.vt_box)
        self.vt_box.addWidget(label("What VirusTotal says", "h2"))
        busy = BusyBar(); busy.start()
        self.vt_box.addWidget(busy)
        self.vt_box.addWidget(label(words, "muted", wrap=True))

    def agree_to_upload(self) -> bool:
        """Ask before the whole file leaves this PC (the only time ThreatSift sends more than a link or a hash)."""
        answer = QMessageBox.question(
            self, "Upload this file to VirusTotal?",
            "This sends the WHOLE file to VirusTotal. VirusTotal shares uploaded files with security companies, "
            "and others can download them.\n\nDo not upload private documents (bank statements, IDs, contracts).\n\n"
            "Upload it?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def _upload_clicked(self):
        if self.agree_to_upload():
            self._ask_virustotal(upload=True)

    def _ask_virustotal(self, upload: bool):
        self._show_vt_waiting(
            "Uploading the file to VirusTotal. Its security companies are scanning it; this can take a few minutes."
            if upload else
            "VirusTotal had never seen this link, so ThreatSift sent it to VirusTotal to be scanned (only the link). "
            "This usually takes under a minute. You can keep reading.")
        self.on_virustotal(upload, self._vt_arrived, self._vt_failed)

    def _vt_arrived(self, new: dict):
        """VirusTotal finished: show its chart, and the new score if its answer changed it."""
        if not self.is_open:
            return
        old_score, old_verdict = float(self.result["score"]), self.result["verdict"]
        score, verdict = float(new["score"]), new["verdict"]
        self.result = {**self.result, **new}
        self._show_source(new.get("score_from", "ThreatSift"))
        note = ""
        if score != old_score:
            note = f"Because of VirusTotal's answer, the score changed from {old_score:.1f} to {score:.1f}."
            self.ring.set(score, verdict, animate=True)
            self._fill_reasons(new.get("indicators", []), score)
            if verdict != old_verdict:
                self._paint_verdict(verdict)
                self.title_lab.setText(headline(self.result))
                self.advice_lab.setText(ADVICE[verdict])
                self._fill_footer(verdict)
        self._show_vt(new.get("virustotal") or {}, note)

    def _vt_failed(self, message: str):
        if self.is_open:
            self._show_vt({"status": "error", "message": f"VirusTotal could not answer: {message}"})

    # ------------------------------------------------------------ behaviour
    def _toggle_details(self):
        show = not self.details.isVisible()
        self.details.setVisible(show)
        self.details_btn.setText("Hide technical details  ▴" if show else "Show technical details  ▾")
        if show:
            fade_in(self.details, ms=200)

    def showEvent(self, e):
        super().showEvent(e)
        # gentle entrance: fade in while sliding up a few pixels
        end = self.pos()
        self.move(end.x(), end.y() + 14)
        self.setWindowOpacity(0.0)
        self._enter = QParallelAnimationGroup(self)
        fade = QPropertyAnimation(self, b"windowOpacity"); fade.setStartValue(0.0); fade.setEndValue(1.0)
        slide = QPropertyAnimation(self, b"pos"); slide.setStartValue(self.pos()); slide.setEndValue(end)
        for a in (fade, slide):
            a.setDuration(220); a.setEasingCurve(QEasingCurve.Type.OutCubic); self._enter.addAnimation(a)
        self._enter.start()

    def reject(self):
        """Esc or the window's X: the safe choice (don't open)."""
        self.choice = self.CANCEL if self.can_open else self.CLOSE
        self.is_open = False
        super().reject()

    def _done(self, choice: str):
        self.choice = choice
        self.is_open = False
        self.accept()


def clear(layout):
    """Remove everything from a layout (used when a part of the window is filled again)."""
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget:
            widget.setParent(None)             # gone from the window at once
            widget.deleteLater()
        elif item.layout():
            clear(item.layout())
