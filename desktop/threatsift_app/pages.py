"""The main-window screens: Dashboard, History, Settings and System."""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from PyQt6.QtCore import QSize, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (QAbstractItemView, QBoxLayout, QButtonGroup, QFileDialog, QFrame, QGridLayout,
                             QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPushButton, QScrollArea,
                             QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from . import intercept, theme
from .widgets import (ActivityGraph, BusyBar, CountUp, PulseDot, Segmented, Skeleton, StatCard, Switch, VerdictPill,
                      card, card_header, divider, fade_in, hbox, label, list_row, nav_icon, section_card, size_sm)

SOURCE = {"qr": "Link · QR code", "link_intercept": "Link · other app", "file_intercept": "File · opened", "downloads": "File · Downloads",
          "explorer": "File · right-click", "manual": "Manual"}
ACTION = {"opened": "Opened", "cancelled": "Didn't open", None: "—"}


def page_frame() -> tuple[QScrollArea, QVBoxLayout]:
    """The page area, like the template's content area: 24 px padding (p-6) and 16 px between cards (gap-4).
    Pages have no big title: the header bar names the page, as in the template."""
    inner = QWidget(); inner.setObjectName("page")      # see-through: the rounded content area shows behind it
    lay = QVBoxLayout(inner)
    lay.setContentsMargins(theme.PAGE_PAD, theme.PAGE_PAD, theme.PAGE_PAD, theme.PAGE_PAD); lay.setSpacing(theme.GAP)
    scroll = QScrollArea(); scroll.setWidget(inner); scroll.setWidgetResizable(True)
    return scroll, lay


def local_time(saved, zone=None):
    """A time as the database keeps it (UTC, e.g. '2026-12-08 19:07:58') -> the same moment in this PC's time
    ('2026-12-09 03:07:58' in Malaysia, 8 hours ahead). zone is only given by the tests; empty or unreadable
    values are returned unchanged."""
    if not saved:
        return saved
    try:
        utc = dt.datetime.fromisoformat(str(saved)).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return saved
    return utc.astimezone(zone).strftime("%Y-%m-%d %H:%M:%S")


def when(iso: str) -> str:
    t = dt.datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone()
    today = dt.datetime.now().astimezone().date()
    if t.date() == today:
        return f"Today {t:%H:%M}"
    if (today - t.date()).days == 1:
        return "Yesterday"
    return f"{t:%d %b %Y}"


# =========================================================================== Dashboard
KIND_NOUN = {"ALL": ("scans", "check"), "URL": ("links", "link"), "FILE": ("files", "file")}
# widths of the Recent scans columns (the header row and every row use the same numbers, so they line up)
RECENT_COLS = {"kind": 30, "source": 200, "when": 110, "verdict": 130}


class RecentRow(QFrame):
    """One recent scan, as a row of the template's table ("Recent conversations"): 56 px tall (h-14), 24 px at
    both ends (pl-6 / pr-6), the link first, grey details, and the verdict badge in the last column.
    The whole row is clickable and opens the full result."""
    clicked = pyqtSignal(str)

    def __init__(self, h: dict):
        super().__init__()
        self.scan_id = h["scan_id"]
        self.setObjectName("recent")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Open the full result")
        self.setFixedHeight(theme.TABLE_ROW_H)
        self.setStyleSheet(f"QFrame#recent {{ background:transparent; border:none; border-bottom:1px solid {theme.LINE}; }}"
                           f"QFrame#recent:hover {{ background:{theme.GHOST_HOVER}; }}")
        e = theme.TABLE_EDGE
        lay = QHBoxLayout(self); lay.setContentsMargins(e, 0, e, 0); lay.setSpacing(16)
        kind = label("LINK" if h.get("target_type") == "URL" else "FILE", "caps"); kind.setFixedWidth(RECENT_COLS["kind"])
        # links stay in Geist Mono: every letter has its own shape, so look-alikes such as "rn" for "m" stand out
        t = QLabel(); t.setObjectName("mono"); t.setMinimumWidth(80)
        t.setText(t.fontMetrics().elidedText(h["target"], Qt.TextElideMode.ElideMiddle, 420))
        parts = [SOURCE.get(h["source"], h["source"])]
        if h.get("user_action"):
            parts.append(ACTION[h["user_action"]])
        self.meta = meta = label(" · ".join(parts), "muted"); meta.setFixedWidth(RECENT_COLS["source"])
        moment = label(when(h["created_at"]), "muted"); moment.setFixedWidth(RECENT_COLS["when"])
        moment.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        pill = VerdictPill(h["verdict"], h["score"])
        verdict = QWidget(); verdict.setFixedWidth(RECENT_COLS["verdict"])
        vl = QHBoxLayout(verdict); vl.setContentsMargins(0, 0, 0, 0); vl.addStretch(1)
        vl.addWidget(pill, 0, Qt.AlignmentFlag.AlignVCenter)          # a 20 px badge, not as tall as the row
        for w in (kind, t, meta, moment, verdict, pill):
            w.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        lay.addWidget(kind); lay.addWidget(t, 1); lay.addWidget(meta); lay.addWidget(moment); lay.addWidget(verdict)

    def mouseReleaseEvent(self, e):
        if self.rect().contains(e.position().toPoint()):
            self.clicked.emit(self.scan_id)


class Dashboard(QWidget):
    scan_url = pyqtSignal(str)
    scan_file = pyqtSignal(str)
    scan_qr = pyqtSignal(str)                # a picture chosen with "Scan QR code"
    paste_picture = pyqtSignal()             # Ctrl+V in the link box while a picture (not text) is copied
    open_history = pyqtSignal()
    open_filtered = pyqtSignal(str, str)     # verdict, kind (ALL / URL / FILE)
    open_scan = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.scroll, lay = page_frame()
        QVBoxLayout(self).addWidget(self.scroll)
        self.layout().setContentsMargins(0, 0, 0, 0)
        self.kind = "ALL"
        self._stats: dict = {}
        self._recent_ids: list[str] = []
        pad = theme.CARD_PAD

        # 1 four number cards, like the template's stat cards (real counts only; they follow the All/Links/Files tab)
        self.stats_grid = QGridLayout(); self.stats_grid.setSpacing(theme.GAP)
        self.stat_total = StatCard("Scans checked")
        self.total = self.stat_total.value            # the big number (a CountUp)
        self.stat_cards = [self.stat_total] + [StatCard(name, theme.VERDICT[name][0])
                                               for name in ("Safe", "Suspicious", "Malicious")]
        lay.addLayout(self.stats_grid)

        # 2 scan card (p-4, gap-4)
        c, cl = card(pad, pad)
        cl.addLayout(card_header("Check a link",
                                 "Checked on this PC. Only a link or a file hash is sent (to VirusTotal), unless you upload a file."))
        self.url = QLineEdit(); self.url.setPlaceholderText("Paste a link, e.g. https://example.com/login")
        self.url.returnPressed.connect(self._scan_url)
        self.url.installEventFilter(self)    # see eventFilter: Ctrl+V of a copied QR picture
        self.go = QPushButton("Scan link"); self.go.setObjectName("primary"); self.go.clicked.connect(self._scan_url)
        self.go.setMinimumWidth(96)
        link_box = QVBoxLayout(); link_box.setSpacing(4)   # the link box with its thin loading bar right under it
        link_box.addLayout(hbox(self.url, self.go, spacing=8))
        self.busy = BusyBar(); link_box.addWidget(self.busy)
        cl.addLayout(link_box)
        drop = QFrame(); drop.setObjectName("drop")
        drop.setStyleSheet(f"QFrame#drop {{ background:{theme.PANEL_2}; border:1px dashed {theme.LINE_2};"
                           f" border-radius:{theme.RADIUS}px; }}")
        # a QBoxLayout can turn from "side by side" to "one under the other" (see _fit_width)
        self.drop_lay = dl = QBoxLayout(QBoxLayout.Direction.LeftToRight, drop)
        dl.setContentsMargins(pad, pad, pad, pad); dl.setSpacing(pad)
        txt = QVBoxLayout(); txt.setSpacing(4)
        self.drop_title = label("Drop a file anywhere in this window to check it", wrap=True)
        self.drop_title.setStyleSheet("font-weight:500;")
        txt.addWidget(self.drop_title)
        txt.addWidget(label("The file is read, never opened or run. Up to 50 MB. A QR code picture is checked "
                            "for its hidden link. Copied a QR picture? Press Ctrl+V.", "small", wrap=True))
        browse = QPushButton("Browse files"); browse.clicked.connect(self._browse)
        self.qr_button = QPushButton("Scan QR code"); self.qr_button.clicked.connect(self._choose_qr)
        self.qr_button.setToolTip("Choose a picture of a QR code. ThreatSift reads its link and checks it "
                                  "without visiting it.")
        dl.addStretch(1); dl.addLayout(txt, 1); dl.addLayout(hbox(browse, self.qr_button, None, spacing=8))
        dl.addStretch(1)
        cl.addWidget(drop)
        lay.addWidget(c)

        # 3 activity card: one chart, switchable between all scans, links only and files only (the tabs sit where
        #   the template's chart cards keep their Select). Full width: the Protection card that stood beside it
        #   moved to Settings with real on/off switches (Mustafa, 8 Dec 2026).
        a, al = card(pad, pad)
        self.tabs = Segmented([("ALL", "All"), ("URL", "Links"), ("FILE", "Files")])
        self.tabs.changed.connect(self._set_kind)
        al.addLayout(card_header("Activity", "The latest 50 scans · click a bar to see them", self.tabs))
        self.graph = ActivityGraph()
        self.graph.bar_clicked.connect(lambda v: self.open_filtered.emit(v, self.kind))
        al.addWidget(self.graph)
        lay.addWidget(a)
        self.wide = None             # set by _fit_width on the first resize: True = cards side by side

        # 5 recent scans as the template's table card: bordered header, a 40 px header row (h-10, medium text),
        #   56 px rows, and a centred "View all" link under a line (border-t, py-3)
        r, self.recent_lay = section_card("Recent scans", "The latest 5 links and files ThreatSift checked",
                                          body_margins=(0, 0, 0, 0), spacing=0)
        e = theme.TABLE_EDGE
        columns = QWidget(); columns.setFixedHeight(theme.TABLE_HEAD_H)
        cols = QHBoxLayout(columns); cols.setContentsMargins(e, 0, e, 0); cols.setSpacing(16)
        for text, width in (("Link or file", None), ("Came from", RECENT_COLS["source"]),
                            ("When", RECENT_COLS["when"]), ("Verdict", RECENT_COLS["verdict"])):
            h = label(text); h.setStyleSheet("font-weight:500;")
            if text == "Came from":
                self.source_head = h          # hidden in a narrow window, with the same column in every row
            if width:
                h.setFixedWidth(width)
            if text in ("When", "Verdict"):
                h.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            cols.addWidget(h, 0 if width else 1)
        self.recent_lay.addWidget(columns); self.recent_lay.addWidget(divider())
        self.recent_box = QVBoxLayout(); self.recent_box.setSpacing(0)
        self._recent_loaded = False             # until the first refresh, pulsing placeholders stand in for the rows
        for _ in range(3):
            ph = QWidget(); ph.setFixedHeight(theme.TABLE_ROW_H)
            pl = QHBoxLayout(ph); pl.setContentsMargins(e, 0, e, 0); pl.setSpacing(16)
            pl.addWidget(Skeleton(14), 1); pl.addWidget(Skeleton(14, 120)); pl.addWidget(Skeleton(20, 90))
            self.recent_box.addWidget(ph)
        self.recent_lay.addLayout(self.recent_box)
        foot = QWidget(); fl = QHBoxLayout(foot); fl.setContentsMargins(0, 12, 0, 12)
        view = size_sm(QPushButton("View all scans")); view.setObjectName("ghost")
        view.setIcon(nav_icon("arrow", theme.TEXT)); view.setIconSize(QSize(14, 14))
        view.setLayoutDirection(Qt.LayoutDirection.RightToLeft)      # the arrow after the words, like the template
        view.clicked.connect(self.open_history.emit)
        fl.addStretch(1); fl.addWidget(view); fl.addStretch(1)
        self.recent_lay.addWidget(foot)
        lay.addWidget(r)
        lay.addStretch(1)

    def focus_scan_box(self):
        """Scroll up to the link box and put the cursor in it (the sidebar's "Check a link or file" button)."""
        self.scroll.ensureWidgetVisible(self.url)
        self.url.setFocus()

    # Below this page width the four number cards make two rows of two, and the Browse / Scan QR code buttons go under the drop text, so nothing is cut off.
    WIDE_FROM = 900

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._fit_width(self.width())

    def _fit_width(self, width: int):
        wide = width >= self.WIDE_FROM
        if wide == self.wide:
            return                   # nothing to change
        self.wide = wide
        for i, stat in enumerate(self.stat_cards):               # wide: 4 in one row; narrow: 2 rows of 2
            self.stats_grid.removeWidget(stat)
            self.stats_grid.addWidget(stat, 0 if wide else i // 2, i if wide else i % 2)
        # like the template's table on a small screen: the less important column ("Came from") is hidden
        self.source_head.setVisible(wide)
        for i in range(self.recent_box.count()):
            row = self.recent_box.itemAt(i).widget()
            if isinstance(row, RecentRow):
                row.meta.setVisible(wide)
        self.drop_lay.setDirection(QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom)
        # wide: the drop title stays on one line, as before; narrow: it may wrap
        one_line = self.drop_title.fontMetrics().horizontalAdvance(self.drop_title.text()) + 8
        self.drop_title.setMinimumWidth(one_line if wide else 0)

    def _scan_url(self):
        if self.url.text().strip() and self.go.isEnabled():
            self.scan_url.emit(self.url.text().strip())

    def _browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a file to check")
        if path:
            self.scan_file.emit(path)

    def eventFilter(self, obj, event):
        """The link box has the keyboard focus when the window opens, and a text box keeps Ctrl+V for itself.
        When the clipboard holds a picture and no text, send Ctrl+V on to the QR check instead."""
        from PyQt6.QtCore import QEvent
        from PyQt6.QtGui import QKeySequence
        from PyQt6.QtWidgets import QApplication
        if obj is self.url and event.type() in (QEvent.Type.KeyPress, QEvent.Type.ShortcutOverride) \
                and event.matches(QKeySequence.StandardKey.Paste):
            data = QApplication.clipboard().mimeData()
            if data is not None and data.hasImage() and not data.hasText():
                if event.type() == QEvent.Type.KeyPress:
                    self.paste_picture.emit()
                event.accept()
                return True
        return super().eventFilter(obj, event)

    def _choose_qr(self):
        from threatsift.qr import IMAGE_EXTENSIONS
        pictures = " ".join(f"*{e}" for e in sorted(IMAGE_EXTENSIONS))
        path, _ = QFileDialog.getOpenFileName(self, "Choose a picture of a QR code", "", f"Pictures ({pictures})")
        if path:
            self.scan_qr.emit(path)

    def set_busy(self, busy: bool, clear: bool = True):
        """While a manual scan runs: show progress and block a second click; clear the box when done."""
        self.go.setEnabled(not busy)
        self.go.setText("Checking…" if busy else "Scan link")
        self.url.setReadOnly(busy)
        if busy:
            self.busy.start()
        else:
            self.busy.stop()
            if clear:
                self.url.clear()

    # ------------------------------------------------------------ activity
    def _counts_for(self, kind: str) -> dict:
        if kind == "ALL":
            return self._stats.get("counts", {})
        return self._stats.get("by_type", {}).get(kind, {})

    def _set_kind(self, kind: str):
        self.kind = kind
        self._apply_activity()

    def _apply_activity(self):
        counts = self._counts_for(self.kind)
        plural, single = KIND_NOUN[self.kind]
        total = sum(counts.values())
        window = self._stats.get("window", 50)
        # first card: how many were checked, and how many of them need attention (Suspicious + Malicious)
        risky = counts.get("Suspicious", 0) + counts.get("Malicious", 0)
        if risky:
            note = f"{risky} need{'s' if risky == 1 else ''} attention · latest {window}"
            colour = theme.VERDICT["Malicious" if counts.get("Malicious") else "Suspicious"][2]
        elif total:
            note, colour = f"All clear · latest {window}", theme.VERDICT["Safe"][2]
        else:
            note, colour = f"None yet · latest {window}", None
        self.stat_total.set(total, note, colour)
        # the three verdict cards: their count and their share of the scans above
        for stat, name in zip(self.stat_cards[1:], ("Safe", "Suspicious", "Malicious")):
            n = counts.get(name, 0)
            pct = round(100 * n / total) if total else 0
            stat.set(n, f"{pct}% of these {plural}")
        self.graph.set_counts(counts, plural)
        for k, name in (("ALL", "All"), ("URL", "Links"), ("FILE", "Files")):
            self.tabs.set_text(k, f"{name}  {sum(self._counts_for(k).values())}")

    def refresh(self, stats: dict, history: list):
        self._stats = stats
        self._apply_activity()

        recent = history[:5]
        ids = [h["scan_id"] for h in recent]
        if self._recent_loaded and ids == self._recent_ids:
            return                                   # nothing new: keep rows (no flicker)
        self._recent_loaded = True
        new_ids = set(ids) - set(self._recent_ids)
        self._recent_ids = ids
        while self.recent_box.count():
            item = self.recent_box.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        if not recent:
            empty = label("No scans yet. Paste a link or drop a file to start.", "muted")
            empty.setContentsMargins(theme.TABLE_EDGE, 16, theme.TABLE_EDGE, 16)
            self.recent_box.addWidget(empty)
        for i, h in enumerate(recent):
            row = RecentRow(h)
            row.meta.setVisible(self.wide is not False)
            row.clicked.connect(self.open_scan.emit)
            self.recent_box.addWidget(row)
            if h["scan_id"] in new_ids:
                fade_in(row, delay_ms=60 * i)


# =========================================================================== History
CSV_COLUMNS = ["when (UTC)", "type", "link or file", "score", "verdict", "reasons", "AI points", "VirusTotal",
               "came from", "you chose", "scan id"]


def csv_safe(value) -> str:
    """Excel runs a cell that starts with = + - or @ as a formula. A scanned link could start like that on
    purpose, so such text gets a ' in front and is always shown as plain text."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def write_history_csv(rows: list[dict], path: str) -> None:
    """Save the scan history as a CSV file (opens in Excel). Read only: the database is not changed."""
    import csv
    with open(path, "w", newline="", encoding="utf-8-sig") as f:       # utf-8-sig: Excel shows accents correctly
        out = csv.writer(f)
        out.writerow(CSV_COLUMNS)
        for r in rows:
            reasons = "; ".join(f"{i['name']} (+{i['weight']:.1f})" for i in r.get("reasons", []))
            out.writerow([csv_safe(v) for v in (
                r["created_at"].replace("T", " ").rstrip("Z")[:19], "link" if r.get("target_type") == "URL" else "file",
                r["target"], f"{r['score']:.1f}", r["verdict"], reasons,
                "" if r.get("ai_points") is None else f"{r['ai_points']:.1f}", r.get("vt_status", ""),
                SOURCE.get(r["source"], r["source"]), ACTION.get(r.get("user_action"), "—"), r["scan_id"])])


class HistoryPage(QWidget):
    open_scan = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        scroll, lay = page_frame()
        QVBoxLayout(self).addWidget(scroll); self.layout().setContentsMargins(0, 0, 0, 0)
        self.filter = "All"
        self.kind = "ALL"
        self.rows: list[dict] = []
        self.search = QLineEdit(); self.search.setPlaceholderText("Search links or files")
        self.search.setMinimumWidth(200)
        self.search.textChanged.connect(self._fill)
        self.buttons = QButtonGroup(self)
        # the filter bar: verdict filters, then the type tabs and search. A QBoxLayout so that in a small window the
        # tabs and search can go on a second row (see _fit_width), like the dashboard.
        self.bar = QBoxLayout(QBoxLayout.Direction.LeftToRight); self.bar.setSpacing(10)
        bar = QHBoxLayout(); bar.setSpacing(8)
        for name in ("All", "Safe", "Suspicious", "Malicious"):
            b = QPushButton(name); b.setCheckable(True); b.setChecked(name == "All")
            # filter buttons: h-8, fully round, like the template's outline buttons
            b.setStyleSheet("QPushButton { border-radius:16px; padding:0px 12px; background:transparent; }"
                            f"QPushButton:checked {{ background:{theme.ACCENT}; border:1px solid {theme.ACCENT};"
                            f" color:{theme.ACCENT_INK}; }}")
            b.clicked.connect(lambda _, n=name: self._set_filter(n))
            self.buttons.addButton(b); bar.addWidget(b)
        self.kinds = Segmented([("ALL", "All types"), ("URL", "Links"), ("FILE", "Files")])
        self.kinds.changed.connect(self._set_kind)
        bar.addStretch(1)
        tools = QHBoxLayout(); tools.setSpacing(8); tools.addWidget(self.kinds); tools.addWidget(self.search, 1)
        self.bar.addLayout(bar); self.bar.addLayout(tools)
        self.wide = None             # set by _fit_width on the first resize
        export = QPushButton("Export to CSV"); export.clicked.connect(self._export)
        export.setToolTip("Save every scan in this list as a spreadsheet file (read only, nothing is changed)")
        # one card like the template's table card: header with the Export button, then the filters and the table
        c, cl = section_card("Scan history", "Every link and file ThreatSift has checked, stored only on this "
                             "computer. Double-click a row to see its full result.", export,
                             body_margins=(theme.CARD_PAD, theme.CARD_PAD, theme.CARD_PAD, 0))
        cl.addLayout(self.bar)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Verdict", "Link or file", "Came from", "You chose", "When"])
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 150)        # room for the widest badge ("Suspicious 6.9") and its padding
        for i in (2, 3, 4):
            hh.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
        self.table.cellDoubleClicked.connect(lambda r, _: self.open_scan.emit(self.table.item(r, 1).data(Qt.ItemDataRole.UserRole)))
        self.table.setMinimumHeight(460)
        # the template's table: 40 px header row (h-10), 56 px rows (h-14); long links are shortened in the middle
        self.table.horizontalHeader().setFixedHeight(theme.TABLE_HEAD_H)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.table.verticalHeader().setDefaultSectionSize(theme.TABLE_ROW_H)
        self.table.setWordWrap(False); self.table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        cl.addWidget(self.table)
        lay.addWidget(c)

    WIDE_FROM = 900          # same breakpoint as the dashboard

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._fit_width(self.width())

    def _fit_width(self, width: int):
        """Small window: tabs and search on a second row, and the "You chose" column hidden, so the page fits."""
        wide = width >= self.WIDE_FROM
        if wide == self.wide:
            return
        self.wide = wide
        self.bar.setDirection(QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom)
        self.table.setColumnHidden(3, not wide)

    def _export(self):
        from PyQt6.QtWidgets import QMessageBox
        if not self.rows:
            return QMessageBox.information(self, "ThreatSift", "There are no scans to export yet.")
        default = str(Path.home() / "Documents" / f"ThreatSift scans {dt.date.today():%Y-%m-%d}.csv")
        path, _ = QFileDialog.getSaveFileName(self, "Export scan history", default, "CSV file (*.csv)")
        if not path:
            return
        try:
            write_history_csv(self.rows, path)
        except OSError as exc:
            return QMessageBox.warning(self, "ThreatSift", f"Could not save the file: {exc}")
        QMessageBox.information(self, "ThreatSift", f"Saved {len(self.rows)} scans to:\n{path}")

    def _set_filter(self, name):
        self.filter = name
        self._fill()

    def _set_kind(self, kind):
        self.kind = kind
        self._fill()

    def set_filter(self, verdict: str, kind: str = "ALL"):
        """Used by the dashboard graph: show only e.g. Suspicious links."""
        self.filter, self.kind = verdict, kind
        for b in self.buttons.buttons():
            b.setChecked(b.text().split(" ·")[0] == verdict)
        self.kinds.select(kind)
        self.search.clear()
        self._fill()

    def set_rows(self, rows: list[dict]):
        self.rows = rows
        counts = {"All": len(rows)}
        for r in rows:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        for b in self.buttons.buttons():
            name = b.text().split(" ·")[0]
            b.setText(f"{name} · {counts.get(name, 0)}")
        self._fill()

    def _fill(self):
        q = self.search.text().lower()
        rows = [r for r in self.rows if (self.filter == "All" or r["verdict"] == self.filter)
                and (self.kind == "ALL" or r.get("target_type") == self.kind) and q in r["target"].lower()]
        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.table.setCellWidget(i, 0, self._pill_cell(r))
            t = QTableWidgetItem(r["target"]); t.setData(Qt.ItemDataRole.UserRole, r["scan_id"])
            f = t.font(); f.setFamily("Geist Mono"); t.setFont(f)
            self.table.setItem(i, 1, t)
            self.table.setItem(i, 2, QTableWidgetItem(SOURCE.get(r["source"], r["source"])))
            self.table.setItem(i, 3, QTableWidgetItem(ACTION.get(r["user_action"], "—")))
            self.table.setItem(i, 4, QTableWidgetItem(when(r["created_at"])))
            self.table.setRowHeight(i, theme.TABLE_ROW_H)

    @staticmethod
    def _pill_cell(r):
        w = QWidget(); l = QHBoxLayout(w); l.setContentsMargins(8, 0, 8, 0)
        l.addWidget(VerdictPill(r["verdict"], r["score"]), 0, Qt.AlignmentFlag.AlignVCenter); l.addStretch(1)
        return w


# =========================================================================== Settings
ON, OFF, NOT_WORKING = "on", "off", "not working"


def protection_status(prefs: dict, settings: dict, winstate: dict) -> dict[str, tuple[str, str]]:
    """What each part of ThreatSift is REALLY doing now, as {part: (state, words for the user)}.

    The switch alone is not enough (Mustafa, 8 Dec 2026: the old dashboard card said "On" for things that were not
    working). A part is ON only when the switch is on AND it actually works; when the switch is on but something
    stops it, the state is NOT_WORKING with the reason in plain words.
      prefs    = the app's saved choices (the engine's /prefs)
      settings = the engine's /settings (VirusTotal and the AI model)
      winstate = intercept.status() (what Windows sends to ThreatSift)
    Files are checked by scanning them in the app (the file-type, right-click and Downloads parts were removed on
    9 Dec 2026), so they have no row here."""
    out = {}

    # links only reach ThreatSift when the user chose it in Windows' Default apps
    if not prefs.get("links", True):
        out["links"] = (OFF, "Off · links open straight in your browser")
    elif prefs.get("intercept_mode") == "off":
        out["links"] = (NOT_WORKING, "Not checking: \"When a link is opened\" above is set to Off")
    elif intercept.IS_WINDOWS and not winstate.get("links"):
        out["links"] = (NOT_WORKING, "Not working yet: Windows still opens links without ThreatSift. "
                                     "Click Turn on, then choose ThreatSift in Default apps")
    else:
        out["links"] = (ON, "On · Windows sends links to ThreatSift first")

    if not settings.get("ai_enabled", True):
        out["ai"] = (OFF, "Off · scores use the fixed rules only")
    elif not settings.get("ai_model", {}).get("loaded"):
        out["ai"] = (NOT_WORKING, "Not working: the model file could not be loaded")
    else:
        out["ai"] = (ON, "On · adds at most 3 points for a risky website name or Windows program")

    if not settings.get("vt_enabled"):
        out["vt"] = (OFF, "Off · nothing is sent to VirusTotal")
    elif not settings.get("vt_api_key_set"):
        out["vt"] = (NOT_WORKING, "Not working: no API key saved (add it below)")
    else:
        out["vt"] = (ON, "On · sends only the link or the file's SHA-256 fingerprint")

    out["startup"] = ((ON, "On · starts in the tray when you sign in to Windows") if winstate.get("autostart")
                      else (OFF, "Off · start ThreatSift yourself"))
    return out


class SettingsPage(QWidget):
    prefs_changed = pyqtSignal(dict)
    vt_save = pyqtSignal(bool, str)
    vt_switch = pyqtSignal(bool)             # the VirusTotal switch, saved at once (it used to wait for Save)
    ai_switch = pyqtSignal(bool)             # the Local AI model switch
    register_windows = pyqtSignal()
    autostart = pyqtSignal(bool)

    def __init__(self):
        super().__init__()
        scroll, lay = page_frame()
        QVBoxLayout(self).addWidget(scroll); self.layout().setContentsMargins(0, 0, 0, 0)
        self._loading = False

        # 1 what happens when another app opens a link or file: three choices
        m, ml = section_card("When a link is opened",
                             "What ThreatSift does before a link from another app opens.")
        self.mode = QButtonGroup(self)
        row = QHBoxLayout(); row.setSpacing(10)
        for key, t, sub in [("ask", "Ask me", "Show Scan / Open / Cancel"), ("auto", "Scan automatically", "Only warn if it's risky"),
                            ("off", "Off", "Manual scans only")]:
            # an option card: the choice in medium text and a grey line under it (rounded-lg, border, bg-input/30)
            b = QPushButton(); b.setCheckable(True); b.setProperty("mode", key)
            b.setStyleSheet(f"QPushButton {{ padding:0px; border-radius:{theme.RADIUS}px; background:{theme.INPUT_BG};"
                            f" border:1px solid {theme.LINE_2}; min-height:56px; max-height:120px; }}"
                            f"QPushButton:hover {{ background:{theme.INPUT_HOVER}; }}"
                            f"QPushButton:checked {{ border:1px solid {theme.ACCENT}; background:{theme.RAISED}; }}")
            inner = QVBoxLayout(b); inner.setContentsMargins(12, 10, 12, 10); inner.setSpacing(2)
            name = label(t); name.setStyleSheet("font-weight:500;")
            hint = label(sub, "small")
            for w_ in (name, hint):
                w_.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
                inner.addWidget(w_)
            b.clicked.connect(self._emit)
            self.mode.addButton(b); row.addWidget(b, 1)
        ml.addLayout(row)
        lay.addWidget(m)

        # 2 Protection (moved here from the dashboard, 8 Dec 2026): one row per part, each with a REAL switch and a
        #   status line worked out by protection_status() from what is actually happening, not from the switch alone
        w, wl = section_card("Protection", "Switch each part on or off. The line under each name shows what it is "
                             "really doing now.", body_margins=(0, 0, 0, 0), spacing=0)
        self.links, self.ai_on, self.vt_on, self.startup = (Switch() for _ in range(4))
        rows = [("links", self.links, "link", "Links from other apps"),
                ("ai", self.ai_on, "ai", "Local AI model"),
                ("vt", self.vt_on, "shield", "VirusTotal check"),
                ("startup", self.startup, "dashboard", "Start with Windows")]
        self.state_words, self.state_dots, self.turn_on = {}, {}, {}
        for i, (key, switch, icon, title) in enumerate(rows):
            # the status line: a dot (green pulsing = on, grey = off, amber = switched on but not working) + words
            dot = PulseDot(theme.MUTED, pulse=False)
            words = label("…", "tiny", wrap=True)
            status = QWidget(); stl = QHBoxLayout(status); stl.setContentsMargins(0, 0, 0, 0); stl.setSpacing(0)
            stl.addWidget(dot); stl.addWidget(words, 1)
            right = QWidget(); rl = QHBoxLayout(right); rl.setContentsMargins(0, 0, 0, 0); rl.setSpacing(12)
            if key == "links":
                # only the user can choose the default app in Windows, so this button opens that page
                button = size_sm(QPushButton("Turn on")); button.setObjectName("primary")
                button.clicked.connect(self.register_windows.emit)
                button.setVisible(False)                     # load() shows it while Windows still needs the choice
                rl.addWidget(button)
                self.turn_on[key] = button
            rl.addWidget(switch)
            if i:
                wl.addWidget(divider())
            wl.addWidget(list_row(title, "", right, icon=icon, status=status, tiny=True))
            self.state_words[key], self.state_dots[key] = words, dot
        self.links.toggled.connect(self._emit)
        self.ai_on.toggled.connect(lambda v: None if self._loading else self.ai_switch.emit(v))
        self.vt_on.toggled.connect(lambda v: None if self._loading else self.vt_switch.emit(v))
        self.startup.toggled.connect(lambda v: None if self._loading else self.autostart.emit(v))
        lay.addWidget(w)

        # 3 VirusTotal key (the on/off switch is in the Protection list above)
        v, vl = section_card("VirusTotal API key",
                             "Sends the link or the file's SHA-256 fingerprint. A whole file is sent only if you click "
                             "Upload to VirusTotal in a result window and agree. "
                             "Free plan: 4 checks a minute; answers are kept for 24 hours.")
        self.key = QLineEdit(); self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText("Paste your VirusTotal API key (leave empty to keep the saved one)")
        save = QPushButton("Save"); save.setObjectName("primary")
        save.clicked.connect(self._save_vt)
        vl.addLayout(hbox(self.key, save, spacing=8))
        self.vt_status = label("", "small"); vl.addWidget(self.vt_status)
        lay.addWidget(v)

        # 4 how scores are read: a slim three-part bar in the verdict colours
        s, sl = section_card("How scores are read", "Every scan gets a score from 0 to 10, and the score gives the verdict.")
        bar = QHBoxLayout(); bar.setSpacing(4)
        for name, stretch in (("Safe", 3), ("Suspicious", 4), ("Malicious", 3)):
            seg = QFrame(); seg.setFixedHeight(8)
            seg.setStyleSheet(f"background:{theme.VERDICT[name][0]}; border-radius:4px;")
            bar.addWidget(seg, stretch)
        sl.addLayout(bar)
        sl.addLayout(hbox(label("Safe · 0 to 3", "small"), None, label("Suspicious · 3 to 7", "small"), None,
                          label("Malicious · 7 to 10", "small")))
        # the full list of rules and their points lives on the System page (one place only, read from config.py)
        sl.addWidget(label("Every check and its points: see \"How the score is worked out\" on the System page.",
                           "small", wrap=True))
        lay.addWidget(s)
        lay.addStretch(1)

    def load(self, prefs: dict, settings: dict, winstate: dict):
        self._loading = True
        for b in self.mode.buttons():
            b.setChecked(b.property("mode") == prefs.get("intercept_mode", "ask"))
        self.links.setChecked(bool(prefs.get("links", True)))
        self.ai_on.setChecked(bool(settings.get("ai_enabled", True)))
        self.vt_on.setChecked(bool(settings.get("vt_enabled")))
        self.startup.setChecked(bool(winstate.get("autostart")))
        # The saved key is never shown again (it is stored encrypted), so the box is always empty after a restart.
        # The hint inside the box says plainly that a key IS saved, so an empty box never looks like a lost key.
        if settings.get("vt_api_key_set"):
            self.vt_status.setText("An API key is saved (encrypted). It is not shown again, for safety.")
            self.key.setPlaceholderText("Key saved ✓  Paste a new key only if you want to replace it")
        else:
            self.vt_status.setText("No API key saved.")
            self.key.setPlaceholderText("Paste your VirusTotal API key")
        # the true state of every part: green = on, grey = off, amber = switched on but not working
        colour = {ON: theme.VERDICT["Safe"][0], OFF: theme.MUTED, NOT_WORKING: theme.VERDICT["Suspicious"][0]}
        status = protection_status(prefs, settings, winstate)
        for key, (state, words) in status.items():
            self.state_words[key].setText(words)
            self.state_dots[key].set(colour[state], state == ON)
        # "Turn on" shows while links are switched on but ThreatSift is not yet chosen in Windows
        self.turn_on["links"].setVisible(bool(intercept.IS_WINDOWS and prefs.get("links", True)
                                              and not winstate.get("links")
                                              and prefs.get("intercept_mode") != "off"))
        self._loading = False

    def _save_vt(self):
        """Save button: send the tick and the typed key, then empty the box (the key now lives encrypted in the
        database, so it should not stay on screen, and the box looks the same as it will after a restart)."""
        self.vt_save.emit(self.vt_on.isChecked(), self.key.text().strip())
        self.key.clear()

    def _emit(self, *_):
        if self._loading:
            return
        mode = next((b.property("mode") for b in self.mode.buttons() if b.isChecked()), "ask")
        self.prefs_changed.emit({"intercept_mode": mode, "links": self.links.isChecked()})


# =========================================================================== System
def size_text(n: int) -> str:
    """40960 -> '40 KB'; 568000 -> '555 KB'; 3 000 000 -> '2.9 MB'."""
    return f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} MB"


# The database tables the viewer can show: (table name, button text)
TABLES = [("scan_record", "Scans"), ("triggered_indicator", "Reasons"), ("virustotal_cache", "VirusTotal answers"),
          ("site_history", "Websites opened"), ("config_setting", "Settings")]
CELL_LIMIT = 120          # longer values (e.g. a VirusTotal answer) are cut; the full text shows when you hover


def ai_model_rows(m: dict) -> list[tuple[str, str]]:
    """The 'AI models' card: one row per model, saying in plain words whether it really works right now."""
    if not m.get("switched_on"):
        return [("Status", "Switched off in Settings: only the rule checks run.")]
    rows = []
    llm = m.get("llm")
    if llm:
        if not llm["running"]:
            words = ("Not running: start Ollama. Until then the backup model below checks website names.")
        elif not llm["installed"]:
            words = (f"Ollama is running, but {llm['name']} is not installed in it, so the backup model below "
                     "checks website names.")
        else:
            words = (f"Running in Ollama on this PC ({llm['name']}). Warns only when it is "
                     f"{llm['report_from']:.0%} or more sure.")
        rows.append(("Website names (LLM)", words))
    f = m.get("file") or {}
    if f.get("loaded"):
        rows.append(("Windows programs (file AI)",
                     f"Loaded. Learned from {f['programs_train']:,} real Windows programs ({f['dataset']}); on "
                     f"{f['programs_test']:,} newer ones it was right {f['accuracy']:.2%} of the time, with "
                     f"{f['false_alarm_rate']:.2%} false alarms. Warns from {f['report_from']:.0%} sure."))
    else:
        rows.append(("Windows programs (file AI)", "Not loaded: programs are checked by the rules only."))
    b = m.get("backup") or {}
    if b.get("loaded"):
        rows.append(("Backup for website names",
                     f"Ready. Trained on {b['train_rows']:,} website names ({b['dataset']}); used only when the "
                     "LLM cannot answer."))
    rows.append(("Learns from your scans?", "No. The models are fixed files, so the same link or file always "
                                            "gets the same score."))
    return rows


class SystemPage(QWidget):
    """Read-only view, for the person using ThreatSift, of what it stores, how it scores and which AI model it runs."""
    table_wanted = pyqtSignal(str)       # asks the Controller for the rows of one database table

    def __init__(self):
        super().__init__()
        scroll, lay = page_frame()
        QVBoxLayout(self).addWidget(scroll); self.layout().setContentsMargins(0, 0, 0, 0)
        self._folder = ""
        self._table = TABLES[0][0]
        # 0. the engine first (it was a card in the sidebar until 7 Dec 2026): is it running, where, which version
        self.engine_grid, _ = self._section(lay, "Engine", "The local service that runs the checks.")
        self.db_grid, db_lay = self._section(lay, "Database", "What ThreatSift keeps on this PC, in one SQLite file. "
                                                              "Read only: nothing on this page changes anything.")
        folder = QPushButton("Open data folder"); folder.clicked.connect(self._open_folder)
        foot = QWidget(); fl = QHBoxLayout(foot); fl.setContentsMargins(16, 12, 16, 16)
        fl.addWidget(folder); fl.addStretch(1)
        db_lay.addWidget(divider()); db_lay.addWidget(foot)

        # 1. the saved rows themselves, one table at a time
        c, cl = section_card("Your saved data",
                             "The real rows in the database file, newest first. The VirusTotal key is never shown.")
        self.table_pick = Segmented(TABLES)
        self.table_pick.changed.connect(self._pick_table)
        cl.addLayout(hbox(self.table_pick, None))
        self.data = QTableWidget(0, 0)
        self.data.verticalHeader().setVisible(False)
        self.data.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.data.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.data.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.data.setMinimumHeight(320)
        cl.addWidget(self.data)
        self.data_note = label("", "small", wrap=True)
        cl.addWidget(self.data_note)
        lay.addWidget(c)

        # 2. how the score is worked out (the weights come from the engine's config.py)
        self.score_grid, _ = self._section(lay, "How the score is worked out",
                                           "Each check that matches adds its fixed points. "
                                           "The same link or file always gets the same score.")
        # 3. the local AI models and whether each one really works right now (9 Dec 2026, replaces the old
        #    "Local AI model" and "Built-in whitelist" cards)
        self.model_grid, _ = self._section(lay, "AI models", "The AI models that run on this PC. Nothing is sent "
                                                             "anywhere, and they never learn from your scans.")
        lay.addStretch(1)

    # ---- saved data viewer ----
    def _pick_table(self, name: str):
        self._table = name
        self.data_note.setText("Loading…")
        self.table_wanted.emit(name)

    def show_table(self, data: dict):
        """Fill the grid with {"table", "columns", "rows", "total"} from the engine."""
        if data["table"] != self._table:
            return       # the user already chose another table while this one was loading
        self.data.clear()
        self.data.setColumnCount(len(data["columns"]))
        self.data.setHorizontalHeaderLabels(data["columns"])
        self.data.setRowCount(len(data["rows"]))
        times = {data["columns"].index(c) for c in data.get("time_columns", [])}     # saved in UTC
        for i, row in enumerate(data["rows"]):
            for j, value in enumerate(row):
                if j in times:
                    value = local_time(value)                    # shown in this PC's time
                text = "—" if value is None else str(value)
                item = QTableWidgetItem(text if len(text) <= CELL_LIMIT else text[:CELL_LIMIT] + "…")
                if len(text) > CELL_LIMIT:
                    item.setToolTip(text[:2000])
                self.data.setItem(i, j, item)
        self.data.resizeColumnsToContents()
        for j in range(self.data.columnCount()):          # keep very long columns readable
            self.data.setColumnWidth(j, min(self.data.columnWidth(j), 360))
        shown, total = len(data["rows"]), data["total"]
        self.data_note.setText(f"Table {data['table']}: {total} row{'s' if total != 1 else ''}"
                               + (f", showing the newest {shown}." if shown < total else ".")
                               + (" Times are in your PC's time." if times else ""))

    def show_table_error(self, message: str):
        self.data_note.setText(f"Could not read the table: {message}")

    def _fill_scoring(self, s: dict):
        """Every rule with its fixed points, then the AI model, VirusTotal and the verdict thresholds."""
        box = self.score_grid
        self._clear(box)

        def line(text: str, points: str, style: str = ""):
            """One row of the table: the check in words, and its points on the right."""
            if box.count():
                box.addWidget(divider())
            row = QWidget(); rl = QHBoxLayout(row); rl.setContentsMargins(16, 10, 16, 10); rl.setSpacing(16)
            p = label(points, style or "mono"); p.setFixedWidth(110)
            p.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            rl.addWidget(label(text, style, wrap=True), 1); rl.addWidget(p)
            box.addWidget(row)

        for kind, title in (("link", "Link checks"), ("file", "File checks")):
            line(title.upper(), "POINTS", "caps")
            for r in s["rules"]:
                if r["kind"] == kind:
                    line(r["text"], f"+{r['weight']:.1f}")
        line("EXTRA CHECKS", "POINTS", "caps")
        sure = s.get("ai_from") or 0.5                       # the cut-off saved in the model file
        files_sure = s.get("file_ai_from") or 0.5
        line(f"Local AI: the LLM judges website names (only when at least {sure:.0%} sure) and the file AI judges "
             f"Windows programs (only when at least {files_sure:.0%} sure). Each adds 3 × its certainty. "
             "Well-known and brand websites are not judged.", f"up to +{s['ai_max']:.1f}")
        line(f"VirusTotal, only when switched on in Settings, gives its own score: 1 company saying dangerous = "
             f"{s['vt_one']:.1f}, {s['vt_from']} companies = {s['safe_below']:.1f}, rising evenly to "
             f"{s['max']:.0f} at {s['vt_up_to']} or more (Zhu et al., 2020).", f"0 to {s['max']:.0f}")
        line("RESULT", "", "caps")
        line(f"Link or file points are added up, never more than {s['max']:.0f}. When VirusTotal answered, the "
             "higher of this and VirusTotal's score is used. "
             f"Safe below {s['safe_below']:.0f} · Suspicious {s['safe_below']:.0f} to below "
             f"{s['malicious_from']:.0f} · Malicious {s['malicious_from']:.0f} and above.", "")

    @staticmethod
    def _section(lay, title: str, description: str):
        """A card like the template's, holding a list of rows (filled by _fill). Returns (rows, card layout)."""
        c, rows = section_card(title, description, body_margins=(0, 0, 0, 6), spacing=0)
        lay.addWidget(c)
        return rows, c.layout()

    @staticmethod
    def _clear(box: QVBoxLayout):
        while box.count():
            item = box.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

    @classmethod
    def _fill(cls, box: QVBoxLayout, rows: list[tuple[str, str]]):
        """Replace the card's rows with (name, value) rows, with a thin line between them (like the template's table)."""
        cls._clear(box)
        for i, (name, value) in enumerate(rows):
            if i:
                box.addWidget(divider())
            row = QWidget(); rl = QHBoxLayout(row); rl.setContentsMargins(16, 12, 16, 12); rl.setSpacing(24)
            name_lab = label(name, "muted"); name_lab.setFixedWidth(190)     # same column in every card
            rl.addWidget(name_lab, 0, Qt.AlignmentFlag.AlignTop)
            rl.addWidget(label(value, wrap=True), 1)
            box.addWidget(row)

    def _open_folder(self):
        if self._folder:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._folder))

    def load(self, info: dict):
        db, rows = info["database"], info["database"]["rows"]
        self._folder = str(Path(db["file"]).parent)
        with_ai = db["scans_with_ai_points"]
        average = f", on average +{db['average_ai_points']:.1f}" if db["average_ai_points"] is not None else ""
        self._fill(self.db_grid, [
            ("Type", "SQLite: an SQL database in one file, no server"),
            ("File", f"{db['file']}  ({size_text(db['size_bytes'])})"),
            ("Scans", f"{rows['scan_record']}" + (f"  (first {when(db['oldest_scan'])}, latest {when(db['newest_scan'])})"
                                                  if db["newest_scan"] else "")),
            ("Reasons saved", str(rows["triggered_indicator"])),
            ("Websites you opened", str(rows["site_history"])),
            ("VirusTotal answers", f"{db['virustotal_cache_fresh']} kept, {db['virustotal_cache_expired']} older "
                                   "than 24 hours (asked again next time)"),
            ("Settings", f"{rows['config_setting']} (the VirusTotal key is stored encrypted)"),
            ("AI model points", f"given in {with_ai} of {rows['scan_record']} scans{average}"),
        ])
        self._fill(self.model_grid, ai_model_rows(info["ai_models"]))
        e = info["engine"]
        # This page is filled from the engine's own answer, so when it shows, the engine is running.
        self._fill(self.engine_grid, [("Status", "Running on this PC"), ("Version", e["version"]),
                                      ("Address", f"{e['address']} (this PC only, no one else can reach it)")])
        # put a pulsing green dot in front of "Running on this PC" (the same dot the sidebar card had)
        row = self.engine_grid.itemAt(0).widget().layout()
        text = row.itemAt(1).widget()
        holder = QWidget(); hl = QHBoxLayout(holder); hl.setContentsMargins(0, 0, 0, 0); hl.setSpacing(8)
        row.replaceWidget(text, holder)
        hl.addWidget(PulseDot(theme.VERDICT["Safe"][0])); hl.addWidget(text, 1)
        if "scoring" in info:
            self._fill_scoring(info["scoring"])
        self.table_wanted.emit(self._table)       # keep the saved-data viewer up to date after every refresh
