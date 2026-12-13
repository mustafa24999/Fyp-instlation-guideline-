"""
ThreatSift desktop application: main window, tray icon and the interception flow.

Started by Windows for a link opened in another app (see intercept.register):
    ThreatSift --open-url  "<link>"
Files are scanned inside the app only (risky file types, right-click and Downloads watcher removed 9 Dec 2026).
Only one copy runs; later launches hand their request to it through a local socket.
"""
from __future__ import annotations

import argparse
import datetime
import json
import sys
import time
from pathlib import Path

from PyQt6.QtCore import QEasingCurve, QLockFile, QSize, Qt, QTimer, QVariantAnimation
from PyQt6.QtGui import QAction, QColor, QFontDatabase, QIcon, QKeySequence, QPainter, QPixmap, QShortcut
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
from PyQt6.QtWidgets import (QFileDialog, QApplication, QButtonGroup, QCheckBox, QFrame, QHBoxLayout, QLabel, QMainWindow,
                             QMenu, QMessageBox, QPushButton, QScrollArea, QStackedWidget, QSystemTrayIcon, QVBoxLayout,
                             QWidget)

from . import intercept, theme
from .client import EngineClient, EngineError
from .dialogs import InterceptPrompt, ResultDialog
from .engine_host import EngineHost
from .pages import Dashboard, HistoryPage, SettingsPage, SystemPage
from .widgets import brand_logo, icon_pixmap, label, nav_icon, stagger_in
from .workers import log_error, run_async
from threatsift import config
from threatsift.qr import IMAGE_EXTENSIONS

SERVER_NAME = "ThreatSift-single-instance"


ICON_FILE = Path(__file__).resolve().parents[1] / "ThreatSift.ico"


def should_offer_setup(prefs: dict, winstate: dict) -> bool:
    """Ask at start to turn on link protection? Only on Windows, when the user wants links checked (Settings),
    Windows does not send them to ThreatSift yet, and the user has not said "don't ask again"."""
    return bool(intercept.IS_WINDOWS and prefs.get("links") and not winstate.get("links")
                and prefs.get("ask_setup", True))


def app_icon() -> QIcon:
    if ICON_FILE.exists():          # same icon as the desktop shortcut
        return QIcon(str(ICON_FILE))
    pm = QPixmap(64, 64); pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm); p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setBrush(QColor(theme.ACCENT)); p.setPen(Qt.PenStyle.NoPen); p.drawRoundedRect(4, 4, 56, 56, 14, 14)
    p.setPen(QColor(theme.ACCENT_INK)); f = p.font(); f.setPixelSize(34); f.setBold(True); p.setFont(f)
    p.drawText(pm.rect(), Qt.AlignmentFlag.AlignCenter, "T"); p.end()
    return QIcon(pm)


# =========================================================================== main window
class MainWindow(QMainWindow):
    def __init__(self, controller: "Controller"):
        super().__init__()
        self.c = controller
        self.setWindowTitle("ThreatSift")
        self.setWindowIcon(app_icon())
        self.resize(1240, 860)
        self.setAcceptDrops(True)
        # Layout of the "dashboard-3" design: a sidebar on the left, and the pages inside a rounded content
        # area ("main") with a header bar on top that names the current page.
        root = QWidget(); root.setObjectName("shell")
        h = QHBoxLayout(root); h.setContentsMargins(0, 8, 8, 8); h.setSpacing(0)

        # The sidebar, measured from the template (components/ui/sidebar.tsx): 256 px wide, 8 px padding, groups with
        # another 8 px padding, items 32 px tall. It collapses to its icons (66 px) with the button in the header.
        self.side = side = QWidget(); side.setObjectName("sidebar"); side.setFixedWidth(theme.SIDEBAR_W)
        sl = QVBoxLayout(side); sl.setContentsMargins(8, 0, 8, 8); sl.setSpacing(0)

        def group() -> QVBoxLayout:
            """A sidebar group (p-2): 8 px around its items, no gap between them."""
            g = QVBoxLayout(); g.setContentsMargins(8, 8, 8, 8); g.setSpacing(0)
            sl.addLayout(g)
            return g

        # brand row: h-14 (56 px), like the template's logo + name
        brand = QWidget(); brand.setFixedHeight(theme.HEADER_H)
        bl = QHBoxLayout(brand); bl.setContentsMargins(16, 0, 8, 0); bl.setSpacing(8)
        logo = QLabel(); logo.setPixmap(brand_logo(16))
        self.brand_name = label("ThreatSift"); self.brand_name.setStyleSheet("font-weight:500;")
        bl.addWidget(logo); bl.addWidget(self.brand_name); bl.addStretch(1)
        sl.addWidget(brand)

        # 1 the main action, like the template's "New Conversation" + search buttons
        quick = group()
        row = QHBoxLayout(); row.setSpacing(8)
        self.check = QPushButton("Check a link or file"); self.check.setObjectName("quick")
        self.check.setIcon(nav_icon("plus", theme.ACCENT_INK)); self.check.setIconSize(QSize(16, 16))
        self.check.clicked.connect(self.check_now)
        self.find = QPushButton(); self.find.setIcon(nav_icon("search", theme.TEXT)); self.find.setIconSize(QSize(16, 16))
        self.find.setFixedSize(theme.CONTROL_H, theme.CONTROL_H); self.find.setStyleSheet("padding:0px;")
        self.find.setToolTip("Search your scans")
        self.find.clicked.connect(self.search_now)
        row.addWidget(self.check, 1); row.addWidget(self.find)
        quick.addLayout(row)

        # 2 the menu: a group label (h-8, text-xs, 70 % white) and the pages
        menu = group()
        self.menu_label = label("Menu", "group"); self.menu_label.setFixedHeight(theme.CONTROL_H)
        self.menu_label.setContentsMargins(8, 0, 8, 0)
        menu.addWidget(self.menu_label)

        self.stack = QStackedWidget()
        self.dashboard, self.history, self.settings = Dashboard(), HistoryPage(), SettingsPage()
        self.system = SystemPage()                 # read-only: the database and the AI model
        self.pages = ["Dashboard", "History", "Settings", "System"]
        self.nav = QButtonGroup(self)
        for i, (name, page) in enumerate(zip(self.pages, (self.dashboard, self.history, self.settings, self.system))):
            self.stack.addWidget(page)
            b = QPushButton(name); b.setCheckable(True); b.setChecked(i == 0)
            b.setIcon(nav_icon(name.lower(), theme.TEXT)); b.setIconSize(QSize(16, 16))
            b.clicked.connect(lambda _, i=i: self.go(i))
            self.nav.addButton(b, i)
            if name == "System":
                self.system_link = b          # added to the footer below, as a small grey link like the template's
            else:
                b.setObjectName("nav"); menu.addWidget(b)
        sl.addStretch(1)

        # 3 footer (p-2): a small grey link to the System page (like the template's "System status").
        # The engine's status ("Running on this PC" and its address) is shown at the top of the System page
        # (Mustafa, 7 Dec 2026); it used to be a card here.
        foot = group(); foot.setSpacing(8)
        self.system_link.setObjectName("navsm")
        self.system_link.setIcon(nav_icon("system", theme.MUTED))
        foot.addWidget(self.system_link)

        main = QFrame(); main.setObjectName("main")
        ml = QVBoxLayout(main); ml.setContentsMargins(0, 0, 0, 0); ml.setSpacing(0)
        # header bar: h-14, px-6; sidebar button (ghost, 28 px), a 16 px line, then the page name with its icon
        header = QWidget(); header.setObjectName("header"); header.setFixedHeight(theme.HEADER_H)
        hl = QHBoxLayout(header); hl.setContentsMargins(theme.PAGE_PAD, 0, theme.PAGE_PAD, 0); hl.setSpacing(12)
        toggle = QPushButton(); toggle.setObjectName("ghost"); toggle.setIcon(nav_icon("sidebar", theme.TEXT))
        toggle.setIconSize(QSize(16, 16)); toggle.setFixedSize(theme.CONTROL_SM_H, theme.CONTROL_SM_H)
        toggle.setStyleSheet(f"padding:0px; min-height:0px; border-radius:{theme.RADIUS_MD}px;")
        toggle.setToolTip("Show or hide the sidebar (Ctrl+B)")
        toggle.clicked.connect(self.toggle_sidebar)
        QShortcut(QKeySequence("Ctrl+B"), self).activated.connect(self.toggle_sidebar)
        bar = QFrame(); bar.setFixedSize(1, 16); bar.setStyleSheet(f"background:{theme.LINE_PAGE};")
        self.crumb_icon = QLabel(); self.crumb_icon.setFixedSize(14, 14); self.crumb_icon.setScaledContents(True)
        self.crumb = label("Dashboard")
        crumb = QHBoxLayout(); crumb.setSpacing(8); crumb.addWidget(self.crumb_icon); crumb.addWidget(self.crumb)
        hl.addWidget(toggle); hl.addWidget(bar); hl.addSpacing(8); hl.addLayout(crumb)
        hl.addStretch(1)
        ml.addWidget(header); ml.addWidget(self.stack, 1)
        self._show_crumb(0)

        # the sidebar grows and shrinks smoothly (200 ms, like the template); the width changes on every step
        self.collapsed = False
        self.side_anim = QVariantAnimation(self)
        self.side_anim.setDuration(200); self.side_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.side_anim.valueChanged.connect(lambda w: self.side.setFixedWidth(int(w)))
        self._shown_once = False

        h.addWidget(side); h.addWidget(main, 1)
        self.setCentralWidget(root)

        self.dashboard.scan_url.connect(lambda u: controller.handle("URL", u, "manual"))
        self.dashboard.scan_file.connect(lambda p: controller.handle("FILE", p, "manual"))
        self.dashboard.scan_qr.connect(controller.scan_qr_picture)
        self.dashboard.paste_picture.connect(lambda: controller.paste_qr(from_link_box=True))
        # Ctrl+V anywhere in the window pastes a copied QR picture. Inside the link box Ctrl+V still pastes text:
        # a text box handles its own Ctrl+V first, so this shortcut never takes it away.
        paste = QShortcut(QKeySequence(QKeySequence.StandardKey.Paste), self)
        paste.activated.connect(controller.paste_qr)
        self.dashboard.open_history.connect(lambda: (self.history.set_filter("All", "ALL"), self.go(1)))
        self.dashboard.open_filtered.connect(lambda v, k: (self.history.set_filter(v, k), self.go(1)))
        self.dashboard.open_scan.connect(controller.show_history_item)
        self.history.open_scan.connect(controller.show_history_item)
        self.settings.prefs_changed.connect(controller.save_prefs)
        self.settings.vt_save.connect(controller.save_vt)
        self.settings.vt_switch.connect(lambda on: controller.save_setting(vt_enabled=on))
        self.settings.ai_switch.connect(lambda on: controller.save_setting(ai_enabled=on))
        self.settings.register_windows.connect(controller.setup_windows)
        self.settings.autostart.connect(controller.set_autostart)
        self.system.table_wanted.connect(controller.load_table)

    def go(self, index: int):
        changed = index != self.stack.currentIndex()
        self.nav.button(index).setChecked(True)
        self.stack.setCurrentIndex(index)
        self._show_crumb(index)                        # the header bar names the page that is shown
        if changed:
            self.animate_page()
        self.c.refresh()

    def animate_page(self):
        """The cards of the page that just opened fade in one after another (top to bottom, left to right)."""
        page = self.stack.currentWidget()
        area = page.findChild(QScrollArea)
        if area is None or area.widget() is None:
            return
        cards = area.widget().findChildren(QFrame, "card", Qt.FindChildOption.FindDirectChildrenOnly)
        cards = [c for c in cards if not c.isHidden()]
        cards.sort(key=lambda c: (c.y(), c.x()))
        stagger_in(cards)

    def showEvent(self, e):
        super().showEvent(e)
        if not self._shown_once:                       # the first time the window opens, animate the first page too
            self._shown_once = True
            self.animate_page()

    def _show_crumb(self, index: int):
        """Header breadcrumb, like the template's: the page's icon (14 px) and its name."""
        self.crumb.setText(self.pages[index])
        self.crumb_icon.setPixmap(icon_pixmap(self.pages[index].lower(), theme.TEXT))

    def search_now(self):
        """Sidebar search button: show the History page and put the cursor in its search box."""
        self.go(1)
        self.history.search.setFocus()

    def check_now(self):
        """Sidebar button "Check a link or file": show the Dashboard and put the cursor in the link box."""
        self.go(0)
        self.dashboard.focus_scan_box()

    def toggle_sidebar(self):
        """Collapse the sidebar to its icons (66 px), or open it again (256 px): the template's sidebar button."""
        self.collapsed = not self.collapsed
        icons_only = self.collapsed
        for b in self.nav.buttons():
            name = self.pages[self.nav.id(b)]
            b.setText("" if icons_only else name)
            b.setToolTip(name if icons_only else "")    # with only the icon left, hovering still says where it goes
        self.check.setText("" if icons_only else "Check a link or file")
        self.check.setToolTip("Check a link or file" if icons_only else "")
        for w in (self.brand_name, self.menu_label, self.find):
            w.setVisible(not icons_only)
        self.side_anim.stop()
        self.side_anim.setStartValue(self.side.width())
        self.side_anim.setEndValue(theme.SIDEBAR_ICONS_W if icons_only else theme.SIDEBAR_W)
        self.side_anim.start()

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        for url in e.mimeData().urls():
            if url.isLocalFile():
                self.c.handle("FILE", url.toLocalFile(), "manual")
            else:
                self.c.handle("URL", url.toString(), "manual")

    def closeEvent(self, e):  # keep running in the tray so interception keeps working
        if self.c.tray and self.c.tray.isVisible():
            e.ignore(); self.hide()
            self.c.tray.showMessage("ThreatSift is still protecting you",
                                    "It keeps running in the system tray. Right-click the tray icon to quit.",
                                    QSystemTrayIcon.MessageIcon.Information, 4000)


# =========================================================================== controller
class Controller:
    def __init__(self, client: EngineClient, show_window: bool = True):
        self.client = client
        self.tray = None
        self.prefs = {}
        self._prefs_version = 0          # goes up on every saved change; older background loads are ignored
        self.win = MainWindow(self)
        self._busy: set[str] = set()
        # Ask about link protection only when the user opened the window, never while a link or file is being checked
        self._offer_setup_at_start = show_window
        self._setup_tray()
        # clean up what older versions wrote for files (file types, right-click entry); missing keys are skipped
        try:
            intercept.remove_old_file_parts()
        except OSError:
            log_error()
        self.refresh()
        if show_window:
            self.win.show()

    # ------------------------------------------------------------ helpers
    def _setup_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(app_icon())
        self.tray.setToolTip("ThreatSift: links and files are checked before they open")
        menu = QMenu()
        a = QAction("Open ThreatSift", menu); a.triggered.connect(self.show_window); menu.addAction(a)
        q = QAction("Quit", menu); q.triggered.connect(QApplication.quit); menu.addAction(q)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda r: self.show_window() if r == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.show()
        self._menu = menu

    def show_window(self):
        self.win.showNormal(); self.win.raise_(); self.win.activateWindow()

    def error(self, msg: str):
        QMessageBox.warning(self.win if self.win.isVisible() else None, "ThreatSift", msg)

    def refresh(self):
        started_at = self._prefs_version

        def load():
            return (self.client.stats(), self.client.history(500), self.client.prefs(), self.client.settings(),
                    intercept.status(), self.client.system())

        def done(res):
            stats, hist, prefs, settings, win, system = res
            if started_at != self._prefs_version:
                return       # a setting was changed while this load ran: its copy is stale, a newer refresh follows
            self.prefs = prefs
            self.win.dashboard.refresh(stats, hist)
            self.win.history.set_rows(hist)
            self.win.settings.load(prefs, settings, win)
            self.win.system.load(system)
            if self._offer_setup_at_start:
                self._offer_setup_at_start = False         # at most once per start
                if should_offer_setup(prefs, win):
                    QTimer.singleShot(400, self.offer_setup)    # after this refresh has finished drawing
        run_async(load, on_done=done, on_error=lambda m: None)

    def offer_setup(self):
        """The start question. Windows only lets the USER choose the app for links (Default apps), so ThreatSift
        can only offer to do every other step and open that page."""
        box = QMessageBox(self.win)
        box.setWindowTitle("ThreatSift")
        box.setIcon(QMessageBox.Icon.Information)
        box.setText("ThreatSift is not checking links from other apps yet (WhatsApp, Telegram, Outlook).")
        box.setInformativeText("Turning it on takes about 30 seconds: ThreatSift gets ready, then Windows opens its "
                               "Default apps page, where you choose ThreatSift for HTTP and HTTPS. Windows only lets "
                               "you make that choice yourself.")
        turn_on = box.addButton("Turn on now", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Later", QMessageBox.ButtonRole.RejectRole)
        dont_ask = QCheckBox("Don't ask again")
        box.setCheckBox(dont_ask)
        box.exec()
        if dont_ask.isChecked():
            self.save_prefs({"ask_setup": False})
        if box.clickedButton() is turn_on:
            self.setup_windows()

    # ------------------------------------------------------------ the flow (report Figures 4.2 and 4.3)
    def handle(self, kind: str, target: str, source: str):
        """kind = URL or FILE; source = manual (typed, file or QR picture in the app) or link_intercept."""
        key = f"{kind}:{target}"
        if key in self._busy:
            return
        intercepted = source == "link_intercept"
        mode = self.prefs.get("intercept_mode", "ask")
        if intercepted and mode == "off":
            return self._open(kind, target, None)
        # Links switched off in Settings > Protection: Windows may still send them here (only the user can change
        # Default apps), so pass them straight to the browser, with no question and no scan.
        if source == "link_intercept" and not self.prefs.get("links", True):
            return self._open(kind, target, None)
        if intercepted and mode == "ask":
            registered = ""
            if kind == "URL":
                try:
                    from threatsift.url_analysis import parse
                    registered = parse(target).registered
                except Exception:
                    registered = target
            prompt = InterceptPrompt(kind, target, source, registered)
            prompt.raise_(); prompt.activateWindow()
            prompt.exec()
            if prompt.always_scan:
                self.save_prefs({"intercept_mode": "auto"})
            if prompt.choice == InterceptPrompt.OPEN:
                return self._open(kind, target, None)
            if prompt.choice == InterceptPrompt.CANCEL:
                return
        self._busy.add(key)
        if self.tray and not self.win.isVisible():
            self.tray.showMessage("ThreatSift", f"Checking {Path(target).name if kind == 'FILE' else target[:60]}…",
                                  QSystemTrayIcon.MessageIcon.NoIcon, 1500)
        fn = self.client.scan_url if kind == "URL" else self.client.scan_path
        if kind == "FILE" and source == "manual" and Path(target).suffix.lower() in IMAGE_EXTENSIONS:
            fn = self.client.scan_image                     # feature 5: a QR code picture is checked for its link
        manual = source == "manual"
        if manual:
            self.win.dashboard.set_busy(True)

        def finished(ok: bool):
            self._busy.discard(key)
            if manual:
                self.win.dashboard.set_busy(False, clear=ok)    # keep a mistyped link so it can be fixed

        run_async(fn, target, source,
                  on_done=lambda r: (finished(True), self._show_result(kind, target, source, r)),
                  on_error=lambda m: (finished(False), self.error(m)))

    def scan_qr_picture(self, path: str, delete_after: bool = False):
        """The "Scan QR code" button and Ctrl+V: read the QR code in a picture and check its link.
        delete_after=True removes the picture afterwards (a pasted picture saved to a temporary file)."""
        key = f"QR:{path}"
        if key in self._busy:
            return
        self._busy.add(key)
        self.win.dashboard.set_busy(True)

        def finished():
            self._busy.discard(key)
            self.win.dashboard.set_busy(False, clear=False)      # leave anything typed in the link box alone
            if delete_after:
                Path(path).unlink(missing_ok=True)
                try:
                    Path(path).parent.rmdir()                     # the temporary folder made for it
                except OSError:
                    pass

        run_async(self.client.scan_qr, path, "manual",
                  on_done=lambda r: (finished(), self._show_result("FILE", path, "manual", r)),
                  on_error=lambda m: (finished(), self.error(m)))

    def paste_qr(self, from_link_box: bool = False):
        """Ctrl+V: check a QR picture from the clipboard (a copied image, or a copied picture file)."""
        import tempfile
        from PyQt6.QtWidgets import QLineEdit
        if isinstance(QApplication.focusWidget(), QLineEdit) and not from_link_box:
            return                                     # typing in a text box: Ctrl+V there is ordinary text
        clip = QApplication.clipboard()
        data = clip.mimeData()
        if data is not None and data.hasImage():
            # Saved only to a temporary file on this PC so the engine can read it, then deleted.
            folder = Path(tempfile.mkdtemp(prefix="threatsift-qr-"))
            path = folder / "pasted QR picture.png"
            if not clip.image().save(str(path), "PNG"):
                folder.rmdir()
                return self.error("Could not read the copied picture.")
            return self.scan_qr_picture(str(path), delete_after=True)
        if data is not None and data.hasUrls():
            files = [u.toLocalFile() for u in data.urls() if u.isLocalFile()]
            pictures = [f for f in files if Path(f).suffix.lower() in IMAGE_EXTENSIONS]
            if pictures:
                return self.scan_qr_picture(pictures[0])
        self.error("There is no picture to paste. Copy a QR code picture first (for example right-click it and "
                   "choose Copy image), then press Ctrl+V in ThreatSift.")

    def _show_result(self, kind, target, source, result):
        self.refresh()
        if result.get("target_type") == "URL" and kind == "FILE":     # a QR picture turned out to hold a link
            kind, target = "URL", result["target"]
        can_open = source != "manual"
        if can_open and self.prefs.get("intercept_mode") == "auto" and result["verdict"] == "Safe":
            self._open(kind, target, result)  # auto mode: safe items open without a dialog
            return
        dlg = ResultDialog(result, can_open, on_save_report=self.save_report,
                           on_virustotal=self.virustotal_asker(result, target if kind == "FILE" else None))
        dlg.raise_(); dlg.activateWindow()
        dlg.exec()
        if dlg.choice == ResultDialog.OPEN:
            self._open(kind, target, result)
        elif dlg.choice == ResultDialog.OFFICIAL:
            # the user chose the real site instead: the clicked link counts as not opened
            run_async(self.client.record_action, result["scan_id"], "cancelled", on_done=lambda _: self.refresh())
            self.open_real_site(dlg.official_url)
        elif dlg.choice == ResultDialog.CANCEL:
            run_async(self.client.record_action, result["scan_id"], "cancelled", on_done=lambda _: self.refresh())

    def _open(self, kind, target, result):
        prev = self.prefs.get("previous_handlers", {})
        try:
            intercept.open_url(target, prev)          # only intercepted links can be opened from here
        except Exception as exc:
            return self.error(str(exc))
        if result:
            run_async(self.client.record_action, result["scan_id"], "opened", on_done=lambda _: self.refresh())

    def show_history_item(self, scan_id: str):
        def done(r):
            r.setdefault("details", {"registered_domain": "", "sha256": r.get("sha256")})
            # a saved link can still be sent to VirusTotal; a saved file cannot be uploaded (its path is not kept)
            asker = self.virustotal_asker(r) if r.get("target_type") == "URL" else None
            dlg = ResultDialog(r, can_open=False, on_save_report=self.save_report, on_virustotal=asker)
            dlg.exec()
            # "Go to the real site" also works for a saved scan (this choice was ignored before, so the button
            # closed the window and nothing opened). The saved choice for the old link is left as it was.
            if dlg.choice == ResultDialog.OFFICIAL:
                self.open_real_site(dlg.official_url)
        run_async(self.client.scan, scan_id, on_done=done, on_error=self.error)

    def virustotal_asker(self, result: dict, file_path: str | None = None):
        """What the result window calls to ask VirusTotal now. A link is sent by the engine; the file's path is
        given ONLY for an upload (the user clicked "Upload" and agreed). Runs in the background."""
        def ask(upload, on_done, on_error):
            path = file_path if upload else None
            run_async(self.client.fresh_virustotal, result["scan_id"], path,
                      on_done=lambda r: (on_done(r), self.refresh()), on_error=on_error)
        return ask

    def open_real_site(self, url: str):
        """Open the brand's real website (from "Did you mean") in the user's normal browser."""
        try:
            intercept.open_url(url, self.prefs.get("previous_handlers", {}))
        except Exception as exc:
            self.error(str(exc))

    def save_report(self, scan_id: str, parent=None):
        """Feature 6: ask where to save, then write the evidence report there."""
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
        start = str(Path.home() / "Documents" / f"ThreatSift-report-{stamp}.html")
        path, _ = QFileDialog.getSaveFileName(parent or self.win, "Save evidence report", start, "Web page (*.html)")
        if not path:
            return

        def done(html):
            try:
                Path(path).write_text(html, encoding="utf-8")
            except OSError as exc:
                return self.error(f"Could not save the report: {exc}")
            box = QMessageBox(parent or self.win)
            box.setWindowTitle("ThreatSift"); box.setText(f"Report saved:\n{path}")
            box.setInformativeText("Open it in any browser to print it or save it as PDF.")
            show = box.addButton("Show in folder", QMessageBox.ButtonRole.ActionRole)
            box.addButton(QMessageBox.StandardButton.Close)
            box.exec()
            if box.clickedButton() is show and intercept.IS_WINDOWS:
                import subprocess
                subprocess.Popen(["explorer", "/select,", str(Path(path))])
        run_async(self.client.report_html, scan_id, on_done=done, on_error=self.error)

    # ------------------------------------------------------------ settings actions
    def save_prefs(self, update: dict):
        self._prefs_version += 1

        def done(p):
            self.prefs = p
            self.refresh()
        run_async(self.client.update_prefs, **update, on_done=done, on_error=self.error)

    def save_setting(self, **update):
        """A switch for an engine setting (VirusTotal, Local AI model): saved at once, then everything is reloaded.
        _prefs_version stops a reload that started before the click from putting the old value back."""
        self._prefs_version += 1
        run_async(self.client.update_settings, **update, on_done=lambda _: self.refresh(), on_error=self.error)

    def save_vt(self, enabled: bool, key: str):
        kw = {"vt_enabled": enabled}
        if key:
            kw["vt_api_key"] = key
        run_async(self.client.update_settings, **kw, on_done=lambda _: self.refresh(), on_error=self.error)

    def load_table(self, name: str):
        """System page: read one database table's rows in the background (read only)."""
        run_async(self.client.system_table, name, on_done=self.win.system.show_table,
                  on_error=self.win.system.show_table_error)

    def setup_windows(self):
        if not intercept.IS_WINDOWS:
            return self.error("Windows integration is only available on Windows.")
        prev = intercept.remember_handlers(self.prefs.get("previous_handlers", {}))
        self.save_prefs({"previous_handlers": prev})
        try:
            msg = intercept.register()
        except Exception:             # say so on screen: a silent failure looked like "nothing happened" (24 Oct 2026)
            log_error()
            return self.error("ThreatSift could not finish the Windows setup, so the Default apps page was not "
                              "opened. The details were saved in %APPDATA%\\ThreatSift\\error.log.")
        QMessageBox.information(self.win, "ThreatSift",
                                msg + "\n\nIn the window that opens, choose ThreatSift for HTTP and HTTPS.")
        intercept.open_default_apps_settings()
        QTimer.singleShot(1500, self.refresh)

    def set_autostart(self, enabled: bool):
        msg = intercept.set_autostart(enabled)
        if self.tray:
            self.tray.showMessage("ThreatSift", msg, QSystemTrayIcon.MessageIcon.Information, 2500)


# =========================================================================== entry point
def parse_args(argv):
    ap = argparse.ArgumentParser(prog="ThreatSift")
    ap.add_argument("--open-url")
    ap.add_argument("--background", action="store_true", help="start in the tray without a window")
    ap.add_argument("--unregister", action="store_true", help="remove ThreatSift from Windows (used by the uninstaller)")
    return ap.parse_args(argv)


def request_from(args) -> dict | None:
    if args.open_url:
        return {"kind": "URL", "target": args.open_url, "source": "link_intercept"}
    return None


def forward_to_running(req: dict | None) -> bool:
    """If ThreatSift is already running, give it this request and return True."""
    sock = QLocalSocket()
    sock.connectToServer(SERVER_NAME)
    if not sock.waitForConnected(400):
        return False
    sock.write(json.dumps(req or {"kind": "SHOW"}).encode("utf-8"))
    sock.flush(); sock.waitForBytesWritten(1000); sock.disconnectFromServer()
    return True


def claim_only_copy(folder: Path) -> QLockFile | None:
    """Take the 'ThreatSift is running' lock file. Only one program can hold it at a time, so two copies started
    in the same second (the desktop icon double-clicked twice, 25 Nov 2026) cannot both get past this point.
    If the copy holding it crashed, Qt sees that its process is gone and lets the next copy take it over.
    Returns the held lock, or None when another copy holds it."""
    lock = QLockFile(str(folder / "running.lock"))
    lock.setStaleLockTime(0)          # never treat a running copy's lock as "too old"
    return lock if lock.tryLock(0) else None


def forward_when_ready(req: dict | None, seconds: float = 20) -> bool:
    """Another copy is still starting (its engine takes a few seconds): keep trying to hand it the request."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if forward_to_running(req):
            return True
        time.sleep(0.5)
    return False


def main(argv=None):
    # PyQt6 closes the program on any unhandled error inside a Qt event; log it and keep running instead.
    from .workers import log_error
    sys.excepthook = log_error
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.unregister:       # the uninstaller: no link or file type may be left pointing at a deleted program
        intercept.unregister()
        intercept.set_autostart(False)
        return 0
    req = request_from(args)
    app = QApplication(sys.argv[:1])
    app.setApplicationName("ThreatSift")
    app.setQuitOnLastWindowClosed(False)
    if forward_to_running(req):
        return 0
    lock = claim_only_copy(config.data_dir())
    if lock is None:
        # another copy is starting right now: give it this link or file instead of opening a second copy
        if not forward_when_ready(req):
            log_error(RuntimeError, RuntimeError("Another ThreatSift copy holds the lock but never answered."), None)
        return 0
    fonts = Path(__file__).with_name("fonts")
    for f in fonts.glob("*.ttf") if fonts.exists() else []:
        QFontDatabase.addApplicationFont(str(f))
    font = app.font(); font.setFamily("Geist"); app.setFont(font)    # also used where Qt draws text itself (graphs)
    app.setStyleSheet(theme.QSS)
    app.setWindowIcon(app_icon())

    host = EngineHost()
    if not host.start():
        QMessageBox.critical(None, "ThreatSift", "The ThreatSift engine could not start on port "
                                                 f"{host.port}. Is another program using it?")
        return 1
    client = EngineClient(host.base_url)
    ctl = Controller(client, show_window=not (req or args.background))

    server = QLocalServer()
    QLocalServer.removeServer(SERVER_NAME)
    server.listen(SERVER_NAME)

    def incoming():
        conn = server.nextPendingConnection()
        conn.waitForReadyRead(1000)
        try:
            msg = json.loads(bytes(conn.readAll()).decode("utf-8") or "{}")
        except ValueError:
            return
        if msg.get("kind") in ("URL", "FILE"):
            ctl.handle(msg["kind"], msg["target"], msg["source"])
        else:
            ctl.show_window()
    server.newConnection.connect(incoming)

    if req:
        QTimer.singleShot(50, lambda: ctl.handle(req["kind"], req["target"], req["source"]))
    code = app.exec()
    host.stop()
    lock.unlock()
    return code
