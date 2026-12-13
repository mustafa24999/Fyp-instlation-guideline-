"""Reusable widgets drawn with QPainter: verdict pill, score ring, score scale, activity graph, cards.

Animations are short (250-900 ms, ease-out) and only show change; they never delay a decision."""
from __future__ import annotations

from PyQt6.QtCore import (QEasingCurve, QPointF, QPropertyAnimation, QRectF, QSize, Qt, QTimer, QVariantAnimation,
                          pyqtSignal)
from PyQt6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (QButtonGroup, QCheckBox, QFrame, QGraphicsOpacityEffect, QHBoxLayout, QLabel, QPushButton,
                             QSizePolicy, QToolTip, QVBoxLayout, QWidget)

from . import theme


def card(margin=22, spacing=14, name="card") -> tuple[QFrame, QVBoxLayout]:
    f = QFrame()
    f.setObjectName(name)
    lay = QVBoxLayout(f)
    lay.setContentsMargins(margin, margin, margin, margin)
    lay.setSpacing(spacing)
    return f, lay


def divider() -> QFrame:
    """A 1 px line across a card, like the template's border under a card header."""
    line = QFrame()
    line.setObjectName("divider")
    return line


def card_header(title: str, description: str = "", right=None) -> QHBoxLayout:
    """The template's CardHeader: title (text-base, medium), a grey description under it (text-sm, 4 px gap) and
    an optional widget on the right (the template's CardAction, e.g. a button or tabs)."""
    col = QVBoxLayout(); col.setSpacing(4); col.setContentsMargins(0, 0, 0, 0)
    col.addWidget(label(title, "h2"))
    if description:
        col.addWidget(label(description, "muted", wrap=True))
    row = QHBoxLayout(); row.setContentsMargins(0, 0, 0, 0); row.setSpacing(12)
    row.addLayout(col, 1)
    if right is not None:
        row.addWidget(right, 0, Qt.AlignmentFlag.AlignTop)
    return row


def section_card(title: str, description: str = "", right=None, body_margins=None,
                 spacing: int = theme.CARD_PAD) -> tuple[QFrame, QVBoxLayout]:
    """The template's Card with a bordered header (CardHeader className="border-b"): the header has 16 px padding
    and a line under it, then the body (16 px padding unless body_margins says otherwise).
    Returns (card, body layout)."""
    pad = theme.CARD_PAD
    c, cl = card(0, 0)
    head = QWidget(); hl = QVBoxLayout(head); hl.setContentsMargins(pad, pad, pad, pad)
    hl.addLayout(card_header(title, description, right))
    cl.addWidget(head); cl.addWidget(divider())
    body = QVBoxLayout(); body.setContentsMargins(*(body_margins or (pad, pad, pad, pad))); body.setSpacing(spacing)
    cl.addLayout(body)
    return c, body


def size_sm(button: QPushButton) -> QPushButton:
    """Make a button the template's small size (size="sm": h-7 = 28 px, text-[0.8rem] = 13 px)."""
    button.setStyleSheet(f"QPushButton {{ min-height:{theme.CONTROL_SM_H - 2}px; max-height:{theme.CONTROL_SM_H - 2}px;"
                         " font-size:13px; }}")
    return button


def list_row(title: str, description: str = "", right=None, icon: str | None = None,
             status: QWidget | None = None, tiny: bool = False) -> QWidget:
    """One row of a list card, like a row of the template's "Team on duty" list (p-3, gap-3): an optional round icon
    (the template's avatar), the title (text-sm, medium), a line under it (an optional status such as a pulsing
    "On", then the description) and a control on the right (e.g. a Switch or a button)."""
    row = QWidget()
    pad = theme.LIST_PAD
    rl = QHBoxLayout(row); rl.setContentsMargins(pad, pad, pad, pad); rl.setSpacing(pad)
    if icon:
        rl.addWidget(icon_tile(icon), 0, Qt.AlignmentFlag.AlignVCenter)
    col = QVBoxLayout(); col.setSpacing(2)
    name = label(title, wrap=True); name.setStyleSheet(f"font-size:{theme.TEXT_SM}px; font-weight:500;")
    col.addWidget(name)
    line = QHBoxLayout(); line.setSpacing(6); line.setContentsMargins(0, 0, 0, 0)
    if status is not None:
        line.addWidget(status)
        if description:                              # the template's small round separator between the two parts
            line.addWidget(Dot(theme.TEXT_2, 4), 0, Qt.AlignmentFlag.AlignVCenter)
    if description:
        # tiny: the template's list line (text-[10px], white); otherwise a grey text-xs description
        line.addWidget(label(description, "tiny" if tiny else "small", wrap=True), 1)
    col.addLayout(line)
    rl.addLayout(col, 1)
    if right is not None:
        rl.addWidget(right, 0, Qt.AlignmentFlag.AlignVCenter)
    return row


def icon_pixmap(kind: str, colour: str = theme.TEXT_2) -> QPixmap:
    """Simple 16 px line icons (the template uses lucide icons at size-4 = 16 px), drawn here so no icon files or
    icon library are needed. Drawn at twice the size so they stay sharp on HiDPI screens."""
    size, ratio = 16, 2
    pm = QPixmap(size * ratio, size * ratio); pm.setDevicePixelRatio(ratio); pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm); p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(colour), 1.5); pen.setCapStyle(Qt.PenCapStyle.RoundCap); pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    if kind == "dashboard":                              # four squares
        for x, y in ((2, 2), (9, 2), (2, 9), (9, 9)):
            p.drawRoundedRect(QRectF(x, y, 5, 5), 1.2, 1.2)
    elif kind == "history":                              # clock
        p.drawEllipse(QRectF(2, 2, 12, 12))
        p.drawLine(QPointF(8, 5), QPointF(8, 8)); p.drawLine(QPointF(8, 8), QPointF(10.5, 9.5))
    elif kind == "settings":                             # three sliders
        for y, knob in ((4, 10), (8, 5), (12, 9)):
            p.drawLine(QPointF(2, y), QPointF(14, y))
            p.setBrush(QColor(theme.SIDEBAR)); p.drawEllipse(QPointF(knob, y), 1.8, 1.8)
    elif kind == "system":                               # database
        p.drawEllipse(QRectF(3, 2, 10, 3.5))
        p.drawLine(QPointF(3, 3.75), QPointF(3, 12.5)); p.drawLine(QPointF(13, 3.75), QPointF(13, 12.5))
        p.drawArc(QRectF(3, 6.5, 10, 3.5), 180 * 16, 180 * 16)
        p.drawArc(QRectF(3, 10.75, 10, 3.5), 180 * 16, 180 * 16)
    elif kind == "sidebar":                              # the template's "toggle sidebar" icon: a panel with a bar
        p.drawRoundedRect(QRectF(2, 2.5, 12, 11), 2, 2); p.drawLine(QPointF(6, 2.5), QPointF(6, 13.5))
    elif kind == "plus":
        p.drawLine(QPointF(8, 3), QPointF(8, 13)); p.drawLine(QPointF(3, 8), QPointF(13, 8))
    elif kind == "search":                               # magnifying glass
        p.drawEllipse(QRectF(2.5, 2.5, 8.5, 8.5)); p.drawLine(QPointF(10, 10), QPointF(13.5, 13.5))
    elif kind == "arrow":                                # arrow pointing right
        p.drawLine(QPointF(3, 8), QPointF(13, 8)); p.drawLine(QPointF(9, 4), QPointF(13, 8))
        p.drawLine(QPointF(13, 8), QPointF(9, 12))
    elif kind == "link":                                 # two chain links
        p.drawRoundedRect(QRectF(1.5, 5.5, 7.5, 5), 2.5, 2.5); p.drawRoundedRect(QRectF(7, 5.5, 7.5, 5), 2.5, 2.5)
    elif kind == "file":                                 # page with a folded corner
        p.drawPolyline([QPointF(10, 2), QPointF(4, 2), QPointF(4, 14), QPointF(12, 14), QPointF(12, 4),
                        QPointF(10, 2), QPointF(10, 4), QPointF(12, 4)])
    elif kind == "download":                             # arrow into a tray
        p.drawLine(QPointF(8, 2.5), QPointF(8, 10)); p.drawLine(QPointF(5, 7), QPointF(8, 10))
        p.drawLine(QPointF(8, 10), QPointF(11, 7))
        p.drawPolyline([QPointF(3, 11), QPointF(3, 13.5), QPointF(13, 13.5), QPointF(13, 11)])
    elif kind == "ai":                                   # four-point star ("sparkles")
        pts = [QPointF(8, 1.5), QPointF(9.6, 6.4), QPointF(14.5, 8), QPointF(9.6, 9.6), QPointF(8, 14.5),
               QPointF(6.4, 9.6), QPointF(1.5, 8), QPointF(6.4, 6.4), QPointF(8, 1.5)]
        p.drawPolyline(pts)
    elif kind == "shield":
        p.drawPolyline([QPointF(8, 2), QPointF(13, 4), QPointF(13, 8.5), QPointF(8, 14), QPointF(3, 8.5),
                        QPointF(3, 4), QPointF(8, 2)])
    p.end()
    return pm


def nav_icon(kind: str, colour: str = theme.TEXT_2) -> QIcon:
    """The icon_pixmap as an icon for buttons (sidebar items, the header's sidebar button)."""
    return QIcon(icon_pixmap(kind, colour))


def icon_tile(kind: str, size: int = 32) -> QLabel:
    """A round 32 px tile with a 16 px icon in it, like the template's Avatar (size-8, bg-muted) in list rows."""
    ratio = 2
    pm = QPixmap(size * ratio, size * ratio); pm.setDevicePixelRatio(ratio); pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm); p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(theme.RAISED)); p.drawEllipse(QRectF(0, 0, size, size))
    p.drawPixmap(QPointF((size - 16) / 2, (size - 16) / 2), icon_pixmap(kind, theme.TEXT))
    p.end()
    tile = QLabel(); tile.setPixmap(pm); tile.setFixedSize(size, size)
    return tile


def brand_logo(size: int = 28) -> QPixmap:
    """The ThreatSift mark in the template's neutral style: a light rounded square with a dark "T"."""
    ratio = 2
    pm = QPixmap(size * ratio, size * ratio); pm.setDevicePixelRatio(ratio); pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm); p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(theme.ACCENT))
    p.drawRoundedRect(QRectF(0, 0, size, size), size * 0.28, size * 0.28)
    f = QFont(); f.setPixelSize(int(size * 0.6)); f.setWeight(QFont.Weight.DemiBold); p.setFont(f)
    p.setPen(QColor(theme.ACCENT_INK))
    p.drawText(QRectF(0, 0, size, size), Qt.AlignmentFlag.AlignCenter, "T")
    p.end()
    return pm


# ---------------------------------------------------------------- animations (copied from the template's pieces)
def stagger_in(widgets: list, step_ms: int = 45, ms: int = 240) -> None:
    """Fade several cards in one after another (the "animate-in fade-in" entrance used across the template).
    Uses fade_in, so nothing runs in an animation's "finished" signal."""
    for i, w in enumerate(widgets[:12]):                # a page has at most about ten cards
        fade_in(w, delay_ms=i * step_ms, ms=ms)


def pop_in(window: QWidget, ms: int = 160) -> None:
    """Fade a pop-up window in when it opens, like the template's sheets and menus ("fade-in")."""
    anim = QPropertyAnimation(window, b"windowOpacity", window)   # owned by the window: it goes when the window goes
    anim.setStartValue(0.0); anim.setEndValue(1.0); anim.setDuration(ms)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    window.setWindowOpacity(0.0)
    anim.start()


class Skeleton(QWidget):
    """Grey placeholder that gently pulses while data is still loading (the template's Skeleton, "animate-pulse").
    The pulse runs only while the placeholder is on screen."""

    def __init__(self, height: int = 16, width: int | None = None, radius: int = 6, parent=None):
        super().__init__(parent)
        self.setFixedHeight(height)
        if width:
            self.setFixedWidth(width)
        self.radius = radius
        self.alpha = 1.0
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(1.0); self._anim.setKeyValueAt(0.5, 0.4); self._anim.setEndValue(1.0)
        self._anim.setDuration(1600); self._anim.setLoopCount(-1)
        self._anim.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._anim.valueChanged.connect(self._tick)

    def _tick(self, v):
        self.alpha = float(v)
        self.update()

    def showEvent(self, e):
        super().showEvent(e)
        self._anim.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._anim.stop()

    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c = QColor(theme.RAISED); c.setAlphaF(self.alpha)
        p.setPen(Qt.PenStyle.NoPen); p.setBrush(c)
        p.drawRoundedRect(QRectF(self.rect()), self.radius, self.radius)


class PulseDot(QWidget):
    """Status dot like the template's StatusIndicator: a small dot, and when pulse is on a ring that grows and
    fades out every second ("animate-ping"). The ring runs only while the dot is on screen."""

    def __init__(self, colour: str, pulse: bool = True, size: int = 8, parent=None):
        super().__init__(parent)
        self.size = size
        self.setFixedSize(size * 2, size * 2)          # room for the ring to grow to twice the dot
        self.colour, self.pulse, self.t = colour, pulse, 0.0
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0); self._anim.setEndValue(1.0); self._anim.setDuration(1000)
        self._anim.setLoopCount(-1); self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._tick)

    def set(self, colour: str, pulse: bool):
        self.colour, self.pulse = colour, pulse
        if pulse and self.isVisible():
            self._anim.start()
        elif not pulse:
            self._anim.stop(); self.t = 0.0
        self.update()

    def _tick(self, v):
        self.t = float(v)
        self.update()

    def showEvent(self, e):
        super().showEvent(e)
        if self.pulse:
            self._anim.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._anim.stop()

    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        centre = QPointF(self.width() / 2, self.height() / 2)
        p.setPen(Qt.PenStyle.NoPen)
        if self.pulse and self.t > 0:
            ring = QColor(self.colour); ring.setAlphaF(0.6 * (1.0 - self.t))     # fades out while it grows
            p.setBrush(ring)
            r = self.size / 2 * (1.0 + self.t)
            p.drawEllipse(centre, r, r)
        p.setBrush(QColor(self.colour))
        p.drawEllipse(centre, self.size * 0.375, self.size * 0.375)             # the dot: 75 % of the size


class Switch(QCheckBox):
    """On/off switch like the shadcn Switch the template is built on. It IS a QCheckBox (same isChecked,
    setChecked and toggled), only drawn as a pill whose knob slides across in 150 ms."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(32, 18)                        # shadcn Switch: 32 x 18 px, knob 16 px
        self.pos_ = 0.0                                  # knob position: 0.0 = off (left), 1.0 = on (right)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(150); self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._tick)
        self.toggled.connect(self._slide)

    def _slide(self, on: bool):
        if not self.isVisible():                         # not on screen yet: jump, nothing to animate
            self._tick(1.0 if on else 0.0)
            return
        self._anim.stop(); self._anim.setStartValue(self.pos_); self._anim.setEndValue(1.0 if on else 0.0)
        self._anim.start()

    def _tick(self, v):
        self.pos_ = float(v)
        self.update()

    def hitButton(self, pos) -> bool:                     # the whole pill can be clicked
        return self.rect().contains(pos)

    def sizeHint(self):
        return QSize(32, 18)

    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        track = QRectF(0, 0, self.width(), self.height())
        on = QColor(theme.ACCENT); off = QColor(theme.LINE_2)
        # the track colour moves from grey (off) to light (on) together with the knob
        mix = QColor.fromRgbF(off.redF() + (on.redF() - off.redF()) * self.pos_,
                              off.greenF() + (on.greenF() - off.greenF()) * self.pos_,
                              off.blueF() + (on.blueF() - off.blueF()) * self.pos_)
        p.setPen(QPen(QColor(theme.FOCUS), 2) if self.hasFocus() else Qt.PenStyle.NoPen)
        p.setBrush(mix)
        p.drawRoundedRect(track, track.height() / 2, track.height() / 2)
        d = track.height() - 2                            # knob diameter: 16 px, 1 px inside the track
        x = track.left() + 1 + (track.width() - 2 - d) * self.pos_
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(theme.ACCENT_INK) if self.pos_ > 0.5 else QColor(theme.TEXT))
        p.drawEllipse(QRectF(x, track.top() + 1, d, d))


def label(text="", kind=None, wrap=False) -> QLabel:
    lab = QLabel(text)
    if kind:
        lab.setObjectName(kind)
    lab.setWordWrap(wrap)
    lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lab


class VerdictPill(QLabel):
    """Coloured pill with the verdict word and score, e.g. 'Malicious 8.6'."""

    def __init__(self, verdict: str = "Safe", score: float | None = None, parent=None):
        super().__init__(parent)
        self.set(verdict, score)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)   # a badge never stretches

    def set(self, verdict: str, score: float | None = None):
        """Shown as the template's Badge (h-5, px-2, text-xs, medium, fully round) in the verdict's tint."""
        self.setText(f"{verdict} {score:.1f}" if score is not None else verdict)
        self.setStyleSheet(theme.badge_style(verdict if verdict in theme.VERDICT else "Safe"))


def fade_in(widget: QWidget, delay_ms: int = 0, ms: int = 260) -> None:
    """Fade a widget from transparent to visible (used for result reasons and recent-scan rows)."""
    eff = QGraphicsOpacityEffect(widget)
    eff.setOpacity(0.0)
    widget.setGraphicsEffect(eff)
    anim = QPropertyAnimation(eff, b"opacity", widget)
    anim.setStartValue(0.0); anim.setEndValue(1.0); anim.setDuration(ms)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    # No Python code runs in the animation's "finished" signal: Qt also "finishes" an animation while it is being
    # destroyed (e.g. a row replaced mid-fade), and a Python handler at that moment crashed the app.
    if delay_ms <= 0:
        anim.start()
    else:
        timer = QTimer(widget)        # owned by the widget: if the window closes first, the timer goes with it
        timer.setSingleShot(True)
        timer.timeout.connect(anim.start)
        timer.start(delay_ms)
    # Once the fade is over, take the effect off again. A widget that keeps an opacity effect inside a scroll
    # area can fail to repaint after scrolling, which showed a reason card as an empty gap (27 Oct 2026).
    # This is a separate timer owned by the widget (not the "finished" signal), so it dies with the widget.
    done = QTimer(widget)
    done.setSingleShot(True)
    done.timeout.connect(lambda: widget.setGraphicsEffect(None) if widget.graphicsEffect() is eff else None)
    done.start(delay_ms + ms + 100)


class Segmented(QWidget):
    """Small segmented switch, e.g. All | Links | Files. Emits the chosen key."""
    changed = pyqtSignal(str)

    def __init__(self, options: list[tuple[str, str]], parent=None):
        super().__init__(parent)
        self.setObjectName("segmented")
        # an h-8 (32 px) box like the template's Select, with small tabs inside (text-[0.8rem], rounded-md)
        self.setStyleSheet(f"QWidget#segmented {{ background:{theme.INPUT_BG}; border:1px solid {theme.LINE_2};"
                           f" border-radius:{theme.RADIUS}px; }}")
        self.setFixedHeight(theme.CONTROL_H)
        lay = QHBoxLayout(self); lay.setContentsMargins(2, 2, 2, 2); lay.setSpacing(2)
        self.group = QButtonGroup(self)
        self.buttons: dict[str, QPushButton] = {}
        for key, text in options:
            b = QPushButton(text); b.setCheckable(True); b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setStyleSheet(f"QPushButton {{ background:transparent; border:none; border-radius:{theme.RADIUS_MD}px;"
                            f" padding:0px 10px; font-size:13px; font-weight:500; color:{theme.MUTED};"
                            f" min-height:{theme.CONTROL_H - 6}px; max-height:{theme.CONTROL_H - 6}px; }}"
                            f"QPushButton:hover {{ color:{theme.TEXT}; }}"
                            f"QPushButton:checked {{ background:{theme.RAISED}; color:{theme.TEXT}; }}")
            b.clicked.connect(lambda _, k=key: self.changed.emit(k))
            self.group.addButton(b); lay.addWidget(b)
            self.buttons[key] = b
        self.buttons[options[0][0]].setChecked(True)

    def set_text(self, key: str, text: str):
        self.buttons[key].setText(text)

    def select(self, key: str):
        self.buttons[key].setChecked(True)


class CountUp(QLabel):
    """A number that counts up/down to its new value."""

    def __init__(self, kind="big", parent=None):
        super().__init__("0", parent)
        self.setObjectName(kind)
        self._value = 0
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(650); self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(lambda v: self.setText(str(int(round(v)))))

    def set_value(self, n: int):
        self._anim.stop()
        self._anim.setStartValue(float(self._value)); self._anim.setEndValue(float(n))
        self._value = n
        self._anim.start()


class StatCard(QFrame):
    """One number card, like the template's stat cards: p-4; the label (text-xs, grey), 16 px gap, the number
    (text-2xl, semibold), 8 px gap, a short note (text-xs). dot: an optional verdict colour before the label.
    Only real counts are shown (the template's "+5 % vs last week" figures were left out: there is no such data)."""

    def __init__(self, title: str, dot: str | None = None, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        pad = theme.CARD_PAD
        lay = QVBoxLayout(self); lay.setContentsMargins(pad, pad, pad, pad); lay.setSpacing(0)
        head = QHBoxLayout(); head.setSpacing(6); head.setContentsMargins(0, 0, 0, 0)
        if dot:
            head.addWidget(Dot(dot, 6))
        head.addWidget(label(title, "small")); head.addStretch(1)
        lay.addLayout(head)
        lay.addSpacing(pad)
        self.value = CountUp("big")
        lay.addWidget(self.value)
        lay.addSpacing(8)
        self.note = label("", "small", wrap=True)
        lay.addWidget(self.note)
        # until the first numbers arrive, pulsing grey bars stand in for the number and the note
        self.loading = [Skeleton(32, 64), Skeleton(12, 140)]
        lay.insertWidget(2, self.loading[0]); lay.addWidget(self.loading[1])
        self.value.hide(); self.note.hide()

    def set(self, number: int, note: str, note_colour: str | None = None):
        if self.loading:                                 # first data: swap the placeholders for the real numbers
            for bar in self.loading:
                bar.hide(); bar.deleteLater()
            self.loading = []
            self.value.show(); self.note.show()
        self.value.set_value(number)
        self.note.setText(note)
        self.note.setStyleSheet(f"color:{note_colour};" if note_colour else "")


class ScoreRing(QWidget):
    """Ring gauge for the 0-10 score in the verdict colour. animate=True sweeps it up from 0."""

    def __init__(self, size=128, parent=None):
        super().__init__(parent)
        self.score, self.shown, self.verdict = 0.0, 0.0, "Safe"
        self.setFixedSize(size, size)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(900); self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._tick)
        self.value_changed = None          # optional callback(shown_score) so a scale marker can follow

    def set(self, score: float, verdict: str, animate: bool = False):
        self.score, self.verdict = score, verdict
        if animate:
            self._anim.stop(); self._anim.setStartValue(0.0); self._anim.setEndValue(float(score)); self._anim.start()
        else:
            self._tick(float(score))

    def _tick(self, v):
        self.shown = float(v)
        if self.value_changed:
            self.value_changed(self.shown)
        self.update()

    def paintEvent(self, _):
        colour, tint, ink = theme.VERDICT[self.verdict]
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        stroke = max(6, self.width() // 16)            # a thinner ring, in the flat style of the template's charts
        r = QRectF(stroke, stroke, self.width() - 2 * stroke, self.height() - 2 * stroke)
        p.setPen(QPen(QColor(theme.RAISED), stroke))   # grey background track, like the template's bar tracks
        p.drawEllipse(r)
        pen = QPen(QColor(colour), stroke)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawArc(r, 90 * 16, -int(360 * 16 * max(0.0, min(self.shown, 10.0)) / 10))
        p.setPen(QColor(theme.TEXT))
        f = QFont(); f.setPixelSize(int(self.height() * 0.27)); f.setWeight(QFont.Weight.DemiBold)
        p.setFont(f)
        p.drawText(r.adjusted(0, -12, 0, -12), Qt.AlignmentFlag.AlignCenter, f"{self.shown:.1f}")
        f.setPixelSize(12); f.setWeight(QFont.Weight.Normal)
        p.setFont(f)
        p.setPen(QColor(theme.MUTED))
        p.drawText(r.adjusted(0, int(self.height() * 0.27), 0, int(self.height() * 0.27)),
                   Qt.AlignmentFlag.AlignCenter, "out of 10")


class ScoreBars(QWidget):
    """
    The 0-10 score as three bars drawn like a bar-chart icon (Mustafa's choice, 8 Dec 2026): thick bars with
    rounded corners side by side on one rounded base line. Green Safe (0-3), yellow Suspicious (3-7) and
    red Malicious (7-10). As the score counts up from 0, it fills the
    Safe bar first, then Suspicious, then Malicious. Example: 5.7 = Safe full, Suspicious 2.7 of 4, Malicious empty.
    """
    BANDS = (("Safe", 0.0, 3.0), ("Suspicious", 3.0, 7.0), ("Malicious", 7.0, 10.0))
    TOP, BOTTOM = 24, 54             # room above the bars for the points, below for the base line, name and range

    def __init__(self, parent=None):
        super().__init__(parent)
        self.value = 0.0
        self.setFixedHeight(170)
        self.setMinimumWidth(240)

    def set_value(self, v: float):
        self.value = max(0.0, min(float(v), 10.0))
        self.update()

    def fill(self, name: str) -> float:
        """How full one bar is, from 0.0 (empty) to 1.0 (full), for the current score."""
        _, low, high = next(b for b in self.BANDS if b[0] == name)
        return max(0.0, min((self.value - low) / (high - low), 1.0))

    def bar_space(self, i: int) -> QRectF:
        """The full-height space of bar i (0 Safe, 1 Suspicious, 2 Malicious). Like the icon, the three thick bars
        stand close together in the middle, with a gap of 40 % of a bar between them."""
        bw = min(72.0, self.width() / 5)
        gap = bw * 0.4
        left = (self.width() - (3 * bw + 2 * gap)) / 2
        return QRectF(left + i * (bw + gap), self.TOP, bw, self.height() - self.BOTTOM - self.TOP)

    def active(self) -> str:
        """The verdict the current score falls in (same thresholds as the engine: 3 and 7)."""
        return "Safe" if self.value < 3 else "Suspicious" if self.value < 7 else "Malicious"

    def paintEvent(self, _):
        # Like the chosen icon: no grey track, just the filled bars with rounded corners on a rounded base line.
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        first, last = self.bar_space(0), self.bar_space(2)
        base_y = first.bottom()
        # 1 the base line: a fully round bar a little wider than the three bars, just under them
        reach = first.width() * 0.35
        base = QRectF(first.left() - reach, base_y + 5, last.right() - first.left() + 2 * reach, 8)
        p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(theme.LINE_2))
        p.drawRoundedRect(base, 4, 4)
        f = QFont()
        active = self.active()
        for i, (name, low, high) in enumerate(self.BANDS):
            colour = theme.VERDICT[name][0]
            on = name == active
            space = self.bar_space(i)
            radius = min(10.0, space.width() * 0.16)

            # 2 the filled part in the verdict colour, standing on the base line. Bars the score has already
            #   passed are dimmed, so the eye goes to the one that matters.
            bh = space.height() * self.fill(name)
            if on:
                # The verdict's own bar is never drawn empty: a score of exactly 7.0 is Malicious but fills
                # 0 of the red band, and an empty red bar looked like "not malicious". It gets at least a
                # small block; the exact points are still written above it (e.g. "0.0 / 3").
                bh = max(bh, 2 * radius)
            if bh > 0.5:
                c = QColor(colour)
                if not on:
                    c.setAlpha(110)
                p.setPen(Qt.PenStyle.NoPen)           # no outline (the text colour of the label before would leak in)
                p.setBrush(c)
                rr = min(radius, bh / 2)              # a short fill keeps its true height, so 0.5 never looks bigger
                p.drawRoundedRect(QRectF(space.left(), base_y - bh, space.width(), bh), rr, rr)

            # 3 the points this band holds, e.g. "2.7 / 4", just above the bar
            pts = self.fill(name) * (high - low)
            f.setPixelSize(13 if on else 12); f.setWeight(QFont.Weight.DemiBold if on else QFont.Weight.Normal)
            p.setFont(f)
            p.setPen(QColor(theme.TEXT if on else theme.MUTED))
            p.drawText(QRectF(space.left() - 30, base_y - bh - 22, space.width() + 60, 18),
                       Qt.AlignmentFlag.AlignCenter, f"{pts:.1f} / {high - low:g}")

            # 4 the name and its range under the base line
            under = base.bottom() + 6
            f.setPixelSize(13); f.setWeight(QFont.Weight.Medium); p.setFont(f)
            p.setPen(QColor(colour if on else theme.TEXT_2))
            p.drawText(QRectF(space.left() - 40, under, space.width() + 80, 18), Qt.AlignmentFlag.AlignCenter, name)
            f.setPixelSize(11); f.setWeight(QFont.Weight.Normal); p.setFont(f)
            p.setPen(QColor(theme.MUTED))
            p.drawText(QRectF(space.left() - 40, under + 17, space.width() + 80, 15), Qt.AlignmentFlag.AlignCenter,
                       f"{low:g} to {high:g}")


class BusyBar(QWidget):
    """Thin animated bar shown while a scan is running (status is always visible)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(3)
        self.pos = 0.0
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0); self._anim.setEndValue(1.0); self._anim.setDuration(1100)
        self._anim.setLoopCount(-1); self._anim.setEasingCurve(QEasingCurve.Type.InOutQuad)
        self._anim.valueChanged.connect(lambda v: (setattr(self, "pos", float(v)), self.update()))
        self.running = False

    def start(self):
        self.running = True; self._anim.start()

    def stop(self):
        self.running = False; self._anim.stop(); self.update()

    def paintEvent(self, _):
        if not self.running:
            return                       # keeps its 3 px so the layout never jumps
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width(); seg = w * 0.3
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(theme.LINE)); p.drawRoundedRect(QRectF(0, 0, w, 3), 1.5, 1.5)
        p.setBrush(QColor(theme.INFO)); p.drawRoundedRect(QRectF(-seg + (w + seg) * self.pos, 0, seg, 3), 1.5, 1.5)


class ActivityGraph(QWidget):
    """
    Three bars - Safe, Suspicious, Malicious - for the latest 50 scans (FR08).
    Drawn as flat horizontal "pill" bars, one row each (Mustafa's chosen style, 8 Dec 2026): the name above, a grey
    rounded track, the coloured part on it and the count inside its end. The bars grow to new values, the hovered bar is highlighted with a tooltip,
    and clicking a bar emits its verdict so the History page can show those scans.
    """
    bar_clicked = pyqtSignal(str)
    NAMES = ("Safe", "Suspicious", "Malicious")
    LABEL_H, BAR_H = 22, 30          # one row = its name (22 px high), then the bar (30 px high)
    ROW_H = LABEL_H + BAR_H
    ROW_GAP = 16                     # at least 16 px between rows

    def __init__(self, parent=None):
        super().__init__(parent)
        self.target = {n: 0 for n in self.NAMES}
        self.start = dict(self.target)
        self.shown = {n: 0.0 for n in self.NAMES}
        self.scale_from = self.scale_to = 5.0
        self.noun = "scans"
        self.hover = -1
        self.setMinimumHeight(self.ROW_H * 3 + self.ROW_GAP * 2)
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._t = 1.0
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0); self._anim.setEndValue(1.0); self._anim.setDuration(650)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._tick)

    @property
    def counts(self) -> dict:
        return dict(self.target)

    def set_counts(self, counts: dict, noun: str = "scans"):
        new = {n: int(counts.get(n, 0)) for n in self.NAMES}
        self.noun = noun
        if new == self.target and self._t >= 1.0:
            self.update(); return
        self.start = dict(self.shown)
        self.scale_from = self.scale_to
        self.scale_to = float(max(5, max(new.values())))
        self.target = new
        self._anim.stop(); self._anim.start()

    def _tick(self, t):
        self._t = float(t)
        for n in self.NAMES:
            self.shown[n] = self.start[n] + (self.target[n] - self.start[n]) * self._t
        self.update()

    def sizeHint(self):
        return QSize(320, self.ROW_H * 3 + self.ROW_GAP * 2)

    def _row_top(self, i: int) -> float:
        """Where row i starts (y): the three rows are spread evenly over the widget's height."""
        gap = max(0.0, self.height() - self.ROW_H * 3) / 2           # the space left over goes between the rows
        return i * (self.ROW_H + gap)

    def _row(self, y: float) -> int:
        """Which row the mouse is on: 0 Safe, 1 Suspicious, 2 Malicious."""
        return min(2, max(0, int(y / (self.height() / 3))))

    def mouseMoveEvent(self, e):
        row = self._row(e.position().y())
        if row != self.hover:
            self.hover = row
            self.update()
        name = self.NAMES[row]
        n, total = self.target[name], sum(self.target.values())
        pct = round(100 * n / total) if total else 0
        self.setCursor(Qt.CursorShape.PointingHandCursor if n else Qt.CursorShape.ArrowCursor)
        QToolTip.showText(e.globalPosition().toPoint(),
                          f"{n} {name.lower()} {self.noun} · {pct}% of the last {total}"
                          + ("\nClick to see them" if n else ""), self)

    def leaveEvent(self, _):
        self.hover = -1
        self.update()

    def mousePressEvent(self, e):
        name = self.NAMES[self._row(e.position().y())]
        if self.target[name]:
            self.bar_clicked.emit(name)

    def paintEvent(self, _):
        # One row per verdict, like the chosen picture: the name (and its share) above, then a fully round grey
        # track the whole width, the coloured part on top of it, and the count written inside the coloured end.
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        scale = self.scale_from + (self.scale_to - self.scale_from) * self._t
        total = sum(self.target.values())
        r = self.BAR_H / 2                                   # half the height: the ends are fully round
        f = QFont()
        for i, name in enumerate(self.NAMES):
            colour = theme.VERDICT[name][0]
            y = self._row_top(i)
            n = self.shown[name]
            pct = round(100 * self.target[name] / total) if total else 0
            hovered = i == self.hover and self.target[name]
            # 1 the name on the left and its share on the right, above the bar
            f.setPixelSize(theme.TEXT_XS); f.setWeight(QFont.Weight.Medium); p.setFont(f)
            p.setPen(QColor(theme.TEXT if hovered else theme.TEXT_2))
            p.drawText(QRectF(2, y, w / 2, self.LABEL_H - 6), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                       name)
            f.setWeight(QFont.Weight.Normal); p.setFont(f); p.setPen(QColor(theme.MUTED))
            p.drawText(QRectF(w / 2, y, w / 2 - 2, self.LABEL_H - 6),
                       Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{pct}%")
            # 2 the grey track, a little lighter under the mouse
            bar_y = y + self.LABEL_H
            track = QColor(theme.RAISED).lighter(130) if hovered else QColor(theme.RAISED)
            p.setPen(Qt.PenStyle.NoPen); p.setBrush(track)
            p.drawRoundedRect(QRectF(0, bar_y, w, self.BAR_H), r, r)
            # 3 the coloured part: its length is the count compared with the scale (at least a round dot when n > 0)
            fill = 0.0
            if n > 0.05:
                fill = max(self.BAR_H, w * n / scale)
                p.setBrush(QColor(colour))
                p.drawRoundedRect(QRectF(0, bar_y, fill, self.BAR_H), r, r)
            # 4 the count: inside the coloured end in dark text when it fits, otherwise just after it in light text
            f.setPixelSize(theme.TEXT_SM); f.setWeight(QFont.Weight.DemiBold); p.setFont(f)
            text = str(int(round(n)))
            text_w = p.fontMetrics().horizontalAdvance(text) + 24          # 12 px of space on each side
            if fill >= text_w:
                p.setPen(QColor(theme.BG))
                p.drawText(QRectF(fill - text_w, bar_y, text_w, self.BAR_H), Qt.AlignmentFlag.AlignCenter, text)
            else:
                p.setPen(QColor(theme.TEXT))
                p.drawText(QRectF(fill + 4, bar_y, text_w, self.BAR_H), Qt.AlignmentFlag.AlignCenter, text)


class VTChart(QWidget):
    """
    VirusTotal's answer as four pill rows in the same style as the Activity graph (Mustafa, 8 Dec 2026):
    how many security companies said Dangerous, Suspicious, Safe, or had No opinion. Each row has a short
    plain-English line, and its bar is that share of all the companies that checked, so 2 of 70 is a short bar.
    """
    LABEL_H, BAR_H, ROW_GAP = 20, 22, 10
    ROWS = (("Dangerous", "malicious", "said it is harmful (scam, phishing or malware)"),
            ("Suspicious", "suspicious", "think something looks wrong"),
            ("Safe", "harmless", "checked it and found it safe"),
            ("No opinion", "undetected", "found nothing to report"))

    def __init__(self, answer: dict, parent=None):
        super().__init__(parent)
        colours = (theme.VERDICT["Malicious"][0], theme.VERDICT["Suspicious"][0], theme.VERDICT["Safe"][0],
                   theme.MUTED)
        # rows = [(name, count, colour)], kept so tests (and the report) can read exactly what is drawn
        self.rows = [(name, int(answer.get(key) or 0), colour)
                     for (name, key, _), colour in zip(self.ROWS, colours)]
        self.total = max(1, int(answer.get("engines") or 0), sum(n for _, n, _ in self.rows))
        height = len(self.ROWS) * (self.LABEL_H + self.BAR_H) + (len(self.ROWS) - 1) * self.ROW_GAP
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.grow = 0.0                                   # the bars grow from 0 when the chart appears
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0); self._anim.setEndValue(1.0); self._anim.setDuration(700)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(lambda v: (setattr(self, "grow", float(v)), self.update()))
        self._anim.start()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        r = self.BAR_H / 2
        f = QFont()
        for i, ((name, n, colour), (_, _, words)) in enumerate(zip(self.rows, self.ROWS)):
            y = i * (self.LABEL_H + self.BAR_H + self.ROW_GAP)
            # 1 the name and its plain meaning on the left, "n of total" on the right
            f.setPixelSize(theme.TEXT_XS); f.setWeight(QFont.Weight.DemiBold); p.setFont(f)
            p.setPen(QColor(theme.TEXT))
            p.drawText(QRectF(2, y, w, self.LABEL_H - 4), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, name)
            name_w = p.fontMetrics().horizontalAdvance(name)
            f.setWeight(QFont.Weight.Normal); p.setFont(f); p.setPen(QColor(theme.MUTED))
            p.drawText(QRectF(name_w + 10, y, w - name_w - 80, self.LABEL_H - 4),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, words)
            p.drawText(QRectF(w - 80, y, 78, self.LABEL_H - 4), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                       f"{n} of {self.total}")
            # 2 the grey track and 3 the coloured share (at least a round dot when n > 0)
            bar_y = y + self.LABEL_H
            p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(theme.RAISED))
            p.drawRoundedRect(QRectF(0, bar_y, w, self.BAR_H), r, r)
            if n:
                p.setBrush(QColor(colour))
                p.drawRoundedRect(QRectF(0, bar_y, max(self.BAR_H, w * n / self.total * self.grow), self.BAR_H), r, r)


class ReasonRow(QFrame):
    """One indicator: '+2.5' badge, its category and its plain-language sentence."""

    def __init__(self, weight: float, text: str, category: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("reason")
        verdict = "Malicious" if weight >= 2 else "Suspicious"
        colour, tint, ink = theme.VERDICT[verdict]
        self.setStyleSheet(f"QFrame#reason {{ background:{theme.PANEL_2}; border:1px solid {theme.LINE};"
                           f" border-left:3px solid {colour}; border-radius:{theme.RADIUS}px; }}"
                           f"QFrame#reason:hover {{ background:{theme.RAISED}; }}")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(theme.LIST_PAD, theme.LIST_PAD, theme.LIST_PAD, theme.LIST_PAD)
        lay.setSpacing(theme.LIST_PAD)
        badge = QLabel(f"+{weight:.1f}")
        badge.setFixedWidth(52)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setToolTip("Points this sign adds to the 0-10 score")
        badge.setStyleSheet(f"background:{tint}; color:{ink}; border-radius:{theme.RADIUS_MD}px; padding:2px;"
                            f"font-weight:500; font-size:{theme.TEXT_XS}px; font-family:{theme.MONO};")
        lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout(); col.setSpacing(2)
        if category:
            col.addWidget(label(category.upper(), "caps"))
        lab = label(text, wrap=True)
        lab.setStyleSheet(f"font-size:{theme.TEXT_SM}px;")
        col.addWidget(lab)
        lay.addLayout(col, 1)


class Dot(QLabel):
    def __init__(self, colour: str, size=8):
        super().__init__()
        self.setFixedSize(size, size)
        self.setStyleSheet(f"background:{colour}; border-radius:{size // 2}px;")


def hbox(*widgets, spacing=10, stretch_last=False) -> QHBoxLayout:
    lay = QHBoxLayout()
    lay.setSpacing(spacing)
    lay.setContentsMargins(0, 0, 0, 0)
    for w in widgets:
        if w is None:
            lay.addStretch(1)
        elif isinstance(w, QWidget):
            lay.addWidget(w)
        else:
            lay.addLayout(w)
    if stretch_last:
        lay.addStretch(1)
    return lay
