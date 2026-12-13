"""
Visual design tokens: every colour, font, size and corner of the app lives here.

Design: the "dashboard-3" template (shadcn/ui neutral, dark mode), chosen by Mustafa on 30 Nov 2026.
It is a web template, so its code was not copied: its look is rebuilt here for PyQt6, using the template's
own numbers. The template uses Tailwind sizes; one Tailwind step is 4 px, so for example
  h-8 = 32 px tall, p-4 = 16 px padding, text-sm = 14 px text, text-xs = 12 px, rounded-lg = 10 px corners.
Each size below names the Tailwind class it comes from.
Neutral greys everywhere; the only strong colours are the three verdict colours, always paired with a word.
"""
# ---- neutral greys (template dark mode: background, card, muted, border, input, text) ----
BG = "#0A0A0A"          # --background: page background (the inset content area)
SIDEBAR = "#171717"     # --sidebar: sidebar and the frame around the content area
PANEL = "#171717"       # --card: cards
PANEL_2 = "#0A0A0A"     # bg-background inside a card (drop zone, engine card, details box)
RAISED = "#262626"      # --muted / --accent: hover, selected sidebar item, selected tab
LINE = "#2E2E2E"        # --border (white at 10 %) seen on a card: dividers, card headers
LINE_PAGE = "#232323"   # the same white-10 % border seen on the page background (header bar line)
LINE_2 = "#3A3A3A"      # --input (white at 15 %): text box and outline-button borders
INPUT_BG = "#212121"    # dark:bg-input/30: inside text boxes and outline buttons
INPUT_HOVER = "#282828"  # dark:hover:bg-input/50
GHOST_HOVER = "#1F1F1F"  # hover:bg-muted/50: table rows and ghost buttons
TEXT = "#FAFAFA"        # --foreground: main text
TEXT_2 = "#D4D4D4"      # second-level text
MUTED = "#A1A1A1"       # --muted-foreground: grey labels and descriptions
LABEL_70 = "#B6B6B6"    # text-sidebar-foreground/70: the sidebar's group label
ACCENT = "#E5E5E5"      # --primary: main buttons are light grey on dark ...
ACCENT_INK = "#171717"  # --primary-foreground: ... with dark text
ACCENT_HOVER = "#BCBCBC"  # hover:bg-primary/80
FOCUS = "#737373"       # --ring: outline of the text box that has the keyboard focus

# ---- the template's one colour: blue, used for information (never for verdicts) ----
INFO = "#1447E6"        # --sidebar-primary: loading bar, "Did you mean" card border, ticked boxes
INFO_TINT = "#0C1A3D"   # background of the "Did you mean" card
INFO_INK = "#93B4FF"    # text on that background

VERDICT = {  # bright colour, dark tint background, light text on tint (unchanged: their meaning must not change)
    "Safe": ("#4ADE80", "#0F2E1C", "#86EFAC"),
    "Suspicious": ("#FBBF24", "#3A2C0E", "#FCD34D"),
    "Malicious": ("#EF4444", "#3A1416", "#FCA5A5"),
}
# top-to-bottom background of the result window's header, per verdict
VERDICT_HEADER = {"Safe": ("#0F2A1B", "#0A0A0A"), "Suspicious": ("#2E240C", "#0A0A0A"),
                  "Malicious": ("#331214", "#0A0A0A")}

# ---- type: the template's fonts and text sizes ----
FONT = "Geist, Segoe UI, sans-serif"           # Geist + Geist Mono: fonts/ (SIL Open Font Licence, files OFL-*.txt)
MONO = "Geist Mono, Consolas, monospace"
TEXT_TINY = 10          # text-[10px]: small status lines and mono tags (e.g. "ENGINE")
TEXT_XS = 12            # text-xs
TEXT_SM = 14            # text-sm: normal text, buttons, text boxes, tables
TEXT_BASE = 16          # text-base: card titles
TEXT_LG = 18            # text-lg
TEXT_2XL = 24           # text-2xl: big numbers

# ---- sizes ----
CONTROL_H = 32          # h-8: buttons, text boxes, sidebar items, tabs
CONTROL_SM_H = 28       # h-7: small buttons
RADIUS_SM = 6           # rounded-sm
RADIUS_MD = 8           # rounded-md: sidebar items, menu items, tabs
RADIUS = 10             # rounded-lg (--radius): buttons, text boxes, small panels
CARD_RADIUS = 14        # rounded-xl: cards and the content area
CARD_PAD = 16           # --card-spacing (p-4): padding inside cards, and the gap between card parts
LIST_PAD = 12           # p-3: rows of a list card
GAP = 16                # gap-4: space between cards
PAGE_PAD = 24           # p-6: space around the page content
HEADER_H = 56           # h-14: header bar (and the sidebar's brand row)
TABLE_HEAD_H = 40       # h-10: table header row
TABLE_ROW_H = 56        # h-14: table rows in the template's table card
TABLE_EDGE = 24         # pl-6 / pr-6: first and last table column
SIDEBAR_W = 256         # --sidebar-width: 16rem
SIDEBAR_ICONS_W = 66    # collapsed to icons: 3rem + 16 px padding + 2 px

QSS = f"""
* {{ font-family: {FONT}; font-size: {TEXT_SM}px; color: {TEXT}; }}
QDialog, QMainWindow {{ background: {BG}; }}
QWidget#shell, QWidget#sidebar {{ background: {SIDEBAR}; }}
QFrame#main {{ background: {BG}; border: none; border-radius: {CARD_RADIUS}px; }}
QWidget#header {{ background: transparent; border-bottom: 1px solid {LINE_PAGE}; }}
QWidget#root {{ background: {BG}; }}
QWidget#page {{ background: transparent; }}
QFrame#card {{ background: {PANEL}; border: none; border-radius: {CARD_RADIUS}px; }}
QFrame#inset {{ background: {PANEL_2}; border: 1px solid {LINE}; border-radius: {RADIUS}px; }}
QFrame#divider {{ background: {LINE}; border: none; max-height: 1px; min-height: 1px; }}
QLabel {{ background: transparent; }}
QLabel#h1 {{ font-size: {TEXT_2XL}px; font-weight: 600; }}
QLabel#h2 {{ font-size: {TEXT_BASE}px; font-weight: 500; }}
QLabel#big {{ font-size: {TEXT_2XL}px; font-weight: 600; }}
QLabel#muted {{ color: {MUTED}; font-size: {TEXT_SM}px; }}
QLabel#small {{ color: {MUTED}; font-size: {TEXT_XS}px; }}
QLabel#tiny {{ font-size: {TEXT_TINY}px; }}
QLabel#mono {{ font-family: {MONO}; font-size: {TEXT_SM}px; }}
QLabel#caps {{ color: {MUTED}; font-family: {MONO}; font-size: {TEXT_TINY}px; letter-spacing: 0.5px; }}
QLabel#group {{ color: {LABEL_70}; font-size: {TEXT_XS}px; font-weight: 500; }}

/* buttons: h-8, px-2.5, text-sm, font-medium, rounded-lg. Plain = the template's "outline" button. */
QPushButton {{ background: {INPUT_BG}; border: 1px solid {LINE_2}; border-radius: {RADIUS}px; padding: 0px 10px;
               min-height: {CONTROL_H - 2}px; max-height: {CONTROL_H - 2}px; font-size: {TEXT_SM}px; font-weight: 500; }}
QPushButton:hover {{ background: {INPUT_HOVER}; }}
QPushButton:disabled {{ color: {MUTED}; }}
QPushButton#primary {{ background: {ACCENT}; color: {ACCENT_INK}; border: 1px solid {ACCENT}; }}
QPushButton#primary:hover {{ background: {ACCENT_HOVER}; border: 1px solid {ACCENT_HOVER}; }}
QPushButton#primary:disabled {{ background: #7E7E7E; border: 1px solid #7E7E7E; color: {ACCENT_INK}; }}
QPushButton#danger {{ background: {VERDICT["Malicious"][1]}; color: {VERDICT["Malicious"][2]}; border: 1px solid transparent; }}
QPushButton#danger:hover {{ background: #4A1A1D; }}
QPushButton#ghost {{ background: transparent; border: 1px solid transparent; color: {TEXT}; }}
QPushButton#ghost:hover {{ background: {RAISED}; }}
/* sidebar: items h-8, p-2, rounded-md, text-sm; the selected item is muted and medium weight */
QPushButton#nav {{ background: transparent; border: none; text-align: left; padding: 0px 8px; color: {TEXT};
                   min-height: {CONTROL_H}px; max-height: {CONTROL_H}px; border-radius: {RADIUS_MD}px; font-weight: 400; }}
QPushButton#nav:hover {{ background: {RAISED}; }}
QPushButton#nav:checked {{ background: {RAISED}; font-weight: 500; }}
/* sidebar footer link: size sm (h-7, text-xs), grey */
QPushButton#navsm {{ background: transparent; border: none; text-align: left; padding: 0px 8px; color: {MUTED};
                     min-height: {CONTROL_SM_H}px; max-height: {CONTROL_SM_H}px; border-radius: {RADIUS_MD}px;
                     font-size: {TEXT_XS}px; font-weight: 400; }}
QPushButton#navsm:hover, QPushButton#navsm:checked {{ background: {RAISED}; color: {TEXT}; }}
QPushButton#quick {{ background: {ACCENT}; color: {ACCENT_INK}; border: none; text-align: left; padding: 0px 8px;
                     min-height: {CONTROL_H}px; max-height: {CONTROL_H}px; border-radius: {RADIUS_MD}px; font-weight: 500; }}
QPushButton#quick:hover {{ background: {ACCENT_HOVER}; }}

/* text boxes: h-8, px-2.5, text-sm, rounded-lg, dark:bg-input/30 */
QLineEdit {{ background: {INPUT_BG}; border: 1px solid {LINE_2}; border-radius: {RADIUS}px; padding: 0px 10px;
             min-height: {CONTROL_H - 2}px; max-height: {CONTROL_H - 2}px; font-size: {TEXT_SM}px;
             selection-background-color: #3A3A3A; }}
QLineEdit:focus {{ border: 1px solid {FOCUS}; }}
QCheckBox {{ spacing: 8px; font-size: {TEXT_SM}px; color: {TEXT}; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border-radius: 4px; border: 1px solid {LINE_2}; background: {INPUT_BG}; }}
QCheckBox::indicator:checked {{ background: {INFO}; border: 1px solid {INFO}; }}   /* blue = on */

/* tables: header row h-10 with medium text, cells px-2, a line under each row, rows go muted/50 on hover */
QTableWidget {{ background: {PANEL}; border: none; gridline-color: transparent; font-size: {TEXT_SM}px;
                selection-background-color: {RAISED}; alternate-background-color: {PANEL}; outline: 0; }}
QTableWidget::item {{ padding: 0px 8px; border-bottom: 1px solid {LINE}; }}
QTableWidget::item:hover {{ background: {GHOST_HOVER}; }}
/* Give the clicked row its own colours. Without this rule the Windows 11 style draws its own
   selection on top: faded text, pink accent bars and a white focus box (seen 27 Oct 2026). */
QTableWidget::item:selected {{ background: {RAISED}; color: {TEXT}; border: none; border-bottom: 1px solid {LINE}; }}
QHeaderView::section {{ background: {PANEL}; color: {TEXT}; border: none; border-bottom: 1px solid {LINE};
                        padding: 0px 8px; font-size: {TEXT_SM}px; font-weight: 500; }}
QScrollArea {{ border: none; background: transparent; }}
QScrollArea > QWidget, QScrollArea > QWidget > QWidget#page {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {LINE_2}; border-radius: 4px; min-height: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {LINE_2}; border-radius: 4px; min-width: 30px; }}
QPlainTextEdit {{ background: {BG}; border: 1px solid {LINE}; border-radius: {RADIUS}px; padding: 10px;
                  font-family: {MONO}; font-size: {TEXT_XS}px; color: {TEXT_2}; }}
/* tooltips: light on dark, px-3 py-1.5, text-xs, like the template */
QToolTip {{ background: {TEXT}; color: {BG}; border: none; padding: 6px 12px; font-size: {TEXT_XS}px; }}
/* menus (the tray icon's menu), like the template's dropdown menu: p-1, items px-1.5 py-1 rounded-md */
QMenu {{ background: {PANEL}; border: 1px solid {LINE}; padding: 4px; }}
QMenu::item {{ padding: 4px 24px 4px 6px; border-radius: {RADIUS_MD}px; color: {TEXT}; font-size: {TEXT_SM}px; }}
QMenu::item:selected {{ background: {RAISED}; }}
QMenu::separator {{ height: 1px; background: {LINE}; margin: 4px 0px; }}
QMessageBox QLabel {{ font-size: {TEXT_SM}px; color: {TEXT}; }}
"""


def badge_style(verdict: str | None = None) -> str:
    """The template's Badge: h-5, px-2, text-xs, font-medium, fully round. A verdict tint, or a grey outline.
    16 px text area + 1 px padding + 1 px border, top and bottom = 20 px, and the corners are half of that (10 px):
    Qt only draws round corners up to half the height."""
    size = f"min-height:16px; max-height:16px; padding:1px 8px; border-radius:10px; font-size:{TEXT_XS}px; font-weight:500;"
    if verdict is None:
        return f"background:transparent; color:{TEXT}; border:1px solid {LINE_2}; {size}"
    _, tint, ink = VERDICT[verdict]
    return f"background:{tint}; color:{ink}; border:1px solid transparent; {size}"
