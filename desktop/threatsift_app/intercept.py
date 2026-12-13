"""
Interception layer (report Section 3.10, Component 1).

Windows integration, all under HKEY_CURRENT_USER (no admin rights needed):
  * ThreatSift.URL  - registered http/https handler, so links from other apps come to ThreatSift
Files are checked inside the app only (Scan a file / QR picture). The old file-type handler, the File Explorer
right-click entry and the Downloads watcher were removed on 9 Dec 2026 (Mustafa: "we dont need them");
unregister() still deletes what older versions wrote.
Windows 10/11 only lets the USER pick defaults, so after registering, ThreatSift opens
Settings > Default apps for them (see open_default_apps_settings).

Opening an approved item must NOT go back through Windows' default handler (that is
ThreatSift itself, which would loop). Instead the previous handler is remembered and
called directly.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"
if IS_WINDOWS:
    import winreg

URL_PROGID = "ThreatSift.URL"
# Left over from older versions (file types + right-click menu, removed 9 Dec 2026): only used to clean them up
OLD_FILE_PROGID = "ThreatSift.File"
OLD_FILE_TYPES = [".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".zip", ".rar",
                    ".7z", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".hta", ".lnk", ".iso"]
CLASSES = r"Software\Classes"
CAPS = r"Software\Clients\StartMenuInternet\ThreatSift\Capabilities"


# --------------------------------------------------------------------------- launch command
def icon_path() -> str:
    """ThreatSift.ico next to the launcher (or inside the packaged .exe)."""
    if getattr(sys, "frozen", False):
        return sys.executable
    ico = Path(__file__).resolve().parents[1] / "ThreatSift.ico"
    return str(ico) if ico.exists() else launch_command().split('" ')[0].strip('"')


def launch_command() -> str:
    """How Windows should start ThreatSift: the packaged .exe, or pythonw + the launcher script."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe") if exe.name.lower() == "python.exe" else exe
    script = Path(__file__).resolve().parents[1] / "ThreatSift.pyw"
    return f'"{pythonw}" "{script}"'


# --------------------------------------------------------------------------- registry helpers
def _set(path: str, name: str | None, value: str | bytes, kind=None):
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_WRITE) as k:
        winreg.SetValueEx(k, name, 0, kind if kind is not None else winreg.REG_SZ, value)


def _get(root, path: str, name: str | None = None) -> str | None:
    try:
        with winreg.OpenKey(root, path) as k:
            return str(winreg.QueryValueEx(k, name)[0])
    except OSError:
        return None


def _delete_tree(path: str):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_ALL_ACCESS) as k:
            while True:
                try:
                    child = winreg.EnumKey(k, 0)
                except OSError:
                    break
                _delete_tree(path + "\\" + child)
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
    except OSError:
        pass


def windows_choice(name: str) -> str | None:
    """Ask Windows itself which program opens `name` ("https" or a file ending like ".pdf"), as its ProgId.

    Why ask Windows and not read one registry key: newer Windows 11 versions save the user's choice in a new key
    (UserChoiceLatest) and leave the old one (UserChoice) unchanged. On 8 Dec 2026 the old key still said Edge
    while Windows already opened links with ThreatSift, so the dashboard wrongly showed "Off".
    AssocQueryStringW is the Windows function that gives the program Windows really uses, whichever key it is in."""
    import ctypes
    ASSOCSTR_PROGID = 20                      # "give me the ProgId" (a number fixed by Windows)
    size = ctypes.c_uint(512)
    out = ctypes.create_unicode_buffer(size.value)
    try:
        failed = ctypes.windll.shlwapi.AssocQueryStringW(0, ASSOCSTR_PROGID, name, None, out, ctypes.byref(size))
    except (AttributeError, OSError):
        return None
    # 0 means success; anything else, or Windows' own answer "Unknown", means no program is set for it
    if failed != 0 or out.value in ("", "Unknown"):
        return None
    return out.value


def current_url_handler() -> str | None:
    return windows_choice("https") or _get(
        winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
        "ProgId")


def command_for_progid(progid: str) -> str | None:
    return _get(winreg.HKEY_CLASSES_ROOT, rf"{progid}\shell\open\command")


# --------------------------------------------------------------------------- registration
def remember_handlers(previous: dict) -> dict:
    """Store the user's current browser before ThreatSift takes over links."""
    if not IS_WINDOWS:
        return previous
    prev = dict(previous)
    url = current_url_handler()
    if url and url != URL_PROGID:
        prev["url"] = url
    return prev


def _name_the_app(base: str) -> None:
    """Give Windows the name to show in "Open with" and Default apps. Without it Windows shows the name of the
    program that runs ThreatSift (pythonw.exe calls itself "Python")."""
    _set(base + r"\Application", "ApplicationName", "ThreatSift")
    _set(base + r"\shell\open", "FriendlyAppName", "ThreatSift")


def register() -> str:
    if not IS_WINDOWS:
        return "Windows integration is only available on Windows."
    cmd = launch_command()
    icon = icon_path() + ",0"
    base = rf"{CLASSES}\{URL_PROGID}"
    _set(base, None, "ThreatSift link check")
    _set(base, "URL Protocol", "")
    _set(base + r"\DefaultIcon", None, icon)
    _set(base + r"\shell\open\command", None, f'{cmd} --open-url "%1"')
    _name_the_app(base)
    root = r"Software\Clients\StartMenuInternet\ThreatSift"
    _set(root, None, "ThreatSift")
    _set(root + r"\shell\open\command", None, cmd)
    _set(root + r"\DefaultIcon", None, icon)
    _set(CAPS, "ApplicationName", "ThreatSift")
    _set(CAPS, "ApplicationDescription", "Checks links before they open.")
    for scheme in ("http", "https"):
        _set(CAPS + r"\URLAssociations", scheme, URL_PROGID)
    _set(r"Software\RegisteredApplications", "ThreatSift", CAPS)
    return "Registered. Now choose ThreatSift in Windows Settings > Default apps."


RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def set_autostart(enabled: bool) -> str:
    """Start ThreatSift in the tray when the user signs in to Windows (HKCU Run key, no admin rights)."""
    if not IS_WINDOWS:
        return "Start with Windows is only available on Windows."
    if enabled:
        _set(RUN_KEY, "ThreatSift", f"{launch_command()} --background")
        return "ThreatSift will start in the tray when you sign in to Windows."
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, "ThreatSift")
    except OSError:
        pass
    return "ThreatSift will no longer start with Windows."


def remove_old_file_parts() -> None:
    """Delete what older versions wrote for files: the ThreatSift.File handler, its "Open with" entries and the
    "Scan with ThreatSift" right-click entry. Safe to run every start: missing keys are simply skipped."""
    if not IS_WINDOWS:
        return
    for path in (rf"{CLASSES}\{OLD_FILE_PROGID}", rf"{CLASSES}\*\shell\ThreatSift",
                 CAPS + r"\FileAssociations"):
        _delete_tree(path)
    for ext in OLD_FILE_TYPES:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"{CLASSES}\{ext}\OpenWithProgids", 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, OLD_FILE_PROGID)
        except OSError:
            pass


def unregister() -> None:
    if not IS_WINDOWS:
        return
    remove_old_file_parts()
    for path in (rf"{CLASSES}\{URL_PROGID}", r"Software\Clients\StartMenuInternet\ThreatSift"):
        _delete_tree(path)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\RegisteredApplications", 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, "ThreatSift")
    except OSError:
        pass


def open_default_apps_settings():
    if IS_WINDOWS:
        os.startfile("ms-settings:defaultapps?registeredAppUser=ThreatSift")


def status() -> dict:
    """What Windows currently sends to ThreatSift (shown on the dashboard and in Settings)."""
    if not IS_WINDOWS:
        return {"links": False, "autostart": False}
    return {"links": current_url_handler() == URL_PROGID,
            "autostart": _get(winreg.HKEY_CURRENT_USER, RUN_KEY, "ThreatSift") is not None}


# --------------------------------------------------------------------------- opening approved items
def fill_command(command: str, target: str) -> str:
    """Put the target into a registry command line ("…exe" "%1", %L, or append when there is no placeholder).

    Chrome and Edge register '"…exe" --single-argument %1': everything after --single-argument is ONE argument,
    taken exactly as written, so the link goes in WITHOUT quote marks (with them, Edge opened the address with the
    quotes inside it, 24 Oct 2026). Everywhere else the target gets quotes, so paths with spaces stay in one piece.
    """
    command = os.path.expandvars(command)
    for ph in ("%1", "%L"):
        if f"--single-argument {ph}" in command:
            return command.replace(f"--single-argument {ph}", f"--single-argument {target}")
    for ph in ('"%1"', "%1", '"%L"', "%L"):
        if ph in command:
            return command.replace(ph, f'"{target}"')
    return f'{command} "{target}"'


EDGE = [r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"]


def open_url(url: str, previous: dict) -> None:
    """Open an approved link in the user's real browser, never via the default handler (that is ThreatSift)."""
    if not IS_WINDOWS:
        import webbrowser
        webbrowser.open(url)
        return
    progid = previous.get("url")
    cmd = command_for_progid(progid) if progid else None
    if not cmd or URL_PROGID in cmd or "--open-url" in cmd:
        edge = next((os.path.expandvars(p) for p in EDGE if Path(os.path.expandvars(p)).exists()), None)
        if edge:
            subprocess.Popen([edge, url])
            return
        raise RuntimeError("Could not find your previous browser. Choose it again in ThreatSift Settings.")
    subprocess.Popen(fill_command(cmd, url))
