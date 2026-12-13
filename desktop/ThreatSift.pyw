"""Launcher used by Windows (pythonw = no console window). Same as: python -m threatsift_app

pythonw has no console, so if the app fails to start the error would be invisible.
Any start-up error is therefore written to %APPDATA%\\ThreatSift\\crash.log and shown in a message box.
"""
import os
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def _report(text: str) -> None:
    folder = Path(os.environ.get("THREATSIFT_DATA_DIR") or Path(os.environ.get("APPDATA", Path.home())) / "ThreatSift")
    try:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "crash.log").write_text(text, encoding="utf-8")
    except OSError:
        pass
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text[-1500:], "ThreatSift could not start", 0x10)


try:
    from threatsift_app.app import main  # noqa: E402
    code = main()
except SystemExit:
    raise
except BaseException:  # noqa: BLE001 - last-resort start-up report
    _report(traceback.format_exc())
    code = 1
sys.exit(code)
