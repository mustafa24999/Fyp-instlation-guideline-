"""
Runs engine calls off the UI thread so the window never freezes while a scan runs.

How it works: a normal Python thread pool does the work; when a job ends, its result is handed back
to the UI thread through ONE long-lived Qt object (the dispatcher). Qt delivers that signal on the
UI thread, where the callback runs. There are no per-job Qt objects, so nothing can be deleted while
a worker thread is still using it (the cause of an earlier random crash).
"""
from __future__ import annotations

import os
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from PyQt6.QtCore import QObject, pyqtSignal

def log_error(exc_type=None, exc=None, tb=None) -> None:
    """Write an unexpected error to %APPDATA%\\ThreatSift\\error.log (and the console) instead of crashing."""
    text = "".join(traceback.format_exception(exc_type, exc, tb)) if exc_type else traceback.format_exc()
    if sys.stderr is not None:          # no console when started from the desktop icon (pythonw.exe)
        sys.stderr.write(text)
    try:
        folder = Path(os.environ.get("THREATSIFT_DATA_DIR") or Path(os.environ.get("APPDATA", Path.home())) / "ThreatSift")
        folder.mkdir(parents=True, exist_ok=True)
        with open(folder / "error.log", "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    except OSError:
        pass


_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="threatsift-job")


class _Dispatcher(QObject):
    deliver = pyqtSignal(object)          # (callback, value)

    def __init__(self):
        super().__init__()
        self.deliver.connect(self._run)   # created on the UI thread -> callbacks run on the UI thread

    @staticmethod
    def _run(item):
        callback, value = item
        try:
            callback(value)
        except Exception:            # never let one failed screen update close the whole app
            log_error()


_dispatcher: _Dispatcher | None = None


def _get_dispatcher() -> _Dispatcher:
    global _dispatcher
    if _dispatcher is None:
        _dispatcher = _Dispatcher()
    return _dispatcher


def run_async(fn: Callable, *args, on_done: Callable | None = None, on_error: Callable | None = None, **kw):
    """Run fn(*args, **kw) in the background; call on_done(result) or on_error(message) on the UI thread."""
    dispatcher = _get_dispatcher()        # must be created on the UI thread, before any worker uses it

    def job():
        try:
            result = fn(*args, **kw)
        except Exception as exc:          # shown to the user as a message, never a crash
            if on_error:
                dispatcher.deliver.emit((on_error, str(exc)))
        else:
            if on_done:
                dispatcher.deliver.emit((on_done, result))

    return _pool.submit(job)
