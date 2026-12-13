"""
Runs the FastAPI engine inside the desktop app, on a background thread.

The desktop app still talks to it over HTTP on 127.0.0.1 with the token, so the
architecture stays the same as in the report (Client layer -> REST -> Analysis layer).
"""
from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path

import httpx

# make the backend package importable when running from source
_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if _BACKEND.exists() and str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from threatsift import config  # noqa: E402


def server_config(app, port: int):
    """The uvicorn settings for the engine inside the app.

    log_config=None: uvicorn must not set up its own console logging. Started from the desktop icon
    (pythonw.exe) there is no console, so sys.stdout is None, and uvicorn's coloured log format crashed on
    sys.stdout.isatty() before the window could open (crash.log, 24 Oct 2026).
    """
    import uvicorn
    return uvicorn.Config(app, host=config.HOST, port=port, log_level="warning", lifespan="off", log_config=None)


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((config.HOST, port)) == 0


class EngineHost:
    def __init__(self, port: int | None = None):
        self.port = port or config.PORT
        self.base_url = f"http://{config.HOST}:{self.port}"
        self.server = None
        self.thread: threading.Thread | None = None

    def start(self, timeout: float = 10.0) -> bool:
        """Start the engine unless one is already answering on the port. Returns True when it is up."""
        if self.healthy():
            return True
        import uvicorn
        from threatsift.api import create_app
        from threatsift.llm_model import load_ai_model

        ai = load_ai_model()          # the local LLM, with the old model as fallback (rules only if both missing)
        if ai is not None:            # load the LLM into memory now, so the first link check is fast
            threading.Thread(target=ai.warm_up, name="threatsift-llm-warm-up", daemon=True).start()
        app = create_app(ai_model=ai)
        self.server = uvicorn.Server(server_config(app, self.port))
        self.server.install_signal_handlers = lambda: None  # not the main thread
        self.thread = threading.Thread(target=self.server.run, name="threatsift-engine", daemon=True)
        self.thread.start()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.healthy():
                return True
            time.sleep(0.1)
        return False

    def healthy(self) -> bool:
        try:
            return httpx.get(self.base_url + "/health", timeout=0.5, trust_env=False).status_code == 200
        except httpx.HTTPError:
            return False

    def stop(self):
        if self.server:
            self.server.should_exit = True
            if self.thread:
                self.thread.join(timeout=3)
