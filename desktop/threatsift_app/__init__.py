"""ThreatSift desktop application (PyQt6).

The analysis engine lives in ../../backend/threatsift. It is added to the import path here,
once, so every module of the app (client, engine_host, ...) can import it.
"""
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if _BACKEND.exists() and str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))
