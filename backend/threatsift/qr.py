"""
QR code check ("quishing"): read the link hidden in a QR code picture, so it can be scored
before the user scans it with their phone.

The picture is only decoded (OpenCV's QR detector); nothing in it is opened or visited.
OpenCV is optional: without it, ThreatSift treats pictures as ordinary files.
"""
from __future__ import annotations

from pathlib import Path

from . import config

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif", ".jfif"}
MAX_SIDE = 2000          # very large photos are shrunk first (faster, and the detector works better)


class QRNotAvailable(RuntimeError):
    """OpenCV is not installed."""


class QRNotFound(ValueError):
    """The picture has no readable QR code."""


def decode_qr(path: str | Path) -> list[str]:
    """Return the text of every QR code found in the picture (may be empty)."""
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise QRNotAvailable("QR reading needs the opencv-python-headless package (run setup.bat again).") from exc
    p = Path(path)
    if p.stat().st_size > config.MAX_FILE_BYTES:
        raise QRNotFound("The picture is too large to read.")
    # np.fromfile + imdecode instead of imread: works with any characters in the Windows path
    img = cv2.imdecode(np.fromfile(str(p), dtype=np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        raise QRNotFound("The file is not a picture ThreatSift can read.")
    h, w = img.shape[:2]
    if max(h, w) > MAX_SIDE:
        scale = MAX_SIDE / max(h, w)
        img = cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
    detector = cv2.QRCodeDetector()
    texts: list[str] = []
    ok, decoded, _, _ = detector.detectAndDecodeMulti(img)
    if ok:
        texts = [t for t in decoded if t]
    if not texts:
        text, _, _ = detector.detectAndDecode(img)
        if text:
            texts = [text]
    return texts


def first_link(texts: list[str]) -> str | None:
    for t in texts:
        t = t.strip()
        if t.lower().startswith(("http://", "https://")):
            return t
    return None
