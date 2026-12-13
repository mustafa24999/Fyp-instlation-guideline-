"""
Local secrets.

1. API token: a random value saved in the data folder. Every request to the
   engine must send it in the X-ThreatSift-Token header (FR10), so other
   programs or web pages on the computer cannot use the engine.
2. VirusTotal key encryption at rest (NFR09):
   * Windows: DPAPI (CryptProtectData), tied to the logged-in Windows user.
   * Other systems (development/tests only): Fernet with a key file.
"""
from __future__ import annotations

import base64
import ctypes
import secrets
import sys
from pathlib import Path


def load_or_create_token(folder: Path) -> str:
    path = folder / "api_token.txt"
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = secrets.token_hex(16)
    path.write_text(token, encoding="utf-8")
    return token


# ---------------------------------------------------------------- DPAPI (Windows)
if sys.platform == "win32":
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def _to_blob(data: bytes) -> _Blob:
        buf = ctypes.create_string_buffer(data, len(data))
        return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

    def _from_blob(blob: _Blob) -> bytes:
        out = ctypes.string_at(blob.pbData, blob.cbData)
        ctypes.windll.kernel32.LocalFree(blob.pbData)
        return out

    def _protect(data: bytes) -> bytes:
        out = _Blob()
        if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(_to_blob(data)), None, None, None,
                                                      None, 0, ctypes.byref(out)):
            raise OSError("CryptProtectData failed")
        return _from_blob(out)

    def _unprotect(data: bytes) -> bytes:
        out = _Blob()
        if not ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(_to_blob(data)), None, None, None, None, 0,
                                                        ctypes.byref(out)):
            raise OSError("CryptUnprotectData failed")
        return _from_blob(out)


class SecretBox:
    def __init__(self, folder: Path):
        self.folder = folder

    def _fernet(self):
        from cryptography.fernet import Fernet
        key_file = self.folder / "secret.key"
        if not key_file.exists():
            key_file.write_bytes(Fernet.generate_key())
        return Fernet(key_file.read_bytes())

    def encrypt(self, text: str) -> str:
        raw = text.encode("utf-8")
        if sys.platform == "win32":
            return "dpapi:" + base64.b64encode(_protect(raw)).decode()
        return "fernet:" + self._fernet().encrypt(raw).decode()

    def decrypt(self, stored: str) -> str:
        kind, _, payload = stored.partition(":")
        if kind == "dpapi":
            return _unprotect(base64.b64decode(payload)).decode("utf-8")
        if kind == "fernet":
            return self._fernet().decrypt(payload.encode()).decode("utf-8")
        raise ValueError("Unknown secret format")
