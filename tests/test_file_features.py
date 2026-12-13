"""The file model's numbers must be counted EXACTLY as in EMBER2024 (thrember/features.py, Apache 2.0),
or the model trained on EMBER's numbers would see different numbers inside the app.

EMBER's own code (copied below as the reference) needs pefile, signify and scikit-learn, so instead of importing
it the three counting steps the model uses are copied here and compared with ThreatSift's file_features."""
from __future__ import annotations

import math
import os
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pytest

from threatsift import file_features

BACKEND = Path(__file__).resolve().parents[1] / "backend"


# --- EMBER2024 reference (thrember/features.py: GeneralFileInfo, ByteHistogram, ByteEntropyHistogram) ---------
def ember_general(bytez: bytes) -> list[float]:
    size = len(bytez)
    entropy = 0
    for x in Counter(bytearray(bytez)).values():
        p_x = float(x) / size
        entropy -= p_x * math.log(p_x, 2)
    return [size, entropy] + [int(bytez[i]) if size > i else 0 for i in range(4)]


def ember_histogram(bytez: bytes) -> np.ndarray:
    counts = np.array(np.bincount(np.frombuffer(bytez, dtype=np.uint8), minlength=256).tolist(), dtype=np.float32)
    return counts / counts.sum()


def ember_byteentropy(bytez: bytes, step=1024, window=2048) -> np.ndarray:
    def bins(block):
        c = np.bincount(block >> 4, minlength=16)
        p = c.astype(np.float32) / window
        wh = np.where(c)[0]
        H = np.sum(-p[wh] * np.log2(p[wh])) * 2
        Hbin = int(H * 2)
        return (15 if Hbin == 16 else Hbin), c
    output = np.zeros((16, 16), dtype=np.int32)
    a = np.frombuffer(bytez, dtype=np.uint8)
    if a.shape[0] < window:
        Hbin, c = bins(a)
        output[Hbin, :] += c
    else:
        shape = a.shape[:-1] + (a.shape[-1] - window + 1, window)
        strides = a.strides + (a.strides[-1],)
        for block in np.lib.stride_tricks.as_strided(a, shape=shape, strides=strides)[::step, :]:
            Hbin, c = bins(block)
            output[Hbin, :] += c
    counts = np.array(output.flatten().tolist(), dtype=np.float32)
    return counts / counts.sum()
# ------------------------------------------------------------------------------------------------------------


def samples() -> dict[str, bytes]:
    rnd = random.Random(42)
    return {"tiny": b"MZ\x90\x00hello",
            "short (under one window)": bytes(rnd.randrange(256) for _ in range(1500)),
            "random 10 kB": bytes(rnd.randrange(256) for _ in range(10_000)),
            "zeros then text": bytes(5000) + b"This program cannot be run in DOS mode. " * 200,
            "a real program (python.exe)": Path(sys.executable).read_bytes()}


def test_numbers_are_counted_exactly_like_ember():
    for name, data in samples().items():
        f = file_features.features(data)
        assert f[:256] == ember_histogram(data).tolist(), name
        assert f[256:512] == ember_byteentropy(data).tolist(), name
        general = ember_general(data)
        assert f[512] == general[0] and f[514:518] == general[2:], name
        assert abs(f[513] - general[1]) < 1e-9, name


def test_feature_list_has_a_fixed_length_and_names():
    assert len(file_features.features(b"MZ" + bytes(100))) == file_features.FEATURE_COUNT == 518
    assert len(file_features.FEATURE_NAMES) == 518


def test_from_ember_row_gives_the_same_numbers_as_from_the_file():
    """Training reads EMBER's saved raw counts; the app counts from the file. Both must end the same."""
    data = samples()["a real program (python.exe)"]
    raw = {"histogram": np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).tolist(),
           "byteentropy": (ember_byteentropy(data) * 0).tolist(),  # replaced just below with the raw counts
           "general": {"size": len(data), "entropy": ember_general(data)[1], "start_bytes": list(data[:4])}}
    raw["byteentropy"] = file_features.byte_entropy_counts(data)
    from_row, from_file = file_features.from_ember_row(raw), file_features.features(data)
    assert from_row[:513] == from_file[:513] and from_row[514:] == from_file[514:]
    assert abs(from_row[513] - from_file[513]) < 1e-9     # entropy: only the last digits may differ


def test_is_windows_program_only_for_mz_files():
    assert file_features.is_windows_program(b"MZ\x90\x00")
    assert not file_features.is_windows_program(b"%PDF-1.7")
    assert not file_features.is_windows_program(b"")


# Run in a NEW Python (numpy is already loaded in this one): load the file AI's numbers code, which loads numpy,
# and print how much memory the program has reserved (Windows API), in MB.
MEMORY_AFTER_NUMPY = """
import ctypes, ctypes.wintypes as w, os, sys
sys.path.insert(0, sys.argv[1])
import threatsift.file_features
class Counters(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD)] + [(name, ctypes.c_size_t) for name in (
        "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
        "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
        "PrivateUsage")]
kernel32, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
kernel32.GetCurrentProcess.restype = w.HANDLE
psapi.GetProcessMemoryInfo.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD]
c = Counters(); c.cb = ctypes.sizeof(c)
psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb)
print(c.PrivateUsage // 2**20, os.environ.get("OPENBLAS_NUM_THREADS"))
"""


@pytest.mark.skipif(sys.platform != "win32", reason="measures memory with the Windows API")
def test_numpy_does_not_reserve_half_a_gigabyte():
    """numpy's maths library (OpenBLAS) reserves memory for one helper per CPU core when numpy loads: about 0.5 GB
    on the 16-core laptop, although ThreatSift never uses it (the file AI only counts bytes). On 9 Dec 2026 the
    laptop ran out of memory and a test failed. threatsift/__init__.py now asks for one helper (18 MB measured)."""
    env = {k: v for k, v in os.environ.items() if k != "OPENBLAS_NUM_THREADS"}   # as on a normal PC
    out = subprocess.run([sys.executable, "-c", MEMORY_AFTER_NUMPY, str(BACKEND)], env=env,
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    reserved_mb, threads = out.stdout.split()
    assert threads == "1"
    assert int(reserved_mb) < 250
