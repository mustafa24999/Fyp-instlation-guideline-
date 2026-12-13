"""
The 518 numbers the file model reads from a Windows program, counted EXACTLY as in EMBER2024
(thrember/features.py, Apache 2.0: GeneralFileInfo, ByteHistogram, ByteEntropyHistogram), so a model trained on
EMBER's numbers sees the same numbers inside ThreatSift. tests/test_file_features.py compares the two.

  0-255   byte histogram: the share of the file made of each byte value 0..255
  256-511 byte/entropy histogram: the file is read in 2,048-byte windows (every 1,024 bytes); for each window,
          how scrambled it is (16 levels) x which group of byte values (16 groups), as shares
  512     file size in bytes
  513     entropy of the whole file (0 = all the same byte, 8 = fully scrambled)
  514-517 the first four bytes (a Windows program starts with "MZ")
"""
from __future__ import annotations

import math

import numpy as np

WINDOW, STEP = 2048, 1024
FEATURE_NAMES = ([f"byte_{i}" for i in range(256)] + [f"entropy{h}_group{g}" for h in range(16) for g in range(16)]
                 + ["size", "entropy", "start_byte_0", "start_byte_1", "start_byte_2", "start_byte_3"])
FEATURE_COUNT = len(FEATURE_NAMES)


def is_windows_program(data: bytes) -> bool:
    return data[:2] == b"MZ"


def _level(c) -> int:
    """EMBER's entropy level (0-15) of one window from its 16 group counts, computed exactly as EMBER does."""
    p = c.astype(np.float32) / WINDOW                           # EMBER divides by the window size, even if shorter
    used = np.where(c)[0]
    level = int(np.sum(-p[used] * np.log2(p[used])) * 2 * 2)   # entropy (x2, coarse groups) in half-bit steps
    return min(level, 15)


def byte_entropy_counts(data: bytes) -> list[int]:
    """EMBER's ByteEntropyHistogram.raw_features: 16 x 16 counts, as one list of 256.

    Faster than one window at a time (a 50 MB program has about 50,000 windows): the file is cut into 1,024-byte
    pieces, each piece is counted once, and a window (2,048 bytes) is two pieces side by side. The entropy level
    of all windows is worked out together; only a window whose level is very close to the edge between two levels
    is worked out again the slow, exact EMBER way, so the result is always the same as EMBER's.
    """
    output = np.zeros((16, 16), dtype=np.int64)
    a = np.frombuffer(data, dtype=np.uint8)
    if len(a) < WINDOW:
        c = np.bincount(a >> 4, minlength=16)
        output[_level(c), :] += c
        return output.flatten().tolist()
    windows = (len(a) - WINDOW) // STEP + 1
    pieces = (a[:(windows + 1) * STEP] >> 4).reshape(windows + 1, STEP)          # one row per 1,024-byte piece
    row = np.arange(windows + 1, dtype=np.int64)[:, None] * 16                   # piece number x 16 + group
    piece_counts = np.bincount((row + pieces).ravel(), minlength=(windows + 1) * 16).reshape(windows + 1, 16)
    counts = piece_counts[:-1] + piece_counts[1:]                                 # window i = piece i + piece i+1
    p = counts / WINDOW
    with np.errstate(divide="ignore", invalid="ignore"):
        terms = np.where(counts > 0, -p * np.log2(p), 0.0)
    exact = terms.sum(axis=1) * 2 * 2                                             # level, before rounding down
    levels = np.minimum(exact.astype(np.int64), 15)
    near_edge = np.abs(exact - np.round(exact)) < 1e-3                            # recheck these the EMBER way
    for i in np.where(near_edge)[0]:
        levels[i] = _level(counts[i])
    for level in range(16):                                                       # add up the windows per level
        output[level, :] = counts[levels == level].sum(axis=0)
    return output.flatten().tolist()


def _shares(counts) -> list[float]:
    arr = np.array(counts, dtype=np.float32)
    return (arr / arr.sum()).tolist()


def _entropy(histogram: list[int], size: int) -> float:
    """Entropy of the whole file from its byte counts (EMBER uses the same formula; it adds the terms in another
    order, which can change only the last of about 16 digits)."""
    h = 0.0
    for x in histogram:
        if x:
            h -= (x / size) * math.log(x / size, 2)
    return h


def _numbers(histogram, entropy_counts, size, entropy, start) -> list[float]:
    return _shares(histogram) + _shares(entropy_counts) + [size, entropy] + [int(b) for b in start] + [0] * (4 - len(start))


def features(data: bytes) -> list[float]:
    """The 518 numbers for one file (the app's side)."""
    histogram = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).tolist()
    return _numbers(histogram, byte_entropy_counts(data), len(data), _entropy(histogram, len(data)), list(data[:4]))


def from_ember_row(raw: dict) -> list[float]:
    """The same 518 numbers from one EMBER2024 row (the training side)."""
    g = raw["general"]
    return _numbers(raw["histogram"], raw["byteentropy"], g["size"], g["entropy"], list(g["start_bytes"])[:4])
