"""ThreatSift: static file and URL threat detection engine."""
import os

__version__ = "2.0.0"      # keep equal to AppVersion in installer/ThreatSift.iss (tests/test_packaging.py checks)

# numpy's maths library (OpenBLAS) reserves memory for one helper per CPU core as soon as numpy loads: about 0.5 GB
# on a 16-core PC, although ThreatSift never uses it (the file AI only counts bytes; the QR reader uses OpenCV).
# One helper is enough: 18 MB instead of 500 MB (measured 9 Dec 2026, when the laptop ran out of memory).
# It must be set BEFORE numpy loads, so it is here: every part of ThreatSift that loads numpy is in this package.
# setdefault keeps a value the user has set themselves.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
