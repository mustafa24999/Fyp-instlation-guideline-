"""Step 6: the exe build must pack every data file the app reads at run time.

A file that is missing from build_exe.bat is not an error inside ThreatSift.exe: the whitelist, for example,
just loads as an empty list and the app silently works without it. So these tests read the build script.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = (ROOT / "build_exe.bat").read_text(encoding="utf-8")


def packed() -> set[str]:
    """Every source path given to --add-data in build_exe.bat, written with forward slashes."""
    return {src.replace("\\", "/") for src in re.findall(r'--add-data "([^;"]+);', BUILD)}


def test_every_engine_data_file_is_packed():
    data_files = [p for folder in ("models", "data") for p in (ROOT / "backend" / "threatsift" / folder).iterdir()
                  if p.is_file()]
    assert data_files                                                   # the model and the whitelist exist
    for p in data_files:
        assert p.relative_to(ROOT).as_posix() in packed(), f"{p.name} is not packed into ThreatSift.exe"


def test_icon_and_fonts_are_packed():
    assert "desktop/ThreatSift.ico" in packed()
    assert "desktop/threatsift_app/fonts" in packed()


def test_engine_version_matches_the_installer():
    # The System page, /health and the evidence report show the engine's version; Windows' installed-apps list
    # shows the installer's. They differed until 30 Nov 2026 ("2.0.0-dev" in the app, "2.0.0" in Windows).
    import threatsift
    installer = (ROOT / "installer" / "ThreatSift.iss").read_text(encoding="utf-8")
    assert f"AppVersion={threatsift.__version__}" in installer.splitlines()


def test_files_land_where_the_code_looks_for_them():
    # threatsift/genuine.py reads <package>/data/genuine_sites.txt, ai_model.py reads <package>/models/...
    assert '"backend\\threatsift\\data\\genuine_sites.txt;threatsift\\data"' in BUILD
    assert '"backend\\threatsift\\models\\url_model.json.gz;threatsift\\models"' in BUILD
