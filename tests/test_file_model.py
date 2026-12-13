"""The file AI (EMBER2024 Random Forest): only Windows programs, bounded points, same answer every time."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from threatsift import config
from threatsift.ai_model import load_default_model
from threatsift.file_model import FileAIModel, load_file_model


def one_leaf_model(p: float) -> FileAIModel:
    """A tiny forest that always answers p (one tree, one leaf)."""
    tree = {"feature": [-2], "threshold": [-2.0], "left": [-1], "right": [-1], "p": [p]}
    return FileAIModel({"meta": {"report_from": 0.5, "metrics": {"programs_train": 160000}}, "trees": [tree]})


PROGRAM = b"MZ\x90\x00" + bytes(3000)


def test_only_windows_programs_are_judged():
    model = one_leaf_model(0.9)
    assert model.score_file(b"%PDF-1.7 hello", None) is None
    assert model.score_file(b"PK\x03\x04zip", None) is None
    assert model.score_file(PROGRAM, None) is not None


def test_points_are_bounded_and_need_fifty_percent():
    ind = one_leaf_model(0.9).score_file(PROGRAM, None)
    assert ind.name == "AI_FILE_RISK" and ind.weight == round(config.AI_MAX_POINTS * 0.9, 1) == 2.7
    assert "90%" in ind.description
    assert one_leaf_model(0.49).score_file(PROGRAM, None) is None


def test_shipped_model_loads_and_gives_the_same_answer_twice():
    model = load_file_model()
    assert model is not None and model.meta["seed"] == 42
    data = Path(sys.executable).read_bytes()
    assert model.probability(data) == model.probability(data)
    assert model.probability(data) < 0.5          # python.exe is a safe program: no warning


def test_the_app_model_passes_files_to_the_file_ai():
    ai = load_default_model()
    assert ai.file_model is not None
    assert ai.score_file(b"%PDF-1.7", None) is None


def test_missing_model_file_means_no_file_ai(tmp_path):
    assert load_file_model(tmp_path / "nothing.json.gz") is None


def test_engine_adds_the_file_ai_reason(engine_factory=None):
    from threatsift.engine import VerificationEngine
    from threatsift.db import Database
    from threatsift.security import SecretBox
    from threatsift.threat_intel import ThreatIntelService
    import tempfile

    class OnlyFiles:
        file_model = one_leaf_model(0.8)
        def score_url(self, url): return None
        def score_file(self, data, facts): return self.file_model.score_file(data, facts)

    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        try:
            engine = VerificationEngine(db, SecretBox(Path(d)), ThreatIntelService(db), OnlyFiles())
            result = asyncio.run(engine.scan_file(PROGRAM, "setup.exe"))
            names = [i["name"] for i in result.to_dict()["indicators"]]
            assert "AI_FILE_RISK" in names
        finally:
            db.engine.dispose()          # Windows cannot delete an open database file
