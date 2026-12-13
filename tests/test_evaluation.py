"""Step 5: the evaluation measures (worked out by hand), the test sets, and the runner."""
import asyncio
import hashlib
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
import build_file_set  # noqa: E402
import eval_urls  # noqa: E402
import freeze_list  # noqa: E402
import metrics  # noqa: E402
import runner  # noqa: E402
from threatsift.brands import BRANDS, MALAYSIAN, OFFICIAL_DOMAINS  # noqa: E402
from threatsift.url_analysis import parse  # noqa: E402

# ----------------------------------------------------------------- confusion counts and rates
SHOULD = [True, True, False, False, True, False]
WARNED = [True, False, False, True, True, False]
#          TP    FN     TN     FP    TP    TN    -> TP 2, FN 1, FP 1, TN 2


def test_confusion_counts_each_case():
    assert metrics.confusion(SHOULD, WARNED) == {"tp": 2, "fp": 1, "tn": 2, "fn": 1}


def test_rates_from_hand_counts():
    r = metrics.rates({"tp": 2, "fp": 1, "tn": 2, "fn": 1})
    assert r["accuracy"] == pytest.approx(4 / 6)          # (2 + 2) right out of 6
    assert r["precision"] == pytest.approx(2 / 3)         # 2 of the 3 warnings were right
    assert r["recall"] == pytest.approx(2 / 3)            # 2 of the 3 threats were caught
    assert r["f1"] == pytest.approx(2 / 3)                # 2x2 / (2x2 + 1 + 1)
    assert r["false_alarm_rate"] == pytest.approx(1 / 3)  # 1 of the 3 safe items got a warning


def test_rates_when_nothing_was_warned():
    r = metrics.rates({"tp": 0, "fp": 0, "tn": 3, "fn": 2})
    assert r["precision"] is None                         # no warnings at all: precision does not exist
    assert r["recall"] == 0 and r["f1"] == 0 and r["false_alarm_rate"] == 0


def test_lists_must_be_the_same_length():
    with pytest.raises(ValueError):
        metrics.confusion([True, False], [True])


# ----------------------------------------------------------------- ROC AUC
def test_auc_perfect_reversed_and_ties():
    should = [True, True, False, False]
    assert metrics.roc_auc(should, [9.0, 8.0, 1.0, 2.0]) == 1.0      # every threat above every safe item
    assert metrics.roc_auc(should, [1.0, 2.0, 9.0, 8.0]) == 0.0      # every threat below
    assert metrics.roc_auc(should, [5.0, 5.0, 5.0, 5.0]) == 0.5      # all ties count half


def test_auc_mixed_by_hand():
    # threats score 5 and 3, safe items score 3 and 1. Pairs: 5>3 (1), 5>1 (1), 3=3 (0.5), 3>1 (1) -> 3.5 / 4
    assert metrics.roc_auc([True, True, False, False], [5.0, 3.0, 3.0, 1.0]) == 0.875


def test_auc_needs_both_kinds():
    assert metrics.roc_auc([True, True], [1.0, 2.0]) is None


def test_auc_matches_the_pair_by_pair_definition():
    scores = [0.1, 0.4, 0.35, 0.8, 0.4, 0.7, 0.2, 0.9]
    should = [False, True, False, True, False, True, False, False]
    threats = [s for s, w in zip(scores, should) if w]
    safe = [s for s, w in zip(scores, should) if not w]
    points = 0.0
    for t in threats:                                     # compare every threat with every safe item
        for s in safe:
            if t > s:
                points += 1
            elif t == s:
                points += 0.5
    assert metrics.roc_auc(should, scores) == pytest.approx(points / (len(threats) * len(safe)))


# ----------------------------------------------------------------- timing
def test_latency_summary():
    assert metrics.latency_summary([10, 40, 20, 30]) == {"median_ms": 25, "p95_ms": 40, "max_ms": 40}
    times = list(range(1, 21))                            # 1 .. 20 ms: 95 % of 20 checks = 19 checks
    assert metrics.latency_summary(times)["p95_ms"] == 19


# ----------------------------------------------------------------- the safe file set
@pytest.fixture(scope="module")
def built(tmp_path_factory):
    folder = tmp_path_factory.mktemp("file_set")
    return folder, build_file_set.build(folder)


def test_file_set_has_both_answers_and_a_reason_for_each(built):
    _, rows = built
    assert {r["should_warn"] for r in rows} == {"yes", "no"}
    assert all(r["group"] and r["why"] for r in rows)


def test_every_made_file_matches_its_manifest_hash(built):
    folder, rows = built
    for r in rows:
        if r["location"].startswith("files/"):
            assert hashlib.sha256((folder / r["location"]).read_bytes()).hexdigest() == r["sha256"]


def test_building_twice_gives_exactly_the_same_files(built, tmp_path):
    _, first = built
    second = build_file_set.build(tmp_path)
    assert [(r["name"], r["sha256"]) for r in first] == [(r["name"], r["sha256"]) for r in second]


def test_trick_files_contain_the_trick_they_claim(built):
    files = built[0] / "files"
    assert (files / "invoice.pdf.exe").read_bytes()[:2] == b"MZ"
    with zipfile.ZipFile(files / "payment.zip") as zf:
        assert zf.infolist()[0].flag_bits & 0x1                     # marked as password-protected
    with zipfile.ZipFile(files / "form.docm") as zf:
        assert "word/vbaProject.bin" in zf.namelist()


def test_pdf_table_points_at_each_object(built):
    pdf = (built[0] / "files" / "report.pdf").read_bytes()
    table = pdf[pdf.index(b"\nxref\n") + 1:].split(b"\n")             # xref, "0 6", the free entry, 5 objects
    for number, entry in enumerate(table[3:8], start=1):
        assert pdf[int(entry[:10]):].startswith(f"{number} 0 obj".encode())


def test_eicar_is_correct_and_never_written_to_disk(built):
    folder, rows = built
    eicar = build_file_set.eicar_bytes()
    assert len(eicar) == 68                                           # published SHA-256 of the EICAR file:
    assert hashlib.sha256(eicar).hexdigest() == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    for path in (folder / "files").iterdir():
        assert eicar not in path.read_bytes()
    assert {r["location"] for r in rows if r["group"] == "test virus (EICAR)"} == {"memory"}


# ----------------------------------------------------------------- the Malaysian link list
def test_malaysian_list_matches_brands_py_and_is_valid():
    items = eval_urls.load_links(eval_urls.DEFAULT_LIST)
    urls = [i["name"] for i in items]
    assert len(urls) == len(set(urls))                                # no link twice
    official = {parse(i["name"]).registered for i in items if i["group"] == "official"}
    assert official == {d for key in MALAYSIAN for d in BRANDS[key]}  # every Malaysian official domain, no other
    assert official <= OFFICIAL_DOMAINS
    for item in items:
        assert item["should_warn"] == (item["group"] == "trick")      # only the made-up tricks should warn


def test_a_badly_filled_row_is_reported(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("url,should_warn\nhttps://example.com/,maybe\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="line 2"):
        eval_urls.load_links(bad)


# ----------------------------------------------------------------- the real-scam list and freezing
REAL_HEADER = "url,should_warn,group,technique,source,source_date,checked\n"


def test_real_scam_list_starts_empty_with_the_agreed_columns():
    path = eval_urls.DEFAULT_LIST.with_name("malaysia_real_scams.csv")
    assert path.read_text(encoding="utf-8") == REAL_HEADER          # Mustafa fills it in; nothing made up
    assert eval_urls.load_links(path) == []
    with pytest.raises(SystemExit, match="no rows yet"):
        eval_urls.main([str(path)])


def test_freezing_refuses_unchecked_rows_or_missing_sources(tmp_path):
    lst = tmp_path / "real.csv"
    lst.write_text(REAL_HEADER + "https://scam.example/,yes,reported,,PDRM alert,2026-11-01,no\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="checked must be yes"):
        freeze_list.freeze(lst)
    lst.write_text(REAL_HEADER + "https://scam.example/,yes,reported,,,2026-11-01,yes\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="'source' is empty"):
        freeze_list.freeze(lst)
    assert not freeze_list.frozen_file(lst).exists()


def test_a_frozen_list_cannot_change_without_being_noticed(tmp_path):
    lst = tmp_path / "real.csv"
    lst.write_text(REAL_HEADER + "https://scam.example/,yes,reported,,PDRM alert,2026-11-01,yes\n", encoding="utf-8")
    record = freeze_list.freeze(lst)
    assert record["rows"] == 1 and record["sha256"] == hashlib.sha256(lst.read_bytes()).hexdigest()
    assert freeze_list.check(lst)["sha256"] == record["sha256"]                    # unchanged: fine
    with pytest.raises(SystemExit, match="already frozen"):
        freeze_list.freeze(lst)
    with lst.open("a", encoding="utf-8") as fh:                                      # someone adds a row later
        fh.write("https://another.example/,yes,reported,,PDRM alert,2026-11-02,yes\n")
    with pytest.raises(SystemExit, match="has changed since it was frozen"):
        eval_urls.main([str(lst)])


# ----------------------------------------------------------------- the runner
def test_runner_scans_twice_and_gets_the_same_result():
    items = [{"name": "https://www.maybank2u.com.my/", "should_warn": False},
             {"name": "http://203.0.113.45/maybank2u/login", "should_warn": True}]
    rows = asyncio.run(runner.run_setup(runner.RULES, items, eval_urls.scan))
    assert [r["verdict"] for r in rows] == ["Safe", "Suspicious"]
    assert all(r["same_second_time"] is True for r in rows)


def test_runner_records_an_item_it_cannot_scan():
    rows = asyncio.run(runner.run_setup(runner.RULES, [{"name": "javascript:alert(1)", "should_warn": True}],
                                        eval_urls.scan))
    assert rows[0]["error"].startswith("InvalidURL")


def test_vt_key_shape_is_checked_before_use(monkeypatch):
    answers = iter(["\x16", "a" * 64])                  # a paste that did not work, then a key of the right shape
    monkeypatch.setattr(runner.getpass, "getpass", lambda prompt: next(answers))
    assert runner.ask_vt_key() == "a" * 64
    monkeypatch.setattr(runner.getpass, "getpass", lambda prompt: "")
    assert runner.ask_vt_key() is None                   # Enter alone skips set-up 3


def test_temporary_database_is_deleted_even_when_a_run_stops_early(monkeypatch):
    folders = []
    real_build_engine = runner.build_engine

    def remember_folder(setup, folder, ai_model, vt_key):
        folders.append(folder)
        return real_build_engine(setup, folder, ai_model, vt_key)

    async def scan_then_stop(engine, item):
        await engine.scan_url(item["name"], source="evaluation")     # the database file is open now
        raise SystemExit("stopped early, as when VirusTotal rejects the key")

    monkeypatch.setattr(runner, "build_engine", remember_folder)
    with pytest.raises(SystemExit):
        asyncio.run(runner.run_setup(runner.RULES, [{"name": "https://example.com/", "should_warn": False}],
                                     scan_then_stop))
    assert not folders[0].exists()


def test_report_can_be_written(tmp_path):
    items = [{"name": "https://www.maybank2u.com.my/", "should_warn": False, "group": "official"},
             {"name": "https://www.maybnak2u.com.my/", "should_warn": True, "group": "trick", "technique": "swap"}]
    rows = asyncio.run(runner.run_setup(runner.RULES, items, eval_urls.scan))
    details = {"script": "test", "date": "today", "code": "abc", "python": "3", "system": "test", "input": "x",
               "input_sha256": "0", "model_sha256": "0", "model_load_ms": 0}
    runner.write_report(tmp_path / "r.md", "Test", details, {runner.RULES: rows}, ["a note"])
    text = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "| rules only | 1 | 0 | 0 | 1 |" in text                    # TP 1, FN 0, FP 0, TN 1


def test_file_report_note_says_the_file_ai_judges_windows_programs():
    """Since 8 Dec 2026 the file AI gives points to Windows programs (setup.exe +2.7), so rules + AI can differ
    from rules only for files. The file report's note still said the AI only judges links (report of 9 Dec)."""
    import eval_files
    text = " ".join(eval_files.NOTES)
    assert "only judges links" not in text
    assert "Windows programs" in text
