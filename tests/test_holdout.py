"""Step 5: rebuilding the PhiUSIIL test set, tried on a small made-up file in the same format."""
import csv
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("sklearn")       # only installed for training: pip install -r ai\requirements-train.txt
pytest.importorskip("pandas")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
import eval_urls  # noqa: E402
import make_phiusiil_holdout as holdout  # noqa: E402


def fake_dataset(path: Path) -> Path:
    """A tiny CSV in the PhiUSIIL format (label 1 = legitimate, 0 = phishing)."""
    rows = [(f"https://www.site{i}.com", 1) for i in range(30)]
    rows += [(f"http://secure-login{i}.xyz/verify", 0) for i in range(20)]
    rows += [("http://secure-login0.xyz/second-link", 0),              # a second link for a domain: left out
             ("http://192.0.2.1/login", 0),                          # an IP address: left out
             ("https://www.both.com", 1), ("http://both.com/x", 0),  # one domain with both labels: left out
             ("javascript:alert(1)", 0)]                             # not a web link: left out
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["URL", "label"])
        writer.writerows(rows)
    return path


def test_rebuild_cleans_and_splits_like_training(tmp_path):
    prep, train_df, test_df = holdout.rebuild(fake_dataset(tmp_path / "phiusiil.csv"))
    assert prep == {"rows_in_csv": 55, "invalid_urls": 1, "ip_or_no_domain": 1,
                    "conflicting_domains_removed": 1, "unique_domains": 50}
    assert len(test_df) == 15 and len(train_df) == 35                      # 30 % of 50 domains are tested
    assert not set(test_df["registered"]) & set(train_df["registered"])   # no domain is in both sets


def test_the_first_link_of_each_domain_is_kept(tmp_path):
    df = holdout.training.load_domains(fake_dataset(tmp_path / "phiusiil.csv"))
    assert df.loc[df["registered"] == "secure-login0.xyz", "url"].tolist() == ["http://secure-login0.xyz/verify"]


def test_written_list_turns_label_0_into_should_warn_yes(tmp_path):
    _, _, test_df = holdout.rebuild(fake_dataset(tmp_path / "phiusiil.csv"))
    out = tmp_path / "holdout.csv"
    holdout.write_links(out, holdout.holdout_links(test_df))
    with out.open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            phishing = row["registered_domain"].endswith(".xyz")             # the made-up phishing domains
            assert row["should_warn"] == ("yes" if phishing else "no")
            assert row["group"] == ("phishing" if phishing else "legitimate")
    assert len(eval_urls.load_links(out)) == 15                             # eval_urls.py can read the list


def test_vt_sample_takes_the_first_of_each_kind_in_order():
    rows = [("a", 1, "a.x"), ("b", 0, "b.x"), ("c", 1, "c.x"), ("d", 1, "d.x"), ("e", 0, "e.x")]
    assert holdout.vt_sample(rows, per_label=2) == [("a", 1, "a.x"), ("b", 0, "b.x"), ("c", 1, "c.x"),
                                                    ("e", 0, "e.x")]


def test_model_results_cover_every_test_domain(tmp_path):
    _, _, test_df = holdout.rebuild(fake_dataset(tmp_path / "phiusiil.csv"))
    found = holdout.model_results(test_df)
    assert sum(found["confusion_matrix"].values()) == len(test_df)


def test_check_finds_any_difference_from_training():
    recorded = json.loads(holdout.RECORDED.read_text(encoding="utf-8"))
    found = json.loads(json.dumps({key: recorded[key] for key in ("prep", "train_rows", "test_rows",
                                                                  "metrics_on_test")}))   # a separate copy
    assert all(at_training == now for _, at_training, now in holdout.check_rows(found, recorded))
    found["metrics_on_test"]["confusion_matrix"]["false_positive"] += 1
    different = [name for name, at_training, now in holdout.check_rows(found, recorded) if at_training != now]
    assert different == ["false positive"]


def test_whole_script_stops_and_writes_no_lists_when_the_data_differs(tmp_path, monkeypatch):
    monkeypatch.setattr(holdout, "CHECK_REPORT", tmp_path / "check.md")
    monkeypatch.setattr(holdout, "DATA_DIR", tmp_path)
    with pytest.raises(SystemExit, match="NOT the same"):
        holdout.main(fake_dataset(tmp_path / "phiusiil.csv"))         # the made-up file is not the real dataset
    assert "**Result: NOT the same.**" in (tmp_path / "check.md").read_text(encoding="utf-8")
    assert not (tmp_path / "phiusiil_holdout.csv").exists()


def test_whole_script_writes_both_lists_when_everything_matches(tmp_path, monkeypatch):
    data = fake_dataset(tmp_path / "phiusiil.csv")
    prep, train_df, test_df = holdout.rebuild(data)
    record = {"sklearn_version": "test", "prep": prep, "train_rows": len(train_df), "test_rows": len(test_df),
              "metrics_on_test": holdout.model_results(test_df)}     # stands in for the training run's record
    (tmp_path / "record.json").write_text(json.dumps(record), encoding="utf-8")
    monkeypatch.setattr(holdout, "RECORDED", tmp_path / "record.json")
    monkeypatch.setattr(holdout, "CHECK_REPORT", tmp_path / "check.md")
    monkeypatch.setattr(holdout, "DATA_DIR", tmp_path)
    holdout.main(data)
    assert "**Result: the same.**" in (tmp_path / "check.md").read_text(encoding="utf-8")
    assert len(eval_urls.load_links(tmp_path / "phiusiil_holdout.csv")) == 15
    assert len(eval_urls.load_links(tmp_path / "phiusiil_vt_sample.csv")) == 15   # fewer than 100 of each kind


def test_link_shapes_count_path_http_and_www():
    shapes = holdout.link_shapes([("https://www.site.com", 0, "site.com"), ("http://login.bad.xyz/verify", 1, "bad.xyz")])
    assert shapes["legitimate"] == {"links": 1, "with a path": 0, "plain http": 0, "no www.": 0}
    assert shapes["phishing"] == {"links": 1, "with a path": 1, "plain http": 1, "no www.": 1}
