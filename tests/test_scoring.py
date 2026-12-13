import pytest

from threatsift import config
from threatsift.engine import combine, score_from
from threatsift.indicators import Indicator
from threatsift.threat_intel import VTResult, vt_indicator, vt_score


def ind(weight):
    return Indicator("X", "test", weight, "test")


@pytest.mark.parametrize("score,label", [(0, "Safe"), (2.9, "Safe"), (3.0, "Suspicious"), (6.9, "Suspicious"),
                                         (7.0, "Malicious"), (10, "Malicious")])
def test_thresholds(score, label):
    assert config.verdict_for(score) == label


def test_combine_sums_and_clamps():
    assert combine([]) == (0.0, "Safe")
    assert combine([ind(3.0), ind(2.5)]) == (5.5, "Suspicious")
    assert combine([ind(4), ind(4), ind(4)]) == (10.0, "Malicious")


@pytest.mark.parametrize("dangerous,score", [(0, 0.0), (1, 1.5), (2, 3.0), (3, 3.5), (10, 7.3), (15, 10.0), (40, 10.0)])
def test_virustotal_score_follows_zhu_et_al(dangerous, score):
    """Zhu et al. (USENIX Security 2020): 1 engine is "not a good threshold"; 2 to 15 engines is the good range.
    So 1 engine stays Safe, 2 engines start Suspicious (3.0), 15 or more is the top (10.0), a straight line between."""
    assert vt_score(dangerous) == score


def test_vt_reason_carries_the_virustotal_score():
    assert vt_indicator(VTResult("used", 10, 0, 93)).weight == 7.3
    assert vt_indicator(VTResult("used", 1, 0, 93)).weight == 1.5
    assert vt_indicator(VTResult("used", 0, 0, 93)) is None          # nobody warned: no VirusTotal reason
    assert vt_indicator(VTResult("timeout")) is None                # no answer: the local checks decide


def vt(weight):
    return Indicator("VT_MALICIOUS_COUNT", "Threat Intel", weight, "test")


def test_the_higher_of_virustotal_and_the_local_checks_wins():
    assert combine([ind(3.5), vt(7.3)]) == (7.3, "Malicious")        # VirusTotal warns more: it decides
    assert combine([ind(3.5), vt(1.5)]) == (3.5, "Suspicious")       # VirusTotal does not know a new fake
    assert combine([ind(3.0), ind(2.5), vt(5.0)]) == (5.5, "Suspicious")   # VirusTotal is never added on top


def test_the_result_says_where_the_score_came_from():
    assert score_from([ind(3.5), vt(7.3)]) == "VirusTotal"
    assert score_from([ind(3.5), vt(3.5)]) == "VirusTotal"
    assert score_from([ind(3.5), vt(1.5)]) == "ThreatSift"
    assert score_from([ind(3.5)]) == "ThreatSift"


def test_weights_match_report_table_4_1():
    expected = {"URL_LENGTH_HIGH": 1.0, "RAW_IP_HOST": 3.0, "SUBDOMAIN_COUNT_HIGH": 1.5,
                "SUSPICIOUS_KEYWORD_IN_PATH": 2.0, "NO_HTTPS": 1.0, "URL_SHORTENER": 1.5, "IDN_PUNYCODE_USE": 2.0,
                "BRAND_IN_SUBDOMAIN": 2.5, "EXT_MISMATCH": 3.5, "ENTROPY_HIGH": 3.0, "OLE2_MACRO_PRESENT": 2.5,
                # FYP2 additions (Table 4.1 must be updated in the report to match)
                "LOOKALIKE_DOMAIN": 3.0, "FIRST_TIME_SITE": 0.5, "DOUBLE_EXTENSION": 4.0,
                "ARCHIVE_HAS_EXECUTABLE": 3.0, "ARCHIVE_ENCRYPTED": 1.5,
                "PDF_ACTIVE_CONTENT": 2.5, "SCRIPT_FILE": 3.0}
    assert config.WEIGHTS == expected
