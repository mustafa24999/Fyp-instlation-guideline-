"""Feature 5: QR code pictures. Skipped when OpenCV is not installed."""
import pytest

cv2 = pytest.importorskip("cv2")
np = pytest.importorskip("numpy")

from threatsift.qr import decode_qr, first_link  # noqa: E402


def qr_png(tmp_path, text, name="qr.png"):
    img = cv2.QRCodeEncoder.create().encode(text)            # OpenCV can also draw QR codes
    img = cv2.resize(img, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    path = tmp_path / name
    cv2.imencode(".png", img)[1].tofile(str(path))
    return path


def test_decode_reads_the_link(tmp_path):
    assert decode_qr(qr_png(tmp_path, "https://rnaybank2u.com.my/login")) == ["https://rnaybank2u.com.my/login"]


def test_first_link_ignores_plain_text():
    assert first_link(["hello", "http://a.example"]) == "http://a.example"
    assert first_link(["WIFI:S:home;;"]) is None


def test_scan_qr_scores_the_link(make_client, tmp_path):
    c = make_client()
    r = c.post("/scan/qr", json={"path": str(qr_png(tmp_path, "https://rnaybank2u.com.my/login"))}).json()
    assert r["target"] == "https://rnaybank2u.com.my/login"
    assert r["details"]["found_in_qr"] == "qr.png" and r["details"]["did_you_mean"] == "https://maybank2u.com.my"
    assert c.get("/history").json()[0]["source"] == "qr"


def test_picture_without_qr(make_client, tmp_path):
    p = tmp_path / "plain.png"
    cv2.imencode(".png", np.full((200, 200, 3), 255, np.uint8))[1].tofile(str(p))
    r = make_client().post("/scan/qr", json={"path": str(p)})
    assert r.status_code == 422 and "No QR code" in r.json()["detail"]


def test_qr_with_text_only(make_client, tmp_path):
    r = make_client().post("/scan/qr", json={"path": str(qr_png(tmp_path, "just some words"))})
    assert r.status_code == 422 and "not a web link" in r.json()["detail"]
