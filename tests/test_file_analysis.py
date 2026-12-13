import io
import os
import zipfile

import pytest

from threatsift import config
from threatsift.file_analysis import FileAnalysisService, FileTooLarge, shannon_entropy

svc = FileAnalysisService()


def names(data, filename):
    return {i.name for i in svc.analyse(data, filename)[0]}


def fake_pe(body: bytes) -> bytes:
    return b"MZ" + b"\x90" * 62 + body


def test_real_pdf_is_clean():
    assert names(b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF", "report.pdf") == set()


def test_exe_disguised_as_pdf():
    assert "EXT_MISMATCH" in names(fake_pe(b"\x00" * 100), "invoice_2026.pdf")


def test_script_renamed_to_pdf():
    assert "EXT_MISMATCH" in names(b"powershell -enc AAAA", "statement.pdf")


def test_plain_text_is_not_flagged():
    assert names(b"hello world", "notes.txt") == set()


def test_docx_zip_is_not_a_mismatch():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
    assert names(buf.getvalue(), "letter.docx") == set()


def test_packed_executable_has_high_entropy():
    assert "ENTROPY_HIGH" in names(fake_pe(os.urandom(200_000)), "setup.exe")


def test_normal_executable_has_low_entropy():
    assert "ENTROPY_HIGH" not in names(fake_pe(b"\x00\x01push ebp; mov ebp, esp" * 5000), "tool.exe")


def test_random_zip_is_not_scored_for_entropy():
    data = b"PK\x03\x04" + os.urandom(200_000)
    found, facts = svc.analyse(data, "photos.zip")
    assert "ENTROPY_HIGH" not in {i.name for i in found}
    assert facts.entropy > 7.2          # high, but expected for archives


def test_legacy_office_macro():
    data = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 512 + "_VBA_PROJECT".encode("utf-16-le")
    assert "OLE2_MACRO_PRESENT" in names(data, "salary_slip.doc")


def test_docm_macro():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/vbaProject.bin", b"\x00" * 10)
    assert "OLE2_MACRO_PRESENT" in names(buf.getvalue(), "form.docm")


def test_facts_include_hash_and_type():
    import hashlib
    _, facts = svc.analyse(b"%PDF-1.4", "a.pdf")
    assert facts.sha256 == hashlib.sha256(b"%PDF-1.4").hexdigest()
    assert facts.detected_type == "PDF document"


def test_size_limit():
    with pytest.raises(FileTooLarge):
        svc.analyse(b"\x00" * (config.MAX_FILE_BYTES + 1), "big.bin")


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0
    assert shannon_entropy(b"aaaa") == 0
    assert abs(shannon_entropy(bytes(range(256))) - 8.0) < 1e-9


# --- A. PDF active content (8 Dec 2026), keywords as in Didier Stevens' pdfid ---------------------------------
def pdf(body: bytes) -> bytes:
    return b"%PDF-1.7\n" + body + b"\n%%EOF"


def test_pdf_with_javascript_is_flagged_and_says_it_runs_on_opening():
    found = svc.analyse(pdf(b"1 0 obj<</OpenAction 2 0 R>>endobj 2 0 obj<</S/JavaScript/JS(app.alert(1))>>endobj"),
                        "invoice.pdf")[0]
    hit = [i for i in found if i.name == "PDF_ACTIVE_CONTENT"]
    assert hit and hit[0].weight == 2.5
    assert "JavaScript" in hit[0].evidence and "opens" in hit[0].description


def test_pdf_keyword_hidden_with_hex_letters_is_still_found():
    assert "PDF_ACTIVE_CONTENT" in names(pdf(b"<</S/J#61vaScript/JS(x)>>"), "a.pdf")     # #61 = "a"


def test_pdf_that_starts_a_program_or_hides_a_file_is_flagged():
    assert "PDF_ACTIVE_CONTENT" in names(pdf(b"<</S/Launch/F(cmd.exe)>>"), "a.pdf")
    assert "PDF_ACTIVE_CONTENT" in names(pdf(b"<</Type/EmbeddedFile/Length 10>>"), "a.pdf")


def test_pdf_that_only_opens_at_a_page_is_not_flagged():
    assert names(pdf(b"<</OpenAction[3 0 R/Fit]>>"), "manual.pdf") == set()


def test_only_real_pdfs_are_searched_for_pdf_keywords():
    assert "PDF_ACTIVE_CONTENT" not in names(b"how to use /JavaScript in a PDF", "notes.txt")


# --- B. Scripts and shortcuts that run when opened ------------------------------------------------------------
@pytest.mark.parametrize("filename", ["invoice.vbs", "RUN.BAT", "setup.ps1", "update.cmd", "payment.js",
                                      "page.hta", "Documents.lnk", "fix.reg", "job.wsf"])
def test_scripts_and_shortcuts_are_flagged(filename):
    found = [i for i in svc.analyse(b"echo hello", filename)[0] if i.name == "SCRIPT_FILE"]
    assert found and found[0].weight == 3.0


@pytest.mark.parametrize("filename", ["notes.txt", "page.html", "data.json", "photo.jpg", "readme"])
def test_ordinary_files_are_not_scripts(filename):
    assert "SCRIPT_FILE" not in names(b"hello", filename)
