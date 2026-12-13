"""Feature 4: look inside ZIP files without extracting, and the double-extension trick."""
import io
import zipfile

import pytest

from threatsift.file_analysis import FileAnalysisService, double_extension


def make_zip(members, encrypt=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members:
            zf.writestr(name, data)
    data = bytearray(buf.getvalue())
    if encrypt:   # set the "encrypted" bit in every local and central header (content is not really encrypted)
        for sig, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = data.find(sig)
            while i != -1:
                data[i + offset] |= 0x1
                i = data.find(sig, i + 4)
    return bytes(data)


def names(data, filename):
    inds, facts = FileAnalysisService().analyse(data, filename)
    return {i.name for i in inds}, facts


@pytest.mark.parametrize("name,trick", [("invoice.pdf.exe", ".pdf.exe"), ("photo.jpg.scr", ".jpg.scr"),
                                        ("report‮fdp.exe", "hidden right-to-left mark"),
                                        ("setup.exe", ""), ("my.report.pdf", ""), ("archive.tar.gz", "")])
def test_double_extension(name, trick):
    assert double_extension(name) == trick


def test_clean_zip_is_listed_without_warnings():
    found, facts = names(make_zip([("a.jpg", b"\xff\xd8\xff.."), ("notes.txt", b"hi")]), "photos.zip")
    assert found == set()
    assert facts.archive["count"] == 2 and not facts.archive["encrypted"]


def test_zip_with_program_inside():
    found, facts = names(make_zip([("invoice.pdf.exe", b"MZ\x90\x00...")]), "invoice.zip")
    assert {"ARCHIVE_HAS_EXECUTABLE", "DOUBLE_EXTENSION"} <= found
    assert "runs when opened" in facts.archive["entries"][0]["flags"]


def test_program_disguised_by_name_inside_zip_is_found_by_its_bytes():
    found, _ = names(make_zip([("report.pdf", b"MZ\x90\x00program")]), "docs.zip")
    assert "ARCHIVE_HAS_EXECUTABLE" in found


def test_password_protected_zip():
    found, facts = names(make_zip([("secret.docx", b"x")], encrypt=True), "statement.zip")
    assert "ARCHIVE_ENCRYPTED" in found and facts.archive["encrypted"]


def test_office_documents_are_not_treated_as_archives():
    _, facts = names(make_zip([("word/document.xml", b"<w/>")]), "letter.docx")
    assert facts.archive is None


def test_damaged_zip_does_not_crash():
    found, facts = names(b"PK\x03\x04" + b"\x00" * 40, "broken.zip")
    assert facts.archive is None and any("damaged" in n for n in facts.notes)
