r"""
Step 5: build the SAFE file test set.

    .venv\Scripts\python evaluation\build_file_set.py

Nothing in this set can run or do harm. The "risky" files only copy the TRICKS that real malware uses
(a program hidden behind a .pdf name, a ZIP with a program inside, a document with a macro part ...).
Where a trick needs "a program", the file holds a short placeholder that starts with "MZ" (the first two
letters of every Windows program) followed by filler bytes. It is not a real program and cannot run.

Output:
  evaluation/data/files/              the made-up test files (run this script again to re-create them)
  evaluation/data/files_manifest.csv  one row per item: should ThreatSift warn? which trick? why?

The manifest also lists two kinds of item that are NOT written to that folder:
  * normal files that come with Windows (Notepad, Calculator, a font, the wallpaper ...), read where they
    already are, to check that ThreatSift does not raise false alarms on real, harmless files;
  * the EICAR test file: the standard harmless "test virus" that every antivirus is built to detect, so
    security tools can be tested without real malware. It is only ever kept in memory (eicar_bytes),
    because Windows Defender would delete it from the disk.

The script always makes exactly the same bytes, and the manifest records each item's SHA-256, so anyone can
check that they are testing the same files.
"""
from __future__ import annotations

import csv
import hashlib
import io
import shutil
import zipfile
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
FIXED_DATE = (2026, 1, 1, 0, 0, 0)        # every ZIP member gets this date, so the bytes never change
RLO = "\u202e"                            # the hidden right-to-left mark (see "report...fdp.exe" below)

# Normal files that come with Windows. They are read where they are (not copied); ThreatSift should not warn.
WINDOWS_FILES = [
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\calc.exe",
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\explorer.exe",
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    r"C:\Windows\System32\msiexec.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\Fonts\arial.ttf",
    r"C:\Windows\Web\Wallpaper\Windows\img0.jpg",
    r"C:\Windows\Media\Alarm01.wav",
]


# --------------------------------------------------------------------------- building blocks
def fake_program() -> bytes:
    """Placeholder for a Windows program: 'MZ', filler and a note. It is not a real program and cannot run."""
    return b"MZ" + b"\x90" * 62 + b"ThreatSift test file. Harmless: this is not a real program." + b"\x00" * 400


def packed_looking_program() -> bytes:
    """Like fake_program, but the rest looks random, as a packed (compressed or encrypted) program does.

    The "random" bytes are the SHA-256 fingerprints of the numbers 0, 1, 2, ... so they are the same every time.
    """
    filler = bytearray()
    number = 0
    while len(filler) < 200_000:
        filler += hashlib.sha256(str(number).encode()).digest()
        number += 1
    return b"MZ" + b"\x90" * 62 + bytes(filler[:200_000])


def make_zip(members: list[tuple[str, bytes]], password_flag: bool = False) -> bytes:
    """A ZIP file holding the given (name, content) members, stored without compression.

    password_flag=True marks every member as password-protected: it sets the "encrypted" bit in each
    member's headers without really encrypting anything. That bit is what Windows, 7-Zip and ThreatSift
    read. (tests/test_archive.py makes its test ZIPs the same way.)
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, content in members:
            zf.writestr(zipfile.ZipInfo(name, date_time=FIXED_DATE), content)
    data = bytearray(buffer.getvalue())
    if password_flag:
        # Each member has a local header (starts PK 3 4, flag byte 6 bytes in) and a central header
        # (starts PK 1 2, flag byte 8 bytes in). The lowest bit of the flag byte (value 1) means "encrypted".
        for signature, flag_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            position = data.find(signature)
            while position != -1:
                data[position + flag_offset] |= 0x01
                position = data.find(signature, position + 4)
    return bytes(data)


def simple_pdf(text: str) -> bytes:
    """A real one-page PDF that shows one line of text.

    A PDF is a list of numbered objects (catalogue, page list, page, text, font) followed by a table ("xref")
    giving the byte position where each object starts, so the code records those positions as it writes.
    """
    content = f"BT /F1 20 Tf 72 760 Td ({text}) Tj ET".encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(content)} >>\nstream\n".encode("ascii") + content + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    starts = []
    for number, body in enumerate(objects, start=1):
        starts.append(len(pdf))
        pdf += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_start = len(pdf)
    pdf += f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    pdf += b"0000000000 65535 f \n"
    for start in starts:
        pdf += f"{start:010d} 00000 n \n".encode("ascii")
    pdf += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode("ascii")
    return bytes(pdf)


def picture(extension: str) -> bytes:
    """A small one-colour picture in the given format ('.jpg' or '.png'), made with OpenCV."""
    import cv2
    import numpy
    image = numpy.full((120, 160, 3), (200, 150, 60), dtype=numpy.uint8)     # 160 x 120 pixels
    ok, encoded = cv2.imencode(extension, image)
    if not ok:
        raise RuntimeError(f"OpenCV could not make a {extension} picture")
    return encoded.tobytes()


def word_document(text: str, with_macro_part: bool = False) -> bytes:
    """A real Word document: a .docx is a ZIP of three XML parts.

    with_macro_part=True adds 'word/vbaProject.bin', the part where Word keeps macros. Here it only holds
    placeholder bytes (no real macro), so Word itself would refuse to open that file.
    """
    parts = [
        ("[Content_Types].xml",
         '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/xml"/>'
         '<Override PartName="/word/document.xml" ContentType="application/'
         'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),
        ("_rels/.rels",
         '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
         'officeDocument" Target="word/document.xml"/></Relationships>'),
        ("word/document.xml",
         '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         f'<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>'),
    ]
    members = [(name, xml.encode("utf-8")) for name, xml in parts]
    if with_macro_part:
        members.append(("word/vbaProject.bin", b"placeholder, not a real macro"))
    return make_zip(members)


def excel_with_macro_part() -> bytes:
    """Only the parts ThreatSift looks at in a macro workbook (.xlsm): not a working workbook, no real macro."""
    return make_zip([("[Content_Types].xml", b"<Types/>"), ("xl/workbook.xml", b"<workbook/>"),
                     ("xl/vbaProject.bin", b"placeholder, not a real macro")])


def old_word_with_macro() -> bytes:
    """An old-style Office (.doc) header, then the name '_VBA_PROJECT', the stream where old Office files keep
    macros. Placeholder only: not a working document and no real macro."""
    return b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 512 + "_VBA_PROJECT".encode("utf-16-le")


def eicar_bytes() -> bytes:
    """The EICAR test file (68 characters, published by EICAR for testing antivirus software).

    It is written in two halves here so that antivirus does not flag this script itself, and the halves are
    only ever joined in memory: the test file is never saved to disk.
    """
    first_half = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    second_half = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    return (first_half + second_half).encode("ascii")


# --------------------------------------------------------------------------- the test set
def made_files() -> list[dict]:
    """Every file this script writes, with the expected answer and the reason for it."""
    def item(name, content, should_warn, trick, why):
        group = "trick (made here)" if should_warn else "normal (made here)"
        return {"name": name, "content": content, "should_warn": should_warn, "group": group,
                "trick": trick, "why": why}

    return [
        # ---- normal files: ThreatSift should NOT warn ----------------------------------------
        item("report.pdf", simple_pdf("Quarterly report"), False, "", "A normal one-page PDF."),
        item("photo.jpg", picture(".jpg"), False, "", "A normal JPEG photo."),
        item("diagram.png", picture(".png"), False, "", "A normal PNG picture."),
        item("letter.docx", word_document("Meeting notes for Monday."), False, "",
             "A normal Word document without macros."),
        item("notes.txt", b"Shopping list: rice, eggs, milk.\r\n", False, "", "Plain text."),
        item("contacts.csv", b"name,phone\r\nAli,000-0000000\r\n", False, "", "A normal spreadsheet export."),
        item("page.html", b"<!doctype html><title>Hello</title><p>Hello from a saved web page.</p>\r\n", False, "",
             "A normal saved web page."),
        item("holiday_photos.zip", make_zip([("photo1.jpg", picture(".jpg")), ("notes.txt", b"Day 1: beach.")]),
             False, "", "A normal ZIP of photos and notes."),
        # ---- tricks: ThreatSift SHOULD warn ---------------------------------------------------
        item("invoice.pdf.exe", fake_program(), True, "double extension",
             "A program named to look like a PDF: Windows often hides the last '.exe'."),
        item("photo.jpg.scr", fake_program(), True, "double extension",
             "A screensaver program (.scr runs like .exe) named to look like a photo."),
        item("report" + RLO + "fdp.exe", fake_program(), True, "hidden right-to-left mark",
             "Shows on screen as 'reportexe.pdf': a hidden character reverses the end of the name."),
        item("statement.pdf", fake_program(), True, "wrong extension",
             "Named .pdf, but the content is a program."),
        item("document.docx", fake_program(), True, "wrong extension",
             "Named .docx, but the content is a program."),
        item("setup.exe", packed_looking_program(), True, "packed program",
             "A program whose content looks random, as packed malware does to hide from scanners."),
        item("invoice.zip", make_zip([("invoice.pdf.exe", fake_program())]), True, "program inside ZIP",
             "A ZIP holding a program with a double extension."),
        item("documents.zip", make_zip([("report.pdf", fake_program())]), True, "program inside ZIP",
             "A ZIP holding a program disguised as report.pdf (found by its first bytes)."),
        item("payment.zip", make_zip([("payment.exe", fake_program())], password_flag=True), True,
             "password-protected ZIP", "A password-protected ZIP holding a program; scanners cannot look inside."),
        item("form.docm", word_document("Please click Enable Content.", with_macro_part=True), True,
             "macro document", "A Word document with a macro part (macros are a common way to deliver malware)."),
        item("budget.xlsm", excel_with_macro_part(), True, "macro document",
             "An Excel workbook with a macro part."),
        item("salary_slip.doc", old_word_with_macro(), True, "macro document",
             "An old-style Word document with a macro stream."),
    ]


def eicar_items() -> list[dict]:
    """The EICAR test file under two names. Kept in memory only (see eicar_bytes)."""
    group = "test virus (EICAR)"
    return [
        {"name": "eicar.com", "content": eicar_bytes(), "should_warn": True, "group": group,
         "trick": "known test virus", "why": "The standard antivirus test file under its usual name."},
        {"name": "eicar.txt", "content": eicar_bytes(), "should_warn": True, "group": group,
         "trick": "known test virus, innocent name",
         "why": "The same test file named as plain text: only its content (its hash) shows what it is."},
    ]


def manifest_row(item: dict, location: str) -> dict:
    return {"name": item["name"], "should_warn": "yes" if item["should_warn"] else "no", "group": item["group"],
            "trick": item["trick"], "why": item["why"], "location": location, "size_bytes": len(item["content"]),
            "sha256": hashlib.sha256(item["content"]).hexdigest()}


def build(data_dir: Path = DATA_DIR) -> list[dict]:
    """Write the made-up files to data_dir/files and the manifest to data_dir/files_manifest.csv."""
    files_dir = data_dir / "files"
    if files_dir.exists():
        shutil.rmtree(files_dir)            # start clean, so no old test file is left behind
    files_dir.mkdir(parents=True)

    rows = []
    for item in made_files():
        (files_dir / item["name"]).write_bytes(item["content"])
        rows.append(manifest_row(item, location=f"files/{item['name']}"))
    for path in WINDOWS_FILES:
        p = Path(path)
        if not p.is_file():
            print(f"Not on this PC, left out: {path}")
            continue
        windows_item = {"name": p.name, "content": p.read_bytes(), "should_warn": False,
                        "group": "normal (Windows)", "trick": "", "why": "A normal file that comes with Windows."}
        rows.append(manifest_row(windows_item, location=path))
    for item in eicar_items():
        rows.append(manifest_row(item, location="memory"))

    # utf-8-sig so Excel shows the special characters correctly
    with (data_dir / "files_manifest.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return rows


if __name__ == "__main__":
    made = build()
    warn = sum(r["should_warn"] == "yes" for r in made)
    print(f"Manifest: {len(made)} items ({warn} should warn, {len(made) - warn} should not).")
    print(f"Files written to {DATA_DIR / 'files'}; manifest {DATA_DIR / 'files_manifest.csv'}")
