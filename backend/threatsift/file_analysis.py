"""
FileAnalysisService: static checks on a file's bytes.

The file is read, never executed (report FR05). Checks:
  1. EXT_MISMATCH   - the real type (from magic bytes) does not match the extension
  2. ENTROPY_HIGH   - an executable whose bytes look packed/encrypted (> 7.2 bits/byte)
  3. OLE2_MACRO_PRESENT - an Office document that contains VBA macros
  4. DOUBLE_EXTENSION - a name like "invoice.pdf.exe", or a hidden right-to-left character (FYP2)
  5. ZIP inspection without extracting: ARCHIVE_HAS_EXECUTABLE, ARCHIVE_ENCRYPTED, and
     DOUBLE_EXTENSION for files inside the archive (FYP2)
  6. PDF_ACTIVE_CONTENT - a PDF with JavaScript, a "launch a program" action or a hidden file inside (9 Dec 2026)
  7. SCRIPT_FILE - a script or shortcut that runs as soon as it is opened (.js, .vbs, .ps1, .bat, .lnk ...)
"""
from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import config
from .indicators import Indicator, make


@dataclass(frozen=True)
class Signature:
    name: str
    magic: bytes
    category: str              # executable | archive | office | pdf | image | media
    extensions: frozenset[str]
    offset: int = 0


SIGNATURES = [
    Signature("Windows executable (PE)", b"MZ", "executable",
              frozenset({".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".msi", ".efi", ".drv"})),
    Signature("Linux executable (ELF)", b"\x7fELF", "executable", frozenset({"", ".elf", ".so", ".o", ".bin"})),
    Signature("macOS executable (Mach-O)", b"\xcf\xfa\xed\xfe", "executable", frozenset({"", ".dylib", ".bundle"})),
    Signature("macOS executable (Mach-O)", b"\xca\xfe\xba\xbe", "executable", frozenset({"", ".dylib", ".class"})),
    Signature("Legacy Office document (OLE2)", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "office",
              frozenset({".doc", ".xls", ".ppt", ".msg", ".msi", ".pub", ".vsd", ".dot", ".xlt"})),
    Signature("ZIP container", b"PK\x03\x04", "archive",
              frozenset({".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar", ".apk",
                         ".odt", ".ods", ".odp", ".epub", ".vsdx", ".xpi", ".crx"})),
    Signature("ZIP container (empty)", b"PK\x05\x06", "archive", frozenset({".zip"})),
    Signature("RAR archive", b"Rar!\x1a\x07", "archive", frozenset({".rar"})),
    Signature("7-Zip archive", b"7z\xbc\xaf\x27\x1c", "archive", frozenset({".7z"})),
    Signature("GZIP archive", b"\x1f\x8b", "archive", frozenset({".gz", ".tgz"})),
    Signature("PDF document", b"%PDF-", "pdf", frozenset({".pdf"})),
    Signature("PNG image", b"\x89PNG\r\n\x1a\n", "image", frozenset({".png"})),
    Signature("JPEG image", b"\xff\xd8\xff", "image", frozenset({".jpg", ".jpeg", ".jfif"})),
    Signature("GIF image", b"GIF8", "image", frozenset({".gif"})),
    Signature("MP4/MOV video", b"ftyp", "media", frozenset({".mp4", ".m4a", ".m4v", ".mov", ".3gp"}), offset=4),
    Signature("MP3 audio", b"ID3", "media", frozenset({".mp3"})),
    Signature("ISO disk image", b"CD001", "archive", frozenset({".iso"}), offset=0x8001),
]

# Extensions that promise a binary format. If a file carries one of these but has
# none of the expected magic bytes (e.g. a script renamed to .pdf), that is a mismatch too.
BINARY_EXTENSIONS = set().union(*(s.extensions for s in SIGNATURES)) - {"", ".bin", ".o"}

# Things that run when double-clicked: programs, scripts, shortcuts, installers, disk images.
RUNNABLE_EXTENSIONS = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
                       ".wsf", ".wsh", ".hta", ".msi", ".lnk", ".dll", ".cpl", ".jar", ".reg", ".iso", ".img",
                       ".vhd", ".vhdx", ".appx", ".msix", ".url"}
# Names people trust; a runnable file pretending to be one of these is the double-extension trick.
DECOY_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv", ".jpg",
                    ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".mov", ".zip", ".rar", ".html", ".htm"}
# ZIP-based formats that are not archives the user opens (Office documents, Android apps, ...).
ZIP_DOCUMENTS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".epub", ".vsdx",
                 ".xpi", ".crx", ".apk", ".jar"}
# Scripts and shortcuts: Windows runs them as soon as they are double-clicked. People almost never need to receive
# one by email or download, so the file itself is a warning sign (SCRIPT_FILE).
SCRIPT_EXTENSIONS = {".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".bat", ".cmd", ".hta", ".lnk", ".reg"}
# Words inside a PDF that mean "run something" (the same names Didier Stevens' pdfid tool counts):
PDF_ACTIVE_WORDS = {"/JavaScript": "JavaScript", "/JS": "JavaScript", "/Launch": "starts a program",
                    "/EmbeddedFile": "a hidden file inside", "/RichMedia": "Flash/media that can run code"}
PDF_AUTO_WORDS = {"/OpenAction", "/AA"}       # "do this as soon as the PDF opens" (harmless alone, e.g. go to page 1)
RTLO = "\u202e"          # right-to-left override: "invoice\u202efdp.exe" displays as "invoiceexe.pdf"
ARCHIVE_LIST_LIMIT = 200
ARCHIVE_PEEK_LIMIT = 100  # members whose first bytes are checked (4 bytes each; nothing is extracted)


def double_extension(name: str) -> str:
    """'invoice.pdf.exe' -> '.pdf.exe'; a right-to-left override character -> 'hidden right-to-left mark'."""
    if RTLO in name:
        return "hidden right-to-left mark"
    suffixes = [s.lower() for s in Path(name.replace("\\", "/")).suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in RUNNABLE_EXTENSIONS and suffixes[-2] in DECOY_EXTENSIONS:
        return "".join(suffixes[-2:])
    return ""


@dataclass
class FileFacts:
    """File facts sent with the scan result (type, size, hash, ZIP contents)."""
    filename: str
    size: int
    sha256: str
    extension: str
    detected_type: str
    category: str
    entropy: float | None = None
    notes: list[str] = field(default_factory=list)
    archive: dict | None = None          # ZIP contents (names and warnings, nothing extracted)

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class FileTooLarge(ValueError):
    pass


def pdf_active_content(data: bytes) -> tuple[list[str], bool]:
    """Which "run something" words a PDF contains, and whether it acts as soon as it opens.

    PDF names may hide letters as #hex (/J#61vaScript = /JavaScript), so every name is decoded first, as pdfid
    does. Limitation: names inside compressed object streams are not seen (nothing is decompressed).
    """
    found, auto = [], False
    for raw in re.findall(rb"/[A-Za-z0-9#]+", data):
        name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), raw).decode("latin-1")
        if name in PDF_ACTIVE_WORDS and PDF_ACTIVE_WORDS[name] not in found:
            found.append(PDF_ACTIVE_WORDS[name])
        auto = auto or name in PDF_AUTO_WORDS
    return found, auto


def shannon_entropy(data: bytes) -> float:
    """Bits of information per byte, 0 (all the same) to 8 (perfectly random)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def detect(data: bytes) -> Signature | None:
    for sig in SIGNATURES:
        if data[sig.offset: sig.offset + len(sig.magic)] == sig.magic:
            return sig
    return None


def extension_of(filename: str) -> str:
    return Path(filename).suffix.lower()


class FileAnalysisService:

    def analyse(self, data: bytes, filename: str) -> tuple[list[Indicator], FileFacts]:
        if len(data) > config.MAX_FILE_BYTES:
            raise FileTooLarge(f"File is larger than {config.MAX_FILE_BYTES // (1024 * 1024)} MB (NFR08).")

        ext = extension_of(filename)
        sig = detect(data)
        facts = FileFacts(
            filename=Path(filename).name, size=len(data), sha256=hashlib.sha256(data).hexdigest(),
            extension=ext or "(none)", detected_type=sig.name if sig else "Unknown / plain data",
            category=sig.category if sig else "unknown",
        )
        found: list[Indicator] = []

        # 1. Extension mismatch -------------------------------------------------
        if sig and ext and ext not in sig.extensions:
            found.append(make("EXT_MISMATCH", "File",
                              f"The file is named '{ext}' but its content is really a {sig.name}. Disguising a "
                              "file's type is a common way to trick people into opening malware.",
                              f"{ext} vs {sig.name}"))
        elif not sig and ext in BINARY_EXTENSIONS:
            found.append(make("EXT_MISMATCH", "File",
                              f"The file is named '{ext}' but does not contain the structure of a real "
                              f"{ext} file. It may be a different kind of file in disguise.", f"{ext} without signature"))

        # 2. Type-conditional entropy (only executables) ----------------------------
        # Archives, Office files, images and media are compressed by design, so high
        # entropy is normal for them and is NOT counted (report Section 4.4.2).
        if sig and sig.category == "executable":
            facts.entropy = round(shannon_entropy(data), 3)
            if facts.entropy > config.ENTROPY_LIMIT:
                found.append(make("ENTROPY_HIGH", "File",
                                  f"This program's contents look packed or encrypted (randomness "
                                  f"{facts.entropy:.2f} of 8). Malware often packs itself to hide from scanners.",
                                  f"{facts.entropy:.2f}"))
        else:
            facts.entropy = round(shannon_entropy(data), 3)
            facts.notes.append("Entropy is shown for information only; it is not scored for this file type.")

        # 4. Double extension / hidden right-to-left mark in the file's own name ----------
        trick = double_extension(filename)
        if trick:
            found.append(make("DOUBLE_EXTENSION", "File",
                              f"The file name hides its real type ({trick}). Windows often hides the last part "
                              "of a name, so 'invoice.pdf.exe' appears as 'invoice.pdf'.", trick))

        # 5. Look inside ZIP archives without extracting them ----------------------
        if sig and sig.name.startswith("ZIP") and ext not in ZIP_DOCUMENTS:
            found += self._inspect_zip(data, facts, already_double=bool(trick))

        # 3. Office macros -----------------------------------------------------------
        macro_where = self._macro_location(data, sig)
        if macro_where:
            found.append(make("OLE2_MACRO_PRESENT", "File",
                              "This Office document contains macros (small programs that run when it is "
                              "opened). Macros are a common way to deliver malware.", macro_where))

        # 6. PDF with active content -------------------------------------------------
        if sig and sig.category == "pdf":
            active, auto = pdf_active_content(data)
            if active:
                when = (" It is set to run as soon as the PDF opens." if auto else "")
                found.append(make("PDF_ACTIVE_CONTENT", "File",
                                  f"This PDF contains {', '.join(active)}. Normal documents rarely need this; "
                                  f"harmful PDFs use it to run code or drop a program.{when}",
                                  ", ".join(active) + (" + runs when the PDF opens" if auto else "")))

        # 7. Scripts and shortcuts ------------------------------------------------------
        if ext in SCRIPT_EXTENSIONS:
            found.append(make("SCRIPT_FILE", "File",
                              f"This is a '{ext}' file: Windows runs it as soon as it is opened. Scam emails and "
                              "fake downloads often use scripts and shortcuts to install malware.", ext))
        return found, facts

    @staticmethod
    def _inspect_zip(data: bytes, facts: FileFacts, already_double: bool) -> list[Indicator]:
        """List the archive's contents and flag risky members. Only names and 4 bytes per member are read."""
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, ValueError):
            facts.notes.append("The archive is damaged and could not be listed.")
            return []
        found: list[Indicator] = []
        runnable, doubles, encrypted, entries = [], [], False, []
        with zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            for n, info in enumerate(infos):
                name = info.filename
                is_encrypted = bool(info.flag_bits & 0x1)
                encrypted |= is_encrypted
                flags = []
                ext = extension_of(name)
                if ext in RUNNABLE_EXTENSIONS:
                    flags.append("runs when opened"); runnable.append(name)
                elif n < ARCHIVE_PEEK_LIMIT and not is_encrypted:
                    try:
                        with zf.open(info) as fh:
                            head = fh.read(4)
                        if head[:2] == b"MZ":
                            flags.append(f"a program named {ext or 'without extension'}"); runnable.append(name)
                    except Exception:
                        pass
                trick = double_extension(name)
                if trick:
                    flags.append(f"hidden type {trick}"); doubles.append(name)
                if is_encrypted:
                    flags.append("password-protected")
                if len(entries) < ARCHIVE_LIST_LIMIT:
                    entries.append({"name": name, "size": info.file_size, "flags": flags})
        facts.archive = {"count": len(infos), "entries": entries, "encrypted": encrypted,
                         "truncated": len(infos) > ARCHIVE_LIST_LIMIT}
        if runnable:
            shown = ", ".join(Path(r).name for r in runnable[:3]) + (" ..." if len(runnable) > 3 else "")
            found.append(make("ARCHIVE_HAS_EXECUTABLE", "File",
                              f"The archive contains {len(runnable)} file(s) that run when opened ({shown}). "
                              "Malware is often sent inside a ZIP to get past email filters.", shown[:300]))
        if doubles and not already_double:
            found.append(make("DOUBLE_EXTENSION", "File",
                              f"A file inside the archive hides its real type ({Path(doubles[0]).name}).",
                              doubles[0][:300]))
        if encrypted:
            found.append(make("ARCHIVE_ENCRYPTED", "File",
                              "Part of the archive is password-protected, so no scanner can look inside it. "
                              "Attackers send the password in the message to get past security checks.",
                              "encrypted members"))
        return found

    @staticmethod
    def _macro_location(data: bytes, sig: Signature | None) -> str:
        if sig is None:
            return ""
        if sig.category == "office":  # legacy .doc/.xls: stream names are UTF-16 in the OLE2 directory
            for marker in ("_VBA_PROJECT", "VBA"):
                if marker.encode("utf-16-le") in data:
                    return f"OLE2 stream {marker}"
            if b"_VBA_PROJECT" in data:
                return "OLE2 stream _VBA_PROJECT"
        if sig.name.startswith("ZIP"):  # .docm/.xlsm: macros live in vbaProject.bin
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    for name in zf.namelist():
                        if name.lower().endswith("vbaproject.bin"):
                            return name
            except zipfile.BadZipFile:
                return ""
        return ""
