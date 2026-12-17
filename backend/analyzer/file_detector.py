"""Read-only file loading, magic byte / MIME detection, and Shannon entropy analysis.

All operations strictly read file bytes without ever executing, loading into OS
dynamic loaders, or modifying target artifacts.
"""

from __future__ import annotations

import math
import os
import stat
from collections import Counter
from pathlib import Path
from typing import Any

from .models import FileMetadata

DEFAULT_MAX_ANALYSIS_BYTES = 100 * 1024 * 1024  # 100 MiB memory cap for deep parsing

_SHEBANG_MAP = {
    b"python": ("Script/Python", "Python script (shebang)"),
    b"bash": ("Script/Shell", "Bourne-Again shell script (shebang)"),
    b"sh": ("Script/Shell", "POSIX shell script (shebang)"),
    b"perl": ("Script/Perl", "Perl script (shebang)"),
    b"ruby": ("Script/Ruby", "Ruby script (shebang)"),
    b"pwsh": ("Script/PowerShell", "PowerShell script (shebang)"),
}

EXTENSION_MAP = {
    ".ps1": "PowerShell Script",
    ".vbs": "VBScript",
    ".js": "JavaScript",
    ".jse": "Encoded JavaScript",
    ".py": "Python Script",
    ".bat": "Batch Script",
    ".cmd": "Command Script",
    ".sh": "Shell Script",
    ".hta": "HTML Application",
    ".lnk": "Windows Shortcut",
    ".exe": "PE Executable",
    ".dll": "PE DLL",
    ".sys": "Windows Driver",
    ".elf": "ELF Binary",
    ".so": "ELF Shared Object",
    ".jar": "Java Archive",
    ".class": "Java Class",
    ".swf": "Flash File",
    ".doc": "Word Document",
    ".xls": "Excel Spreadsheet",
    ".ppt": "PowerPoint",
    ".docx": "Word (OOXML)",
    ".xlsx": "Excel (OOXML)",
    ".pdf": "PDF Document",
    ".zip": "ZIP Archive",
    ".rar": "RAR Archive",
    ".7z": "7-Zip Archive",
    ".gz": "GZIP Archive",
}


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def entropy_flag(entropy: float) -> str:
    """Categorize Shannon entropy level."""
    if entropy < 1.0:
        return "very_low"
    if entropy < 5.0:
        return "normal"
    if entropy < 7.0:
        return "elevated"
    return "high_packed_or_encrypted"


def sliding_window_entropy(
    data: bytes,
    window_size: int = 1024,
    step: int = 512,
    high_threshold: float = 7.0,
    max_windows: int = 4096,
) -> tuple[float, int]:
    """Compute max sliding-window entropy and count of high-entropy blocks."""
    if not data:
        return 0.0, 0
    if len(data) <= window_size:
        ent = shannon_entropy(data)
        return ent, 1 if ent >= high_threshold else 0

    total_possible = max(1, (len(data) - window_size) // step + 1)
    effective_step = step
    if total_possible > max_windows:
        effective_step = max(step, (len(data) - window_size) // max_windows)

    max_ent = 0.0
    high_count = 0
    for offset in range(0, len(data) - window_size + 1, effective_step):
        ent = shannon_entropy(data[offset : offset + window_size])
        if ent > max_ent:
            max_ent = ent
        if ent >= high_threshold:
            high_count += 1
    return round(max_ent, 4), high_count


def identify_magic(data: bytes, filename: str = "") -> tuple[str, str]:
    """Identify binary or script format solely from magic bytes and structure."""
    if not data:
        return "Empty", "Empty 0-byte file"

    if data.startswith(b"\x7fELF"):
        elf_class = "64-bit" if len(data) > 4 and data[4] == 2 else "32-bit"
        return "ELF", f"ELF {elf_class} executable/shared object"

    if data[:2] == b"MZ":
        if len(data) >= 0x40:
            e_lfanew = int.from_bytes(data[0x3C:0x40], "little", signed=False)
            if 0 < e_lfanew <= len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                return "PE", "Portable Executable (Windows PE32/PE32+)"
        return "DOS/MZ", "DOS MZ binary or malformed PE"

    macho_magics = {
        b"\xfe\xed\xfa\xce": "Mach-O 32-bit BE",
        b"\xfe\xed\xfa\xcf": "Mach-O 64-bit BE",
        b"\xce\xfa\xed\xfe": "Mach-O 32-bit LE",
        b"\xcf\xfa\xed\xfe": "Mach-O 64-bit LE",
        b"\xca\xfe\xba\xbe": "Mach-O Universal/Fat Binary",
    }
    if data[:4] in macho_magics:
        return "Mach-O", macho_magics[data[:4]]

    if data.startswith(b"PK\x03\x04"):
        return "ZIP", "ZIP archive (or OOXML/JAR/APK container)"
    if data.startswith(b"%PDF-"):
        return "PDF", "PDF document"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") or data.startswith(b"\xd0\xcf\x11\xe0"):
        return "OLE2", "Microsoft OLE2 Compound Document"
    if data.startswith(b"\x1f\x8b"):
        return "GZIP", "GZIP compressed stream"
    if data.startswith(b"BZh"):
        return "BZIP2", "BZIP2 compressed stream"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "XZ", "XZ compressed stream"
    if data.startswith(b"Rar!"):
        return "RAR", "RAR archive"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7Z", "7-Zip archive"

    if data.startswith(b"#!"):
        first_line = data[:128].splitlines()[0].lower()
        for key, (ftype, desc) in _SHEBANG_MAP.items():
            if key in first_line:
                return ftype, desc
        return "Script", "Executable script with shebang"

    ext = Path(filename).suffix.lower()
    head_text = data[:4096]
    printable_ratio = sum(1 for b in head_text if 9 <= b <= 13 or 32 <= b <= 126) / len(head_text)
    if printable_ratio >= 0.85:
        lowered = head_text.lower()
        if ext == ".ps1" or any(
            tok in lowered
            for tok in (b"invoke-expression", b"-encodedcommand", b"param(", b"new-object")
        ):
            return "Script/PowerShell", "PowerShell script"
        if ext in {".bat", ".cmd"} or b"@echo off" in lowered:
            return "Script/Batch", "Windows batch script"
        if ext == ".vbs" or b"wscript.shell" in lowered or b"createobject(" in lowered:
            return "Script/VBScript", "VBScript file"
        if ext == ".sh":
            return "Script/Shell", "Shell script"
        if ext == ".py":
            return "Script/Python", "Python source script"
        if ext in {".js", ".jse"}:
            return "Script/JavaScript", "JavaScript source script"
        if ext == ".hta":
            return "Script/HTA", "HTML Application"
        return "Text", "Plaintext / ASCII data"

    return "Unknown", "Unrecognized binary data"


def _detect_mime(resolved_path: Path, fallback_desc: str) -> tuple[str, str]:
    """Query libmagic MIME type and description safely if python-magic is available."""
    try:
        import magic as libmagic

        mime_type = libmagic.from_file(str(resolved_path), mime=True) or "unknown"
        magic_desc = libmagic.from_file(str(resolved_path)) or fallback_desc
        return mime_type, magic_desc
    except Exception:
        return "unknown", fallback_desc


def safe_read_artifact(
    target_path: str | Path,
    max_analysis_bytes: int = DEFAULT_MAX_ANALYSIS_BYTES,
) -> tuple[FileMetadata, bytes]:
    """Safely validate and read an artifact in read-only binary mode.

    Raises ValueError or FileNotFoundError if the target is missing, a directory,
    or a special non-regular file (device, socket, FIFO).
    """
    path = Path(target_path)
    if not path.exists():
        raise FileNotFoundError(f"Target file does not exist: {path}")

    lstat_res = path.lstat()
    is_symlink = stat.S_ISLNK(lstat_res.st_mode)
    resolved = path.resolve(strict=True)
    rstat_res = resolved.stat()

    if not stat.S_ISREG(rstat_res.st_mode):
        raise ValueError(f"Refusing non-regular file target: {path}")

    size_bytes = rstat_res.st_size
    truncated = size_bytes > max_analysis_bytes
    read_limit = max_analysis_bytes if truncated else size_bytes

    # Open strictly read-only without executing or locking exclusively.
    with open(resolved, "rb") as handle:
        data = handle.read(read_limit)

    file_type, magic_desc = identify_magic(data, filename=path.name)
    mime_type, libmagic_desc = _detect_mime(resolved, magic_desc)
    if magic_desc == "Unrecognized binary data" and libmagic_desc != magic_desc:
        magic_desc = libmagic_desc

    overall_ent = shannon_entropy(data)
    max_win_ent, high_win_cnt = sliding_window_entropy(data)
    ext = path.suffix.lower()

    metadata = FileMetadata(
        filename=path.name,
        filepath=os.fspath(path),
        resolved_path=os.fspath(resolved),
        size_bytes=size_bytes,
        file_type=file_type,
        magic_description=magic_desc,
        magic_hex=data[:16].hex(" ").upper(),
        overall_entropy=overall_ent,
        max_window_entropy=max_win_ent,
        high_entropy_windows=high_win_cnt,
        is_symlink=is_symlink,
        truncated_for_analysis=truncated,
        analysis_bytes_read=len(data),
        mime_type=mime_type,
        extension=ext,
        extension_type=EXTENSION_MAP.get(ext, "Unknown extension"),
    )
    return metadata, data


def detect_file_type(file_path: str | Path, max_analysis_bytes: int = DEFAULT_MAX_ANALYSIS_BYTES) -> dict[str, Any]:
    """Compatibility wrapper returning legacy file_info dictionary plus enhanced metrics."""
    meta, _ = safe_read_artifact(file_path, max_analysis_bytes=max_analysis_bytes)
    return {
        "name": meta.filename,
        "magic_type": meta.file_type,
        "mime_type": meta.mime_type,
        "magic_description": meta.magic_description,
        "extension": meta.extension,
        "extension_type": meta.extension_type,
        "header_hex": meta.magic_hex,
        "overall_entropy": meta.overall_entropy,
        "max_window_entropy": meta.max_window_entropy,
        "high_entropy_windows": meta.high_entropy_windows,
        "truncated_for_analysis": meta.truncated_for_analysis,
        "analysis_bytes_read": meta.analysis_bytes_read,
        "is_pe": meta.file_type in {"PE", "DOS/MZ"},
        "is_elf": meta.file_type == "ELF",
        "is_script": meta.file_type.startswith("Script")
        or meta.extension in {".ps1", ".vbs", ".js", ".jse", ".py", ".bat", ".cmd", ".sh", ".hta"},
        "is_document": meta.file_type in {"PDF", "OLE2"}
        or meta.extension in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt"},
        "is_archive": meta.file_type in {"ZIP", "GZIP", "BZIP2", "XZ", "RAR", "7Z"},
    }
