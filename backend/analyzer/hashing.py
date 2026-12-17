"""Streaming cryptographic and structural hashing utilities for static malware triage."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .models import HashDigest

CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming chunks


def human_size(size: int | float) -> str:
    """Format byte size into a human-readable string."""
    val = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0:
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def _try_ssdeep(filepath: Path) -> str:
    try:
        import ssdeep  # type: ignore

        return str(ssdeep.hash_from_file(str(filepath)))
    except ImportError:
        return "ssdeep not available"
    except Exception as exc:
        return f"error: {exc}"


def compute_file_hashes(
    filepath: str | Path,
    imphash: str | None = None,
    rich_header_sha256: str | None = None,
    include_ssdeep: bool = False,
) -> HashDigest:
    """Compute MD5, SHA-1, SHA-256, and SHA-512 digests in a single streaming pass."""
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {filepath}")

    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()

    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            sha512.update(chunk)

    file_size = path.stat().st_size
    ssdeep_val = _try_ssdeep(path) if include_ssdeep else None

    return HashDigest(
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        sha512=sha512.hexdigest(),
        imphash=imphash,
        rich_header_sha256=rich_header_sha256,
        ssdeep=ssdeep_val,
        file_size=file_size,
        file_size_human=human_size(file_size),
    )


def compute_bytes_sha256(data: bytes) -> str:
    """Compute SHA-256 hex digest for an in-memory buffer or binary section."""
    return hashlib.sha256(data).hexdigest()


def compute_bytes_md5(data: bytes) -> str:
    """Compute MD5 hex digest for an in-memory buffer or binary section."""
    return hashlib.md5(data).hexdigest()


def calculate_hashes(
    file_path: str | Path,
    imphash: str | None = None,
    rich_header_sha256: str | None = None,
) -> dict[str, Any]:
    """Return dictionary of cryptographic and fuzzy hashes for Web API responses."""
    digest = compute_file_hashes(
        file_path,
        imphash=imphash,
        rich_header_sha256=rich_header_sha256,
        include_ssdeep=True,
    )
    return {
        "md5": digest.md5,
        "sha1": digest.sha1,
        "sha256": digest.sha256,
        "sha512": digest.sha512,
        "imphash": digest.imphash,
        "rich_header_sha256": digest.rich_header_sha256,
        "ssdeep": digest.ssdeep,
        "file_size": digest.file_size,
        "file_size_human": digest.file_size_human,
    }
