"""ELF (Executable and Linkable Format) Analyzer — Web API adapter backed by binary_inspector."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from .binary_inspector import inspect_elf_detailed


def analyze_elf(file_path: str | Path) -> dict[str, Any]:
    """Static ELF analysis returning unified Web API dictionary."""
    data = Path(file_path).read_bytes()
    inspection, extra = inspect_elf_detailed(data)

    if extra.get("fallback_used"):
        return {
            "error": extra.get("error", "Malformed ELF header"),
            "fallback_inspection": asdict(inspection),
            "overall_entropy": extra.get("overall_entropy", 0.0),
            "entropy_assessment": extra.get("entropy_assessment", "normal"),
        }

    sections = [
        {
            "name": s.name,
            "type": s.section_type or "",
            "address": s.virtual_address,
            "size": s.virtual_size,
            "raw_size": s.raw_size,
            "offset": hex(s.raw_offset),
            "permissions": s.permissions,
            "sha256": s.sha256,
            "entropy": s.entropy,
            "entropy_flag": "high_packed_or_encrypted" if s.entropy >= 7.0 else ("elevated" if s.entropy >= 5.0 else "normal"),
            "anomalies": s.anomalies,
        }
        for s in inspection.sections
    ]

    overall_entropy = extra.get("overall_entropy", 0.0)
    suspicious_symbols = extra.get("suspicious_symbols", [])

    high_ent_secs = [s["name"] for s in sections if s["entropy"] >= 7.0]

    return {
        "architecture": inspection.architecture,
        "bitness": inspection.bitness,
        "endianness": inspection.endianness,
        "binary_subtype": inspection.binary_subtype,
        "is_pie": inspection.is_pie,
        "interpreter": inspection.interpreter,
        "build_id": inspection.build_id,
        "rpath_runpath": inspection.rpath_runpath,
        "security_mitigations": inspection.security_mitigations,
        "elf_header": extra["elf_header"],
        "sections": sections,
        "segments": inspection.segments,
        "dynamic_libraries": extra.get("dynamic_libraries", []),
        "imports": [{"library": imp.library, "functions": imp.functions} for imp in inspection.imports],
        "exports": inspection.exports,
        "symbols_count": extra.get("symbols_count", 0),
        "symbols_sample": extra.get("symbols_sample", []),
        "suspicious_symbols": suspicious_symbols,
        "capabilities": [asdict(c) for c in inspection.capabilities],
        "anomalies": inspection.anomalies,
        "parse_warnings": inspection.parse_warnings,
        "overall_entropy": overall_entropy,
        "entropy_assessment": extra["entropy_assessment"],
        "elf_indicators": {
            "has_suspicious_symbols": len(suspicious_symbols) > 0,
            "suspicious_symbol_count": len(suspicious_symbols),
            "packed_or_encrypted": overall_entropy >= 7.0 or len(high_ent_secs) > 0,
            "is_pie": bool(inspection.is_pie),
            "nx_stack": inspection.security_mitigations.get("NX_STACK", False),
            "dynamic_libs": extra.get("dynamic_libraries", []),
            "high_entropy_sections": high_ent_secs,
            "rwx_segments": [
                s["virtual_address"]
                for s in inspection.segments
                if s.get("is_executable") and s.get("is_writable")
            ],
        },
    }
