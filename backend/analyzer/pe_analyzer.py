"""PE (Portable Executable) File Analyzer — Web API adapter backed by binary_inspector."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from .binary_inspector import inspect_pe_detailed


def analyze_pe(file_path: str | Path) -> dict[str, Any]:
    """Full static PE analysis returning unified Web API dictionary."""
    data = Path(file_path).read_bytes()
    inspection, imphash, rich_hash, extra = inspect_pe_detailed(data)

    if extra.get("fallback_used"):
        return {
            "error": extra.get("error", "Malformed PE header"),
            "fallback_inspection": asdict(inspection),
            "overall_entropy": extra.get("overall_entropy", 0.0),
            "entropy_assessment": extra.get("entropy_assessment", "normal"),
        }

    sections = [
        {
            "name": s.name,
            "virtual_address": s.virtual_address,
            "virtual_size": s.virtual_size,
            "raw_size": s.raw_size,
            "raw_offset": s.raw_offset,
            "entropy": s.entropy,
            "entropy_flag": "high_packed_or_encrypted" if s.entropy >= 7.0 else ("elevated" if s.entropy >= 5.0 else "normal"),
            "permissions": s.permissions,
            "is_executable": "X" in s.permissions,
            "is_writable": "W" in s.permissions,
            "md5": s.md5 or "",
            "sha256": s.sha256,
            "anomalies": s.anomalies,
        }
        for s in inspection.sections
    ]

    imports = [{"dll": imp.library, "functions": imp.functions} for imp in inspection.imports]
    suspicious_imports = extra.get("suspicious_imports", [])
    overall_entropy = extra.get("overall_entropy", 0.0)
    mitigations = inspection.security_mitigations

    high_ent_secs = [s["name"] for s in sections if s["entropy"] >= 7.0]

    return {
        "architecture": inspection.architecture,
        "bitness": inspection.bitness,
        "binary_subtype": inspection.binary_subtype,
        "imphash": imphash,
        "rich_header_sha256": rich_hash,
        "file_header": extra["file_header"],
        "optional_header": extra["optional_header"],
        "security_mitigations": mitigations,
        "sections": sections,
        "imports": imports,
        "total_imported_functions": inspection.total_imported_functions,
        "suspicious_imports": suspicious_imports,
        "exports": extra.get("export_details", []),
        "resources": extra.get("resources", []),
        "version_info": extra.get("version_info", {}),
        "tls_callbacks": inspection.tls_callbacks,
        "debug_pdb_paths": inspection.debug_pdb_paths,
        "has_authenticode": inspection.has_authenticode,
        "authenticode_info": inspection.authenticode_info,
        "overlay_size": inspection.overlay_size,
        "overlay_entropy": inspection.overlay_entropy,
        "capabilities": [asdict(c) for c in inspection.capabilities],
        "anomalies": inspection.anomalies,
        "parse_warnings": inspection.parse_warnings,
        "overall_entropy": overall_entropy,
        "entropy_assessment": extra["entropy_assessment"],
        "pe_indicators": {
            "has_suspicious_imports": len(suspicious_imports) > 0,
            "suspicious_import_count": len(suspicious_imports),
            "packed_or_encrypted": overall_entropy >= 7.0 or len(high_ent_secs) > 0,
            "no_aslr": not mitigations.get("ASLR", True),
            "no_dep": not mitigations.get("DEP_NX", True),
            "has_authenticode": inspection.has_authenticode,
            "has_tls_callbacks": len(inspection.tls_callbacks) > 0,
            "high_entropy_sections": high_ent_secs,
            "executable_writable_sections": [
                s["name"] for s in sections if s["is_executable"] and s["is_writable"]
            ],
        },
    }
