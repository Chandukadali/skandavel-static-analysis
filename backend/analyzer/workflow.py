"""End-to-end automated static malware triage and IoC workflow orchestration."""

from __future__ import annotations

import datetime as dt
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .binary_inspector import inspect_binary_headers
from .deep_inspector import (
    compute_attack_surface_vectors,
    compute_entropy_profile,
    detect_crypto_and_compilers,
    disassemble_entry_point,
    format_hex_dump,
    inspect_non_binary_artifact,
    synthesize_yara_rule,
)
from .elf_analyzer import analyze_elf
from .file_detector import DEFAULT_MAX_ANALYSIS_BYTES, detect_file_type, safe_read_artifact
from .hashing import compute_file_hashes, human_size
from .ioc_extractor import build_ioc_manifest, write_ioc_manifest_files
from .models import IoCManifest, TriageResult
from .pe_analyzer import analyze_pe
from .report_generator import write_analysis_reports
from .sandbox_correlator import correlate_with_sandbox, find_sandbox_report
from .scoring import compute_risk_assessment
from .strings_extractor import build_web_strings_payload, extract_iocs, extract_strings
from .yara_scanner import DEFAULT_RULES_DIR, YaraScanner, _classify_yara_severity


class TriagePipeline:
    """Thread-safe static analysis pipeline combining hashing, strings, headers, YARA, and sandbox validation."""

    def __init__(
        self,
        rules_path: str | Path | None = DEFAULT_RULES_DIR,
        max_analysis_bytes: int = DEFAULT_MAX_ANALYSIS_BYTES,
        min_string_len: int = 4,
        enable_xor_scan: bool = True,
        include_benign_infra: bool = False,
        prefer_libyara: bool = True,
        include_legacy_rules: bool = False,
    ) -> None:
        self.max_analysis_bytes = max_analysis_bytes
        self.min_string_len = min_string_len
        self.enable_xor_scan = enable_xor_scan
        self.include_benign_infra = include_benign_infra
        self.include_legacy_rules = include_legacy_rules
        self.scanner: YaraScanner | None = (
            YaraScanner(
                rules_path,
                prefer_libyara=prefer_libyara,
                include_legacy=include_legacy_rules,
            )
            if rules_path
            else None
        )

    def analyze_file(
        self,
        target_path: str | Path,
        sandbox_file: str | Path | None = None,
        sandbox_dir: str | Path | None = None,
        max_stored_strings: int = 1000,
        display_name: str | None = None,
    ) -> TriageResult:
        """Analyze a single artifact statically and optionally correlate with sandbox telemetry."""
        errors: list[str] = []
        metadata, data = safe_read_artifact(target_path, max_analysis_bytes=self.max_analysis_bytes)
        if display_name:
            metadata.filename = display_name

        header_inspection, imphash, rich_hash = inspect_binary_headers(data, metadata.file_type)
        hashes = compute_file_hashes(
            metadata.resolved_path,
            imphash=imphash,
            rich_header_sha256=rich_hash,
            include_ssdeep=True,
        )

        section_ranges: list[tuple[int, int, str]] = [
            (sec.raw_offset, sec.raw_offset + sec.raw_size, sec.name)
            for sec in header_inspection.sections
            if sec.raw_size > 0
        ]
        strings, string_summary = extract_strings(
            data,
            min_len=self.min_string_len,
            section_ranges=section_ranges or None,
            enable_xor_scan=self.enable_xor_scan,
            max_stored=max_stored_strings,
        )
        iocs = extract_iocs(strings, include_benign_infra=self.include_benign_infra)

        yara_matches = []
        if self.scanner is not None:
            try:
                yara_matches = self.scanner.scan_bytes(
                    data,
                    filename=metadata.filename,
                    filepath=metadata.filepath,
                    filetype=metadata.file_type,
                )
            except Exception as exc:
                errors.append(f"yara_scan_error: {exc}")

        sandbox_corr = None
        sb_match = find_sandbox_report(
            sample_sha256=hashes.sha256,
            sample_name=metadata.filename,
            explicit_sandbox_file=sandbox_file,
            sandbox_dir=sandbox_dir,
        )
        if sb_match is not None:
            sb_path, matched_by = sb_match
            try:
                sandbox_corr, dynamic_only_iocs = correlate_with_sandbox(
                    sandbox_path=sb_path,
                    matched_by=matched_by,
                    static_iocs=iocs,
                    header_inspection=header_inspection,
                    yara_matches=yara_matches,
                )
                iocs.extend(dynamic_only_iocs)
            except Exception as exc:
                errors.append(f"sandbox_correlation_error: {exc}")

        risk = compute_risk_assessment(
            file_metadata=metadata,
            header_inspection=header_inspection,
            extracted_strings=strings,
            iocs=iocs,
            yara_matches=yara_matches,
            sandbox_correlation=sandbox_corr,
        )

        return TriageResult(
            analyzed_at=dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            file_metadata=metadata,
            hashes=hashes,
            header_inspection=header_inspection,
            string_summary=string_summary,
            extracted_strings=strings,
            iocs=iocs,
            yara_matches=yara_matches,
            sandbox_correlation=sandbox_corr,
            risk_assessment=risk,
            errors=errors,
        )

    def analyze_targets(
        self,
        targets: list[Path],
        sandbox_file: str | Path | None = None,
        sandbox_dir: str | Path | None = None,
        workers: int = 4,
        max_stored_strings: int = 500,
    ) -> list[TriageResult]:
        """Run static triage across a list of target files."""
        if len(targets) <= 1 or workers <= 1:
            return [
                self.analyze_file(
                    t,
                    sandbox_file=sandbox_file if len(targets) == 1 else None,
                    sandbox_dir=sandbox_dir,
                    max_stored_strings=max_stored_strings,
                )
                for t in targets
            ]

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(
                    self.analyze_file,
                    t,
                    None,
                    sandbox_dir,
                    max_stored_strings,
                )
                for t in targets
            ]
            return [fut.result() for fut in futures]


def triage_result_to_web_payload(
    res: TriageResult,
    rules_loaded_count: int = 0,
    max_analysis_bytes: int = DEFAULT_MAX_ANALYSIS_BYTES,
) -> dict[str, Any]:
    """Build unified Web UI sample dictionary with disassembly, entropy curve, crypto, and rule draft."""
    fm = res.file_metadata
    hi = res.header_inspection
    ra = res.risk_assessment
    hashes = res.hashes

    file_info = detect_file_type(fm.resolved_path, max_analysis_bytes=max_analysis_bytes)
    file_info["name"] = fm.filename
    file_info["overall_entropy"] = fm.overall_entropy
    file_info["max_window_entropy"] = fm.max_window_entropy
    file_info["high_entropy_windows"] = fm.high_entropy_windows
    file_info["truncated_for_analysis"] = fm.truncated_for_analysis
    file_info["analysis_bytes_read"] = fm.analysis_bytes_read
    file_info["size_bytes"] = fm.size_bytes
    file_info["size_human"] = hashes.file_size_human or human_size(fm.size_bytes)

    pe_data = analyze_pe(fm.resolved_path) if file_info["is_pe"] else None
    elf_data = analyze_elf(fm.resolved_path) if file_info["is_elf"] else None

    _, raw_data = safe_read_artifact(fm.resolved_path, max_analysis_bytes=min(max_analysis_bytes, 16 * 1024 * 1024))
    sections_list = (pe_data or elf_data or {}).get("sections") or [asdict(s) for s in hi.sections]
    entropy_profile = compute_entropy_profile(raw_data, sections=sections_list, bins=64)
    header_hex_dump = format_hex_dump(raw_data, base_offset=0, length=256)
    disassembly = disassemble_entry_point(raw_data, hi)
    crypto_and_compilers = detect_crypto_and_compilers(raw_data, hi)
    non_binary = inspect_non_binary_artifact(raw_data, fm.file_type, fm.filename)
    attack_vectors = compute_attack_surface_vectors(hi, res.yara_matches, res.iocs, res.extracted_strings, non_binary)
    generated_yara = synthesize_yara_rule(
        fm.filename,
        fm.file_type,
        hashes.sha256,
        hashes.imphash,
        res.iocs,
        res.extracted_strings,
    )

    strings_payload = build_web_strings_payload(res.extracted_strings, res.string_summary, res.iocs)

    yara_sev = _classify_yara_severity(res.yara_matches)
    yara_payload = {
        "rules_loaded": rules_loaded_count,
        "matches_count": len(res.yara_matches),
        "matches": [
            {
                "rule": m.rule,
                "namespace": m.namespace,
                "tags": m.tags,
                "meta": m.meta,
                "matched_strings": m.matched_strings,
                "string_matches": m.matched_strings,
                "engine": m.engine,
            }
            for m in res.yara_matches
        ],
        "severity": yara_sev,
        "severity_color": {
            "none": "green",
            "info": "blue",
            "low": "blue",
            "medium": "yellow",
            "high": "orange",
            "critical": "red",
        }.get(yara_sev, "gray"),
    }

    network_count = sum(
        1 for i in res.iocs if i.ioc_type in {"ipv4", "ipv6", "domain", "url", "email"}
    )
    host_count = sum(
        1
        for i in res.iocs
        if i.ioc_type in {"registry_key", "file_path", "pdb_path", "mutex_or_pipe", "crypto_wallet", "suspicious_command"}
    )

    return {
        "analyzed_at": res.analyzed_at,
        "file_info": file_info,
        "hashes": asdict(hashes),
        "header_inspection": asdict(hi),
        "pe": pe_data,
        "elf": elf_data,
        "disassembly": disassembly,
        "header_hex_dump": header_hex_dump,
        "entropy_profile": entropy_profile,
        "crypto_and_compilers": crypto_and_compilers,
        "non_binary_inspection": non_binary,
        "attack_surface_vectors": attack_vectors,
        "generated_yara_rule": generated_yara,
        "strings": strings_payload,
        "iocs": [asdict(i) for i in res.iocs],
        "yara": yara_payload,
        "sandbox_correlation": asdict(res.sandbox_correlation) if res.sandbox_correlation else None,
        "risk_assessment": asdict(ra),
        "risk_score": ra.score,
        "risk_level": ra.severity.upper(),
        "verdict": ra.verdict.upper(),
        "mitre_attack": ra.mitre_attack,
        "summary": {
            "total_network_iocs": network_count,
            "total_host_iocs": host_count,
            "total_iocs": len(res.iocs),
            "deobfuscated_strings": (
                res.string_summary.get("decoded_base64_count", 0)
                + res.string_summary.get("decoded_hex_charcode_count", 0)
                + res.string_summary.get("xor_decoded_count", 0)
            ),
            "capabilities_count": len(hi.capabilities),
            "anomalies_count": len(hi.anomalies),
            "crypto_hits_count": len(crypto_and_compilers.get("crypto_constants", [])),
            "yara_hits": len(res.yara_matches),
            "yara_severity": yara_sev,
            "risk_score": ra.score,
            "risk_level": ra.severity.upper(),
            "verdict": ra.verdict.upper(),
            "sandbox_matched": res.sandbox_correlation is not None,
            "sandbox_confirmation_rate": (
                res.sandbox_correlation.metrics.get("ioc_confirmation_rate")
                if res.sandbox_correlation
                else None
            ),
        },
        "errors": res.errors,
    }


def discover_targets(
    target_paths: list[str | Path],
    recursive: bool = True,
    ignore_extensions: set[str] | None = None,
) -> list[Path]:
    """Collect regular artifact files from file or directory inputs."""
    ignored = ignore_extensions or {".md", ".py", ".pyc", ".yar", ".yara"}
    collected: list[Path] = []
    seen: set[Path] = set()

    for raw in target_paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Target path not found: {p}")
        if p.is_file():
            res = p.resolve()
            if res not in seen:
                seen.add(res)
                collected.append(p)
        elif p.is_dir():
            iterator = p.rglob("*") if recursive else p.iterdir()
            for child in sorted(iterator):
                if not child.is_file():
                    continue
                if child.suffix.lower() in ignored:
                    continue
                if "__pycache__" in child.parts:
                    continue
                res = child.resolve()
                if res not in seen:
                    seen.add(res)
                    collected.append(child)
    return collected


def run_batch_workflow(
    target_paths: list[str | Path],
    output_dir: str | Path,
    rules_path: str | Path | None = DEFAULT_RULES_DIR,
    sandbox_file: str | Path | None = None,
    sandbox_dir: str | Path | None = None,
    recursive: bool = True,
    workers: int = 4,
    include_strings: bool = False,
    yara_benchmark: dict[str, Any] | None = None,
    max_analysis_bytes: int = DEFAULT_MAX_ANALYSIS_BYTES,
    min_string_len: int = 4,
    enable_xor_scan: bool = True,
    include_benign_infra: bool = False,
    include_legacy_rules: bool = False,
) -> tuple[list[TriageResult], IoCManifest, dict[str, Path]]:
    """Run complete triage workflow and write JSON results, IoC manifest, and reports."""
    targets = discover_targets(target_paths, recursive=recursive)
    if not targets:
        raise ValueError("No target artifact files discovered to triage.")

    pipeline = TriagePipeline(
        rules_path=rules_path,
        max_analysis_bytes=max_analysis_bytes,
        min_string_len=min_string_len,
        enable_xor_scan=enable_xor_scan,
        include_benign_infra=include_benign_infra,
        include_legacy_rules=include_legacy_rules,
    )
    results = pipeline.analyze_targets(
        targets,
        sandbox_file=sandbox_file,
        sandbox_dir=sandbox_dir,
        workers=workers,
    )
    manifest = build_ioc_manifest(results)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    serialized_results = []
    for res in results:
        d = res.to_dict()
        if not include_strings:
            d["extracted_strings"] = [
                s for s in d["extracted_strings"]
                if s["encoding"] in {"base64-decoded", "base64-zlib-decoded", "hex-decoded", "charcode-decoded", "backtick-decoded"}
                or s["encoding"].startswith("xor-")
            ][:50]
        serialized_results.append(d)

    triage_json_path = out / "triage_results.json"
    triage_json_path.write_text(json.dumps(serialized_results, indent=2), encoding="utf-8")

    manifest_paths = write_ioc_manifest_files(manifest, out)
    report_paths = write_analysis_reports(results, manifest, out, yara_benchmark=yara_benchmark)

    all_paths = {
        "triage_results": triage_json_path,
        **manifest_paths,
        **report_paths,
    }
    return results, manifest, all_paths
