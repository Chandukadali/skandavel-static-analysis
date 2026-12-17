"""Controlled sandbox behavioral telemetry loader and static-vs-dynamic correlator."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import (
    HeaderInspection,
    IoCEntry,
    SandboxCorrelation,
    YaraMatch,
)
from .strings_extractor import defang_ioc

_REG_PREFIX_ALIASES = (
    ("hkey_local_machine\\", "hklm\\"),
    ("hkey_current_user\\", "hkcu\\"),
    ("hkey_classes_root\\", "hkcr\\"),
    ("hkey_users\\", "hku\\"),
)


def _norm_reg(key: str) -> str:
    low = key.strip().lower().replace("/", "\\")
    for long_p, short_p in _REG_PREFIX_ALIASES:
        if low.startswith(long_p):
            return short_p + low[len(long_p) :]
    return low


def _norm_ioc_key(ioc_type: str, value: str) -> str:
    v = value.strip()
    if ioc_type == "registry_key":
        return _norm_reg(v)
    if ioc_type in {"domain", "url", "email", "ipv4", "ipv6"}:
        return v.lower().rstrip("/")
    return v.lower()


def _normalize_sandbox_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize standard sandbox JSON or Cuckoo/CAPE report JSON into one structure."""
    if "target" in raw or "behavior" in raw:
        file_meta = raw.get("target", {}).get("file", {})
        net = raw.get("network", {})
        behavior = raw.get("behavior", {})
        summary = behavior.get("summary", {})
        dns_domains = [
            d.get("request") for d in net.get("dns", []) if isinstance(d, dict) and d.get("request")
        ]
        http_urls = [
            h.get("uri") for h in net.get("http", []) if isinstance(h, dict) and h.get("uri")
        ]
        hosts = [h if isinstance(h, str) else h.get("ip", "") for h in net.get("hosts", [])]
        reg_keys = list(summary.get("regkey_written", [])) + list(summary.get("regkey_opened", []))
        files = (
            list(summary.get("file_created", []))
            + list(summary.get("file_written", []))
            + list(summary.get("file_deleted", []))
        )
        dropped = [
            {"sha256": d.get("sha256"), "name": d.get("name", ""), "path": d.get("path", "")}
            for d in raw.get("dropped", [])
            if isinstance(d, dict) and d.get("sha256")
        ]
        sigs = [
            {
                "name": s.get("name", ""),
                "severity": s.get("severity", 1),
                "description": s.get("description", ""),
            }
            for s in raw.get("signatures", [])
            if isinstance(s, dict)
        ]
        procs = [
            {
                "process_name": p.get("process_name", ""),
                "command_line": p.get("command_line", ""),
                "pid": p.get("pid"),
            }
            for p in behavior.get("processes", [])
            if isinstance(p, dict)
        ]
        return {
            "sample_sha256": str(file_meta.get("sha256", "")).lower(),
            "sample_name": str(file_meta.get("name", "")),
            "sandbox_engine": raw.get("info", {}).get("package", "Cuckoo/CAPE"),
            "execution_duration_sec": raw.get("info", {}).get("duration"),
            "evasion_detected": any("evasion" in s["name"].lower() or "anti" in s["name"].lower() for s in sigs),
            "processes": procs,
            "domains": dns_domains,
            "urls": http_urls,
            "ips": [h for h in hosts if h],
            "registry_keys": reg_keys,
            "file_paths": files,
            "dropped_files": dropped,
            "mutexes": list(summary.get("mutex", [])),
            "observed_capabilities": list(raw.get("observed_capabilities", [])),
            "signatures": sigs,
        }

    net = raw.get("network", {})
    fs = raw.get("filesystem", {})
    reg = raw.get("registry", {})
    urls = [
        item.get("url") if isinstance(item, dict) else str(item)
        for item in net.get("http_requests", [])
    ]
    domains = [
        item.get("query") if isinstance(item, dict) else str(item)
        for item in net.get("dns_queries", [])
    ]
    for u in urls:
        host = urlparse(u).hostname
        if host and not re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            domains.append(host)
    ips = [
        item.get("dst_ip") if isinstance(item, dict) else str(item)
        for item in net.get("tcp_udp_connections", [])
    ]
    reg_keys = list(reg.get("set_values", [])) + list(reg.get("created_keys", []))
    file_paths = list(fs.get("created", [])) + list(fs.get("modified", [])) + list(fs.get("deleted", []))

    return {
        "sample_sha256": str(raw.get("sample_sha256", "")).lower(),
        "sample_name": str(raw.get("sample_name", "")),
        "sandbox_engine": str(raw.get("sandbox_engine", "ControlledSandbox")),
        "execution_duration_sec": raw.get("execution_duration_sec"),
        "evasion_detected": bool(raw.get("evasion_detected", False)),
        "processes": list(raw.get("processes", [])),
        "domains": [d for d in domains if d],
        "urls": [u for u in urls if u],
        "ips": [ip for ip in ips if ip],
        "registry_keys": [r if isinstance(r, str) else r.get("key", "") for r in reg_keys],
        "file_paths": [f for f in file_paths if f],
        "dropped_files": list(fs.get("dropped_files", [])),
        "mutexes": list(raw.get("mutexes", [])),
        "observed_capabilities": list(raw.get("observed_capabilities", [])),
        "signatures": list(raw.get("behavioral_signatures", [])),
    }


def find_sandbox_report(
    sample_sha256: str,
    sample_name: str,
    explicit_sandbox_file: str | Path | None = None,
    sandbox_dir: str | Path | None = None,
) -> tuple[Path, str] | None:
    """Locate a matching sandbox JSON report by explicit path, SHA-256, or filename."""
    if explicit_sandbox_file is not None:
        p = Path(explicit_sandbox_file)
        if p.exists():
            return p, "explicit_path"
        return None

    if sandbox_dir is None:
        return None
    sdir = Path(sandbox_dir)
    if not sdir.is_dir():
        return None

    sha_low = sample_sha256.lower()
    stem = Path(sample_name).stem.lower()
    fallback_by_name: Path | None = None

    for candidate in sorted(sdir.glob("*.json")):
        if candidate.stem.lower() == sha_low:
            return candidate, "sha256_filename"
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except Exception:
            continue
        norm = _normalize_sandbox_payload(payload)
        if norm["sample_sha256"] and norm["sample_sha256"] == sha_low:
            return candidate, "sha256_field"
        if (
            fallback_by_name is None
            and (
                norm["sample_name"].lower() == sample_name.lower()
                or candidate.stem.lower() in {sample_name.lower(), stem, f"{stem}_sandbox"}
            )
        ):
            fallback_by_name = candidate

    if fallback_by_name is not None:
        return fallback_by_name, "filename_match"
    return None


def correlate_with_sandbox(
    sandbox_path: str | Path,
    matched_by: str,
    static_iocs: list[IoCEntry],
    header_inspection: HeaderInspection,
    yara_matches: list[YaraMatch],
) -> tuple[SandboxCorrelation, list[IoCEntry]]:
    """Cross-reference static triage findings with controlled sandbox behavioral data.

    Mutates validation_status on matching static IoCs ('confirmed' vs 'static_only')
    and returns (SandboxCorrelation, newly discovered dynamic_only IoCEntry items).
    """
    raw = json.loads(Path(sandbox_path).read_text(encoding="utf-8"))
    sb = _normalize_sandbox_payload(raw)

    dynamic_map: dict[tuple[str, str], str] = {}
    for ioc_type, values in (
        ("domain", sb["domains"]),
        ("url", sb["urls"]),
        ("ipv4", sb["ips"]),
        ("registry_key", sb["registry_keys"]),
        ("mutex_or_pipe", sb["mutexes"]),
        ("file_path", sb["file_paths"]),
    ):
        for val in values:
            if not val:
                continue
            dynamic_map[(ioc_type, _norm_ioc_key(ioc_type, val))] = val

    for dropped in sb["dropped_files"]:
        sha = dropped.get("sha256")
        if sha:
            dynamic_map[("sha256", sha.lower())] = sha

    confirmed_iocs: list[dict[str, Any]] = []
    static_only_iocs: list[dict[str, Any]] = []
    matched_dynamic_keys: set[tuple[str, str]] = set()

    for ioc in static_iocs:
        if ioc.ioc_type not in {"domain", "url", "ipv4", "registry_key", "mutex_or_pipe", "file_path"}:
            continue
        key = (ioc.ioc_type, _norm_ioc_key(ioc.ioc_type, ioc.value))
        matched = key in dynamic_map
        if not matched and ioc.ioc_type in {"registry_key", "file_path"}:
            norm_s = key[1]
            for dk in dynamic_map:
                if dk[0] == ioc.ioc_type and (norm_s in dk[1] or dk[1] in norm_s):
                    key = dk
                    matched = True
                    break

        if matched:
            matched_dynamic_keys.add(key)
            ioc.validation_status = "confirmed"
            ioc.confidence = round(min(1.0, max(ioc.confidence, 0.95)), 2)
            confirmed_iocs.append(
                {
                    "ioc_type": ioc.ioc_type,
                    "value": ioc.value,
                    "defanged": ioc.defanged,
                    "static_context": ioc.context,
                }
            )
        else:
            ioc.validation_status = "static_only"
            static_only_iocs.append(
                {
                    "ioc_type": ioc.ioc_type,
                    "value": ioc.value,
                    "defanged": ioc.defanged,
                    "reason": "present_statically_not_observed_in_sandbox",
                }
            )

    dynamic_only_entries: list[IoCEntry] = []
    dynamic_only_summary: list[dict[str, Any]] = []
    for (ioc_type, norm_k), raw_val in sorted(dynamic_map.items()):
        if (ioc_type, norm_k) in matched_dynamic_keys:
            continue
        defanged = defang_ioc(ioc_type, raw_val)
        sev = "high" if ioc_type in {"url", "domain", "ipv4", "sha256"} else "medium"
        entry = IoCEntry(
            ioc_type=ioc_type,
            value=raw_val,
            defanged=defanged,
            confidence=0.92,
            context="sandbox_dynamic_telemetry",
            source_encoding="dynamic",
            offset=None,
            validation_status="dynamic_only",
            severity=sev,
            mitre_attack=["T1071"] if ioc_type in {"url", "domain", "ipv4"} else ["T1105"],
            tags=["dynamic_only", "sandbox_observed"],
        )
        dynamic_only_entries.append(entry)
        dynamic_only_summary.append(
            {
                "ioc_type": ioc_type,
                "value": raw_val,
                "defanged": defanged,
                "reason": "observed_dynamically_absent_in_plaintext_static",
            }
        )

    static_caps = {cap.capability for cap in header_inspection.capabilities}
    for ym in yara_matches:
        cat = ym.meta.get("category")
        if isinstance(cat, str) and cat:
            static_caps.add(cat)
    dynamic_caps = set(sb["observed_capabilities"])

    confirmed_caps = sorted(static_caps & dynamic_caps)
    static_only_caps = sorted(static_caps - dynamic_caps)
    dynamic_only_caps = sorted(dynamic_caps - static_caps)

    comparable_static = len(confirmed_iocs) + len(static_only_iocs)
    ioc_confirm_rate = (len(confirmed_iocs) / comparable_static) if comparable_static else 1.0
    cap_precision = (len(confirmed_caps) / len(static_caps)) if static_caps else 1.0
    cap_recall = (len(confirmed_caps) / len(dynamic_caps)) if dynamic_caps else 1.0
    cap_f1 = (
        (2 * cap_precision * cap_recall / (cap_precision + cap_recall))
        if (cap_precision + cap_recall)
        else 0.0
    )

    notes: list[str] = []
    if static_only_iocs:
        if sb["evasion_detected"]:
            notes.append(
                f"{len(static_only_iocs)} static IoC(s) were not exercised in sandbox; evasion_detected=True suggests anti-sandbox early exit or conditional branches."
            )
        else:
            notes.append(
                f"{len(static_only_iocs)} static IoC(s) remained dormant during the sandbox window (possible backup C2 or untriggered code path)."
            )
    if dynamic_only_entries:
        notes.append(
            f"{len(dynamic_only_entries)} dynamic-only IoC(s) surfaced exclusively at runtime, indicating obfuscation, runtime decryption, or staged payload download."
        )
    if confirmed_iocs:
        notes.append(
            f"{len(confirmed_iocs)} static IoC(s) were directly validated by controlled sandbox execution."
        )

    correlation = SandboxCorrelation(
        sandbox_report_path=str(sandbox_path),
        sandbox_engine=sb["sandbox_engine"],
        matched_by=matched_by,
        execution_duration_sec=sb["execution_duration_sec"],
        evasion_detected=sb["evasion_detected"],
        confirmed_iocs=confirmed_iocs,
        static_only_iocs=static_only_iocs,
        dynamic_only_iocs=dynamic_only_summary,
        confirmed_capabilities=confirmed_caps,
        static_untriggered_capabilities=static_only_caps,
        dynamic_missed_capabilities=dynamic_only_caps,
        observed_processes=sb["processes"][:20],
        observed_signatures=sb["signatures"][:20],
        metrics={
            "ioc_confirmation_rate": round(ioc_confirm_rate, 4),
            "capability_precision": round(cap_precision, 4),
            "capability_recall": round(cap_recall, 4),
            "capability_f1": round(cap_f1, 4),
        },
        validation_notes=notes,
    )
    return correlation, dynamic_only_entries
