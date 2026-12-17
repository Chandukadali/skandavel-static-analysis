"""Structured IoC Manifest generator (JSON, CSV, STIX 2.1 Bundle) & Schema validation."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import jsonschema
except ImportError:
    jsonschema = None

from .models import IoCManifest, TriageResult

_VALIDATION_RANK = {
    "confirmed": 4,
    "dynamic_only": 3,
    "static_only": 2,
    "unverified": 1,
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_STIX_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")

IOC_MANIFEST_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "MalwareTriageIoCManifest",
    "type": "object",
    "required": [
        "schema_version",
        "generated_at",
        "total_samples_analyzed",
        "total_unique_iocs",
        "summary_by_type",
        "summary_by_validation",
        "sample_hashes",
        "iocs",
    ],
    "properties": {
        "schema_version": {"type": "string"},
        "generated_at": {"type": "string"},
        "total_samples_analyzed": {"type": "integer", "minimum": 0},
        "total_unique_iocs": {"type": "integer", "minimum": 0},
        "summary_by_type": {"type": "object"},
        "summary_by_validation": {"type": "object"},
        "sample_hashes": {"type": "array"},
        "iocs": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "id",
                    "ioc_type",
                    "value",
                    "defanged",
                    "confidence",
                    "validation_status",
                    "severity",
                    "sources",
                ],
                "properties": {
                    "id": {"type": "string"},
                    "ioc_type": {"type": "string"},
                    "value": {"type": "string"},
                    "defanged": {"type": "string"},
                    "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                    "validation_status": {
                        "type": "string",
                        "enum": ["confirmed", "dynamic_only", "static_only", "unverified"],
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                    },
                    "mitre_attack": {"type": "array", "items": {"type": "string"}},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "sources": {"type": "array"},
                },
            },
        },
    },
}


def _stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_STIX_NAMESPACE, f'{stix_type}:{seed}')}"


def _escape_stix_val(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def _ioc_to_stix_pattern(ioc_type: str, value: str) -> str | None:
    esc = _escape_stix_val(value)
    if ioc_type == "ipv4":
        return f"[ipv4-addr:value = '{esc}']"
    if ioc_type == "ipv6":
        return f"[ipv6-addr:value = '{esc}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{esc}']"
    if ioc_type == "url":
        return f"[url:value = '{esc}']"
    if ioc_type == "email":
        return f"[email-addr:value = '{esc}']"
    if ioc_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{esc}']"
    if ioc_type == "registry_key":
        return f"[windows-registry-key:key = '{esc}']"
    if ioc_type in {"file_path", "pdb_path"}:
        return f"[file:name = '{esc}']"
    if ioc_type == "mutex_or_pipe":
        return f"[mutex:name = '{esc}']"
    return None


def build_ioc_manifest(results: list[TriageResult]) -> IoCManifest:
    """Aggregate, deduplicate, and rank all IoCs across one or more triaged samples."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    sample_hashes: list[dict[str, Any]] = []

    for res in results:
        sample_hashes.append(
            {
                "filename": res.file_metadata.filename,
                "file_type": res.file_metadata.file_type,
                "size_bytes": res.file_metadata.size_bytes,
                "md5": res.hashes.md5,
                "sha1": res.hashes.sha1,
                "sha256": res.hashes.sha256,
                "imphash": res.hashes.imphash,
                "risk_score": res.risk_assessment.score,
                "verdict": res.risk_assessment.verdict,
            }
        )

        for ioc in res.iocs:
            norm_val = ioc.value.lower() if ioc.ioc_type in {"domain", "url", "email", "ipv4", "ipv6", "sha256"} else ioc.value
            key = (ioc.ioc_type, norm_val)
            source_entry = {
                "sample_sha256": res.hashes.sha256,
                "sample_name": res.file_metadata.filename,
                "extraction_context": ioc.context,
                "encoding": ioc.source_encoding,
                "offset": ioc.offset,
            }
            existing = merged.get(key)
            if existing is None:
                merged[key] = {
                    "id": f"ioc-{uuid.uuid5(_STIX_NAMESPACE, f'{ioc.ioc_type}:{norm_val}').hex[:12]}",
                    "ioc_type": ioc.ioc_type,
                    "value": ioc.value,
                    "defanged": ioc.defanged,
                    "confidence": ioc.confidence,
                    "validation_status": ioc.validation_status,
                    "severity": ioc.severity,
                    "mitre_attack": list(ioc.mitre_attack),
                    "tags": list(ioc.tags),
                    "sources": [source_entry],
                }
            else:
                if ioc.confidence > existing["confidence"]:
                    existing["confidence"] = ioc.confidence
                if _VALIDATION_RANK.get(ioc.validation_status, 0) > _VALIDATION_RANK.get(
                    existing["validation_status"], 0
                ):
                    existing["validation_status"] = ioc.validation_status
                if _SEVERITY_RANK.get(ioc.severity, 0) > _SEVERITY_RANK.get(existing["severity"], 0):
                    existing["severity"] = ioc.severity
                for tid in ioc.mitre_attack:
                    if tid not in existing["mitre_attack"]:
                        existing["mitre_attack"].append(tid)
                for tag in ioc.tags:
                    if tag not in existing["tags"]:
                        existing["tags"].append(tag)
                existing["sources"].append(source_entry)

    sorted_iocs = sorted(
        merged.values(),
        key=lambda x: (
            -_SEVERITY_RANK.get(x["severity"], 0),
            -_VALIDATION_RANK.get(x["validation_status"], 0),
            -x["confidence"],
            x["ioc_type"],
            x["value"],
        ),
    )

    by_type = dict(Counter(i["ioc_type"] for i in sorted_iocs))
    by_validation = dict(Counter(i["validation_status"] for i in sorted_iocs))

    return IoCManifest(
        schema_version="1.0.0",
        generated_at=dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        total_samples_analyzed=len(results),
        total_unique_iocs=len(sorted_iocs),
        summary_by_type=by_type,
        summary_by_validation=by_validation,
        sample_hashes=sample_hashes,
        iocs=sorted_iocs,
    )


def validate_manifest_schema(manifest_dict: dict[str, Any]) -> None:
    """Validate a serialized IoC manifest against IOC_MANIFEST_SCHEMA."""
    if jsonschema is not None:
        jsonschema.validate(instance=manifest_dict, schema=IOC_MANIFEST_SCHEMA)
        return

    required_top = IOC_MANIFEST_SCHEMA["required"]
    for key in required_top:
        if key not in manifest_dict:
            raise ValueError(f"Manifest missing required field: {key}")
    if not isinstance(manifest_dict["total_samples_analyzed"], int) or manifest_dict["total_samples_analyzed"] < 0:
        raise ValueError("Invalid total_samples_analyzed")
    if not isinstance(manifest_dict["total_unique_iocs"], int) or manifest_dict["total_unique_iocs"] < 0:
        raise ValueError("Invalid total_unique_iocs")
    for item in manifest_dict["iocs"]:
        for k in ("id", "ioc_type", "value", "defanged", "confidence", "validation_status", "severity", "sources"):
            if k not in item:
                raise ValueError(f"IoC entry missing required field: {k}")
        if item["validation_status"] not in {"confirmed", "dynamic_only", "static_only", "unverified"}:
            raise ValueError(f"Invalid validation_status: {item['validation_status']}")
        if item["severity"] not in {"critical", "high", "medium", "low", "info"}:
            raise ValueError(f"Invalid severity: {item['severity']}")
        if not (0.0 <= float(item["confidence"]) <= 1.0):
            raise ValueError(f"Invalid confidence: {item['confidence']}")


def build_stix_bundle(manifest: IoCManifest) -> dict[str, Any]:
    """Convert an IoCManifest into a STIX 2.1 JSON bundle."""
    now = manifest.generated_at
    identity_id = _stix_id("identity", "Automated Malware Triage Pipeline")
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "Automated Static Malware Triage & IoC Pipeline",
            "identity_class": "system",
        }
    ]

    sample_sdo_by_sha: dict[str, str] = {}
    for sample in manifest.sample_hashes:
        if sample.get("verdict") == "clean":
            continue
        mal_id = _stix_id("malware", sample["sha256"])
        sample_sdo_by_sha[sample["sha256"]] = mal_id
        objects.append(
            {
                "type": "malware",
                "spec_version": "2.1",
                "id": mal_id,
                "created": now,
                "modified": now,
                "name": sample["filename"],
                "is_family": False,
                "description": (
                    f"Triaged artifact ({sample['file_type']}), SHA-256={sample['sha256']}, "
                    f"risk_score={sample['risk_score']}, verdict={sample['verdict']}"
                ),
            }
        )
        file_ind_id = _stix_id("indicator", f"sha256:{sample['sha256']}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": file_ind_id,
                "created": now,
                "modified": now,
                "name": f"File SHA-256: {sample['filename']}",
                "pattern": f"[file:hashes.'SHA-256' = '{sample['sha256']}']",
                "pattern_type": "stix",
                "valid_from": now,
                "confidence": min(100, max(50, int(sample["risk_score"]))),
                "created_by_ref": identity_id,
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": _stix_id("relationship", f"{file_ind_id}:indicates:{mal_id}"),
                "created": now,
                "modified": now,
                "relationship_type": "indicates",
                "source_ref": file_ind_id,
                "target_ref": mal_id,
            }
        )

    for ioc in manifest.iocs:
        pattern = _ioc_to_stix_pattern(ioc["ioc_type"], ioc["value"])
        if not pattern:
            continue
        ind_id = _stix_id("indicator", f"{ioc['ioc_type']}:{ioc['value']}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "name": f"{ioc['ioc_type']}: {ioc['defanged']}",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
                "confidence": int(round(ioc["confidence"] * 100)),
                "labels": [ioc["validation_status"], ioc["severity"], *ioc["tags"]],
                "created_by_ref": identity_id,
            }
        )
        for src in ioc["sources"]:
            mal_id = sample_sdo_by_sha.get(src["sample_sha256"])
            if mal_id:
                objects.append(
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": _stix_id("relationship", f"{ind_id}:indicates:{mal_id}"),
                        "created": now,
                        "modified": now,
                        "relationship_type": "indicates",
                        "source_ref": ind_id,
                        "target_ref": mal_id,
                    }
                )

    return {
        "type": "bundle",
        "id": _stix_id("bundle", now + str(manifest.total_unique_iocs)),
        "objects": objects,
    }


def render_ioc_csv(manifest: IoCManifest) -> str:
    """Render IoCManifest rows as CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "ioc_type",
            "defanged",
            "raw_value",
            "severity",
            "validation_status",
            "confidence",
            "mitre_attack",
            "tags",
            "sample_names",
            "sample_sha256s",
        ]
    )
    for ioc in manifest.iocs:
        writer.writerow(
            [
                ioc["id"],
                ioc["ioc_type"],
                ioc["defanged"],
                ioc["value"],
                ioc["severity"],
                ioc["validation_status"],
                ioc["confidence"],
                ";".join(ioc["mitre_attack"]),
                ";".join(ioc["tags"]),
                ";".join(sorted({s["sample_name"] for s in ioc["sources"]})),
                ";".join(sorted({s["sample_sha256"] for s in ioc["sources"]})),
            ]
        )
    return buf.getvalue()


def write_ioc_manifest_files(
    manifest: IoCManifest,
    output_dir: str | Path,
) -> dict[str, Path]:
    """Write validated JSON, STIX 2.1 JSON, and CSV IoC manifest deliverables."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    manifest_dict = manifest.to_dict()
    validate_manifest_schema(manifest_dict)

    json_path = out / "ioc_manifest.json"
    json_path.write_text(json.dumps(manifest_dict, indent=2), encoding="utf-8")

    stix_path = out / "ioc_manifest_stix.json"
    stix_path.write_text(json.dumps(build_stix_bundle(manifest), indent=2), encoding="utf-8")

    csv_path = out / "ioc_manifest.csv"
    csv_path.write_text(render_ioc_csv(manifest), encoding="utf-8")

    return {
        "json": json_path,
        "stix": stix_path,
        "csv": csv_path,
    }
