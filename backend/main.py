"""
Skandavel Static Analysis Workbench — FastAPI Backend
Entry point:
  - From backend/: uvicorn main:app --host 0.0.0.0 --port 8000
  - From repo root: uvicorn backend.main:app --host 0.0.0.0 --port 8000
  - Direct cross-OS launcher: python backend/main.py
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional

_BACKEND_DIR = str(Path(__file__).resolve().parent)
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)


def _configure_utf8_stdio() -> None:
    """Ensure Windows consoles handle Unicode log/report characters without cp1252 errors."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


_configure_utf8_stdio()

import aiofiles
from fastapi import BackgroundTasks, Body, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from analyzer.deep_inspector import HAS_CAPSTONE
from analyzer.file_detector import DEFAULT_MAX_ANALYSIS_BYTES
from analyzer.hashing import compute_file_hashes
from analyzer.ioc_extractor import build_ioc_manifest, write_ioc_manifest_files
from analyzer.report_generator import write_analysis_reports
from analyzer.sandbox_correlator import _normalize_sandbox_payload
from analyzer.storage import CaseStore, cluster_batch_artifacts
from analyzer.workflow import TriagePipeline, discover_targets, triage_result_to_web_payload
from analyzer.yara_scanner import (
    DEFAULT_RULES_DIR,
    HAS_LIBYARA,
    YaraScanner,
    benchmark_yara_rules,
    list_rule_catalog,
    validate_rule_source,
)

# ── Paths & Limits ────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
UPLOAD_DIR = PROJECT_ROOT / "uploads"
REPORTS_DIR = BASE_DIR / "reports"
FRONTEND_DIR = PROJECT_ROOT / "frontend"
SAMPLES_DIR = PROJECT_ROOT / "samples"
SANDBOX_DIR = PROJECT_ROOT / "sandbox_data"
RULES_DIR = DEFAULT_RULES_DIR
CUSTOM_RULES_DIR = RULES_DIR / "custom"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
CUSTOM_RULES_DIR.mkdir(parents=True, exist_ok=True)

MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB per file

app = FastAPI(
    title="Skandavel | Static Analysis Workbench",
    description=(
        "Static malware triage, Capstone entry-point disassembly, crypto/compiler detection, "
        "multi-layer deobfuscation, tuned YARA scanning, sandbox correlation, and STIX 2.1 reporting."
    ),
    version="2.1.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

# Persistent SQLite + active in-memory tracking
case_store = CaseStore(REPORTS_DIR / "triage_cases.db", REPORTS_DIR)
jobs: dict[str, dict[str, Any]] = {}


# ── Request Models ────────────────────────────────────────────────────────────

class SampleRunRequest(BaseModel):
    sample_names: List[str] = Field(default_factory=list, description="Optional sample filenames; empty runs full corpus.")
    case_ref: Optional[str] = None
    auto_match_sandbox: bool = True
    enable_yara: bool = True
    include_legacy_rules: bool = False
    min_string_length: int = 4
    enable_xor_scan: bool = True
    include_benign_infra: bool = False


class YaraRuleSaveRequest(BaseModel):
    filename: str
    content: str


class YaraValidateRequest(BaseModel):
    source: Optional[str] = None
    include_legacy: bool = False


class YaraBenchmarkRequest(BaseModel):
    include_legacy: bool = False


# ── Helpers ───────────────────────────────────────────────────────────────────

def _parse_bool(val: Any, default: bool) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(val: Any, default: int, lo: int, hi: int) -> int:
    if val is None:
        return default
    try:
        parsed = int(val)
        return max(lo, min(hi, parsed))
    except (ValueError, TypeError):
        return default


def _is_relative_to(path: Path, parent: Path) -> bool:
    """Python 3.8+ compatible Path.is_relative_to() helper."""
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _safe_filename(raw_name: str | None, fallback: str = "artifact.bin") -> str:
    name = Path(raw_name or fallback).name.strip()
    return name or fallback


def _build_batch_summary(results: list[Any], manifest_dict: dict[str, Any]) -> dict[str, Any]:
    sev_order = {"clean": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    malicious_cnt = sum(1 for r in results if r.risk_assessment.verdict == "malicious")
    suspicious_cnt = sum(1 for r in results if r.risk_assessment.verdict == "suspicious")
    clean_cnt = sum(1 for r in results if r.risk_assessment.verdict == "clean")
    sandbox_cnt = sum(1 for r in results if r.sandbox_correlation is not None)
    max_score = max((r.risk_assessment.score for r in results), default=0)

    worst_sev = "clean"
    worst_verdict = "clean"
    mitre_all: set[str] = set()
    for r in results:
        mitre_all.update(r.risk_assessment.mitre_attack)
        if sev_order.get(r.risk_assessment.severity, 0) > sev_order.get(worst_sev, 0):
            worst_sev = r.risk_assessment.severity
            worst_verdict = r.risk_assessment.verdict

    return {
        "total_samples": len(results),
        "malicious_count": malicious_cnt,
        "suspicious_count": suspicious_cnt,
        "clean_count": clean_cnt,
        "sandbox_matched_count": sandbox_cnt,
        "total_unique_iocs": manifest_dict.get("total_unique_iocs", 0),
        "summary_by_type": manifest_dict.get("summary_by_type", {}),
        "summary_by_validation": manifest_dict.get("summary_by_validation", {}),
        "max_risk_score": max_score,
        "overall_risk_level": worst_sev.upper(),
        "overall_verdict": worst_verdict.upper(),
        "mitre_attack": sorted(mitre_all),
    }


def _export_links(job_id: str) -> dict[str, str]:
    return {
        "json": f"/api/jobs/{job_id}/export/json",
        "stix": f"/api/jobs/{job_id}/export/stix",
        "csv": f"/api/jobs/{job_id}/export/csv",
        "markdown": f"/api/jobs/{job_id}/export/markdown",
        "html": f"/api/jobs/{job_id}/export/html",
        "triage": f"/api/jobs/{job_id}/export/triage",
    }


# ── Core Routes ───────────────────────────────────────────────────────────────

@app.get("/")
async def root():
    index = FRONTEND_DIR / "index.html"
    if index.exists():
        return FileResponse(str(index))
    return {"message": "Skandavel Static Analysis API v2.1 — visit /api/docs"}


@app.get("/api/health")
async def health():
    try:
        catalog = list_rule_catalog(RULES_DIR, include_legacy=True)
    except Exception:
        catalog = {"engine": "unavailable", "total_rules": 0, "total_files": 0, "validation_ok": False}

    sample_count = len(discover_targets([SAMPLES_DIR])) if SAMPLES_DIR.exists() else 0
    sandbox_count = len(list(SANDBOX_DIR.glob("*.json"))) if SANDBOX_DIR.exists() else 0

    return {
        "status": "ok",
        "version": "2.1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "yara_engine": catalog.get("engine"),
        "libyara_available": HAS_LIBYARA,
        "capstone_available": HAS_CAPSTONE,
        "sqlite_persistence": True,
        "yara_rules_total": catalog.get("total_rules", 0),
        "yara_files_total": catalog.get("total_files", 0),
        "sample_corpus_count": sample_count,
        "sandbox_reports_count": sandbox_count,
    }


@app.get("/api/dashboard")
async def get_dashboard():
    """Return live dashboard KPIs, recent persisted cases, and recent activity feed."""
    return {
        "metrics": case_store.dashboard_metrics(),
        "recent_jobs": case_store.list_jobs(limit=12),
        "events": case_store.list_events(limit=12),
    }


@app.post("/api/analyze")
async def analyze_files(
    request: Request,
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(default=[]),
    file: Optional[UploadFile] = File(default=None),
    sandbox_file: Optional[UploadFile] = File(default=None),
    enable_yara: bool = True,
    include_legacy_rules: bool = False,
    min_string_length: int = 4,
    enable_xor_scan: bool = True,
    include_benign_infra: bool = False,
    auto_match_sandbox: bool = True,
    max_file_mb: int = 100,
    case_ref: Optional[str] = None,
):
    """Upload one or multiple suspicious files (plus optional sandbox JSON) for static analysis."""
    uploads = list(files)
    if file is not None:
        uploads.append(file)
    if not uploads:
        raise HTTPException(status_code=400, detail="No artifact file(s) provided.")

    form_data = await request.form()
    opt_yara = _parse_bool(form_data.get("enable_yara"), enable_yara)
    opt_legacy = _parse_bool(form_data.get("include_legacy_rules"), include_legacy_rules)
    opt_min_str = _parse_int(form_data.get("min_string_length"), min_string_length, 3, 32)
    opt_xor = _parse_bool(form_data.get("enable_xor_scan"), enable_xor_scan)
    opt_benign_infra = _parse_bool(form_data.get("include_benign_infra"), include_benign_infra)
    opt_auto_sb = _parse_bool(form_data.get("auto_match_sandbox"), auto_match_sandbox)
    opt_max_mb = _parse_int(form_data.get("max_file_mb"), max_file_mb, 1, 500)
    raw_case_ref = form_data.get("case_ref") or case_ref
    raw_notes = str(form_data.get("analyst_notes") or "").strip()
    raw_source = str(form_data.get("evidence_source") or "workstation_intake").strip()

    job_id = str(uuid.uuid4())
    resolved_case_ref = str(raw_case_ref).strip() if raw_case_ref else f"CASE-{job_id[:6].upper()}"
    job_upload_dir = UPLOAD_DIR / job_id
    job_upload_dir.mkdir(parents=True, exist_ok=True)

    saved_targets: list[tuple[Path, str]] = []
    for idx, up in enumerate(uploads):
        safe_name = _safe_filename(up.filename, fallback=f"artifact_{idx}.bin")
        dest = job_upload_dir / f"{idx:03d}_{safe_name}"
        size = 0
        async with aiofiles.open(dest, "wb") as out:
            while chunk := await up.read(65536):
                size += len(chunk)
                if size > MAX_FILE_SIZE:
                    await up.close()
                    shutil.rmtree(job_upload_dir, ignore_errors=True)
                    raise HTTPException(status_code=413, detail=f"File '{safe_name}' exceeds 100 MB limit")
                await out.write(chunk)
        saved_targets.append((dest, safe_name))

    saved_sandbox_path: Path | None = None
    if sandbox_file is not None and sandbox_file.filename:
        sb_name = _safe_filename(sandbox_file.filename, fallback="sandbox.json")
        saved_sandbox_path = job_upload_dir / f"_sandbox_{sb_name}"
        sb_bytes = await sandbox_file.read()
        if len(sb_bytes) > 25 * 1024 * 1024:
            shutil.rmtree(job_upload_dir, ignore_errors=True)
            raise HTTPException(status_code=413, detail="Sandbox JSON report exceeds 25 MB limit")
        try:
            json.loads(sb_bytes.decode("utf-8"))
        except Exception as exc:
            shutil.rmtree(job_upload_dir, ignore_errors=True)
            raise HTTPException(status_code=400, detail=f"Invalid sandbox JSON file: {exc}")
        saved_sandbox_path.write_bytes(sb_bytes)

    is_batch = len(saved_targets) > 1
    display_label = f"Batch ({len(saved_targets)} files)" if is_batch else saved_targets[0][1]
    submitted_at = datetime.now(timezone.utc).isoformat()

    job_record = {
        "job_id": job_id,
        "case_ref": resolved_case_ref,
        "job_type": "batch" if is_batch else "single",
        "file_name": display_label,
        "file_names": [name for _, name in saved_targets],
        "file_count": len(saved_targets),
        "upload_dir": str(job_upload_dir),
        "status": "queued",
        "submitted_at": submitted_at,
        "progress": "queued",
        "options": {
            "enable_yara": opt_yara,
            "include_legacy_rules": opt_legacy,
            "min_string_length": opt_min_str,
            "enable_xor_scan": opt_xor,
            "include_benign_infra": opt_benign_infra,
            "auto_match_sandbox": opt_auto_sb,
            "sandbox_uploaded": saved_sandbox_path is not None,
            "evidence_source": raw_source,
            "analyst_notes": raw_notes,
        },
        "result": None,
        "error": None,
    }
    jobs[job_id] = job_record
    case_store.upsert_job(job_record)
    case_store.add_event(submitted_at, job_id, "Evidence intake registered", f"{display_label} ({resolved_case_ref})")

    background_tasks.add_task(
        _run_analysis_job,
        job_id=job_id,
        targets=saved_targets,
        explicit_sandbox=saved_sandbox_path,
        auto_match_sandbox=opt_auto_sb,
        enable_yara=opt_yara,
        include_legacy_rules=opt_legacy,
        min_string_length=opt_min_str,
        enable_xor_scan=opt_xor,
        include_benign_infra=opt_benign_infra,
        max_analysis_bytes=opt_max_mb * 1024 * 1024 if opt_max_mb > 0 else DEFAULT_MAX_ANALYSIS_BYTES,
    )

    return {
        "job_id": job_id,
        "case_ref": resolved_case_ref,
        "job_type": "batch" if is_batch else "single",
        "file_count": len(saved_targets),
        "status": "queued",
        "message": "Analysis started",
    }


@app.get("/api/samples")
async def list_samples():
    """List built-in inert synthetic test fixtures and sandbox telemetry datasets."""
    items: list[dict[str, Any]] = []
    if SAMPLES_DIR.exists():
        for group in ("suspicious", "benign"):
            gdir = SAMPLES_DIR / group
            if not gdir.is_dir():
                continue
            for p in sorted(gdir.iterdir()):
                if not p.is_file() or p.suffix.lower() in {".md", ".py", ".pyc"}:
                    continue
                has_sb = False
                if SANDBOX_DIR.is_dir():
                    stem = p.stem.lower()
                    has_sb = any(stem in sb.stem.lower() for sb in SANDBOX_DIR.glob("*.json"))
                items.append(
                    {
                        "name": p.name,
                        "category": group,
                        "relative_path": f"{group}/{p.name}",
                        "size_bytes": p.stat().st_size,
                        "has_sandbox_telemetry": has_sb,
                    }
                )
    sandbox_files = sorted(p.name for p in SANDBOX_DIR.glob("*.json")) if SANDBOX_DIR.is_dir() else []
    return {
        "samples": items,
        "sandbox_reports": sandbox_files,
        "safety_note": "All built-in fixtures are inert, non-functional synthetic test files.",
    }


@app.post("/api/analyze/samples")
async def analyze_builtin_samples(
    background_tasks: BackgroundTasks,
    req: SampleRunRequest = Body(default_factory=SampleRunRequest),
):
    """Run static triage on selected built-in synthetic samples (or entire corpus)."""
    if not SAMPLES_DIR.exists():
        raise HTTPException(status_code=404, detail="Built-in sample corpus directory not found.")

    all_targets = discover_targets([SAMPLES_DIR])
    if req.sample_names:
        wanted = set(req.sample_names)
        selected = [p for p in all_targets if p.name in wanted or f"{p.parent.name}/{p.name}" in wanted]
        if not selected:
            raise HTTPException(status_code=404, detail="No matching built-in sample files found.")
    else:
        selected = all_targets

    job_id = str(uuid.uuid4())
    resolved_case_ref = req.case_ref or f"CORPUS-{job_id[:6].upper()}"
    targets = [(p, p.name) for p in selected]
    is_batch = len(targets) > 1
    display_label = f"Sample Corpus ({len(targets)} files)" if is_batch else targets[0][1]
    submitted_at = datetime.now(timezone.utc).isoformat()

    job_record = {
        "job_id": job_id,
        "case_ref": resolved_case_ref,
        "job_type": "batch" if is_batch else "single",
        "file_name": display_label,
        "file_names": [name for _, name in targets],
        "file_count": len(targets),
        "upload_dir": None,
        "status": "queued",
        "submitted_at": submitted_at,
        "progress": "queued",
        "options": req.model_dump(),
        "result": None,
        "error": None,
    }
    jobs[job_id] = job_record
    case_store.upsert_job(job_record)
    case_store.add_event(submitted_at, job_id, "Corpus triage submitted", f"{display_label} ({resolved_case_ref})")

    background_tasks.add_task(
        _run_analysis_job,
        job_id=job_id,
        targets=targets,
        explicit_sandbox=None,
        auto_match_sandbox=req.auto_match_sandbox,
        enable_yara=req.enable_yara,
        include_legacy_rules=req.include_legacy_rules,
        min_string_length=req.min_string_length,
        enable_xor_scan=req.enable_xor_scan,
        include_benign_infra=req.include_benign_infra,
        max_analysis_bytes=DEFAULT_MAX_ANALYSIS_BYTES,
    )

    return {
        "job_id": job_id,
        "case_ref": resolved_case_ref,
        "job_type": "batch" if is_batch else "single",
        "file_count": len(targets),
        "status": "queued",
        "message": "Sample corpus analysis started",
    }


@app.get("/api/jobs/{job_id}")
async def get_job(job_id: str):
    """Poll for analysis results (in-memory active or persisted on disk)."""
    if job_id in jobs:
        return jobs[job_id]
    persisted = case_store.get_job(job_id)
    if persisted is not None:
        return persisted
    raise HTTPException(404, "Job not found")


@app.get("/api/jobs")
async def list_jobs():
    """List all submitted jobs (persisted SQLite + active), most recent first."""
    persisted = case_store.list_jobs(limit=100)
    by_id = {j["job_id"]: j for j in persisted}
    for jid, j in jobs.items():
        res = j.get("result") or {}
        bs = res.get("batch_summary") or {}
        by_id[jid] = {
            "job_id": jid,
            "case_ref": j.get("case_ref"),
            "job_type": j.get("job_type", "single"),
            "file_name": j["file_name"],
            "file_count": j.get("file_count", 1),
            "status": j["status"],
            "submitted_at": j["submitted_at"],
            "completed_at": j.get("completed_at"),
            "risk_level": bs.get("overall_risk_level") or res.get("risk_level"),
            "risk_score": bs.get("max_risk_score") if bs else res.get("risk_score"),
            "verdict": bs.get("overall_verdict") or res.get("verdict"),
            "unique_iocs": bs.get("total_unique_iocs"),
            "yara_hits": sum((s.get("yara") or {}).get("matches_count", 0) for s in res.get("samples", []))
            if res
            else 0,
            "primary_sha256": (res.get("hashes") or {}).get("sha256"),
        }
    return sorted(by_id.values(), key=lambda x: x.get("submitted_at", ""), reverse=True)


def _ensure_completed_job_dir(job_id: str) -> tuple[dict[str, Any], Path]:
    job = jobs.get(job_id) or case_store.get_job(job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    if job["status"] != "completed":
        raise HTTPException(400, f"Job not completed yet (status: {job['status']})")
    job_rep_dir = REPORTS_DIR / job_id
    if not job_rep_dir.is_dir():
        raise HTTPException(404, "Report directory not found")
    return job, job_rep_dir


@app.get("/api/jobs/{job_id}/report")
async def download_report(
    job_id: str,
    format: str = Query("json", pattern="^(json|stix|csv|markdown|md|html|triage)$"),
    inline: bool = False,
):
    """Download IoC manifest or analysis report in JSON, STIX 2.1, CSV, Markdown, or HTML."""
    return await export_job_artifact(job_id=job_id, fmt=format, inline=inline)


@app.get("/api/jobs/{job_id}/export/{fmt}")
async def export_job_artifact(job_id: str, fmt: str, inline: bool = False):
    """Download or view a generated job deliverable."""
    job, job_rep_dir = _ensure_completed_job_dir(job_id)
    fmt_low = fmt.lower()
    mapping = {
        "json": ("ioc_manifest.json", "application/json"),
        "stix": ("ioc_manifest_stix.json", "application/stix+json"),
        "csv": ("ioc_manifest.csv", "text/csv"),
        "markdown": ("malware_analysis_report.md", "text/markdown"),
        "md": ("malware_analysis_report.md", "text/markdown"),
        "html": ("malware_analysis_report.html", "text/html"),
        "triage": ("triage_results.json", "application/json"),
    }
    if fmt_low not in mapping:
        raise HTTPException(400, f"Unsupported export format: {fmt}")

    filename, media_type = mapping[fmt_low]
    fpath = job_rep_dir / filename
    if not fpath.exists():
        raise HTTPException(404, f"Artifact '{filename}' not found")

    if fmt_low == "html" and inline:
        return HTMLResponse(content=fpath.read_text(encoding="utf-8"))

    safe_prefix = Path(job["file_name"]).stem.replace(" ", "_")[:40]
    download_name = f"{safe_prefix}_{filename}" if job.get("job_type") == "single" else filename
    return FileResponse(str(fpath), media_type=media_type, filename=download_name)


@app.delete("/api/jobs/{job_id}")
async def delete_job(job_id: str):
    """Remove a job from SQLite, memory, uploads, and reports."""
    job = jobs.pop(job_id, None) or case_store.get_job(job_id)
    deleted_db = case_store.delete_job(job_id)
    if job is None and not deleted_db:
        raise HTTPException(404, "Job not found")
    if job and job.get("upload_dir"):
        shutil.rmtree(job["upload_dir"], ignore_errors=True)
    shutil.rmtree(REPORTS_DIR / job_id, ignore_errors=True)
    return {"message": "Job deleted"}


# ── YARA Rules & Benchmark Routes ─────────────────────────────────────────────

@app.get("/api/yara/rules")
async def get_yara_rules(include_legacy: bool = True):
    """List YARA rule files, parsed rule metadata, and compilation status."""
    try:
        return list_rule_catalog(RULES_DIR, include_legacy=include_legacy)
    except Exception as exc:
        raise HTTPException(500, f"Failed to load YARA catalog: {exc}")


@app.post("/api/yara/validate")
async def validate_yara_rules(req: YaraValidateRequest = Body(default_factory=YaraValidateRequest)):
    """Validate index.yar compilation or test-compile a submitted YARA rule snippet."""
    if req.source is not None and req.source.strip():
        ok, msg = validate_rule_source(req.source)
        return {"valid": ok, "detail": msg, "mode": "custom_source"}
    try:
        scanner = YaraScanner(RULES_DIR, include_legacy=req.include_legacy)
        ok, msg = scanner.validate_index()
        return {
            "valid": ok,
            "detail": msg,
            "files_loaded": len(scanner.loaded_files),
            "mode": "repository_index",
        }
    except Exception as exc:
        return {"valid": False, "detail": str(exc), "mode": "repository_index"}


@app.post("/api/yara/rules")
async def save_custom_yara_rule(req: YaraRuleSaveRequest):
    """Validate and save a custom .yar rule file into backend/yara_rules/custom/."""
    safe_name = _safe_filename(req.filename, fallback="custom_rule.yar")
    if not safe_name.endswith((".yar", ".yara")):
        safe_name = f"{safe_name}.yar"
    dest = (CUSTOM_RULES_DIR / safe_name).resolve()
    if not _is_relative_to(dest, CUSTOM_RULES_DIR.resolve()):
        raise HTTPException(400, "Invalid rule filename")

    ok, msg = validate_rule_source(req.content)
    if not ok:
        raise HTTPException(400, detail=msg)

    dest.write_text(req.content, encoding="utf-8")
    return {
        "saved": safe_name,
        "validation_detail": msg,
        "catalog": list_rule_catalog(RULES_DIR, include_legacy=True),
    }


@app.delete("/api/yara/rules/{filename}")
async def delete_custom_yara_rule(filename: str):
    """Delete a user-added custom YARA rule file."""
    safe_name = _safe_filename(filename)
    target = (CUSTOM_RULES_DIR / safe_name).resolve()
    if not _is_relative_to(target, CUSTOM_RULES_DIR.resolve()) or not target.exists():
        raise HTTPException(404, "Custom rule file not found")
    target.unlink()
    return {"deleted": safe_name}


@app.post("/api/yara/benchmark")
async def run_yara_benchmark(req: YaraBenchmarkRequest = Body(default_factory=YaraBenchmarkRequest)):
    """Benchmark the YARA repository against the positive/suspicious and benign sample corpora."""
    pos_dir = SAMPLES_DIR / "suspicious"
    neg_dir = SAMPLES_DIR / "benign"
    if not pos_dir.is_dir() or not neg_dir.is_dir():
        raise HTTPException(404, "Sample corpus directories (samples/suspicious & samples/benign) not found.")

    pos = discover_targets([pos_dir])
    neg = discover_targets([neg_dir])
    try:
        return benchmark_yara_rules(RULES_DIR, pos, neg, include_legacy=req.include_legacy)
    except Exception as exc:
        raise HTTPException(500, f"Benchmark failed: {exc}")


# ── Background Job Execution ──────────────────────────────────────────────────

def _run_analysis_job(
    job_id: str,
    targets: list[tuple[Path, str]],
    explicit_sandbox: Path | None,
    auto_match_sandbox: bool,
    enable_yara: bool,
    include_legacy_rules: bool,
    min_string_length: int,
    enable_xor_scan: bool,
    include_benign_infra: bool,
    max_analysis_bytes: int,
) -> None:
    """Execute full static triage pipeline for single or batch targets in background thread."""
    jobs[job_id]["status"] = "running"
    jobs[job_id]["started_at"] = datetime.now(timezone.utc).isoformat()
    case_store.upsert_job(jobs[job_id])

    try:
        jobs[job_id]["progress"] = "initializing pipeline"
        rules_path = RULES_DIR if enable_yara else None
        pipeline = TriagePipeline(
            rules_path=rules_path,
            max_analysis_bytes=max_analysis_bytes,
            min_string_len=min_string_length,
            enable_xor_scan=enable_xor_scan,
            include_benign_infra=include_benign_infra,
            include_legacy_rules=include_legacy_rules,
        )
        rules_loaded_count = len(pipeline.scanner.loaded_files) if pipeline.scanner else 0
        sandbox_dir = SANDBOX_DIR if auto_match_sandbox and SANDBOX_DIR.is_dir() else None

        explicit_sb_meta: dict[str, Any] | None = None
        if explicit_sandbox is not None and explicit_sandbox.exists():
            try:
                explicit_sb_meta = _normalize_sandbox_payload(
                    json.loads(explicit_sandbox.read_text(encoding="utf-8"))
                )
            except Exception:
                explicit_sb_meta = None

        results = []
        total = len(targets)
        for idx, (fpath, display_name) in enumerate(targets, start=1):
            jobs[job_id]["progress"] = f"analyzing {display_name} ({idx}/{total})"
            sb_file: Path | None = None
            if explicit_sandbox is not None:
                if total == 1:
                    sb_file = explicit_sandbox
                elif explicit_sb_meta is not None:
                    f_sha = compute_file_hashes(fpath, include_ssdeep=False).sha256.lower()
                    sb_sha = explicit_sb_meta.get("sample_sha256", "")
                    sb_name = explicit_sb_meta.get("sample_name", "").lower()
                    if (sb_sha and sb_sha == f_sha) or (sb_name and sb_name == display_name.lower()):
                        sb_file = explicit_sandbox
            res = pipeline.analyze_file(
                fpath,
                sandbox_file=sb_file,
                sandbox_dir=sandbox_dir,
                max_stored_strings=1500 if total == 1 else 600,
                display_name=display_name,
            )
            results.append(res)

        jobs[job_id]["progress"] = "building IoC manifest & STIX/CSV/HTML/MD reports"
        manifest = build_ioc_manifest(results)
        manifest_dict = manifest.to_dict()

        job_rep_dir = REPORTS_DIR / job_id
        job_rep_dir.mkdir(parents=True, exist_ok=True)
        write_ioc_manifest_files(manifest, job_rep_dir)
        write_analysis_reports(results, manifest, job_rep_dir)

        serialized_triage = []
        for res in results:
            d = res.to_dict()
            d["extracted_strings"] = [
                s for s in d["extracted_strings"]
                if s["encoding"] in {"base64-decoded", "base64-zlib-decoded", "hex-decoded", "charcode-decoded", "backtick-decoded"}
                or s["encoding"].startswith("xor-")
            ][:50]
            serialized_triage.append(d)
        (job_rep_dir / "triage_results.json").write_text(
            json.dumps(serialized_triage, indent=2),
            encoding="utf-8",
        )

        web_samples = [
            triage_result_to_web_payload(
                res,
                rules_loaded_count=rules_loaded_count,
                max_analysis_bytes=max_analysis_bytes,
            )
            for res in results
        ]
        primary = dict(web_samples[0])
        batch_summary = _build_batch_summary(results, manifest_dict)
        batch_clusters = cluster_batch_artifacts(web_samples)

        primary["ioc_manifest"] = manifest_dict
        primary["samples"] = web_samples
        primary["batch_summary"] = batch_summary
        primary["batch_clusters"] = batch_clusters
        primary["exports"] = _export_links(job_id)

        completed_at = datetime.now(timezone.utc).isoformat()
        jobs[job_id]["status"] = "completed"
        jobs[job_id]["completed_at"] = completed_at
        jobs[job_id]["result"] = primary
        jobs[job_id]["progress"] = "done"

        case_store.upsert_job(jobs[job_id])
        case_store.add_event(
            completed_at,
            job_id,
            "Static inspection completed",
            f"{jobs[job_id]['file_name']} · {batch_summary['overall_verdict']} ({batch_summary['max_risk_score']}/100, {batch_summary['total_unique_iocs']} IoCs)",
        )

    except Exception as exc:
        import traceback

        failed_at = datetime.now(timezone.utc).isoformat()
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["error"] = str(exc)
        jobs[job_id]["traceback"] = traceback.format_exc()
        jobs[job_id]["progress"] = "error"
        case_store.upsert_job(jobs[job_id])
        case_store.add_event(failed_at, job_id, "Inspection failed", str(exc)[:140])


def run_server() -> None:
    """Cross-platform launcher for Windows/Cloud/macOS/Linux (python backend/main.py)."""
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Skandavel Static Analysis Workbench Server")
    parser.add_argument(
        "--host",
        default=os.environ.get("SKANDAVEL_HOST") or os.environ.get("HOST") or "0.0.0.0",
        help="Bind host (default: 0.0.0.0 or $SKANDAVEL_HOST / $HOST)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("SKANDAVEL_PORT") or os.environ.get("PORT") or "8000"),
        help="Bind port (default: 8000 or $SKANDAVEL_PORT / $PORT)",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable hot-reload for local development (not recommended on Windows Cloud).",
    )
    args = parser.parse_args()

    local_url = f"http://127.0.0.1:{args.port}"
    print(f"Starting Skandavel Workbench on {args.host}:{args.port} (local browser: {local_url})")
    if args.reload:
        uvicorn.run("main:app", host=args.host, port=args.port, reload=True, app_dir=_BACKEND_DIR)
    else:
        uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    run_server()
