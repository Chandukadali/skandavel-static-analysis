"""Persistent SQLite case & job store + cross-sample clustering."""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterator


class CaseStore:
    """Thread-safe SQLite store persisting triage jobs, artifacts, and case summaries."""

    def __init__(self, db_path: str | Path, reports_dir: str | Path) -> None:
        self.db_path = Path(db_path)
        self.reports_dir = Path(reports_dir)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    case_ref TEXT NOT NULL,
                    job_type TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    file_count INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    submitted_at TEXT NOT NULL,
                    completed_at TEXT,
                    risk_level TEXT,
                    risk_score INTEGER,
                    verdict TEXT,
                    unique_iocs INTEGER,
                    yara_hits INTEGER,
                    primary_sha256 TEXT,
                    primary_imphash TEXT,
                    options_json TEXT,
                    error TEXT,
                    upload_dir TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS case_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """
            )

    def upsert_job(self, job: dict[str, Any]) -> None:
        res = job.get("result") or {}
        bs = res.get("batch_summary") or {}
        hashes = res.get("hashes") or {}
        yara = res.get("yara") or {}
        risk_level = bs.get("overall_risk_level") or res.get("risk_level")
        risk_score = bs.get("max_risk_score") if bs else res.get("risk_score")
        verdict = bs.get("overall_verdict") or res.get("verdict")
        unique_iocs = bs.get("total_unique_iocs")
        if unique_iocs is None and isinstance(res.get("ioc_manifest"), dict):
            unique_iocs = res["ioc_manifest"].get("total_unique_iocs")
        yara_hits = sum((s.get("yara") or {}).get("matches_count", 0) for s in res.get("samples", [])) or yara.get("matches_count", 0)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    job_id, case_ref, job_type, file_name, file_count, status,
                    submitted_at, completed_at, risk_level, risk_score, verdict,
                    unique_iocs, yara_hits, primary_sha256, primary_imphash,
                    options_json, error, upload_dir
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    status=excluded.status,
                    completed_at=excluded.completed_at,
                    risk_level=excluded.risk_level,
                    risk_score=excluded.risk_score,
                    verdict=excluded.verdict,
                    unique_iocs=excluded.unique_iocs,
                    yara_hits=excluded.yara_hits,
                    primary_sha256=excluded.primary_sha256,
                    primary_imphash=excluded.primary_imphash,
                    error=excluded.error
                """,
                (
                    job["job_id"],
                    job.get("case_ref") or f"CASE-{job['job_id'][:6].upper()}",
                    job.get("job_type", "single"),
                    job["file_name"],
                    int(job.get("file_count", 1)),
                    job["status"],
                    job["submitted_at"],
                    job.get("completed_at"),
                    risk_level,
                    risk_score,
                    verdict,
                    unique_iocs,
                    yara_hits,
                    hashes.get("sha256"),
                    hashes.get("imphash"),
                    json.dumps(job.get("options") or {}),
                    job.get("error"),
                    job.get("upload_dir"),
                ),
            )

        if res:
            out_dir = self.reports_dir / job["job_id"]
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "job_result.json").write_text(
                json.dumps(job, indent=2, default=str),
                encoding="utf-8",
            )

    def add_event(self, created_at: str, job_id: str, title: str, detail: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO case_events (created_at, job_id, title, detail) VALUES (?, ?, ?, ?)",
                (created_at, job_id, title, detail),
            )

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs ORDER BY submitted_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["options"] = json.loads(d.pop("options_json") or "{}")
            out.append(d)
        return out

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        result_file = self.reports_dir / job_id / "job_result.json"
        if result_file.exists():
            try:
                return json.loads(result_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["options"] = json.loads(d.pop("options_json") or "{}")
        d["result"] = None
        return d

    def delete_job(self, job_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM jobs WHERE job_id = ?", (job_id,))
            conn.execute("DELETE FROM case_events WHERE job_id = ?", (job_id,))
        return cur.rowcount > 0

    def list_events(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT created_at, job_id, title, detail FROM case_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def dashboard_metrics(self) -> dict[str, Any]:
        with self._connect() as conn:
            tot_jobs = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            tot_files = conn.execute("SELECT COALESCE(SUM(file_count), 0) FROM jobs WHERE status='completed'").fetchone()[0]
            flagged = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE status='completed' AND verdict IN ('MALICIOUS', 'SUSPICIOUS')"
            ).fetchone()[0]
            tot_iocs = conn.execute("SELECT COALESCE(SUM(unique_iocs), 0) FROM jobs WHERE status='completed'").fetchone()[0]
            tot_yara = conn.execute("SELECT COALESCE(SUM(yara_hits), 0) FROM jobs WHERE status='completed'").fetchone()[0]
        return {
            "total_cases": tot_jobs,
            "files_processed": tot_files,
            "requires_review": flagged,
            "total_iocs_extracted": tot_iocs,
            "total_yara_hits": tot_yara,
        }


def cluster_batch_artifacts(web_samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Identify shared imphashes, Rich hashes, and overlapping IoCs across batch samples."""
    imphash_groups: dict[str, list[str]] = {}
    ioc_groups: dict[str, list[str]] = {}

    for s in web_samples:
        name = (s.get("file_info") or {}).get("name", "sample")
        imp = (s.get("hashes") or {}).get("imphash")
        if imp:
            imphash_groups.setdefault(imp, []).append(name)
        for ioc in s.get("iocs") or []:
            if ioc.get("ioc_type") in {"url", "domain", "ipv4", "registry_key", "mutex_or_pipe"}:
                key = f"{ioc['ioc_type']}:{ioc['value'].lower()}"
                bucket = ioc_groups.setdefault(key, [])
                if name not in bucket:
                    bucket.append(name)

    shared_imphashes = [
        {"imphash": imp, "samples": names}
        for imp, names in imphash_groups.items()
        if len(names) > 1
    ]
    shared_iocs = [
        {"indicator": ind, "samples": names}
        for ind, names in ioc_groups.items()
        if len(names) > 1
    ]
    return {
        "shared_imphashes": shared_imphashes,
        "shared_iocs": shared_iocs[:30],
    }
