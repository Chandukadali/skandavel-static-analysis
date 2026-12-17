#!/usr/bin/env python3
"""Production CLI entrypoint for the Automated Static Malware Triage & IoC Pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parent / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

for _stream in (sys.stdout, sys.stderr):
    _reconfigure = getattr(_stream, "reconfigure", None)
    if callable(_reconfigure):
        try:
            _reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

from analyzer.file_detector import DEFAULT_MAX_ANALYSIS_BYTES
from analyzer.workflow import discover_targets, run_batch_workflow
from analyzer.yara_scanner import DEFAULT_RULES_DIR, YaraScanner, benchmark_yara_rules

_SEVERITY_ORDER = {"clean": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for static triage, YARA validation, and benchmarking."""
    parser = argparse.ArgumentParser(
        prog="triage.py",
        description="Automated static malware triage, IoC extractor, YARA scanner, and sandbox validator.",
    )
    subparsers = parser.add_subparsers(dest="command", required=False)

    # scan subcommand
    scan_p = subparsers.add_parser("scan", help="Triage suspicious file(s) or directories safely without execution.")
    scan_p.add_argument(
        "-t", "--target",
        nargs="+",
        required=True,
        help="File(s) or directory path(s) to inspect statically.",
    )
    scan_p.add_argument(
        "-r", "--rules",
        default=str(DEFAULT_RULES_DIR),
        help="Path to YARA rules directory or .yar file (default: backend/yara_rules).",
    )
    scan_p.add_argument("--no-yara", action="store_true", help="Disable YARA rule scanning.")
    scan_p.add_argument("--include-legacy", action="store_true", help="Also include legacy rule pack.")
    scan_p.add_argument("-s", "--sandbox", default=None, help="Explicit sandbox behavioral JSON for single-target runs.")
    scan_p.add_argument("--sandbox-dir", default=None, help="Directory of sandbox JSON reports matched by SHA-256 or filename.")
    scan_p.add_argument("-o", "--output-dir", default="outputs", help="Directory for triage JSON, IoC manifests, and reports.")
    scan_p.add_argument("--max-file-mb", type=int, default=100, help="Max MB read into memory for deep parsing (default: 100).")
    scan_p.add_argument("--min-string-len", type=int, default=4, help="Minimum ASCII/UTF-16 string length (default: 4).")
    scan_p.add_argument("--no-xor-scan", action="store_true", help="Disable bounded single-byte XOR crib scan.")
    scan_p.add_argument("--include-benign-infra", action="store_true", help="Include benign infrastructure domains in IoC output.")
    scan_p.add_argument("--include-strings", action="store_true", help="Include raw extracted strings in triage_results.json.")
    scan_p.add_argument("--no-recursive", action="store_true", help="Do not recurse into target subdirectories.")
    scan_p.add_argument("--workers", type=int, default=4, help="Parallel worker count for multi-file batches.")
    scan_p.add_argument("--yara-benchmark", default=None, help="Optional YARA benchmark JSON to include in generated reports.")
    scan_p.add_argument(
        "--fail-on-severity",
        choices=["low", "medium", "high", "critical"],
        default=None,
        help="Exit non-zero (code 2) if any triaged sample reaches >= threshold severity (for CI/SOC gates).",
    )
    scan_p.add_argument("--quiet", action="store_true", help="Suppress stdout summary table.")

    # validate-rules subcommand
    val_p = subparsers.add_parser("validate-rules", help="Compile and validate all YARA rules and index.yar.")
    val_p.add_argument(
        "-r", "--rules",
        default=str(DEFAULT_RULES_DIR),
        help="Path to YARA rules directory or .yar file.",
    )
    val_p.add_argument("--include-legacy", action="store_true", help="Include legacy rules in validation.")

    # benchmark-yara subcommand
    bench_p = subparsers.add_parser("benchmark-yara", help="Benchmark YARA rules against positive and benign control samples.")
    bench_p.add_argument("-r", "--rules", default=str(DEFAULT_RULES_DIR))
    bench_p.add_argument("--positives", nargs="+", required=True, help="Suspicious/positive sample files or directories.")
    bench_p.add_argument("--negatives", nargs="+", required=True, help="Benign control sample files or directories.")
    bench_p.add_argument("--include-legacy", action="store_true", help="Include legacy rules in benchmark.")
    bench_p.add_argument("-o", "--output", default=None, help="Optional JSON output file for benchmark metrics.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] not in {"scan", "validate-rules", "benchmark-yara", "-h", "--help"}:
        args_list = ["scan", *args_list]

    parser = build_parser()
    args = parser.parse_args(args_list)

    if args.command == "validate-rules":
        scanner = YaraScanner(args.rules, include_legacy=args.include_legacy)
        ok, msg = scanner.validate_index()
        print(f"[YARA VALIDATION] files={len(scanner.loaded_files)} status={ok} detail={msg}")
        return 0 if ok else 1

    if args.command == "benchmark-yara":
        pos = discover_targets(args.positives)
        neg = discover_targets(args.negatives)
        metrics = benchmark_yara_rules(args.rules, pos, neg, include_legacy=args.include_legacy)
        rendered = json.dumps(metrics, indent=2)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        print(rendered)
        return 0

    rules_path = None if args.no_yara else args.rules
    bench_data = None
    if args.yara_benchmark:
        bench_data = json.loads(Path(args.yara_benchmark).read_text(encoding="utf-8"))
    results, manifest, out_paths = run_batch_workflow(
        target_paths=args.target,
        output_dir=args.output_dir,
        rules_path=rules_path,
        sandbox_file=args.sandbox,
        sandbox_dir=args.sandbox_dir,
        recursive=not args.no_recursive,
        workers=args.workers,
        include_strings=args.include_strings,
        yara_benchmark=bench_data,
        max_analysis_bytes=args.max_file_mb * 1024 * 1024 if args.max_file_mb > 0 else DEFAULT_MAX_ANALYSIS_BYTES,
        min_string_len=args.min_string_len,
        enable_xor_scan=not args.no_xor_scan,
        include_benign_infra=args.include_benign_infra,
        include_legacy_rules=args.include_legacy,
    )

    if not args.quiet:
        print(f"Triaged {len(results)} sample(s) | Unique IoCs: {manifest.total_unique_iocs}")
        for r in results:
            ra = r.risk_assessment
            sb = (
                f" | sandbox={r.sandbox_correlation.metrics.get('ioc_confirmation_rate', 0):.0%}"
                if r.sandbox_correlation
                else ""
            )
            print(
                f"  - {r.file_metadata.filename:<34} "
                f"type={r.file_metadata.file_type:<17} "
                f"score={ra.score:>3}/100 ({ra.severity:<8} / {ra.verdict:<10}) "
                f"yara={len(r.yara_matches):<2} iocs={len(r.iocs):<2}{sb}"
            )
        print("Outputs written:")
        for key, path in out_paths.items():
            print(f"  {key}: {path}")

    if args.fail_on_severity:
        thresh = _SEVERITY_ORDER[args.fail_on_severity]
        if any(_SEVERITY_ORDER.get(r.risk_assessment.severity, 0) >= thresh for r in results):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
