"""Comprehensive Markdown and HTML Malware Analysis Report generator."""

from __future__ import annotations

import datetime as dt
import html
from pathlib import Path
from typing import Any

from .models import IoCManifest, TriageResult


def _md_cell(val: Any) -> str:
    """Escape pipe characters and newlines so values do not break Markdown tables."""
    return str(val).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _severity_badge(sev: str) -> str:
    low = sev.lower()
    palette = {
        "critical": ("#e25e6c", "rgba(226, 94, 108, 0.14)", "rgba(226, 94, 108, 0.35)"),
        "high": ("#e25e6c", "rgba(226, 94, 108, 0.14)", "rgba(226, 94, 108, 0.35)"),
        "medium": ("#e4ab58", "rgba(228, 171, 88, 0.14)", "rgba(228, 171, 88, 0.35)"),
        "low": ("#6d9ef2", "rgba(109, 158, 242, 0.14)", "rgba(109, 158, 242, 0.35)"),
        "clean": ("#4bb784", "rgba(75, 183, 132, 0.14)", "rgba(75, 183, 132, 0.35)"),
        "info": ("#b8b0a2", "rgba(184, 176, 162, 0.12)", "rgba(201, 165, 92, 0.25)"),
    }
    fg, bg, bd = palette.get(low, ("#b8b0a2", "rgba(184, 176, 162, 0.12)", "rgba(201, 165, 92, 0.25)"))
    return (
        f'<span style="display:inline-block;padding:2px 10px;border-radius:999px;border:1px solid {bd};'
        f'font-weight:700;font-size:10.5px;letter-spacing:0.06em;color:{fg};background:{bg};">'
        f"{html.escape(low.upper())}</span>"
    )


def _format_mitre_summary(results: list[TriageResult]) -> list[tuple[str, list[str]]]:
    technique_samples: dict[str, list[str]] = {}
    for r in results:
        for tid in r.risk_assessment.mitre_attack:
            technique_samples.setdefault(tid, []).append(r.file_metadata.filename)
    return sorted(technique_samples.items())


def render_markdown_report(
    results: list[TriageResult],
    manifest: IoCManifest,
    yara_benchmark: dict[str, Any] | None = None,
) -> str:
    """Render a comprehensive Markdown Malware Analysis Report across triaged samples."""
    generated = dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    malicious_cnt = sum(1 for r in results if r.risk_assessment.verdict == "malicious")
    suspicious_cnt = sum(1 for r in results if r.risk_assessment.verdict == "suspicious")
    clean_cnt = sum(1 for r in results if r.risk_assessment.verdict == "clean")
    sandbox_cnt = sum(1 for r in results if r.sandbox_correlation is not None)

    lines: list[str] = [
        "# Comprehensive Static Malware Triage & IoC Analysis Report",
        "",
        f"**Generated:** {generated}  ",
        f"**Samples Analyzed:** {len(results)} (`{malicious_cnt}` malicious, `{suspicious_cnt}` suspicious, `{clean_cnt}` clean)  ",
        f"**Sandbox Cross-Referenced:** {sandbox_cnt} / {len(results)} sample(s)  ",
        f"**Unique Extracted IoCs:** {manifest.total_unique_iocs}  ",
        "",
        "> **Safety Notice:** All artifacts were triaged strictly via read-only static inspection (`rb` mode) without execution, dynamic loading, or network detonation.",
        "",
        "## 1. Executive Summary & Risk Triage Matrix",
        "",
        "| Sample | Format | Size (B) | Entropy | YARA Hits | IoCs | Score | Verdict |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]

    for r in results:
        fm = r.file_metadata
        ra = r.risk_assessment
        lines.append(
            f"| `{_md_cell(fm.filename)}` | {_md_cell(fm.file_type)} | {fm.size_bytes:,} | {fm.overall_entropy:.2f} "
            f"| {len(r.yara_matches)} | {len(r.iocs)} | **{ra.score}/100** | `{ra.verdict.upper()}` ({ra.severity}) |"
        )

    lines.extend(["", "## 2. Cryptographic Hashes & Sample Inventory", ""])
    lines.append("| Sample | MD5 | SHA-256 | Imphash |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for r in results:
        lines.append(
            f"| `{_md_cell(r.file_metadata.filename)}` | `{r.hashes.md5}` | `{r.hashes.sha256}` | `{r.hashes.imphash or 'N/A'}` |"
        )

    lines.extend(["", "## 3. Per-Sample Technical Deep Dive", ""])
    for idx, r in enumerate(results, start=1):
        fm = r.file_metadata
        hi = r.header_inspection
        ra = r.risk_assessment
        lines.extend(
            [
                f"### 3.{idx} `{_md_cell(fm.filename)}` — {ra.verdict.upper()} (Risk Score: {ra.score}/100, Severity: {ra.severity.upper()})",
                "",
                f"- **Magic / Type:** `{fm.file_type}` — {fm.magic_description} (`{fm.magic_hex}`)",
                f"- **Entropy:** Overall `{fm.overall_entropy:.4f}`, Max 1KiB Window `{fm.max_window_entropy:.4f}`, High-Entropy Windows (`>=7.0`): `{fm.high_entropy_windows}`",
                f"- **SHA-256:** `{r.hashes.sha256}`",
            ]
        )
        if r.hashes.imphash:
            lines.append(f"- **PE Imphash:** `{r.hashes.imphash}`")
        if hi.format_type in {"PE", "ELF"}:
            lines.append(
                f"- **Binary Header:** `{hi.format_type}` {hi.bitness or ''}-bit {hi.architecture or 'unknown'} "
                f"(`{hi.binary_subtype or 'N/A'}`), Entry Point: `{hi.entry_point or 'N/A'}` "
                f"(Section: `{hi.entry_point_section or 'N/A'}`)"
            )
            if hi.compile_timestamp:
                lines.append(f"- **Compile Timestamp:** `{hi.compile_timestamp}`")
            if hi.interpreter:
                lines.append(f"- **ELF Interpreter:** `{hi.interpreter}`")
            if hi.security_mitigations:
                mits = ", ".join(f"{k}={'Yes' if v else 'No'}" for k, v in hi.security_mitigations.items())
                lines.append(f"- **Mitigations:** {mits}")
            if hi.has_authenticode:
                lines.append("- **Authenticode Security Directory:** Present")
            if hi.debug_pdb_paths:
                lines.append(f"- **PDB Debug Paths:** {', '.join(f'`{p}`' for p in hi.debug_pdb_paths)}")
            if hi.tls_callbacks:
                lines.append(f"- **TLS Callbacks:** {', '.join(f'`{c}`' for c in hi.tls_callbacks)}")

        if hi.anomalies:
            lines.append(f"- **Structural Anomalies:** {', '.join(f'`{a}`' for a in hi.anomalies)}")

        if hi.sections:
            lines.extend(
                [
                    "",
                    "#### Sections",
                    "",
                    "| Name | Virtual Addr | Virtual Size | Raw Size | Entropy | Perms | Anomalies |",
                    "| :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
                ]
            )
            for s in hi.sections:
                anoms = ", ".join(s.anomalies) if s.anomalies else "None"
                lines.append(
                    f"| `{_md_cell(s.name)}` | `{s.virtual_address}` | {s.virtual_size:,} | {s.raw_size:,} | {s.entropy:.2f} | `{s.permissions}` | {_md_cell(anoms)} |"
                )

        if hi.capabilities:
            lines.extend(
                [
                    "",
                    "#### Inferred Import / Symbol Capabilities",
                    "",
                    "| Capability | Severity | MITRE ATT&CK | Matched APIs / Symbols |",
                    "| :--- | :--- | :--- | :--- |",
                ]
            )
            for c in hi.capabilities:
                lines.append(
                    f"| `{c.capability}` | {c.severity} | {', '.join(c.mitre_attack)} | `{_md_cell(', '.join(c.matched_apis[:8]))}` |"
                )

        if r.yara_matches:
            lines.extend(
                [
                    "",
                    "#### YARA Rule Detections",
                    "",
                    "| Rule | Namespace | Severity | Category | MITRE | Evidence |",
                    "| :--- | :--- | :--- | :--- | :--- | :--- |",
                ]
            )
            for ym in r.yara_matches:
                sev = ym.meta.get("severity", "medium")
                cat = ym.meta.get("category", "-")
                mitre = ym.meta.get("mitre_attack", "-")
                ev = "; ".join(f"{ms['identifier']}@{hex(ms['offset'])}" for ms in ym.matched_strings[:3]) or "-"
                lines.append(
                    f"| `{ym.rule}` | `{_md_cell(ym.namespace)}` | {sev} | `{cat}` | `{mitre}` | `{_md_cell(ev)}` |"
                )

        if r.iocs:
            lines.extend(
                [
                    "",
                    "#### Extracted Indicators of Compromise (Defanged)",
                    "",
                    "| Type | Defanged Indicator | Severity | Validation | Confidence | Context |",
                    "| :--- | :--- | :--- | :--- | ---: | :--- |",
                ]
            )
            for ioc in r.iocs[:40]:
                lines.append(
                    f"| `{ioc.ioc_type}` | `{_md_cell(ioc.defanged)}` | {ioc.severity} | `{ioc.validation_status}` | {ioc.confidence:.2f} | `{_md_cell(ioc.context)}` |"
                )

        decoded = [s for s in r.extracted_strings if s.encoding == "base64-decoded" or s.encoding.startswith("xor-")]
        if decoded:
            lines.extend(["", "#### Statically Deobfuscated Strings", ""])
            for ds in decoded[:10]:
                lines.append(f"- `[{ds.encoding} @ {hex(ds.offset)}]` `{ds.value[:160]}`")

        if r.sandbox_correlation is not None:
            sc = r.sandbox_correlation
            lines.extend(
                [
                    "",
                    "#### Sandbox Behavioral Cross-Reference Validation",
                    "",
                    f"- **Sandbox Engine:** `{sc.sandbox_engine}` (Matched by `{sc.matched_by}`, Evasion Detected: `{sc.evasion_detected}`)",
                    f"- **IoC Confirmation Rate:** `{sc.metrics.get('ioc_confirmation_rate', 0.0):.1%}` "
                    f"(`{len(sc.confirmed_iocs)}` confirmed, `{len(sc.static_only_iocs)}` static-only/dormant, `{len(sc.dynamic_only_iocs)}` dynamic-only)",
                    f"- **Capability Precision / Recall / F1:** "
                    f"`{sc.metrics.get('capability_precision', 0.0):.2f}` / "
                    f"`{sc.metrics.get('capability_recall', 0.0):.2f}` / "
                    f"`{sc.metrics.get('capability_f1', 0.0):.2f}`",
                ]
            )
            if sc.confirmed_capabilities:
                lines.append(f"- **Confirmed Capabilities:** {', '.join(f'`{c}`' for c in sc.confirmed_capabilities)}")
            if sc.static_untriggered_capabilities:
                lines.append(f"- **Static-Only (Untriggered) Capabilities:** {', '.join(f'`{c}`' for c in sc.static_untriggered_capabilities)}")
            if sc.dynamic_missed_capabilities:
                lines.append(f"- **Dynamic-Only (Runtime-Resolved) Capabilities:** {', '.join(f'`{c}`' for c in sc.dynamic_missed_capabilities)}")
            for note in sc.validation_notes:
                lines.append(f"- *Validation Note:* {note}")

        lines.extend(
            [
                "",
                "#### Explainable Risk Score Breakdown",
                "",
                "| Category | Factor | Points | Evidence |",
                "| :--- | :--- | ---: | :--- |",
            ]
        )
        for f in ra.factors:
            lines.append(f"| `{f.category}` | {_md_cell(f.description)} | {f.points:+d} | {_md_cell(f.evidence)} |")
        lines.append("")

    if yara_benchmark:
        lines.extend(
            [
                "## 4. YARA Rule Repository Validation & False-Positive Tuning",
                "",
                f"- **Validation Status:** {yara_benchmark.get('validation_status', 'N/A')}",
                f"- **Rule Files Loaded:** {yara_benchmark.get('rule_files_loaded', 0)}",
                f"- **Corpus Evaluation:** TP=`{yara_benchmark.get('true_positives')}`, FP=`{yara_benchmark.get('false_positives')}`, "
                f"TN=`{yara_benchmark.get('true_negatives')}`, FN=`{yara_benchmark.get('false_negatives')}`",
                f"- **Precision / Recall / F1:** `{yara_benchmark.get('precision'):.4f}` / `{yara_benchmark.get('recall'):.4f}` / `{yara_benchmark.get('f1_score'):.4f}`",
                f"- **False-Positive Rate:** `{yara_benchmark.get('false_positive_rate'):.4f}` (Scan duration: `{yara_benchmark.get('elapsed_ms')} ms`)",
                "",
            ]
        )

    mitre_rows = _format_mitre_summary(results)
    lines.extend(["## 5. MITRE ATT&CK Technique Mapping", ""])
    if mitre_rows:
        lines.append("| Technique ID | Observed In Samples |")
        lines.append("| :--- | :--- |")
        for tid, names in mitre_rows:
            lines.append(f"| `{tid}` | {', '.join(f'`{_md_cell(n)}`' for n in sorted(set(names)))} |")
    else:
        lines.append("No MITRE ATT&CK techniques mapped across analyzed samples.")

    lines.extend(
        [
            "",
            "## 6. Consolidated IoC Summary & Defensive Recommendations",
            "",
            f"- **Validation Breakdown:** {manifest.summary_by_validation}",
            f"- **Indicator Types:** {manifest.summary_by_type}",
            "",
            "### Recommended Containment & Detection Actions",
            "1. **Network Perimeter / DNS / Proxy Blocking:** Block all `confirmed` and `high`-severity defanged domains, URLs, and public IPv4 indicators from `ioc_manifest.csv` / `ioc_manifest_stix.json`.",
            "2. **Endpoint & EDR Hunting:** Hunt for extracted `registry_key` Run persistence entries, suspicious `mutex_or_pipe` artifacts, and sample SHA-256 hashes across SIEM/EDR telemetry.",
            "3. **YARA Deployment:** Deploy the tuned `.yar` rules from `backend/yara_rules/tuned/index.yar` into email gateways, artifact ingestion pipelines, and EDR memory/disk scanners.",
            "4. **Sandbox Evasion Investigation:** Re-detonate any samples showing `static_only` IoCs alongside `evasion_detected=True` in hardened, bare-metal or user-simulated sandboxes.",
            "",
        ]
    )
    return "\n".join(lines)


def render_html_report(
    results: list[TriageResult],
    manifest: IoCManifest,
    yara_benchmark: dict[str, Any] | None = None,
) -> str:
    """Render a standalone, HTML-escaped Malware Analysis Report."""
    generated = html.escape(dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    malicious_cnt = sum(1 for r in results if r.risk_assessment.verdict == "malicious")
    suspicious_cnt = sum(1 for r in results if r.risk_assessment.verdict == "suspicious")
    clean_cnt = sum(1 for r in results if r.risk_assessment.verdict == "clean")

    summary_rows = []
    for r in results:
        fm = r.file_metadata
        ra = r.risk_assessment
        summary_rows.append(
            "<tr>"
            f"<td><code>{html.escape(fm.filename)}</code></td>"
            f"<td>{html.escape(fm.file_type)}</td>"
            f"<td>{fm.size_bytes:,}</td>"
            f"<td>{fm.overall_entropy:.2f}</td>"
            f"<td>{len(r.yara_matches)}</td>"
            f"<td>{len(r.iocs)}</td>"
            f"<td><strong>{ra.score}/100</strong></td>"
            f"<td>{_severity_badge(ra.severity)} <small>({html.escape(ra.verdict)})</small></td>"
            "</tr>"
        )

    sample_cards = []
    for r in results:
        fm = r.file_metadata
        hi = r.header_inspection
        ra = r.risk_assessment

        yara_html = "<p>No YARA detections.</p>"
        if r.yara_matches:
            yr = "".join(
                f"<tr><td><code>{html.escape(y.rule)}</code></td>"
                f"<td>{_severity_badge(str(y.meta.get('severity', 'medium')))}</td>"
                f"<td><code>{html.escape(str(y.meta.get('mitre_attack', '-')))}</code></td>"
                f"<td>{html.escape(str(y.meta.get('description', '-')))}</td></tr>"
                for y in r.yara_matches
            )
            yara_html = (
                "<table><thead><tr><th>Rule</th><th>Severity</th><th>MITRE</th><th>Description</th></tr></thead>"
                f"<tbody>{yr}</tbody></table>"
            )

        ioc_html = "<p>No actionable IoCs extracted.</p>"
        if r.iocs:
            ir = "".join(
                f"<tr><td><code>{html.escape(i.ioc_type)}</code></td>"
                f"<td><code>{html.escape(i.defanged)}</code></td>"
                f"<td>{_severity_badge(i.severity)}</td>"
                f"<td><code>{html.escape(i.validation_status)}</code></td>"
                f"<td>{i.confidence:.2f}</td></tr>"
                for i in r.iocs[:35]
            )
            ioc_html = (
                "<table><thead><tr><th>Type</th><th>Defanged Indicator</th><th>Severity</th><th>Validation</th><th>Confidence</th></tr></thead>"
                f"<tbody>{ir}</tbody></table>"
            )

        sb_html = ""
        if r.sandbox_correlation is not None:
            sc = r.sandbox_correlation
            sb_html = (
                "<div class='subcard'><h4>Sandbox Cross-Reference Validation</h4>"
                f"<p><strong>Engine:</strong> {html.escape(sc.sandbox_engine)} | "
                f"<strong>IoC Confirmation Rate:</strong> {sc.metrics.get('ioc_confirmation_rate', 0.0):.1%} | "
                f"<strong>Confirmed:</strong> {len(sc.confirmed_iocs)} | "
                f"<strong>Static-Only:</strong> {len(sc.static_only_iocs)} | "
                f"<strong>Dynamic-Only:</strong> {len(sc.dynamic_only_iocs)} | "
                f"<strong>Capability F1:</strong> {sc.metrics.get('capability_f1', 0.0):.2f}</p>"
                + "".join(f"<p class='note'>• {html.escape(n)}</p>" for n in sc.validation_notes)
                + "</div>"
            )

        score_rows = "".join(
            f"<tr><td><code>{html.escape(f.category)}</code></td>"
            f"<td>{html.escape(f.description)}</td>"
            f"<td><strong>{f.points:+d}</strong></td>"
            f"<td><code>{html.escape(f.evidence)}</code></td></tr>"
            for f in ra.factors
        )
        score_html = (
            "<table><thead><tr><th>Category</th><th>Factor</th><th>Points</th><th>Evidence</th></tr></thead>"
            f"<tbody>{score_rows}</tbody></table>"
        )

        anomalies_str = ", ".join(html.escape(a) for a in hi.anomalies) if hi.anomalies else "None"
        caps_str = ", ".join(html.escape(c.capability) for c in hi.capabilities) if hi.capabilities else "None"
        sample_cards.append(
            f"<section class='card'>"
            f"<div class='card-hdr'><h3>{html.escape(fm.filename)}</h3>"
            f"<div>{_severity_badge(ra.severity)} <strong>Score: {ra.score}/100</strong></div></div>"
            f"<p class='mono'><strong>SHA-256:</strong> {html.escape(r.hashes.sha256)} &nbsp;|&nbsp; "
            f"<strong>MD5:</strong> {html.escape(r.hashes.md5)} &nbsp;|&nbsp; "
            f"<strong>Imphash:</strong> {html.escape(r.hashes.imphash or 'N/A')}</p>"
            f"<p><strong>Format:</strong> {html.escape(fm.file_type)} ({html.escape(hi.architecture or 'N/A')}) &nbsp;|&nbsp; "
            f"<strong>Entropy:</strong> {fm.overall_entropy:.2f} (Max window: {fm.max_window_entropy:.2f}) &nbsp;|&nbsp; "
            f"<strong>Capabilities:</strong> {caps_str}</p>"
            f"<p><strong>Anomalies:</strong> {anomalies_str}</p>"
            f"<h4>YARA Detections</h4>{yara_html}"
            f"<h4>Extracted IoCs (Defanged)</h4>{ioc_html}"
            f"<h4>Explainable Risk Score Factors</h4>{score_html}"
            f"{sb_html}"
            f"</section>"
        )

    bench_html = ""
    if yara_benchmark:
        bench_html = (
            "<section class='card'><h2>YARA Rule Repository Tuning Metrics</h2>"
            f"<p><strong>Status:</strong> {html.escape(str(yara_benchmark.get('validation_status', '')))}</p>"
            f"<p><strong>TP:</strong> {yara_benchmark.get('true_positives')} | "
            f"<strong>FP:</strong> {yara_benchmark.get('false_positives')} | "
            f"<strong>TN:</strong> {yara_benchmark.get('true_negatives')} | "
            f"<strong>FN:</strong> {yara_benchmark.get('false_negatives')} | "
            f"<strong>Precision:</strong> {yara_benchmark.get('precision'):.4f} | "
            f"<strong>Recall:</strong> {yara_benchmark.get('recall'):.4f} | "
            f"<strong>F1:</strong> {yara_benchmark.get('f1_score'):.4f}</p></section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Skandavel | Forensic Triage &amp; IoC Dossier</title>
<style>
  :root {{
    --bg: #07080b; --panel: #0e1016; --panel-2: #141720;
    --border: rgba(201, 165, 92, 0.18); --border-hi: rgba(201, 165, 92, 0.40);
    --text: #f1ece2; --text-2: #b8b0a2; --muted: #797267; --gold: #e2c484;
  }}
  body {{
    font-family: "Plus Jakarta Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    background-image: radial-gradient(ellipse 80% 45% at 50% -10%, rgba(201, 165, 92, 0.11), transparent 72%);
    color: var(--text); margin: 0; padding: 32px 24px; line-height: 1.55;
  }}
  .container {{ max-width: 1160px; margin: 0 auto; }}
  .masthead {{
    border-bottom: 1px solid var(--border-hi);
    padding-bottom: 18px;
    margin-bottom: 22px;
  }}
  .eyebrow {{ font-size: 10px; letter-spacing: 0.18em; text-transform: uppercase; color: var(--gold); font-weight: 700; margin-bottom: 6px; }}
  h1, h2, h3, h4 {{ font-family: "Cormorant Garamond", Georgia, "Times New Roman", serif; color: var(--text); margin-top: 0; font-weight: 600; }}
  h1 {{ font-size: 32px; margin-bottom: 6px; }}
  h2 {{ font-size: 22px; margin-bottom: 12px; }}
  h3 {{ font-size: 20px; margin-bottom: 6px; }}
  h4 {{ font-size: 16px; color: var(--gold); margin: 16px 0 8px; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 20px 0; }}
  .stat {{
    background: var(--panel); border: 1px solid var(--border); border-top: 2px solid var(--gold);
    border-radius: 10px; padding: 16px 18px;
  }}
  .stat .num {{ font-family: "Cormorant Garamond", Georgia, serif; font-size: 32px; font-weight: 600; color: var(--gold); line-height: 1.05; }}
  .stat .lbl {{ font-size: 11px; color: var(--text-2); letter-spacing: 0.06em; text-transform: uppercase; margin-top: 6px; }}
  .card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 20px 22px; margin: 18px 0; box-shadow: 0 12px 30px rgba(0, 0, 0, 0.35);
  }}
  .subcard {{ background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 14px; margin-top: 14px; }}
  .card-hdr {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 12px; margin-bottom: 14px; gap: 12px; flex-wrap: wrap; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 9px 11px; border-bottom: 1px solid rgba(255, 255, 255, 0.06); vertical-align: top; }}
  th {{ background: var(--panel-2); color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.1em; font-weight: 700; border-bottom: 1px solid var(--border); }}
  code, .mono {{ font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; word-break: break-all; color: var(--text); }}
  .banner {{
    background: var(--panel-2); border: 1px solid var(--border); border-left: 3px solid var(--gold);
    padding: 12px 16px; border-radius: 0 8px 8px 0; margin-bottom: 20px; color: var(--text-2); font-size: 12.5px;
  }}
  .note {{ color: var(--text-2); margin: 4px 0; }}
  @media print {{
    body {{ background: #fff; color: #111; padding: 12px; }}
    .card, .stat, .subcard, .banner {{ background: #fff; color: #111; border-color: #d6cfc2; box-shadow: none; }}
    h1, h2, h3, h4, code, .mono {{ color: #111; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header class="masthead">
    <div class="eyebrow">SKANDAVEL · DIGITAL EVIDENCE EXAMINATION RECORD</div>
    <h1>Automated Static Malware Triage &amp; IoC Analysis Dossier</h1>
    <p style="color:var(--text-2);margin:0;">Generated: {generated}</p>
  </header>
  <div class="banner"><strong style="color:var(--gold)">Static Safety Guarantee:</strong> All inspected artifacts were read strictly in read-only binary mode without execution, dynamic loading, or network detonation.</div>
  <div class="stats">
    <div class="stat"><div class="num">{len(results)}</div><div class="lbl">Samples Analyzed</div></div>
    <div class="stat"><div class="num">{malicious_cnt}</div><div class="lbl">Malicious Verdicts</div></div>
    <div class="stat"><div class="num">{suspicious_cnt}</div><div class="lbl">Suspicious Verdicts</div></div>
    <div class="stat"><div class="num">{clean_cnt}</div><div class="lbl">Clean Verdicts</div></div>
    <div class="stat"><div class="num">{manifest.total_unique_iocs}</div><div class="lbl">Unique IoCs</div></div>
  </div>
  <section class="card">
    <h2>Executive Triage Summary</h2>
    <table>
      <thead><tr><th>Sample</th><th>Type</th><th>Size (B)</th><th>Entropy</th><th>YARA</th><th>IoCs</th><th>Score</th><th>Verdict</th></tr></thead>
      <tbody>{''.join(summary_rows)}</tbody>
    </table>
  </section>
  {bench_html}
  {''.join(sample_cards)}
</div>
</body>
</html>
"""


def write_analysis_reports(
    results: list[TriageResult],
    manifest: IoCManifest,
    output_dir: str | Path,
    yara_benchmark: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Write Markdown and HTML malware analysis reports to disk."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    md_path = out / "malware_analysis_report.md"
    md_path.write_text(
        render_markdown_report(results, manifest, yara_benchmark=yara_benchmark),
        encoding="utf-8",
    )

    html_path = out / "malware_analysis_report.html"
    html_path.write_text(
        render_html_report(results, manifest, yara_benchmark=yara_benchmark),
        encoding="utf-8",
    )
    return {"markdown": md_path, "html": html_path}
