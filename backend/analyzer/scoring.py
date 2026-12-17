"""Explainable triage risk scoring and MITRE ATT&CK rollup."""

from __future__ import annotations

from .models import (
    FileMetadata,
    HeaderInspection,
    IoCEntry,
    RiskAssessment,
    SandboxCorrelation,
    ScoreFactor,
    StringFinding,
    YaraMatch,
)

_YARA_WEIGHTS = {
    "critical": 35,
    "high": 25,
    "medium": 15,
    "low": 6,
    "info": 2,
}


def compute_risk_assessment(
    file_metadata: FileMetadata,
    header_inspection: HeaderInspection,
    extracted_strings: list[StringFinding],
    iocs: list[IoCEntry],
    yara_matches: list[YaraMatch],
    sandbox_correlation: SandboxCorrelation | None,
) -> RiskAssessment:
    """Compute a transparent 0-100 risk score, severity tier, and verdict."""
    factors: list[ScoreFactor] = []
    mitre_set: set[str] = set()

    # 1. YARA detections
    yara_points = 0
    for ym in yara_matches:
        sev = str(ym.meta.get("severity", "medium")).lower()
        pts = _YARA_WEIGHTS.get(sev, 15)
        yara_points += pts
        mitre_val = ym.meta.get("mitre_attack", "")
        if isinstance(mitre_val, str) and mitre_val:
            for tid in mitre_val.replace(",", " ").split():
                mitre_set.add(tid.strip())
        factors.append(
            ScoreFactor(
                category="yara_detection",
                description=f"YARA rule '{ym.rule}' ({sev})",
                points=pts,
                evidence=str(ym.meta.get("description", ym.rule)),
            )
        )
    if yara_points > 55:
        excess = yara_points - 55
        factors.append(
            ScoreFactor(
                category="yara_cap",
                description="Cap stacked YARA contribution at 55 points",
                points=-excess,
                evidence="Prevents single-family multiple-rule score saturation",
            )
        )

    # 2. Structural PE/ELF anomalies & high entropy
    anom_pts = 0
    for anom in header_inspection.anomalies:
        if "writable_and_executable" in anom or "executable_stack" in anom or "writable_executable" in anom:
            pts = 12
        elif "known_packer_section" in anom or "high_entropy_packed" in anom:
            pts = 10
        elif "tls_callbacks" in anom or "suspiciously_low_import_count" in anom or "stripped_section_headers" in anom:
            pts = 8
        else:
            pts = 4
        anom_pts += pts
        factors.append(
            ScoreFactor(
                category="header_anomaly",
                description=f"Structural anomaly: {anom}",
                points=pts,
                evidence=f"Format={header_inspection.format_type}",
            )
        )
    if anom_pts > 28:
        factors.append(
            ScoreFactor(
                category="anomaly_cap",
                description="Cap structural anomaly contribution at 28 points",
                points=-(anom_pts - 28),
                evidence="Bounded structural risk",
            )
        )

    if file_metadata.overall_entropy >= 7.2 and not header_inspection.anomalies:
        factors.append(
            ScoreFactor(
                category="entropy",
                description="High overall file entropy (>= 7.2)",
                points=10,
                evidence=f"overall_entropy={file_metadata.overall_entropy}",
            )
        )

    # 3. API / Symbol capabilities
    cap_pts = 0
    for cap in header_inspection.capabilities:
        for tid in cap.mitre_attack:
            mitre_set.add(tid)
        if cap.capability in {"process_injection", "process_hollowing", "credential_access", "keylogging_spyware", "rootkit_hooking"}:
            pts = 12 if len(cap.matched_apis) >= 2 else 6
        elif cap.capability in {"anti_debug_evasion", "persistence", "crypto_ransom"}:
            pts = 7 if len(cap.matched_apis) >= 2 else 3
        else:
            pts = 3
        cap_pts += pts
        factors.append(
            ScoreFactor(
                category="import_capability",
                description=f"Capability '{cap.capability}'",
                points=pts,
                evidence=", ".join(cap.matched_apis[:5]),
            )
        )
    if cap_pts > 25:
        factors.append(
            ScoreFactor(
                category="capability_cap",
                description="Cap API capability contribution at 25 points",
                points=-(cap_pts - 25),
                evidence="Bounded capability risk",
            )
        )

    # 4. Deobfuscated strings & high-risk IoCs
    decoded_b64 = sum(1 for s in extracted_strings if s.encoding in {"base64-decoded", "base64-zlib-decoded"})
    decoded_extra = sum(1 for s in extracted_strings if s.encoding in {"hex-decoded", "charcode-decoded", "backtick-decoded"})
    xor_hits = sum(1 for s in extracted_strings if s.encoding.startswith("xor-"))
    if decoded_b64 > 0:
        factors.append(
            ScoreFactor(
                category="obfuscation",
                description="Embedded Base64-encoded printable payload(s)",
                points=12,
                evidence=f"{decoded_b64} decoded Base64 string(s)",
            )
        )
        mitre_set.add("T1027")
    if decoded_extra > 0:
        factors.append(
            ScoreFactor(
                category="obfuscation",
                description="Hex, CharCode, or backtick obfuscated string(s) decoded",
                points=10,
                evidence=f"{decoded_extra} decoded obfuscated string(s)",
            )
        )
        mitre_set.add("T1027")
    if xor_hits > 0:
        factors.append(
            ScoreFactor(
                category="obfuscation",
                description="Single-byte XOR obfuscated string(s) detected",
                points=14,
                evidence=f"{xor_hits} XOR-decoded indicator(s)",
            )
        )
        mitre_set.add("T1027")

    high_iocs = [i for i in iocs if i.severity in {"high", "critical"}]
    med_iocs = [i for i in iocs if i.severity == "medium"]
    for ioc in iocs:
        for tid in ioc.mitre_attack:
            mitre_set.add(tid)

    if high_iocs:
        pts = min(18, len(high_iocs) * 6)
        factors.append(
            ScoreFactor(
                category="ioc_indicators",
                description=f"{len(high_iocs)} high-severity IoC(s) extracted",
                points=pts,
                evidence=", ".join(i.defanged for i in high_iocs[:3]),
            )
        )
    elif med_iocs:
        pts = min(8, len(med_iocs) * 3)
        factors.append(
            ScoreFactor(
                category="ioc_indicators",
                description=f"{len(med_iocs)} medium-severity IoC(s) extracted",
                points=pts,
                evidence=", ".join(i.defanged for i in med_iocs[:3]),
            )
        )

    # 5. Sandbox validation bonus
    if sandbox_correlation is not None:
        if sandbox_correlation.confirmed_iocs or sandbox_correlation.observed_signatures:
            pts = 18 if sandbox_correlation.confirmed_iocs else 10
            factors.append(
                ScoreFactor(
                    category="sandbox_validation",
                    description="Confirmed malicious/suspicious activity in controlled sandbox",
                    points=pts,
                    evidence=(
                        f"confirmed_iocs={len(sandbox_correlation.confirmed_iocs)}, "
                        f"dynamic_only={len(sandbox_correlation.dynamic_only_iocs)}, "
                        f"signatures={len(sandbox_correlation.observed_signatures)}"
                    ),
                )
            )
        if sandbox_correlation.evasion_detected:
            factors.append(
                ScoreFactor(
                    category="sandbox_evasion",
                    description="Sandbox observed anti-analysis / evasion behavior",
                    points=8,
                    evidence="evasion_detected=True",
                )
            )

    # 6. Benign code-signing trust dampener
    if (
        header_inspection.has_authenticode
        and not yara_matches
        and not high_iocs
        and decoded_b64 == 0
        and decoded_extra == 0
        and xor_hits == 0
    ):
        factors.append(
            ScoreFactor(
                category="trust_signal",
                description="Authenticode security directory present with zero YARA/high-risk IoC hits",
                points=-10,
                evidence="Reduces benign signed-binary noise",
            )
        )

    raw_score = sum(f.points for f in factors)
    score = max(0, min(100, raw_score))

    if score >= 85:
        severity, verdict = "critical", "malicious"
    elif score >= 65:
        severity, verdict = "high", "malicious"
    elif score >= 40:
        severity, verdict = "medium", "suspicious"
    elif score >= 20:
        severity, verdict = "low", "suspicious"
    else:
        severity, verdict = "clean", "clean"

    return RiskAssessment(
        score=score,
        severity=severity,
        verdict=verdict,
        mitre_attack=sorted(mitre_set),
        factors=factors,
    )
