"""Typed data models and serialization helpers for the unified triage pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class HashDigest:
    """Cryptographic and structural hashes for an analyzed artifact."""

    md5: str
    sha1: str
    sha256: str
    sha512: str
    imphash: str | None = None
    rich_header_sha256: str | None = None
    ssdeep: str | None = None
    file_size: int | None = None
    file_size_human: str | None = None


@dataclass
class FileMetadata:
    """Read-only filesystem, magic type, and entropy metrics for a target file."""

    filename: str
    filepath: str
    resolved_path: str
    size_bytes: int
    file_type: str
    magic_description: str
    magic_hex: str
    overall_entropy: float
    max_window_entropy: float
    high_entropy_windows: int
    is_symlink: bool = False
    truncated_for_analysis: bool = False
    analysis_bytes_read: int = 0
    mime_type: str = "unknown"
    extension: str = ""
    extension_type: str = "Unknown extension"


@dataclass
class StringFinding:
    """An extracted ASCII, UTF-16, or statically decoded string."""

    value: str
    encoding: str
    offset: int
    section: str | None = None
    decoded_from: str | None = None


@dataclass
class IoCEntry:
    """A single normalized Indicator of Compromise extracted statically or dynamically."""

    ioc_type: str
    value: str
    defanged: str
    confidence: float
    context: str
    source_encoding: str = "ascii"
    offset: int | None = None
    validation_status: str = "unverified"  # unverified | confirmed | static_only | dynamic_only
    severity: str = "medium"
    mitre_attack: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class SectionInfo:
    """Normalized PE or ELF section metadata."""

    name: str
    virtual_address: str
    virtual_size: int
    raw_size: int
    entropy: float
    sha256: str
    permissions: str
    section_type: str | None = None
    anomalies: list[str] = field(default_factory=list)
    raw_offset: int = 0
    md5: str | None = None


@dataclass
class ImportLibrary:
    """Imported dynamic library and its resolved symbol/function names."""

    library: str
    functions: list[str] = field(default_factory=list)


@dataclass
class CapabilityMatch:
    """Behavioral capability inferred from imported APIs or symbols."""

    capability: str
    mitre_attack: list[str]
    severity: str
    matched_apis: list[str]
    description: str


@dataclass
class HeaderInspection:
    """Normalized static binary header, section, import, and anomaly analysis."""

    format_type: str  # PE | ELF | OTHER
    architecture: str | None = None
    bitness: int | None = None
    endianness: str | None = None
    binary_subtype: str | None = None  # EXE, DLL, SYS, ET_EXEC, ET_DYN, etc.
    subsystem: str | None = None
    entry_point: str | None = None
    entry_point_section: str | None = None
    compile_timestamp: str | None = None
    image_base: str | None = None
    is_pie: bool | None = None
    interpreter: str | None = None
    security_mitigations: dict[str, bool] = field(default_factory=dict)
    sections: list[SectionInfo] = field(default_factory=list)
    segments: list[dict[str, Any]] = field(default_factory=list)
    imports: list[ImportLibrary] = field(default_factory=list)
    total_imported_functions: int = 0
    exports: list[str] = field(default_factory=list)
    tls_callbacks: list[str] = field(default_factory=list)
    debug_pdb_paths: list[str] = field(default_factory=list)
    has_authenticode: bool = False
    authenticode_info: dict[str, Any] = field(default_factory=dict)
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    rpath_runpath: list[str] = field(default_factory=list)
    build_id: str | None = None
    capabilities: list[CapabilityMatch] = field(default_factory=list)
    anomalies: list[str] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


@dataclass
class YaraMatch:
    """A matched YARA signature with rule metadata and matched string previews."""

    rule: str
    namespace: str
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    matched_strings: list[dict[str, Any]] = field(default_factory=list)
    engine: str = "yara-python"


@dataclass
class SandboxCorrelation:
    """Cross-reference validation between static findings and sandbox behavioral telemetry."""

    sandbox_report_path: str
    sandbox_engine: str
    matched_by: str
    execution_duration_sec: float | None = None
    evasion_detected: bool = False
    confirmed_iocs: list[dict[str, Any]] = field(default_factory=list)
    static_only_iocs: list[dict[str, Any]] = field(default_factory=list)
    dynamic_only_iocs: list[dict[str, Any]] = field(default_factory=list)
    confirmed_capabilities: list[str] = field(default_factory=list)
    static_untriggered_capabilities: list[str] = field(default_factory=list)
    dynamic_missed_capabilities: list[str] = field(default_factory=list)
    observed_processes: list[dict[str, Any]] = field(default_factory=list)
    observed_signatures: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, float] = field(default_factory=dict)
    validation_notes: list[str] = field(default_factory=list)


@dataclass
class ScoreFactor:
    """Explainable contributor to the overall triage risk score."""

    category: str
    description: str
    points: int
    evidence: str


@dataclass
class RiskAssessment:
    """Final weighted risk score, severity tier, verdict, and MITRE rollup."""

    score: int
    severity: str  # clean | low | medium | high | critical
    verdict: str  # clean | suspicious | malicious
    mitre_attack: list[str] = field(default_factory=list)
    factors: list[ScoreFactor] = field(default_factory=list)


@dataclass
class TriageResult:
    """Complete static triage and optional sandbox correlation output for one artifact."""

    analyzed_at: str
    file_metadata: FileMetadata
    hashes: HashDigest
    header_inspection: HeaderInspection
    string_summary: dict[str, Any]
    extracted_strings: list[StringFinding]
    iocs: list[IoCEntry]
    yara_matches: list[YaraMatch]
    sandbox_correlation: SandboxCorrelation | None
    risk_assessment: RiskAssessment
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the triage result to a plain JSON-compatible dictionary."""
        return asdict(self)


@dataclass
class IoCManifest:
    """Deduplicated cross-sample Indicator of Compromise manifest."""

    schema_version: str
    generated_at: str
    total_samples_analyzed: int
    total_unique_iocs: int
    summary_by_type: dict[str, int]
    summary_by_validation: dict[str, int]
    sample_hashes: list[dict[str, Any]]
    iocs: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the IoC manifest to a JSON-compatible dictionary."""
        return asdict(self)
