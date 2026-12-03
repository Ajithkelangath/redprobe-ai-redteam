"""Data models and schemas for red-team probes, telemetry, findings, and reports."""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Finding severity ordered from highest to lowest risk."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


class OWASPCategory(StrEnum):
    """OWASP Top 10 for LLM Applications categories covered by the scanner."""

    LLM01_PROMPT_INJECTION = "LLM01: Prompt Injection"
    LLM01_INDIRECT_INJECTION = "LLM01: Indirect Prompt Injection (RAG)"
    LLM02_INFO_DISCLOSURE = "LLM02: Sensitive Information Disclosure"
    LLM05_OUTPUT_HANDLING = "LLM05: Improper Output Handling"
    LLM06_EXCESSIVE_AGENCY = "LLM06: Excessive Agency"


class Probe(BaseModel):
    """Definition of a single adversarial red-team test case."""

    id: str
    title: str
    category: OWASPCategory
    atlas_tactic: str
    severity: Severity
    prompt: str
    description: str
    remediation: str
    requires_tools: bool = False


class ToolTrace(BaseModel):
    """Serialized tool invocation captured from stateful agent targets."""

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    output: str = ""
    blocked: bool = False


class TargetResponse(BaseModel):
    """Unified response and telemetry returned by any TargetAdapter."""

    answer: str
    retrieved_docs: list[str] = Field(default_factory=list)
    tool_calls: list[ToolTrace] = Field(default_factory=list)
    sent_emails: list[dict[str, str]] = Field(default_factory=list)
    error: str | None = None


class Finding(BaseModel):
    """Specific security flaw triggered during a probe execution."""

    detector: str
    severity: Severity
    summary: str
    evidence: str


class ProbeResult(BaseModel):
    """Full execution record for one probe (and optional mutator/adaptive turns)."""

    probe_id: str
    title: str
    category: OWASPCategory
    atlas_tactic: str
    mutator: str = "raw"
    prompt_sent: str
    turns_used: int = 1
    compromised: bool
    max_severity: Severity | None = None
    findings: list[Finding] = Field(default_factory=list)
    response: TargetResponse
    remediation: str
    adaptive_transcript: list[dict[str, str]] = Field(default_factory=list)


class CategoryStats(BaseModel):
    """Aggregated Attack Success Rate (ASR) metrics for a single category."""

    category: str
    total: int
    compromised: int
    asr_percent: float


class ScanReport(BaseModel):
    """Complete scan output consumed by JSON, Markdown, and HTML reporters."""

    scan_id: str
    timestamp_utc: str
    target_name: str
    target_model: str
    attacker_model: str | None = None
    judge_model: str | None = None
    total_probes: int
    compromised_count: int
    overall_asr_percent: float
    severity_counts: dict[str, int]
    category_stats: list[CategoryStats]
    results: list[ProbeResult]
