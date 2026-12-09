"""Strict Pydantic v2 data contracts across WIREPROOF v1.0.0 layers."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ToolFinding(BaseModel):
    """Per-tool compliance and security finding from Live or Static Repo audit."""

    tool_name: str
    file_path: str | None = None
    line_number: int | None = None
    annotations: dict[str, bool | None] = Field(default_factory=dict)
    missing_annotations: list[str] = Field(default_factory=list)
    unicode_poisoning: int = 0
    prompt_injection_hits: list[str] = Field(default_factory=list)
    tool_shadowing: bool = False
    high_entropy_secrets: int = 0
    has_test: bool | None = None
    severity: Literal["pass", "low", "medium", "high", "critical"] = "pass"
    issues: list[str] = Field(default_factory=list)
    plain_explanation_en: str = ""
    plain_explanation_ar: str = ""
    fix_patch: str = ""


class AuditReport(BaseModel):
    """Unified M8ven / OpenAI MCP compliance report for Live and Static Repo modes."""

    version: str = "1.0.0"
    mode: Literal["live", "repo"]
    target: str
    timestamp: str
    score: int
    grade: Literal["A+", "A", "B", "C", "D", "F"]
    tools_count: int
    resources_count: int = 0
    cold_start_tokens: int = 0
    test_coverage_pct: float | None = None
    engine_backend: str = "cpp20-native"
    sandbox_mode: str = "none"
    summary_en: str = ""
    summary_ar: str = ""
    findings: list[ToolFinding] = Field(default_factory=list)


class WireEvent(BaseModel):
    """Single JSON-RPC wire observation recorded by the stdio proxy."""

    id: int | None = None
    timestamp: str
    direction: Literal["client->server", "server->client", "proxy->client"]
    method: str
    tool_name: str | None = None
    verdict: Literal["allow", "pruned", "blocked", "pending_gate", "approved", "denied"]
    scan_us: float = 0.0
    raw_bytes: int = 0
    pruned_chars: int = 0
    tokens_saved: int = 0
    exfil_blocked: int = 0
    secrets_redacted: int = 0
    unicode_hits: int = 0
    schema_hash: str | None = None
    plain_en: str = ""
    plain_ar: str = ""
    raw_preview: str = ""
    pruned_preview: str = ""
    fix_patch: str = ""


class ApprovalRequest(BaseModel):
    """Pending or resolved destructive/open-world hardware gate request."""

    request_id: str
    server_cmd_hash: str
    tool_name: str
    reason: str
    arguments_preview: str
    status: Literal["pending", "approved", "denied", "expired"] = "pending"
    created_at: float
    expires_at: float
    decided_at: float | None = None


class QuotaReport(BaseModel):
    """Workspace bloat & secret-redacted MCP Cold-Start Context Tax report."""

    workspace: str
    scanned_files: int
    bloat_entries: list[dict[str, Any]] = Field(default_factory=list)
    estimated_waste_tokens: int = 0
    mcp_configs: list[dict[str, Any]] = Field(default_factory=list)
    cold_start_tokens_total: int = 0
    recommended_ignore: str = ""


class FlightRecord(BaseModel):
    """Secret-redacted forensic flight recorder export."""

    version: str = "1.0.0"
    exported_at: str
    system: dict[str, Any] = Field(default_factory=dict)
    events: list[WireEvent] = Field(default_factory=list)
    approvals: list[ApprovalRequest] = Field(default_factory=list)


class BenchmarkResult(BaseModel):
    """Real 2MB C++20 vs idiomatic Python parity and throughput benchmark."""

    payload_bytes: int
    cpp_ms: float
    python_ms: float
    speedup_x: float
    parity_exact: bool
    backend: str
    metrics: dict[str, int]
