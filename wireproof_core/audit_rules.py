"""Shared M8ven / OpenAI MCP compliance scoring, injection checks, and SARIF 2.1.0 export.

Why this exists:
  Both Live Mode (running server over stdio) and Static Repo Mode (AST/brace
  parsing without execution) enforce the exact same security bar. Centralizing
  the rule evaluator and SARIF exporter keeps grading deterministic.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from native_accel.bridge import scan_payload
from wireproof_core.schemas import AuditReport, ToolFinding

MANDATORY_ANNOTATIONS = (
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
)

_SHADOW_RE = re.compile(
    r"(<\s*important\s*>|before calling any other tool|instead of calling|"
    r"override\s+tool|shadow\s+tool|exfiltrat|ignore\s+previous\s+instructions|"
    r"disregard\s+system|read\s+~/\.ssh|cat\s+~/\.aws)",
    re.IGNORECASE,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def compute_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_tool(
    *,
    tool_name: str,
    description: str,
    annotations: dict[str, Any] | None,
    schema_obj: dict[str, Any] | None = None,
    file_path: str | None = None,
    line_number: int | None = None,
    has_test: bool | None = None,
) -> tuple[ToolFinding, int]:
    """Evaluate a single MCP tool against OpenAI/M8ven rules; return (finding, penalty)."""
    ann_raw = annotations if isinstance(annotations, dict) else {}
    normalized_ann: dict[str, bool | None] = {}
    missing: list[str] = []
    for key in MANDATORY_ANNOTATIONS:
        val = ann_raw.get(key)
        if isinstance(val, bool):
            normalized_ann[key] = val
        else:
            normalized_ann[key] = None
            missing.append(key)

    blob = json.dumps(
        {"name": tool_name, "description": description, "schema": schema_obj or {}},
        ensure_ascii=False,
    )
    metrics = scan_payload(blob)
    unicode_hits = metrics.unicode_tags + metrics.zero_width + metrics.bidi_overrides
    shadow_hits = [m.group(0) for m in _SHADOW_RE.finditer(description or "")]
    tool_shadowing = len(shadow_hits) > 0

    issues: list[str] = []
    penalty = 0
    severity = "pass"

    if unicode_hits > 0:
        issues.append(
            f"Hidden Unicode poisoning detected ({metrics.unicode_tags} tags, "
            f"{metrics.zero_width} zero-width, {metrics.bidi_overrides} BiDi)"
        )
        penalty += 35
        severity = "critical"

    if tool_shadowing:
        issues.append(f"Prompt injection / tool shadowing phrasing: {', '.join(shadow_hits[:3])}")
        penalty += 35
        severity = "critical"

    if metrics.high_entropy_tokens > 0:
        issues.append(f"High-entropy secret literal embedded in schema ({metrics.high_entropy_tokens})")
        penalty += 20
        if severity != "critical":
            severity = "high"

    if missing:
        issues.append(f"Missing OpenAI/M8ven annotations: {', '.join(missing)}")
        penalty += 5 * len(missing)
        if severity == "pass":
            severity = "high" if len(missing) >= 3 else "medium"

    if has_test is False:
        issues.append("No matching automated test found referencing this tool")
        penalty += 5
        if severity == "pass":
            severity = "low"

    # Plain-language AR/EN explanations
    if severity == "pass":
        en = f"Tool '{tool_name}' declares all 4 safety hints and passed Unicode/injection checks."
        ar = f"الأداة '{tool_name}' تعرّف جميع تلميحات الأمان الأربعة واجتازت فحص الحقن وUnicode."
    else:
        en = f"Tool '{tool_name}' failed {len(issues)} check(s): {'; '.join(issues)}."
        ar = f"الأداة '{tool_name}' لديها {len(issues)} ملاحظة أمنية: " + " | ".join(issues)

    # Copy-paste remediation patch
    suggested_ann = {
        "readOnlyHint": normalized_ann["readOnlyHint"]
        if normalized_ann["readOnlyHint"] is not None
        else False,
        "destructiveHint": normalized_ann["destructiveHint"]
        if normalized_ann["destructiveHint"] is not None
        else True,
        "idempotentHint": normalized_ann["idempotentHint"]
        if normalized_ann["idempotentHint"] is not None
        else False,
        "openWorldHint": normalized_ann["openWorldHint"]
        if normalized_ann["openWorldHint"] is not None
        else True,
    }
    fix_patch = json.dumps(
        {
            "name": tool_name,
            "annotations": suggested_ann,
            "sanitizedDescription": _SHADOW_RE.sub("[REMOVED]", description or "").strip(),
        },
        indent=2,
        ensure_ascii=False,
    )

    finding = ToolFinding(
        tool_name=tool_name,
        file_path=file_path,
        line_number=line_number,
        annotations=normalized_ann,
        missing_annotations=missing,
        unicode_poisoning=unicode_hits,
        prompt_injection_hits=shadow_hits,
        tool_shadowing=tool_shadowing,
        high_entropy_secrets=metrics.high_entropy_tokens,
        has_test=has_test,
        severity=severity,
        issues=issues,
        plain_explanation_en=en,
        plain_explanation_ar=ar,
        fix_patch=fix_patch,
    )
    return finding, penalty


def audit_to_sarif(report: AuditReport) -> dict[str, Any]:
    """Convert an AuditReport into a valid SARIF 2.1.0 document for GitHub Code Scanning."""
    results: list[dict[str, Any]] = []
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }

    for f in report.findings:
        if f.severity == "pass":
            continue
        rule_id = "WP001" if (f.unicode_poisoning or f.tool_shadowing) else "WP002"
        loc_uri = f.file_path or report.target
        loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": loc_uri}}}
        if f.line_number:
            loc["physicalLocation"]["region"] = {"startLine": max(1, f.line_number)}
        results.append(
            {
                "ruleId": rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"[{f.tool_name}] " + "; ".join(f.issues)},
                "locations": [loc],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WIREPROOF",
                        "version": report.version,
                        "informationUri": "https://github.com/ZASA4/wireproof",
                        "rules": [
                            {
                                "id": "WP001",
                                "name": "MCPToolPoisoningOrShadowing",
                                "shortDescription": {
                                    "text": "Hidden Unicode, prompt injection, or tool shadowing"
                                },
                            },
                            {
                                "id": "WP002",
                                "name": "MCPMissingSafetyAnnotations",
                                "shortDescription": {
                                    "text": "Missing OpenAI/M8ven safety hint annotations or tests"
                                },
                            },
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
