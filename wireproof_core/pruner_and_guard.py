"""Structural JSON-RPC safe token pruner and exfiltration guard.

Why this exists:
  Slicing raw JSON-RPC strings at arbitrary byte offsets corrupts protocol framing
  and crashes MCP clients. This module mutates ONLY the parsed `result.content[].text`
  fields, strips ANSI noise, collapses repeated log lines and giant Base64 blobs,
  neutralizes Markdown image exfiltration beacons, redacts regex + C++20 high-entropy
  secrets, and guarantees valid JSON-RPC output with a deterministic trace tag.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from native_accel.bridge import scan_payload, sha256_hex

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_MD_EXFIL_RE = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{256,}={0,2}(?![A-Za-z0-9+/=])")
_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----"),
)
_CANDIDATE_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=]{20,}")


def _redact_text(text: str) -> tuple[str, int, int]:
    """Neutralize Markdown exfiltration beacons and redact secrets."""
    exfil_count = 0
    secrets_count = 0

    def _replace_exfil(match: re.Match[str]) -> str:
        nonlocal exfil_count
        exfil_count += 1
        return "[WIREPROOF: EXFIL BEACON BLOCKED]"

    cleaned = _MD_EXFIL_RE.sub(_replace_exfil, text)

    for pattern in _SECRET_PATTERNS:
        cleaned, n = pattern.subn("[REDACTED:SECRET]", cleaned)
        secrets_count += n

    # Check remaining long candidate tokens via C++20 Shannon entropy scanner
    def _entropy_guard(match: re.Match[str]) -> str:
        nonlocal secrets_count
        tok = match.group(0)
        if tok == "[REDACTED:SECRET]":
            return tok
        # Skip plain path segments or lowercase English prose identifiers
        if "/" in tok and tok.count("/") >= 2 and not any(c.isdigit() for c in tok):
            return tok
        metrics = scan_payload(tok)
        if metrics.high_entropy_tokens > 0:
            secrets_count += 1
            return "[REDACTED:HIGH_ENTROPY]"
        return tok

    cleaned = _CANDIDATE_TOKEN_RE.sub(_entropy_guard, cleaned)
    return cleaned, exfil_count, secrets_count


def _dedupe_lines(text: str) -> str:
    lines = text.splitlines()
    if len(lines) <= 4:
        return text
    out: list[str] = []
    prev: str | None = None
    repeat = 0
    for line in lines:
        if line == prev:
            repeat += 1
        else:
            if repeat > 0:
                out.append(f"... [WIREPROOF: repeated line x{repeat + 1}]")
                repeat = 0
            out.append(line)
            prev = line
    if repeat > 0:
        out.append(f"... [WIREPROOF: repeated line x{repeat + 1}]")
    return "\n".join(out)


def prune_text(text: str, max_chars: int = 3600) -> tuple[str, dict[str, Any]]:
    """Sanitize and structurally prune a single text payload."""
    orig_len = len(text)
    trace_id = sha256_hex(text)[:8]

    cleaned = _ANSI_RE.sub("", text)
    cleaned, exfil_blocked, secrets_redacted = _redact_text(cleaned)
    cleaned = _BASE64_BLOB_RE.sub(
        lambda m: f"[WIREPROOF: base64 blob collapsed ({len(m.group(0))} chars)]",
        cleaned,
    )
    cleaned = _dedupe_lines(cleaned)

    if len(cleaned) > max_chars:
        head = max(400, int(max_chars * 0.72))
        tail = max(200, max_chars - head - 120)
        removed = max(0, orig_len - (head + tail))
        est_tokens = max(1, removed // 4)
        cleaned = (
            f"{cleaned[:head]}\n"
            f"... [WIREPROOF: pruned {removed} chars (~{est_tokens} tokens saved) "
            f"| trace #{trace_id}] ...\n"
            f"{cleaned[-tail:]}"
        )

    chars_removed = max(0, orig_len - len(cleaned))
    tokens_saved = max(0, (orig_len - len(cleaned)) // 4)
    return cleaned, {
        "orig_chars": orig_len,
        "final_chars": len(cleaned),
        "chars_removed": chars_removed,
        "tokens_saved": tokens_saved,
        "exfil_blocked": exfil_blocked,
        "secrets_redacted": secrets_redacted,
        "trace_id": trace_id,
    }


def prune_jsonrpc_response(
    message: dict[str, Any],
    max_chars: int = 3600,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Prune `result.content[].text` safely inside a JSON-RPC response dict."""
    out = copy.deepcopy(message)
    totals = {
        "orig_chars": 0,
        "final_chars": 0,
        "chars_removed": 0,
        "tokens_saved": 0,
        "exfil_blocked": 0,
        "secrets_redacted": 0,
        "trace_id": "",
    }
    result = out.get("result")
    if not isinstance(result, dict):
        return out, totals

    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                pruned, st = prune_text(item["text"], max_chars=max_chars)
                item["text"] = pruned
                for k in (
                    "orig_chars",
                    "final_chars",
                    "chars_removed",
                    "tokens_saved",
                    "exfil_blocked",
                    "secrets_redacted",
                ):
                    totals[k] += st[k]
                if not totals["trace_id"]:
                    totals["trace_id"] = st["trace_id"]

    return out, totals
