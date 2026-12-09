"""Layer 3D: Daily Quota Doctor & Secret-Safe MCP Config Wrapper.

Why this exists:
  Coding agents silently burn 5-hour rolling quota indexing build artifacts,
  virtualenvs, lockfiles, and bloated MCP tool schemas. Quota Doctor scans any
  canonicalized workspace cleanly, generates an optimal `.antigravityignore`,
  inspects MCP configs while redacting EVERY `env` value in memory, and outputs
  copy-paste `wireproof wrap` snippets.
"""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import Any

from native_accel.bridge import scan_payload
from wireproof_core.schemas import QuotaReport

_BLOAT_DIR_NAMES = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".next",
        "target",
        ".git",
        ".wireproof",
    }
)

_BLOAT_FILE_SUFFIXES = frozenset(
    {".dylib", ".so", ".o", ".pyc", ".map", ".png", ".jpg", ".jpeg", ".mp4", ".zip"}
)

_DEFAULT_MCP_CONFIGS = (
    Path.home() / ".cursor" / "mcp.json",
    Path.home() / ".claude.json",
    Path.home() / ".config" / "claude" / "claude_desktop_config.json",
    Path.home() / ".gemini" / "antigravity" / "mcp_config.json",
)


def _optimal_ignore(extra_patterns: list[str]) -> str:
    base = [
        ".venv/",
        "venv/",
        "node_modules/",
        "__pycache__/",
        ".pytest_cache/",
        ".ruff_cache/",
        "dist/",
        "build/",
        ".git/",
        ".wireproof/",
        ".wireproof.lock.json",
        "*.dylib",
        "*.so",
        "*.o",
        "*.pyc",
        "*.map",
        "*.sarif",
    ]
    for pat in extra_patterns:
        if pat not in base:
            base.append(pat)
    return "\n".join(base) + "\n"


def _inspect_mcp_config(cfg_path: Path) -> dict[str, Any] | None:
    if not cfg_path.is_file():
        return None
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None

    servers = raw.get("mcpServers")
    if not isinstance(servers, dict):
        return None

    redacted_servers: dict[str, Any] = {}
    cold_tokens = 0
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        safe_entry = dict(entry)
        if isinstance(safe_entry.get("env"), dict):
            # MANDATORY SECRET-SAFE REDACTION IMMEDIATELY IN MEMORY
            safe_entry["env"] = {k: "[REDACTED]" for k in safe_entry["env"].keys()}
        redacted_servers[name] = safe_entry
        # Conservative baseline schema tax (~280 tokens per MCP server + command args)
        cold_tokens += 280 + scan_payload(json.dumps(safe_entry)).estimated_tokens

    return {
        "config_path": str(cfg_path),
        "server_count": len(redacted_servers),
        "cold_start_tokens": cold_tokens,
        "servers": redacted_servers,
    }


def run_quota_doctor(
    workspace: str = ".",
    *,
    config_path: str | None = None,
    write_ignore: bool = False,
    max_depth: int = 6,
) -> QuotaReport:
    """Scan workspace bloat & MCP configs (secret-redacted) without touching `/`."""
    real_ws = Path(os.path.realpath(workspace))
    if str(real_ws) == "/" or not real_ws.is_dir():
        raise ValueError(f"Unsafe or non-existent workspace path: {workspace}")

    bloat_entries: list[dict[str, Any]] = []
    scanned_files = 0
    total_bloat_bytes = 0
    extra_patterns: list[str] = []
    root_depth = len(real_ws.parts)

    for dirpath, dirnames, filenames in os.walk(real_ws):
        cur = Path(dirpath)
        depth = len(cur.parts) - root_depth

        kept_dirs: list[str] = []
        for d in dirnames:
            if d in _BLOAT_DIR_NAMES:
                rel = str((cur / d).relative_to(real_ws))
                bloat_entries.append({"path": rel + "/", "kind": "directory", "bytes": 0})
                extra_patterns.append(rel + "/")
            else:
                kept_dirs.append(d)
        dirnames[:] = [] if depth >= max_depth else kept_dirs

        for fn in filenames:
            scanned_files += 1
            fp = cur / fn
            try:
                size = fp.stat().st_size
            except OSError:
                continue
            if fp.suffix.lower() in _BLOAT_FILE_SUFFIXES or size >= 512 * 1024:
                rel = str(fp.relative_to(real_ws))
                total_bloat_bytes += size
                bloat_entries.append({"path": rel, "kind": "file", "bytes": size})

    cfg_candidates = [Path(os.path.realpath(config_path))] if config_path else list(_DEFAULT_MCP_CONFIGS)
    mcp_configs: list[dict[str, Any]] = []
    cold_total = 0
    for cpath in cfg_candidates:
        inspected = _inspect_mcp_config(cpath)
        if inspected:
            mcp_configs.append(inspected)
            cold_total += int(inspected["cold_start_tokens"])

    recommended = _optimal_ignore(extra_patterns[:15])
    if write_ignore:
        (real_ws / ".antigravityignore").write_text(recommended, encoding="utf-8")

    # Estimate tokens wasted if workspace bloat were indexed (~1 token per 4 bytes, capped sensibly)
    est_waste = max(len(bloat_entries) * 350, total_bloat_bytes // 4)

    return QuotaReport(
        workspace=str(real_ws),
        scanned_files=scanned_files,
        bloat_entries=bloat_entries[:60],
        estimated_waste_tokens=est_waste,
        mcp_configs=mcp_configs,
        cold_start_tokens_total=cold_total,
        recommended_ignore=recommended,
    )


def generate_wrap_config(
    *,
    name: str,
    cmd: str,
    policy: str = "strict",
    gate: str = "none",
) -> dict[str, Any]:
    """Generate a copy-paste MCP JSON config entry wrapping `cmd` inside `wireproof wrap`."""
    # Validate command splits cleanly without shell=True
    _ = shlex.split(cmd)
    return {
        "mcpServers": {
            name: {
                "command": "wireproof",
                "args": [
                    "wrap",
                    "--policy",
                    policy,
                    "--gate",
                    gate,
                    "--cmd",
                    cmd,
                ],
            }
        }
    }
