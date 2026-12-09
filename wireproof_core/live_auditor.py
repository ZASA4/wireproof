"""Layer 3A (Live Mode): Real MCP stdio server compliance and poisoning auditor.

Why this exists:
  Static checks alone miss dynamically generated tool schemas or runtime Unicode
  poisoning. Live Mode spawns any external MCP stdio server inside an optional
  Seatbelt sandbox, speaks real JSON-RPC 2.0 (`initialize` -> `tools/list` ->
  `resources/list`) with a 16MB stream buffer, and grades M8ven/OpenAI readiness.
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
from typing import Any

from native_accel.bridge import engine_backend, scan_payload
from wireproof_core.audit_rules import compute_grade, evaluate_tool, utc_now_iso
from wireproof_core.schemas import AuditReport, ToolFinding
from wireproof_core.seatbelt import PolicyMode, wrap_command

_STREAM_LIMIT = 16 * 1024 * 1024  # 16MB buffer prevents LimitOverrunError


async def _read_json_response(
    stdout: asyncio.StreamReader,
    expected_id: int,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Read NDJSON lines until matching JSON-RPC id arrives, skipping blank lines."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError(f"Timed out waiting for JSON-RPC response id={expected_id}")
        raw = await asyncio.wait_for(stdout.readline(), timeout=remaining)
        if not raw:
            raise EOFError(f"MCP server closed stdout while awaiting id={expected_id}")
        line = raw.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict) and msg.get("id") == expected_id:
            return msg


async def run_live_audit(
    cmd: str,
    *,
    policy: PolicyMode = "standard",
    workspace: str = ".",
    use_sandbox: bool = True,
    timeout: float = 10.0,
) -> AuditReport:
    """Spawn an external MCP stdio server, run JSON-RPC handshake, and grade tools."""
    argv = shlex.split(cmd)
    if not argv:
        raise ValueError("Empty MCP server command")

    if use_sandbox:
        launch_argv, sandbox_mode = wrap_command(argv, policy, workspace)
    else:
        launch_argv, sandbox_mode = argv, "unsandboxed"

    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"

    proc = await asyncio.create_subprocess_exec(
        *launch_argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=_STREAM_LIMIT,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None

    async def send(payload: dict[str, Any]) -> None:
        proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        await proc.stdin.drain()

    tools: list[dict[str, Any]] = []
    resources: list[dict[str, Any]] = []
    try:
        await send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "wireproof-auditor", "version": "1.0.0"},
                },
            }
        )
        await _read_json_response(proc.stdout, 1, timeout=timeout)
        await send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        await send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools_resp = await _read_json_response(proc.stdout, 2, timeout=timeout)
        tools = tools_resp.get("result", {}).get("tools", []) or []

        await send({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})
        try:
            res_resp = await _read_json_response(proc.stdout, 3, timeout=3.0)
            if "result" in res_resp:
                resources = res_resp["result"].get("resources", []) or []
        except (TimeoutError, EOFError):
            resources = []
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                proc.kill()
                await proc.wait()

    findings: list[ToolFinding] = []
    total_penalty = 0
    for tool in tools:
        finding, penalty = evaluate_tool(
            tool_name=str(tool.get("name", "unnamed")),
            description=str(tool.get("description", "")),
            annotations=tool.get("annotations"),
            schema_obj=tool.get("inputSchema"),
        )
        findings.append(finding)
        total_penalty += penalty

    cold_start_tokens = scan_payload(json.dumps(tools, ensure_ascii=False)).estimated_tokens
    if not tools:
        score = 0
    else:
        avg_penalty = total_penalty / max(1, len(tools))
        score = max(0, min(100, round(100 - avg_penalty)))
        if any(f.severity == "critical" for f in findings):
            score = min(score, 45)
    grade = compute_grade(score)

    return AuditReport(
        mode="live",
        target=cmd,
        timestamp=utc_now_iso(),
        score=score,
        grade=grade,  # type: ignore[arg-type]
        tools_count=len(tools),
        resources_count=len(resources),
        cold_start_tokens=cold_start_tokens,
        engine_backend=engine_backend(),
        sandbox_mode=sandbox_mode,
        summary_en=(
            f"Live audited {len(tools)} tool(s), {len(resources)} resource(s); "
            f"Cold-Start tax ~{cold_start_tokens} tokens; Grade {grade} ({score}/100)."
        ),
        summary_ar=(
            f"تم فحص {len(tools)} أداة و{len(resources)} مورد حياً؛ "
            f"ضريبة البدء البارد ~{cold_start_tokens} توكن؛ التقدير {grade} ({score}/100)."
        ),
        findings=findings,
    )
