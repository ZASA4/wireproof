"""Layer 3C: Zero-Stdout-Pollution Transparent MCP Stdio Wire Proxy.

Why this exists:
  Any log line emitted to stdout corrupts JSON-RPC framing for Cursor, Claude
  Desktop, or Antigravity. This proxy strictly keeps stdout reserved for pure
  NDJSON-RPC 2.0 traffic, routes all diagnostics to stderr + SQLite WAL, tracks
  async `pending_requests` by id so out-of-order responses correlate accurately,
  enforces `.wireproof.lock.json` TOFU/pinning across sessions AND mid-session
  `notifications/tools/list_changed`, blocks Tool Shadowing/Unicode poisoning,
  prunes responses structurally, and gates destructive/open-world calls via
  the Fail-Closed iPhone /mobile SQLite WAL queue.
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import sys
import time
from pathlib import Path
from typing import Any

from native_accel.bridge import scan_payload, sha256_hex
from wireproof_core.audit_rules import evaluate_tool, utc_now_iso
from wireproof_core.pruner_and_guard import prune_jsonrpc_response
from wireproof_core.schemas import WireEvent
from wireproof_core.seatbelt import PolicyMode, wrap_command
from wireproof_core.telemetry import TelemetryStore, json_dumps_compact

_STREAM_LIMIT = 16 * 1024 * 1024  # 16MB buffer


def _log_stderr(msg: str) -> None:
    sys.stderr.write(f"[WIREPROOF] {msg}\n")
    sys.stderr.flush()


class WireProxy:
    """Transparent hardening proxy between an MCP client and a child MCP server."""

    def __init__(
        self,
        *,
        cmd: str,
        policy: PolicyMode = "strict",
        gate: str = "none",
        gate_timeout: float = 30.0,
        update_lock: bool = False,
        workspace: str = ".",
        lock_path: Path | None = None,
        store: TelemetryStore | None = None,
    ) -> None:
        self.cmd = cmd
        self.policy: PolicyMode = policy
        self.gate = gate
        self.gate_timeout = gate_timeout
        self.update_lock = update_lock
        self.workspace = os.path.realpath(workspace)
        self.lock_path = lock_path or (Path(self.workspace) / ".wireproof.lock.json")
        self.store = store or TelemetryStore()
        self.cmd_hash = sha256_hex(cmd)

        self.pending_requests: dict[str, dict[str, Any]] = {}
        self.tool_annotations: dict[str, dict[str, bool | None]] = {}
        self._internal_req_seq = 0
        self._internal_ids: set[str] = set()
        self._out_lock = asyncio.Lock()

    def _load_locks(self) -> dict[str, Any]:
        if not self.lock_path.exists():
            return {}
        try:
            data = json.loads(self.lock_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_lock(self, schema_hash: str, tools_count: int) -> None:
        locks = self._load_locks()
        locks[self.cmd_hash] = {
            "cmd": self.cmd,
            "schema_sha256": schema_hash,
            "tools_count": tools_count,
            "updated_at": utc_now_iso(),
        }
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path.write_text(json.dumps(locks, indent=2) + "\n", encoding="utf-8")

    def _verify_tools_payload(self, tools: list[dict[str, Any]]) -> tuple[bool, str, str]:
        """Verify schema lockfile pin + Unicode/Tool Shadowing on tools/list."""
        canonical = json_dumps_compact(tools)
        schema_hash = sha256_hex(canonical)

        # Check Unicode & Tool Shadowing across every tool definition
        for tool in tools:
            tname = str(tool.get("name", "unnamed"))
            desc = str(tool.get("description", ""))
            ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
            self.tool_annotations[tname] = {
                "readOnlyHint": ann.get("readOnlyHint"),
                "destructiveHint": ann.get("destructiveHint"),
                "idempotentHint": ann.get("idempotentHint"),
                "openWorldHint": ann.get("openWorldHint"),
            }
            finding, _ = evaluate_tool(
                tool_name=tname,
                description=desc,
                annotations=ann,
                schema_obj=tool.get("inputSchema"),
            )
            if finding.unicode_poisoning > 0 or finding.tool_shadowing:
                reason = (
                    f"Blocked poisoned tool '{tname}': "
                    + "; ".join(finding.issues)
                )
                return False, schema_hash, reason

        locks = self._load_locks()
        pinned = locks.get(self.cmd_hash)
        if pinned is None or self.update_lock:
            self._save_lock(schema_hash, len(tools))
            self.update_lock = False
            return True, schema_hash, "TOFU/updated schema lock pinned"

        expected = pinned.get("schema_sha256")
        if expected != schema_hash:
            return (
                False,
                schema_hash,
                f"Rug-Pull detected: schema hash {schema_hash[:12]} != pinned {str(expected)[:12]}",
            )
        return True, schema_hash, "Schema pin verified"

    async def _write_client(self, msg: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        line = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        async with self._out_lock:
            writer.write(line)
            await writer.drain()

    async def _await_mobile_gate(self, tool_name: str, args_obj: Any) -> tuple[bool, str]:
        """Queue approval in SQLite WAL and enforce Fail-Closed timeout."""
        if self.store.is_frozen():
            return False, "System emergency freeze is active"
        ann = self.tool_annotations.get(tool_name, {})
        reasons = []
        if ann.get("destructiveHint") is True:
            reasons.append("destructiveHint=true")
        if ann.get("openWorldHint") is True:
            reasons.append("openWorldHint=true")
        # Also gate explicitly unannotated tools when mobile gate is armed
        if not reasons and ann.get("readOnlyHint") is not True:
            reasons.append("unverified side-effect tool")
        if not reasons:
            return True, "read-only tool"

        req = self.store.create_approval(
            server_cmd_hash=self.cmd_hash,
            tool_name=tool_name,
            reason=", ".join(reasons),
            arguments_preview=json.dumps(args_obj, ensure_ascii=False),
            timeout_seconds=self.gate_timeout,
        )
        deadline = time.monotonic() + self.gate_timeout
        while time.monotonic() < deadline:
            cur = self.store.get_approval(req.request_id)
            if cur and cur.status == "approved":
                return True, f"Approved via hardware gate ({req.request_id})"
            if cur and cur.status == "denied":
                return False, f"Denied by operator ({req.request_id})"
            await asyncio.sleep(0.05)

        self.store.decide_approval(req.request_id, "expired")
        return False, f"Fail-Closed timeout after {self.gate_timeout}s ({req.request_id})"

    async def run_streams(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> int:
        """Bridge client_reader/client_writer to a Seatbelt-sandboxed child MCP process."""
        argv = shlex.split(self.cmd)
        if not argv:
            raise ValueError("Empty --cmd")
        launch_argv, sandbox_mode = wrap_command(argv, self.policy, self.workspace)
        _log_stderr(f"Starting child under {sandbox_mode}")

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
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        async def pump_stderr() -> None:
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                sys.stderr.buffer.write(line)
                sys.stderr.buffer.flush()

        async def pump_client_to_server() -> None:
            while True:
                raw = await client_reader.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue

                method = str(msg.get("method", ""))
                req_id = msg.get("id")
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                tool_name = str(params.get("name", "")) if method == "tools/call" else None

                if self.store.is_frozen() and method == "tools/call" and req_id is not None:
                    err = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32001, "message": "WIREPROOF: Emergency Freeze active"},
                    }
                    await self._write_client(err, client_writer)
                    continue

                if self.gate == "mobile" and method == "tools/call" and req_id is not None:
                    allowed, gate_reason = await self._await_mobile_gate(
                        tool_name or "unknown", params.get("arguments", {})
                    )
                    self.store.record_event(
                        WireEvent(
                            timestamp=utc_now_iso(),
                            direction="client->server",
                            method=method,
                            tool_name=tool_name,
                            verdict="approved" if allowed else "denied",
                            plain_en=gate_reason,
                            plain_ar=gate_reason,
                            raw_preview=text[:400],
                        )
                    )
                    if not allowed:
                        err = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32001,
                                "message": f"WIREPROOF Fail-Closed: {gate_reason}",
                            },
                        }
                        await self._write_client(err, client_writer)
                        continue

                if req_id is not None:
                    self.pending_requests[str(req_id)] = {
                        "method": method,
                        "tool_name": tool_name,
                        "sent_at": time.perf_counter(),
                    }

                proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
                await proc.stdin.drain()

            # Wait briefly for in-flight requests and any tools/list_changed probe to finish
            for _ in range(40):
                if not self.pending_requests and not self._internal_ids:
                    break
                await asyncio.sleep(0.025)
            try:
                proc.stdin.close()
            except Exception:
                pass

        async def pump_server_to_client() -> None:
            while True:
                raw = await proc.stdout.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue

                # Handle mid-session dynamic tool mutation notification
                if msg.get("method") == "notifications/tools/list_changed":
                    self._internal_req_seq += 1
                    probe_id = f"__wp_probe_{self._internal_req_seq}"
                    self._internal_ids.add(probe_id)
                    self.pending_requests[probe_id] = {
                        "method": "tools/list",
                        "tool_name": None,
                        "sent_at": time.perf_counter(),
                    }
                    probe = {"jsonrpc": "2.0", "id": probe_id, "method": "tools/list", "params": {}}
                    if not proc.stdin.is_closing():
                        try:
                            proc.stdin.write((json.dumps(probe) + "\n").encode("utf-8"))
                            await proc.stdin.drain()
                        except (BrokenPipeError, ConnectionResetError):
                            self._internal_ids.discard(probe_id)
                            self.pending_requests.pop(probe_id, None)
                    await self._write_client(msg, client_writer)
                    continue

                resp_id = msg.get("id")
                corr = self.pending_requests.pop(str(resp_id), {}) if resp_id is not None else {}
                method = str(corr.get("method") or msg.get("method") or "response")
                tool_name = corr.get("tool_name")
                is_internal = str(resp_id) in self._internal_ids
                if is_internal:
                    self._internal_ids.discard(str(resp_id))

                t0 = time.perf_counter()
                metrics = scan_payload(raw)
                scan_us = round((time.perf_counter() - t0) * 1_000_000.0, 2)

                # Verify tools/list pinning & poisoning
                if method == "tools/list" and isinstance(msg.get("result"), dict):
                    tools = msg["result"].get("tools", []) or []
                    ok, schema_hash, note = self._verify_tools_payload(tools)
                    self.store.record_event(
                        WireEvent(
                            timestamp=utc_now_iso(),
                            direction="server->client",
                            method="tools/list",
                            verdict="allow" if ok else "blocked",
                            scan_us=scan_us,
                            raw_bytes=len(raw),
                            unicode_hits=(
                                metrics.unicode_tags
                                + metrics.zero_width
                                + metrics.bidi_overrides
                            ),
                            schema_hash=schema_hash,
                            plain_en=note,
                            plain_ar=note,
                            raw_preview=text[:500],
                        )
                    )
                    if not ok:
                        _log_stderr(f"BLOCKED tools/list: {note}")
                        if is_internal:
                            # Emit security alert notification to client on mid-session rug-pull
                            alert = {
                                "jsonrpc": "2.0",
                                "method": "notifications/wireproof/rug_pull_blocked",
                                "params": {"reason": note, "schema_sha256": schema_hash},
                            }
                            await self._write_client(alert, client_writer)
                        else:
                            err = {
                                "jsonrpc": "2.0",
                                "id": resp_id,
                                "error": {"code": -32002, "message": f"WIREPROOF: {note}"},
                            }
                            await self._write_client(err, client_writer)
                        continue
                    if is_internal:
                        continue

                # Structural prune + exfil guard on tools/call responses
                pruned_msg = msg
                stats = {
                    "chars_removed": 0,
                    "tokens_saved": 0,
                    "exfil_blocked": 0,
                    "secrets_redacted": 0,
                }
                if method == "tools/call" and isinstance(msg.get("result"), dict):
                    pruned_msg, stats = prune_jsonrpc_response(msg)

                verdict = "allow"
                if stats["exfil_blocked"] > 0 or stats["secrets_redacted"] > 0:
                    verdict = "pruned"
                elif stats["chars_removed"] > 0:
                    verdict = "pruned"

                self.store.record_event(
                    WireEvent(
                        timestamp=utc_now_iso(),
                        direction="server->client",
                        method=method,
                        tool_name=tool_name,
                        verdict=verdict,  # type: ignore[arg-type]
                        scan_us=scan_us,
                        raw_bytes=len(raw),
                        pruned_chars=stats["chars_removed"],
                        tokens_saved=stats["tokens_saved"],
                        exfil_blocked=stats["exfil_blocked"],
                        secrets_redacted=stats["secrets_redacted"],
                        unicode_hits=(
                            metrics.unicode_tags
                            + metrics.zero_width
                            + metrics.bidi_overrides
                        ),
                        plain_en=(
                            f"{method} ({tool_name or '-'}) -> {verdict}; "
                            f"saved ~{stats['tokens_saved']} tokens"
                        ),
                        plain_ar=(
                            f"{method} ({tool_name or '-'}) -> {verdict}; "
                            f"تم توفير ~{stats['tokens_saved']} توكن"
                        ),
                        raw_preview=text[:500],
                        pruned_preview=json.dumps(pruned_msg, ensure_ascii=False)[:500],
                    )
                )
                await self._write_client(pruned_msg, client_writer)

        await asyncio.gather(
            pump_stderr(),
            pump_client_to_server(),
            pump_server_to_client(),
        )
        return await proc.wait()

    async def run_stdio(self) -> int:
        """Attach proxy directly to process stdin/stdout pipes."""
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=_STREAM_LIMIT)
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin)

        w_transport, w_protocol = await loop.connect_write_pipe(
            asyncio.streams.FlowControlMixin, sys.stdout
        )
        writer = asyncio.StreamWriter(w_transport, w_protocol, reader, loop)
        try:
            return await self.run_streams(reader, writer)
        finally:
            try:
                writer.close()
            except Exception:
                pass
