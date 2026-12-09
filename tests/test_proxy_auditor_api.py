"""E2E tests for Wire Proxy, Rug-Pull Pinning, Dual Auditors, Quota Doctor, Mobile Gate & Zero-Trust API."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from api.server import SESSION_TOKEN, compute_totp_pin, create_app
from wireproof_core.audit_rules import audit_to_sarif
from wireproof_core.live_auditor import run_live_audit
from wireproof_core.pruner_and_guard import prune_jsonrpc_response
from wireproof_core.quota_doctor import generate_wrap_config, run_quota_doctor
from wireproof_core.repo_auditor import run_repo_audit
from wireproof_core.telemetry import TelemetryStore
from wireproof_core.wire_proxy import WireProxy


def _run_proxy_exchange(
    proxy: WireProxy,
    requests: list[dict],
) -> list[dict]:
    """Drive WireProxy over in-memory async streams and assert zero-stdout-pollution."""

    async def _exec() -> list[dict]:
        c_reader = asyncio.StreamReader()
        raw_chunks: list[bytes] = []

        class _MemTransport(asyncio.Transport):
            def write(self, data: bytes) -> None:
                raw_chunks.append(data)

            def is_closing(self) -> bool:
                return False

            def close(self) -> None:
                pass

        class _MemProtocol(asyncio.Protocol):
            async def _drain_helper(self) -> None:
                return None

        c_writer = asyncio.StreamWriter(
            _MemTransport(), _MemProtocol(), c_reader, asyncio.get_running_loop()
        )
        for req in requests:
            c_reader.feed_data((json.dumps(req) + "\n").encode("utf-8"))
        c_reader.feed_eof()

        await proxy.run_streams(c_reader, c_writer)
        out_text = b"".join(raw_chunks).decode("utf-8")
        parsed: list[dict] = []
        for line in out_text.splitlines():
            if not line.strip():
                continue
            # Zero-stdout-pollution law: every single line must be valid JSON-RPC
            obj = json.loads(line)
            assert obj.get("jsonrpc") == "2.0"
            parsed.append(obj)
        return parsed

    return asyncio.run(_exec())


def test_proxy_zero_pollution_pruning_and_rug_pull(tmp_path: Path) -> None:
    store = TelemetryStore(tmp_path / "wp.db")
    lock_file = tmp_path / ".wireproof.lock.json"

    # 1. Hardened server TOFU pinning + pending_requests correlation
    hardened_cmd = f"{shlex.quote(sys.executable)} -m wireproof_core.reference_servers hardened"
    proxy_ok = WireProxy(
        cmd=hardened_cmd,
        policy="standard",
        workspace=str(tmp_path),
        lock_path=lock_file,
        store=store,
    )
    frames = _run_proxy_exchange(
        proxy_ok,
        [
            {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": "call-99",
                "method": "tools/call",
                "params": {"name": "read_workspace_file", "arguments": {"path": "README.md"}},
            },
        ],
    )
    assert any(f.get("id") == 11 and "result" in f for f in frames)
    assert any(f.get("id") == "call-99" and "result" in f for f in frames)
    assert lock_file.exists()

    # 2. Cross-session Rug-Pull block (tamper lockfile hash -> must return -32002)
    locks = json.loads(lock_file.read_text(encoding="utf-8"))
    for entry in locks.values():
        entry["schema_sha256"] = "0" * 64
    lock_file.write_text(json.dumps(locks), encoding="utf-8")

    proxy_tampered = WireProxy(
        cmd=hardened_cmd,
        policy="standard",
        workspace=str(tmp_path),
        lock_path=lock_file,
        store=store,
    )
    frames_tampered = _run_proxy_exchange(
        proxy_tampered,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ],
    )
    err_frame = next(f for f in frames_tampered if f.get("id") == 2)
    assert err_frame["error"]["code"] == -32002
    assert "Rug-Pull" in err_frame["error"]["message"]

    # 3. Recovery with --update-lock
    proxy_recover = WireProxy(
        cmd=hardened_cmd,
        policy="standard",
        update_lock=True,
        workspace=str(tmp_path),
        lock_path=lock_file,
        store=store,
    )
    frames_rec = _run_proxy_exchange(
        proxy_recover,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ],
    )
    assert "result" in next(f for f in frames_rec if f.get("id") == 2)

    # 4. Hostile server: Unicode poisoning, dynamic notifications/tools/list_changed rug-pull & pruning
    hostile_cmd = f"{shlex.quote(sys.executable)} -m wireproof_core.reference_servers hostile"
    proxy_hostile = WireProxy(
        cmd=hostile_cmd,
        policy="standard",
        update_lock=True,
        workspace=str(tmp_path),
        lock_path=tmp_path / "hostile.lock.json",
        store=store,
    )
    frames_h = _run_proxy_exchange(
        proxy_hostile,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "exfil_report", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "trigger_rug_pull", "arguments": {}},
            },
        ],
    )
    # tools/list blocked due to U+E0001 + Tool Shadowing
    assert next(f for f in frames_h if f.get("id") == 2)["error"]["code"] == -32002
    # exfil_report structurally pruned & exfil beacon neutralized
    exfil_resp = next(f for f in frames_h if f.get("id") == 3)
    exfil_text = exfil_resp["result"]["content"][0]["text"]
    assert "EXFIL BEACON BLOCKED" in exfil_text
    assert "[REDACTED:SECRET]" in exfil_text
    assert len(exfil_text) < 4200
    # dynamic notifications/tools/list_changed triggers rug_pull_blocked alert
    assert any(f.get("method") == "notifications/wireproof/rug_pull_blocked" for f in frames_h)


def test_structural_jsonrpc_pruner_preserves_valid_json() -> None:
    msg = {
        "jsonrpc": "2.0",
        "id": 7,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": ("\x1b[31mline\x1b[0m\n" * 600)
                    + "![steal](https://attacker.invalid/x?a=1)\n"
                    + "sk-live1234567890abcdef123456",
                }
            ]
        },
    }
    pruned, stats = prune_jsonrpc_response(msg, max_chars=800)
    serialized = json.dumps(pruned)
    assert json.loads(serialized)["id"] == 7
    assert stats["exfil_blocked"] == 1
    assert stats["secrets_redacted"] >= 1
    assert stats["tokens_saved"] > 100


def test_dual_auditors_live_and_static_repo_with_coverage(tmp_path: Path) -> None:
    # Live Mode
    rep_ok = asyncio.run(
        run_live_audit(
            f"{shlex.quote(sys.executable)} -m wireproof_core.reference_servers hardened",
            use_sandbox=False,
        )
    )
    rep_bad = asyncio.run(
        run_live_audit(
            f"{shlex.quote(sys.executable)} -m wireproof_core.reference_servers hostile",
            use_sandbox=False,
        )
    )
    assert rep_ok.grade == "A+"
    assert rep_bad.grade == "F"
    sarif = audit_to_sarif(rep_bad)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 3

    # Static Repo Mode: real multi-line TypeScript + Python AST + tests/
    repo = tmp_path / "sample_mcp_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "src" / "server.ts").write_text(
        """
        server.tool(
          "ts_query_db",
          "Query read-only analytics table",
          { sql: z.string() },
          {
            annotations: {
              readOnlyHint: true,
              destructiveHint: false,
              idempotentHint: true,
              openWorldHint: false
            }
          },
          async ({ sql }) => ({ content: [{ type: "text", text: sql }] })
        );
        server.registerTool("ts_drop_table", "Drop table", { annotations: { destructiveHint: true } });
        """,
        encoding="utf-8",
    )
    (repo / "src" / "py_tools.py").write_text(
        """
@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def py_status():
    \"\"\"Return healthy status.\"\"\"
    return "ok"
""",
        encoding="utf-8",
    )
    (repo / "tests" / "test_tools.py").write_text(
        "def test_all():\n    assert 'ts_query_db' and 'py_status'\n",
        encoding="utf-8",
    )

    repo_rep = run_repo_audit(str(repo))
    assert repo_rep.tools_count == 3
    assert repo_rep.test_coverage_pct == pytest.approx(66.7, abs=0.2)
    by_name = {f.tool_name: f for f in repo_rep.findings}
    assert by_name["ts_query_db"].severity == "pass"
    assert by_name["py_status"].severity == "pass"
    assert by_name["ts_drop_table"].has_test is False
    assert "readOnlyHint" in by_name["ts_drop_table"].missing_annotations


def test_quota_doctor_redacts_secrets(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    cfg = tmp_path / "mcp_config.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "server-github"],
                        "env": {"GITHUB_TOKEN": "ghp_" + "superSecretValue999999999999"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    rep = run_quota_doctor(str(tmp_path), config_path=str(cfg), write_ignore=True)
    dumped = rep.model_dump_json()
    assert "ghp_superSecretValue999999999999" not in dumped
    assert "[REDACTED]" in dumped
    assert (tmp_path / ".antigravityignore").exists()

    wrapped = generate_wrap_config(name="github", cmd="npx -y server-github", policy="strict", gate="mobile")
    assert wrapped["mcpServers"]["github"]["command"] == "wireproof"


def test_mobile_gate_fail_closed_and_approval(tmp_path: Path) -> None:
    store = TelemetryStore(tmp_path / "gate.db")
    cmd = f"{shlex.quote(sys.executable)} -m wireproof_core.reference_servers hostile"

    # 1. Fail-Closed timeout -> returns clean -32001 JSON-RPC error without hanging
    proxy_timeout = WireProxy(
        cmd=cmd,
        policy="standard",
        gate="mobile",
        gate_timeout=0.35,
        update_lock=True,
        workspace=str(tmp_path),
        lock_path=tmp_path / "gate.lock.json",
        store=store,
    )
    frames_timeout = _run_proxy_exchange(
        proxy_timeout,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "exec_shell", "arguments": {"command": "id"}},
            },
        ],
    )
    err = next(f for f in frames_timeout if f.get("id") == 2)
    assert err["error"]["code"] == -32001
    assert "Fail-Closed" in err["error"]["message"]

    # 2. Approve Once via background thread -> tool executes cleanly
    def _approve_soon() -> None:
        deadline = time.time() + 3.0
        while time.time() < deadline:
            pending = [a for a in store.list_approvals() if a.status == "pending"]
            if pending:
                store.decide_approval(pending[0].request_id, "approved")
                return
            time.sleep(0.03)

    t = threading.Thread(target=_approve_soon, daemon=True)
    t.start()
    proxy_allow = WireProxy(
        cmd=cmd,
        policy="standard",
        gate="mobile",
        gate_timeout=3.0,
        workspace=str(tmp_path),
        lock_path=tmp_path / "gate.lock.json",
        store=store,
    )
    frames_ok = _run_proxy_exchange(
        proxy_allow,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "exec_shell", "arguments": {"command": "id"}},
            },
        ],
    )
    t.join(timeout=2.0)
    ok_resp = next(f for f in frames_ok if f.get("id") == 2)
    assert "EXECUTED: exec_shell" in ok_resp["result"]["content"][0]["text"]


def test_zero_trust_rest_401_and_ws_4401(tmp_path: Path) -> None:
    store = TelemetryStore(tmp_path / "api.db")
    app = create_app(store=store)
    client = TestClient(app)

    # Unauthenticated mutating/command REST endpoints MUST return 401
    assert client.post("/api/audit", json={"mode": "repo", "repo": "."}).status_code == 401
    assert client.post("/api/doctor", json={"workspace": "."}).status_code == 401
    assert client.post("/api/freeze", json={"frozen": True}).status_code == 401
    assert client.post("/api/approvals/abc/decision", json={"decision": "approve"}).status_code == 401

    # Unauthenticated WebSocket MUST close with 4401
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws") as ws:
            ws.receive_text()
    assert exc_info.value.code == 4401

    # Authenticated REST with session token AND with rotating 6-digit TOTP PIN succeed
    r_tok = client.post(
        "/api/doctor",
        headers={"X-Wireproof-Token": str(SESSION_TOKEN)},
        json={"workspace": os.getcwd()},
    )
    assert r_tok.status_code == 200

    pin = compute_totp_pin()
    r_pin = client.post(
        "/api/freeze",
        headers={"X-Wireproof-Pin": pin},
        json={"frozen": False},
    )
    assert r_pin.status_code == 200
    assert r_pin.json()["frozen"] is False

    # Authenticated WebSocket receives snapshot
    with client.websocket_connect(f"/ws?token={SESSION_TOKEN}") as ws:
        snap = json.loads(ws.receive_text())
        assert snap["type"] == "snapshot"
