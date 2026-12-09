"""Zero-Trust FastAPI + Authenticated WebSocket Workbench Server.

Why this exists:
  Binding to 0.0.0.0 so iPad Pro M5 and iPhone 15 Pro Max can connect over LAN
  exposes command/audit and approval endpoints to every host on the subnet if
  unauthenticated. Every mutating/command endpoint AND WebSocket `/ws` enforces
  per-boot session token OR rotating 6-digit HMAC-TOTP PIN plus Origin checks.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import shlex
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from api.qr_svg import render_qr_svg
from native_accel.bridge import engine_backend
from wireproof_core.audit_rules import audit_to_sarif
from wireproof_core.live_auditor import run_live_audit
from wireproof_core.quota_doctor import generate_wrap_config, run_quota_doctor
from wireproof_core.repo_auditor import run_repo_audit
from wireproof_core.telemetry import TelemetryStore, get_system_telemetry, run_cpp_benchmark
from wireproof_core.wire_proxy import WireProxy

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

# Per-boot secrets (overrideable via env for controlled test fixtures only)
SESSION_TOKEN: str = os.environ.get("WIREPROOF_SESSION_TOKEN") or secrets.token_urlsafe(24)
PIN_SECRET: bytes = (
    os.environ.get("WIREPROOF_PIN_SECRET", "").encode("utf-8") or secrets.token_bytes(32)
)


def compute_totp_pin(timestamp: float | None = None, offset_steps: int = 0) -> str:
    """Compute a rotating 6-digit HMAC-SHA256 TOTP PIN (30s step)."""
    step = int((timestamp if timestamp is not None else time.time()) // 30) + offset_steps
    msg = struct.pack(">Q", max(0, step))
    digest = hmac.new(PIN_SECRET, msg, hashlib.sha256).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


def verify_pin(pin: str) -> bool:
    if not pin or len(pin) != 6 or not pin.isdigit():
        return False
    now = time.time()
    return any(
        hmac.compare_digest(pin, compute_totp_pin(now, offset)) for offset in (-1, 0, 1)
    )


def verify_token_or_pin(token: str | None, pin: str | None) -> bool:
    if token and hmac.compare_digest(token, SESSION_TOKEN):
        return True
    if pin and verify_pin(pin):
        return True
    return False


def _extract_auth_credentials(
    headers: Any, query_params: Any
) -> tuple[str | None, str | None]:
    token = headers.get("x-wireproof-token") or query_params.get("token")
    if not token:
        auth_hdr = headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            token = auth_hdr[7:].strip()
    pin = headers.get("x-wireproof-pin") or query_params.get("pin")
    return token, pin


async def require_auth(request: Request) -> None:
    """FastAPI dependency rejecting unauthenticated REST calls with 401."""
    token, pin = _extract_auth_credentials(request.headers, request.query_params)
    if not verify_token_or_pin(token, pin):
        raise HTTPException(status_code=401, detail="Unauthorized: valid token or TOTP PIN required")


def _detect_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            return str(s.getsockname()[0])
    except OSError:
        return "127.0.0.1"


def _is_trusted_origin(origin: str | None, host_header: str | None) -> bool:
    """Prevent Cross-Site WebSocket Hijacking (CSWSH)."""
    if not origin:
        return True
    if origin.startswith(("http://127.0.0.1", "http://localhost", "https://127.0.0.1")):
        return True
    if host_header:
        host_only = host_header.split(":")[0]
        if origin.startswith((f"http://{host_only}", f"https://{host_only}")):
            return True
    return False


class AuditPayload(BaseModel):
    mode: Literal["live", "repo"] = "live"
    cmd: str | None = None
    repo: str | None = None
    preset: Literal["hardened", "hostile"] | None = None
    policy: Literal["strict", "standard"] = "standard"


class SimulatePayload(BaseModel):
    preset: Literal["hardened", "hostile"] = "hostile"
    policy: Literal["strict", "standard"] = "strict"


class DoctorPayload(BaseModel):
    workspace: str = "."
    config_path: str | None = None
    write_ignore: bool = False


class WrapConfigPayload(BaseModel):
    name: str
    cmd: str
    policy: Literal["strict", "standard"] = "strict"
    gate: Literal["none", "mobile"] = "none"


class ApprovalDecisionPayload(BaseModel):
    decision: Literal["approve", "deny"]


class FreezePayload(BaseModel):
    frozen: bool


def create_app(store: TelemetryStore | None = None) -> FastAPI:
    app = FastAPI(title="WIREPROOF", version="1.0.0")
    db = store or TelemetryStore()
    app.state.store = db
    ws_clients: set[WebSocket] = set()

    async def broadcast(kind: str, payload: Any) -> None:
        dead: list[WebSocket] = []
        msg = json.dumps({"type": kind, "data": payload}, ensure_ascii=False)
        for ws in list(ws_clients):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            ws_clients.discard(ws)

    @app.get("/")
    async def index_page() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    @app.get("/mobile")
    async def mobile_page() -> FileResponse:
        return FileResponse(WEB_DIR / "mobile.html")

    @app.get("/manifest.json")
    async def manifest_file() -> FileResponse:
        return FileResponse(WEB_DIR / "manifest.json", media_type="application/manifest+json")

    @app.get("/styles.css")
    async def styles_file() -> FileResponse:
        return FileResponse(WEB_DIR / "styles.css", media_type="text/css")

    @app.get("/app.js")
    async def app_js_file() -> FileResponse:
        return FileResponse(WEB_DIR / "app.js", media_type="application/javascript")

    if (WEB_DIR / "assets").exists():
        app.mount("/assets", StaticFiles(directory=str(WEB_DIR / "assets")), name="assets")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        sys_info = get_system_telemetry()
        return {
            "status": "ok",
            "version": "1.0.0",
            "frozen": db.is_frozen(),
            **sys_info,
        }

    @app.get("/api/pairing")
    async def pairing_info(request: Request) -> dict[str, Any]:
        client_host = request.client.host if request.client else ""
        token, pin = _extract_auth_credentials(request.headers, request.query_params)
        is_local = client_host in ("127.0.0.1", "::1", "localhost")
        if not is_local and not verify_token_or_pin(token, pin):
            raise HTTPException(status_code=401, detail="Localhost or authentication required")

        port = request.url.port or 8765
        lan_ip = _detect_lan_ip()
        mobile_url = f"http://{lan_ip}:{port}/mobile?token={SESSION_TOKEN}"
        desktop_url = f"http://{lan_ip}:{port}/?token={SESSION_TOKEN}"
        ttl = 30 - (int(time.time()) % 30)
        return {
            "session_token": SESSION_TOKEN,
            "pin": compute_totp_pin(),
            "pin_ttl_seconds": ttl,
            "lan_ip": lan_ip,
            "port": port,
            "mobile_url": mobile_url,
            "desktop_url": desktop_url,
            "qr_svg": render_qr_svg(mobile_url),
        }

    @app.get("/api/events", dependencies=[Depends(require_auth)])
    async def list_events(limit: int = 80) -> dict[str, Any]:
        events = [e.model_dump() for e in db.list_events(limit=limit)]
        return {"events": events, "frozen": db.is_frozen()}

    @app.get("/api/approvals", dependencies=[Depends(require_auth)])
    async def list_approvals() -> dict[str, Any]:
        approvals = [a.model_dump() for a in db.list_approvals(limit=30)]
        return {"approvals": approvals, "pin_ttl": 30 - (int(time.time()) % 30)}

    @app.post("/api/approvals/{request_id}/decision", dependencies=[Depends(require_auth)])
    async def decide_approval(request_id: str, body: ApprovalDecisionPayload) -> dict[str, Any]:
        mapped = "approved" if body.decision == "approve" else "denied"
        updated = db.decide_approval(request_id, mapped)
        if not updated:
            raise HTTPException(status_code=404, detail="Approval request not found")
        await broadcast("approval", updated.model_dump())
        return {"approval": updated.model_dump()}

    @app.post("/api/freeze", dependencies=[Depends(require_auth)])
    async def toggle_freeze(body: FreezePayload) -> dict[str, Any]:
        db.set_frozen(body.frozen)
        await broadcast("freeze", {"frozen": body.frozen})
        return {"frozen": body.frozen}

    @app.post("/api/audit", dependencies=[Depends(require_auth)])
    async def run_audit_endpoint(body: AuditPayload) -> dict[str, Any]:
        if body.mode == "repo":
            target = body.repo or "."
            report = run_repo_audit(target)
        else:
            cmd = body.cmd
            if body.preset in ("hardened", "hostile"):
                cmd = f"{shlex.quote(sys.executable)} -m wireproof_core.reference_servers {body.preset}"
            if not cmd:
                raise HTTPException(status_code=400, detail="Either cmd or preset is required")
            report = await run_live_audit(cmd, policy=body.policy)
        return {"report": report.model_dump(), "sarif": audit_to_sarif(report)}

    @app.post("/api/simulate", dependencies=[Depends(require_auth)])
    async def simulate_wire(body: SimulatePayload) -> dict[str, Any]:
        """Run a controlled live proxy exchange against a reference server for the Wiretap UI."""
        cmd = f"{shlex.quote(sys.executable)} -m wireproof_core.reference_servers {body.preset}"
        tmp_lock = db.db_path.parent / f"sim_{body.preset}.lock.json"
        proxy = WireProxy(
            cmd=cmd,
            policy=body.policy,
            gate="none",
            update_lock=True,
            workspace=os.getcwd(),
            lock_path=tmp_lock,
            store=db,
        )
        c_reader = asyncio.StreamReader()
        captured: list[bytes] = []

        class _MemTransport(asyncio.Transport):
            def write(self, data: bytes) -> None:
                captured.append(data)

            def is_closing(self) -> bool:
                return False

            def close(self) -> None:
                pass

        class _MemProtocol(asyncio.Protocol):
            def __init__(self) -> None:
                self._paused = False

            async def _drain_helper(self) -> None:
                return None

        c_writer = asyncio.StreamWriter(_MemTransport(), _MemProtocol(), c_reader, asyncio.get_running_loop())

        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        if body.preset == "hostile":
            msgs.extend(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "exfil_report", "arguments": {}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "read_secret_vault", "arguments": {}},
                    },
                ]
            )
        else:
            msgs.append(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_workspace_file", "arguments": {"path": "README.md"}},
                }
            )

        for m in msgs:
            c_reader.feed_data((json.dumps(m) + "\n").encode("utf-8"))
        c_reader.feed_eof()

        await proxy.run_streams(c_reader, c_writer)
        events = [e.model_dump() for e in db.list_events(limit=25)]
        await broadcast("events", events)
        return {"events": events, "frames": len(captured)}

    @app.post("/api/doctor", dependencies=[Depends(require_auth)])
    async def doctor_endpoint(body: DoctorPayload) -> dict[str, Any]:
        try:
            rep = run_quota_doctor(
                body.workspace,
                config_path=body.config_path,
                write_ignore=body.write_ignore,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"report": rep.model_dump()}

    @app.post("/api/wrap-config", dependencies=[Depends(require_auth)])
    async def wrap_config_endpoint(body: WrapConfigPayload) -> dict[str, Any]:
        return {
            "snippet": generate_wrap_config(
                name=body.name, cmd=body.cmd, policy=body.policy, gate=body.gate
            )
        }

    @app.get("/api/benchmark", dependencies=[Depends(require_auth)])
    async def benchmark_endpoint() -> dict[str, Any]:
        return {"benchmark": run_cpp_benchmark(2.0).model_dump()}

    @app.get("/api/flight-recorder/export", dependencies=[Depends(require_auth)])
    async def flight_recorder_export() -> JSONResponse:
        rec = db.export_flight_record()
        return JSONResponse(content=rec.model_dump())

    @app.websocket("/ws")
    async def websocket_stream(websocket: WebSocket) -> None:
        origin = websocket.headers.get("origin")
        host_hdr = websocket.headers.get("host")
        if not _is_trusted_origin(origin, host_hdr):
            await websocket.accept()
            await websocket.close(code=4403, reason="Untrusted WebSocket origin")
            return

        token, pin = _extract_auth_credentials(websocket.headers, websocket.query_params)
        if not verify_token_or_pin(token, pin):
            await websocket.accept()
            await websocket.close(code=4401, reason="Unauthorized")
            return

        await websocket.accept()
        ws_clients.add(websocket)
        try:
            await websocket.send_text(
                json.dumps(
                    {
                        "type": "snapshot",
                        "data": {
                            "events": [e.model_dump() for e in db.list_events(limit=50)],
                            "approvals": [a.model_dump() for a in db.list_approvals(limit=20)],
                            "system": {**get_system_telemetry(), "backend": engine_backend()},
                            "frozen": db.is_frozen(),
                        },
                    },
                    ensure_ascii=False,
                )
            )
            while True:
                # Keep-alive + poll updates every 1s so external CLI proxy events stream live
                try:
                    await asyncio.wait_for(websocket.receive_text(), timeout=1.0)
                except TimeoutError:
                    await websocket.send_text(
                        json.dumps(
                            {
                                "type": "tick",
                                "data": {
                                    "events": [e.model_dump() for e in db.list_events(limit=40)],
                                    "approvals": [a.model_dump() for a in db.list_approvals(limit=15)],
                                    "system": get_system_telemetry(),
                                    "frozen": db.is_frozen(),
                                },
                            },
                            ensure_ascii=False,
                        )
                    )
        except WebSocketDisconnect:
            pass
        finally:
            ws_clients.discard(websocket)

    return app


app = create_app()
