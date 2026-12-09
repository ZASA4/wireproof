"""Shared SQLite WAL store, system RAM/thermal telemetry, and 2MB C++20 benchmark.

Why this exists:
  The MCP stdio proxy runs as a separate subprocess from the FastAPI LAN server.
  Using SQLite in WAL mode with busy_timeout gives lock-safe, zero-broker IPC for
  real-time wire events and the iPhone /mobile destructive-call approval queue.
"""

from __future__ import annotations

import json
import os
import resource
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from native_accel.bridge import engine_backend, scan_payload
from wireproof_core.schemas import (
    ApprovalRequest,
    BenchmarkResult,
    FlightRecord,
    WireEvent,
)


def default_db_path() -> Path:
    override = os.environ.get("WIREPROOF_DB_PATH")
    if override:
        p = Path(override)
    else:
        p = Path.home() / ".wireproof" / "wireproof.db"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


class TelemetryStore:
    """Thread/process-safe SQLite WAL persistence for wire events and approvals."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS wire_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    method TEXT NOT NULL,
                    tool_name TEXT,
                    verdict TEXT NOT NULL,
                    scan_us REAL NOT NULL DEFAULT 0,
                    raw_bytes INTEGER NOT NULL DEFAULT 0,
                    pruned_chars INTEGER NOT NULL DEFAULT 0,
                    tokens_saved INTEGER NOT NULL DEFAULT 0,
                    exfil_blocked INTEGER NOT NULL DEFAULT 0,
                    secrets_redacted INTEGER NOT NULL DEFAULT 0,
                    unicode_hits INTEGER NOT NULL DEFAULT 0,
                    schema_hash TEXT,
                    plain_en TEXT NOT NULL DEFAULT '',
                    plain_ar TEXT NOT NULL DEFAULT '',
                    raw_preview TEXT NOT NULL DEFAULT '',
                    pruned_preview TEXT NOT NULL DEFAULT '',
                    fix_patch TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    request_id TEXT PRIMARY KEY,
                    server_cmd_hash TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    arguments_preview TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL
                );
                CREATE TABLE IF NOT EXISTS control_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def record_event(self, ev: WireEvent) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO wire_events (
                    timestamp, direction, method, tool_name, verdict, scan_us,
                    raw_bytes, pruned_chars, tokens_saved, exfil_blocked,
                    secrets_redacted, unicode_hits, schema_hash,
                    plain_en, plain_ar, raw_preview, pruned_preview, fix_patch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev.timestamp,
                    ev.direction,
                    ev.method,
                    ev.tool_name,
                    ev.verdict,
                    ev.scan_us,
                    ev.raw_bytes,
                    ev.pruned_chars,
                    ev.tokens_saved,
                    ev.exfil_blocked,
                    ev.secrets_redacted,
                    ev.unicode_hits,
                    ev.schema_hash,
                    ev.plain_en,
                    ev.plain_ar,
                    ev.raw_preview[:1200],
                    ev.pruned_preview[:1200],
                    ev.fix_patch[:1200],
                ),
            )
            return int(cur.lastrowid or 0)

    def list_events(self, limit: int = 100) -> list[WireEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM wire_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [WireEvent(**dict(r)) for r in rows]

    def create_approval(
        self,
        *,
        server_cmd_hash: str,
        tool_name: str,
        reason: str,
        arguments_preview: str,
        timeout_seconds: float = 30.0,
    ) -> ApprovalRequest:
        now = time.time()
        req = ApprovalRequest(
            request_id=uuid.uuid4().hex[:12],
            server_cmd_hash=server_cmd_hash,
            tool_name=tool_name,
            reason=reason,
            arguments_preview=arguments_preview[:500],
            status="pending",
            created_at=now,
            expires_at=now + timeout_seconds,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    request_id, server_cmd_hash, tool_name, reason,
                    arguments_preview, status, created_at, expires_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req.request_id,
                    req.server_cmd_hash,
                    req.tool_name,
                    req.reason,
                    req.arguments_preview,
                    req.status,
                    req.created_at,
                    req.expires_at,
                    None,
                ),
            )
        return req

    def get_approval(self, request_id: str) -> ApprovalRequest | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
            ).fetchone()
        return ApprovalRequest(**dict(row)) if row else None

    def list_approvals(self, limit: int = 50) -> list[ApprovalRequest]:
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                "UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND expires_at < ?",
                (now,),
            )
            rows = conn.execute(
                "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [ApprovalRequest(**dict(r)) for r in rows]

    def decide_approval(self, request_id: str, decision: str) -> ApprovalRequest | None:
        if decision not in ("approved", "denied", "expired"):
            raise ValueError(f"Invalid decision: {decision}")
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                "UPDATE approvals SET status = ?, decided_at = ? WHERE request_id = ?",
                (decision, now, request_id),
            )
            row = conn.execute(
                "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
            ).fetchone()
        return ApprovalRequest(**dict(row)) if row else None

    def set_frozen(self, frozen: bool) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO control_state (key, value) VALUES ('frozen', ?)",
                ("1" if frozen else "0",),
            )

    def is_frozen(self) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM control_state WHERE key = 'frozen'"
            ).fetchone()
        return bool(row and row["value"] == "1")

    def export_flight_record(self) -> FlightRecord:
        return FlightRecord(
            exported_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            system=get_system_telemetry(),
            events=self.list_events(limit=250),
            approvals=self.list_approvals(limit=100),
        )


def get_system_telemetry() -> dict[str, Any]:
    """Return real process RSS RAM (MB) and macOS thermal state."""
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # macOS reports ru_maxrss in bytes; Linux reports KiB
    divisor = (1024 * 1024) if sys.platform == "darwin" else 1024
    ram_mb = round(usage.ru_maxrss / divisor, 1)

    thermal = "Nominal"
    if sys.platform == "darwin":
        try:
            res = subprocess.run(
                ["pmset", "-g", "therm"],
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
            if "CPU_Speed_Limit" in res.stdout:
                for line in res.stdout.splitlines():
                    if "CPU_Speed_Limit" in line:
                        val = line.split("=")[-1].strip()
                        thermal = "Nominal (100%)" if val == "100" else f"Throttled ({val}%)"
                        break
        except Exception:
            thermal = "Nominal"
    else:
        thermal = "Linux-CI"

    return {
        "platform": sys.platform,
        "engine_backend": engine_backend(),
        "ram_mb": ram_mb,
        "thermal": thermal,
    }


def run_cpp_benchmark(payload_mb: float = 2.0) -> BenchmarkResult:
    """Benchmark C++20 O(N) single-pass scanner vs idiomatic Python on a 2MB payload."""
    target_bytes = int(payload_mb * 1024 * 1024)
    unit = (
        '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":'
        '"Read workspace file ok. '
        "\U000e0001\u200b\u202e"
        ' token=wp_bench_9f8e7d6c5b4a3210fedcba9876543210"}]}}\n'
    ).encode("utf-8")
    repeats = max(1, target_bytes // len(unit))
    payload = unit * repeats

    # Warm-up
    _ = scan_payload(payload[:4096], force_python=False)
    _ = scan_payload(payload[:4096], force_python=True)

    t0 = time.perf_counter()
    cpp_res = scan_payload(payload, force_python=False)
    cpp_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    py_res = scan_payload(payload, force_python=True)
    py_ms = (time.perf_counter() - t1) * 1000.0

    parity = (
        cpp_res.unicode_tags == py_res.unicode_tags
        and cpp_res.zero_width == py_res.zero_width
        and cpp_res.bidi_overrides == py_res.bidi_overrides
        and cpp_res.high_entropy_tokens == py_res.high_entropy_tokens
        and cpp_res.estimated_tokens == py_res.estimated_tokens
    )
    speedup = round(py_ms / max(cpp_ms, 0.001), 2)
    return BenchmarkResult(
        payload_bytes=len(payload),
        cpp_ms=round(cpp_ms, 3),
        python_ms=round(py_ms, 3),
        speedup_x=speedup,
        parity_exact=parity,
        backend=cpp_res.backend,
        metrics={
            "unicode_tags": cpp_res.unicode_tags,
            "zero_width": cpp_res.zero_width,
            "bidi_overrides": cpp_res.bidi_overrides,
            "high_entropy_tokens": cpp_res.high_entropy_tokens,
            "estimated_tokens": cpp_res.estimated_tokens,
        },
    )


def json_dumps_compact(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
