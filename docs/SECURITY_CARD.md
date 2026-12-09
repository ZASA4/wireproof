# WIREPROOF v1.0.0 — Security Card

## Threat Model & Real Guarantees
WIREPROOF sits inline between an MCP host (Cursor, Claude Desktop, Antigravity) and arbitrary local MCP `stdio` servers:

1. **OS Kernel Containment (`wireproof_core/seatbelt.py`)**:
   - **macOS (`arm64` / `x86_64`)**: Uses `/usr/bin/sandbox-exec` with `os.path.realpath()` resolution (preventing `/tmp -> /private/tmp` and `/var -> /private/var` symlink bypasses) and strict **Last-Match-Wins** SBPL ordering (all `(allow ...)` rules first; explicit `(deny ...)` rules for `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/Library/Keychains`, `~/.netrc`, `.env*`, and `network-outbound` last).
   - **macOS Deprecation Notice**: Apple marked `/usr/bin/sandbox-exec` deprecated for third-party App Store apps in favor of App Sandbox entitlements, though it remains functional on macOS 27.2.0 (`xnu-13432`) for CLI process containment.
   - **Linux CI (`ubuntu-latest`)**: `seatbelt.py` does **not** fake containment; `wrap_command()` honestly reports `posix-ci-fallback` in telemetry.

2. **Zero-Trust LAN Workbench (`api/server.py`)**:
   - Every mutating/command REST endpoint (`/api/audit`, `/api/simulate`, `/api/doctor`, `/api/wrap-config`, `/api/approvals/*/decision`, `/api/freeze`, `/api/flight-recorder/export`, `/api/benchmark`) requires a per-boot `X-Wireproof-Token` / `Bearer` token OR a rotating 6-digit HMAC-SHA256 TOTP PIN (`401 Unauthorized` otherwise).
   - `/api/pairing` only returns bootstrap credentials to localhost requests or already-authenticated clients.
   - WebSocket `/ws` enforces both `Origin` validation (anti-CSWSH, close `4403`) and token/PIN authentication (close `4401` on failure).

3. **Fail-Closed Hardware Gate (`--gate mobile`)**:
   - Calls to tools with `destructiveHint: true` or `openWorldHint: true` (or unverified side-effect tools when armed) block awaiting explicit `/mobile` slide-to-approve or deny. On timeout (default `30s`) or emergency Freeze, the proxy returns JSON-RPC error `-32001` without forwarding to the child server.

4. **Secret-Safe Config Reading (`wireproof_core/quota_doctor.py`)**:
   - Inspecting MCP configs immediately replaces every `env` value with `"[REDACTED]"` in memory before returning, logging, or rendering UI output.

5. **Zero `shell=True`**:
   - Every subprocess is launched strictly via `argv` arrays (`asyncio.create_subprocess_exec` / `subprocess.run`) with `PYTHONUNBUFFERED=1`.
