# ADR-001: Kernel-Level XNU Seatbelt + C++20 Single-Pass Wire Proxy

## Status
Accepted — WIREPROOF v1.0.0

## Context
Model Context Protocol (MCP) servers execute locally as arbitrary child processes over `stdio` with the full privileges of the developer's macOS user account (`~/.ssh`, `~/.aws`, Keychains, `.env` secrets, outbound TCP sockets). Prompt-level instructions ("do not read secrets") are easily defeated by indirect prompt injection, Unicode Tag smuggling (`U+E0000..U+E007F`), or dynamic `notifications/tools/list_changed` Rug-Pulls.

## Decision
1. **Layer 1 — OS Kernel Containment (`wireproof_core/seatbelt.py`)**:
   Wrap every MCP child server inside `/usr/bin/sandbox-exec` on macOS with explicit `os.path.realpath()` resolution (preventing `/tmp -> /private/tmp` and `/var -> /private/var` symlink bypasses) and strict **Last-Match-Wins** rule ordering (allow-list first, explicit vault & outbound network denies at the bottom).
2. **Layer 2 — C++20 O(N) Single-Pass Engine (`native_accel/wire_engine.cpp`)**:
   Scan every JSON-RPC frame in a single O(N) pass for invisible UTF-8 Tags, Zero-Width characters, BiDi overrides, token-boundary Shannon entropy secrets (`>= 4.3 bits/char`), token estimation, and canonical SHA-256 pinning without Python interpreter overhead.
3. **Layer 3 — Zero-Stdout-Pollution Proxy & Dual Auditors (`wireproof_core/`)**:
   Reserve `stdout` strictly for valid JSON-RPC 2.0 frames, route diagnostics to `stderr` + SQLite WAL, enforce per-server `.wireproof.lock.json` schema pinning, structurally prune `result.content[].text` without slicing JSON framing, and require Fail-Closed `/mobile` approval for destructive/open-world calls.

## Consequences
- Benign workspace operations continue working normally, while unauthorized vault reads return real kernel `EPERM` even if the child process is compromised.
- On Linux CI (`ubuntu-latest`), `seatbelt.py` explicitly reports `posix-ci-fallback` rather than pretending kernel containment exists.
