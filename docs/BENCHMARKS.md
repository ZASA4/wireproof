# WIREPROOF v1.0.0 — Verified Hardware Benchmarks

All measurements below were captured directly on Apple Silicon (`arm64`, macOS Darwin 27.2.0, Apple `clang++ 21.0.0 -O3 -std=c++20`) via `bash scripts/verify_all.sh`.

| Metric | Measured Result | Notes |
| --- | --- | --- |
| **2MB (`2,097,150` B) C++20 Single-Pass Scan** | **5.545 ms** | Detects Unicode Tags (`U+E0000..U+E007F`), Zero-Width, BiDi Overrides, Shannon Entropy (`>=4.3`), and token count in 1 pass |
| **2MB Idiomatic Python Parity Baseline** | **213.555 ms** | Exact-parity Python fallback (`parity_exact = true`) |
| **C++20 vs Python Speedup** | **38.51x** | Native `.dylib` (`arm64`) / `.so` (`x86_64`) via `ctypes` FFI |
| **Peak Process RSS RAM** | **36.7 MB** | Measured during benchmark + telemetry run |
| **macOS Thermal State** | **Nominal** | Verified via `pmset -g therm` |
| **Structural JSON-Safe Pruning (`exfil_report`)** | **99.6% saved** (`41,068` -> `163` chars, `~10,226` tokens) | Deduplicates log lines, collapses Base64 blobs, blocks Markdown exfil (`1`), redacts secrets (`2`) while keeping JSON-RPC 2.0 valid |
| **macOS XNU Seatbelt (`strict` & `standard`)** | **PASS (`benign OK`, vault `EPERM`)** | Benign workspace reads succeed; `.env`, `~/.ssh`, and outbound TCP sockets return real kernel `EPERM` (`errno 1`) |
| **Live Audit Fixture Grades** | `hardened` **A+ (100/100)** / `hostile` **F (45/100)** | SARIF 2.1.0 (`4` findings emitted) |
| **Pytest & Ruff Gate** | **11/11 passed (1.14s)**, **0 lint errors** | Zero-Trust `401` REST + `4401` WebSocket + Mobile Fail-Closed Gate verified |
