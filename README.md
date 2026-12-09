<p align="center">
  <img src="web/assets/github-banner.png" alt="WIREPROOF v1.0.0 — MCP Wire Proxy, XNU Seatbelt Sandbox & Quota Firewall" width="100%">
</p>

# WIREPROOF v1.0.0

**Zero-Pollution MCP Stdio Wire Proxy · Native macOS XNU Seatbelt Sandbox · C++20 O(N) Security Engine · Dual Live/Static M8ven-OpenAI Auditor · Quota Doctor & Zero-Trust Mobile Gate**

[![WIREPROOF CI](https://github.com/ZASA4/wireproof/actions/workflows/ci.yml/badge.svg)](https://github.com/ZASA4/wireproof/actions/workflows/ci.yml)

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client (Cursor / Claude / Antigravity)"] <-->|"Pure NDJSON-RPC 2.0 (Zero Stdout Pollution)"| Proxy["Layer 3C: wire_proxy.py\n(16MB Buffer + pending_requests + Lockfile Pin)"]
    Proxy -->|"Single-Pass O(N) Scan & SHA-256"| Cpp["Layer 2: C++20 Engine (.dylib/.so)\nUnicode Tags · Entropy · Tokens"]
    Proxy -->|"JSON-Safe Pruning & Exfil Guard"| Pruner["pruner_and_guard.py\nMarkdown Beacon + Secret Redaction"]
    Proxy <-->|"argv + PYTHONUNBUFFERED=1"| Seatbelt["Layer 1: macOS XNU Seatbelt\nStrict (deny default) / Standard (Last-Match-Wins)"]
    Seatbelt <--> Server["External MCP Stdio Server"]
    Proxy <-->|"SQLite WAL IPC Queue"| ServerAPI["Zero-Trust FastAPI + /ws\nToken + 6-Digit HMAC-TOTP PIN"]
    ServerAPI <-->|"LAN / OLED Fail-Closed Gate"| Devices["Mac Workbench / iPad Pro M5 / iPhone 15 Pro Max"]
```

## Verified Apple M3 Pro Benchmarks (`v1.0.0`)

| Check | Real Measured Result |
| --- | --- |
| **C++20 vs Python (2MB / `2,097,150` B)** | **5.545 ms** vs **213.555 ms** (**38.51x speedup**, `parity_exact = true`) |
| **macOS XNU Seatbelt (`strict` & `standard`)** | Benign workspace read **OK**, `.env` / `~/.ssh` / outbound TCP **EPERM (`errno 1`)** |
| **Structural JSON-Safe Pruning** | **99.6% saved** (`41,068` -> `163` chars, `10,226` tokens saved, exfil & secrets redacted) |
| **Live Auditor Reference Fixtures** | `hardened`: **A+ (100/100)** · `hostile`: **F (45/100)** + valid **SARIF 2.1.0** |
| **Peak RAM & Thermal** | **36.7 MB RSS** · **Nominal** |
| **Verification Gate (`scripts/verify_all.sh`)** | **11/11 pytest passed (1.14s)** · **0 ruff errors** · **5 SBOM components / 29 provenance files** |

## 30-Second Quickstart

```bash
make setup && make verify
```

### Daily Commands

```bash
# 1. Audit any local TypeScript/Python MCP repository statically (AST + Balanced-Brace + Test Coverage)
wireproof audit --repo ../zeroshadow --sarif audit.sarif

# 2. Audit any live external MCP stdio server
wireproof audit --cmd "python3 -m wireproof_core.reference_servers hostile"

# 3. Scan workspace bloat & secret-redacted Cold-Start Context Tax
wireproof doctor . --write-ignore

# 4. Generate a 5-second copy-paste wrapped MCP config snippet
wireproof wrap-config --name my-mcp --cmd "npx -y @modelcontextprotocol/server-filesystem ." --policy strict --gate mobile

# 5. Launch the Zero-Trust LAN Precision Workbench (Mac + iPad Pro M5 + iPhone 15 Pro Max /mobile)
make run
```

See [docs/SECURITY_CARD.md](docs/SECURITY_CARD.md), [docs/ADR-001-Kernel-And-Wire.md](docs/ADR-001-Kernel-And-Wire.md), and [compliance/MCP_SECURITY_STANDARD.md](compliance/MCP_SECURITY_STANDARD.md) for full engineering details.
