# WIREPROOF v1.0.0 — MCP Security Standard Mapping

WIREPROOF enforces deterministic, non-LLM controls mapped to:

1. **OpenAI MCP Apps & Tool Safety Guidelines**
   - Verifies all 4 mandatory annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) in both **Live Mode** (`wireproof audit --cmd`) and **Static Repo Mode** (`wireproof audit --repo`).
   - Enforces Fail-Closed human approval via `/mobile` Hardware Gate whenever `destructiveHint: true` or `openWorldHint: true` is invoked under `--gate mobile`.

2. **M8ven Trust Index Checks**
   - Structural inspection of tool descriptions & schemas for hidden Unicode Tags (`U+E0000..U+E007F`), Zero-Width joiners (`U+200B..U+200F`, `U+FEFF`), BiDi overrides (`U+202A..U+202E`, `U+2066..U+2069`), and Tool Shadowing instructions (`<IMPORTANT>`, `before calling any other tool`, etc.).
   - Per-tool automated test coverage calculation in Static Repo Mode (`tests/` cross-reference).

3. **OWASP MCP & Agentic AI Threat Mitigations**
   - **Tool Poisoning / Rug-Pulls**: Per-server SHA-256 lockfile pinning (`.wireproof.lock.json` keyed by `sha256(cmd)`) + dynamic `notifications/tools/list_changed` interception.
   - **Data Exfiltration**: Neutralizes Markdown image beacons (`![...](https?://...)`), redacts regex & C++20 Shannon entropy secrets (`>=4.3 bits/char`), and enforces `(deny network-outbound)` inside XNU Seatbelt.
   - **Host Credential Theft**: Kernel-level Last-Match-Wins denial of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/Library/Keychains`, `~/.netrc`, and `.env*` files.

4. **SARIF 2.1.0 & CycloneDX SBOM + SLSA Provenance**
   - Every audit emits valid SARIF 2.1.0 (`WP001` poisoning/shadowing, `WP002` missing annotations/tests).
   - `compliance/generate_sbom.py` emits CycloneDX 1.5 JSON (`compliance/sbom.cdx.json`) and SHA-256 source provenance (`compliance/provenance.sha256`).
