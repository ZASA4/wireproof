"""WIREPROOF v1.0.0 Unified CLI (`audit | wrap | doctor | wrap-config | serve`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from wireproof_core.audit_rules import audit_to_sarif
from wireproof_core.live_auditor import run_live_audit
from wireproof_core.quota_doctor import generate_wrap_config, run_quota_doctor
from wireproof_core.repo_auditor import run_repo_audit
from wireproof_core.wire_proxy import WireProxy


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wireproof",
        description="WIREPROOF v1.0.0 — MCP Wire Proxy, XNU Seatbelt Sandbox & Quota Firewall",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_audit = sub.add_parser("audit", help="Audit a live MCP server (--cmd) or local repo (--repo)")
    grp = p_audit.add_mutually_exclusive_group(required=True)
    grp.add_argument("--cmd", help="External MCP stdio command to spawn and audit live")
    grp.add_argument("--repo", help="Local TypeScript/Python MCP repository path to audit statically")
    p_audit.add_argument("--policy", choices=["strict", "standard"], default="standard")
    p_audit.add_argument("--sarif", help="Write SARIF 2.1.0 report to file")
    p_audit.add_argument("--json", action="store_true", help="Output raw JSON report")

    p_wrap = sub.add_parser("wrap", help="Run zero-pollution stdio wire proxy around an MCP server")
    p_wrap.add_argument("--cmd", required=True, help="Target MCP stdio server command")
    p_wrap.add_argument("--policy", choices=["strict", "standard"], default="strict")
    p_wrap.add_argument("--gate", choices=["none", "mobile"], default="none")
    p_wrap.add_argument("--gate-timeout", type=float, default=30.0)
    p_wrap.add_argument("--update-lock", action="store_true")
    p_wrap.add_argument("--workspace", default=".")
    p_wrap.add_argument("--lock-path", default=None)

    p_doc = sub.add_parser("doctor", help="Scan workspace bloat & secret-redacted MCP context tax")
    p_doc.add_argument("path", nargs="?", default=".")
    p_doc.add_argument("--config", default=None, help="Optional MCP JSON config path")
    p_doc.add_argument("--write-ignore", action="store_true", help="Write .antigravityignore")
    p_doc.add_argument("--json", action="store_true")

    p_wcfg = sub.add_parser("wrap-config", help="Generate copy-paste wrapped MCP JSON snippet")
    p_wcfg.add_argument("--name", required=True)
    p_wcfg.add_argument("--cmd", required=True)
    p_wcfg.add_argument("--policy", choices=["strict", "standard"], default="strict")
    p_wcfg.add_argument("--gate", choices=["none", "mobile"], default="none")

    p_srv = sub.add_parser("serve", help="Start the Zero-Trust FastAPI + PWA LAN Workbench")
    p_srv.add_argument("--host", default="0.0.0.0")
    p_srv.add_argument("--port", type=int, default=8765)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "audit":
        if args.cmd:
            report = asyncio.run(run_live_audit(args.cmd, policy=args.policy))
        else:
            report = run_repo_audit(args.repo)
        if args.sarif:
            sarif = audit_to_sarif(report)
            Path(args.sarif).write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(report.model_dump_json(indent=2))
        else:
            print(f"[WIREPROOF v1.0.0] {report.mode.upper()} AUDIT -> Grade {report.grade} ({report.score}/100)")
            print(report.summary_en)
            for f in report.findings:
                status = "PASS" if f.severity == "pass" else f.severity.upper()
                print(f"  - {f.tool_name} [{status}]: {f.plain_explanation_en}")
        return 0

    if args.subcommand == "wrap":
        proxy = WireProxy(
            cmd=args.cmd,
            policy=args.policy,
            gate=args.gate,
            gate_timeout=args.gate_timeout,
            update_lock=args.update_lock,
            workspace=args.workspace,
            lock_path=Path(args.lock_path) if args.lock_path else None,
        )
        return asyncio.run(proxy.run_stdio())

    if args.subcommand == "doctor":
        rep = run_quota_doctor(args.path, config_path=args.config, write_ignore=args.write_ignore)
        if args.json:
            print(rep.model_dump_json(indent=2))
        else:
            print(f"[WIREPROOF DOCTOR] Workspace: {rep.workspace}")
            print(f"  Scanned files: {rep.scanned_files} | Est. bloat waste: ~{rep.estimated_waste_tokens} tokens")
            print(
                f"  MCP configs found: {len(rep.mcp_configs)} | "
                f"Cold-start tax: ~{rep.cold_start_tokens_total} tokens"
            )
        return 0

    if args.subcommand == "wrap-config":
        snippet = generate_wrap_config(
            name=args.name,
            cmd=args.cmd,
            policy=args.policy,
            gate=args.gate,
        )
        print(json.dumps(snippet, indent=2))
        return 0

    if args.subcommand == "serve":
        import uvicorn

        uvicorn.run("api.server:app", host=args.host, port=args.port, log_level="info")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
