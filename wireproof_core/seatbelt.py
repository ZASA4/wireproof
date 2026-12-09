"""Layer 1: Real macOS XNU Seatbelt (/usr/bin/sandbox-exec) SBPL compiler.

Why this exists:
  Prompt-level guardrails cannot stop an arbitrary MCP server subprocess from
  reading ~/.ssh or ~/.aws or exfiltrating secrets over TCP. On macOS, Seatbelt
  enforces mandatory access control inside the XNU kernel:
  1. Every path is resolved via os.path.realpath() so /tmp -> /private/tmp and
     /var -> /private/var symlinks never silently break allow/deny rules.
  2. Rules strictly obey Apple SBPL Last-Match-Wins ordering: ALL (allow ...)
     rules are emitted first, and ALL explicit sensitive vault & outbound
     network (deny ...) rules are emitted LAST so denies ALWAYS win.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from typing import Literal

PolicyMode = Literal["strict", "standard"]

_SENSITIVE_VAULTS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gh",
    ".kube",
    "Library/Keychains",
    ".netrc",
)


def _sbpl_escape(path_str: str) -> str:
    return path_str.replace("\\", "\\\\").replace('"', '\\"')


def _canonical_variants(path_obj: Path) -> list[str]:
    """Return deduplicated expanded and realpath forms so symlinks cannot bypass."""
    variants: list[str] = []
    raw = str(path_obj)
    real = os.path.realpath(raw)
    for item in (raw, real):
        if item and item not in variants:
            variants.append(item)
    return variants


def _subpath_rule(verb: str, paths: list[str]) -> str:
    lines = [f'({verb}']
    for p in paths:
        lines.append(f'  (subpath "{_sbpl_escape(p)}")')
    lines.append(")")
    return "\n".join(lines)


def _vault_deny_rules() -> list[str]:
    """Emit explicit sensitive vault & outbound network denies LAST (Last-Match-Wins)."""
    home = Path.home()
    rules: list[str] = []
    vault_subpaths: list[str] = []
    vault_literals: list[str] = []
    for rel in _SENSITIVE_VAULTS:
        candidate = home / rel
        for variant in _canonical_variants(candidate):
            if rel == ".netrc":
                vault_literals.append(variant)
            else:
                vault_subpaths.append(variant)

    if vault_subpaths:
        rules.append(_subpath_rule("deny file-read* file-write*", vault_subpaths))
    if vault_literals:
        lit_lines = ["(deny file-read* file-write*"]
        for lit in vault_literals:
            lit_lines.append(f'  (literal "{_sbpl_escape(lit)}")')
        lit_lines.append(")")
        rules.append("\n".join(lit_lines))

    # Block any .env or .env.* secret file across workspace or home
    rules.append('(deny file-read* file-write* (regex #"/\\.env([^/]*)$"))')
    rules.append("(deny network-outbound)")
    return rules


def build_sbpl_profile(
    policy: PolicyMode,
    workspace: str,
    extra_read_paths: list[str] | None = None,
) -> str:
    """Compile an Apple SBPL profile with Last-Match-Wins rule ordering."""
    ws_real = os.path.realpath(workspace)
    tmp_real = os.path.realpath(tempfile.gettempdir())

    if policy == "standard":
        lines = [
            "(version 1)",
            "(allow default)",
            *_vault_deny_rules(),
        ]
        return "\n".join(lines) + "\n"

    # Strict policy: true (deny default) kernel allow-list
    read_roots: list[str] = [
        "/usr",
        "/System",
        "/Library",
        "/opt/homebrew",
        "/private/etc",
        "/private/var/db",
        "/private/var/run",
    ]
    for candidate in (
        sys.base_prefix,
        sys.prefix,
        str(Path(os.path.realpath(sys.executable)).parent.parent),
        os.getcwd(),
        *(extra_read_paths or []),
    ):
        real = os.path.realpath(candidate)
        if real not in read_roots:
            read_roots.append(real)

    # Also allow parent ~/.local/share/uv or ~/.local/bin if Python lives under ~/.local
    home_local = os.path.realpath(str(Path.home() / ".local"))
    if any(os.path.realpath(p).startswith(home_local) for p in (sys.base_prefix, sys.executable)):
        if home_local not in read_roots:
            read_roots.append(home_local)

    rw_roots: list[str] = []
    for candidate in (ws_real, tmp_real, "/private/tmp"):
        real = os.path.realpath(candidate)
        if real not in rw_roots:
            rw_roots.append(real)

    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow mach-lookup)",
        "(allow file-read-metadata)",
        '(allow file-read* (literal "/"))',
        '(allow file-read* (subpath "/dev"))',
        '(allow file-read* file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/zero"))',
        _subpath_rule("allow file-map-executable", read_roots),
        _subpath_rule("allow file-read*", read_roots),
        _subpath_rule("allow file-read* file-write*", rw_roots),
        # MANDATORY LAST-MATCH-WINS: all explicit vault + network denies at the bottom
        *_vault_deny_rules(),
    ]
    return "\n".join(lines) + "\n"


def wrap_command(
    argv: list[str],
    policy: PolicyMode,
    workspace: str,
    extra_read_paths: list[str] | None = None,
) -> tuple[list[str], str]:
    """Wrap argv with /usr/bin/sandbox-exec on macOS; report honest fallback on Linux."""
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        profile = build_sbpl_profile(policy, workspace, extra_read_paths=extra_read_paths)
        return ["/usr/bin/sandbox-exec", "-p", profile, *argv], f"macos-seatbelt-{policy}"
    return list(argv), "posix-ci-fallback"
