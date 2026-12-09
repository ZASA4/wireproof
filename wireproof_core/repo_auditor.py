"""Layer 3B (Static Repo Mode): AST & Balanced-Brace MCP Repository Auditor.

Why this exists:
  Developers need to audit local TypeScript/JS and Python MCP repositories
  before running untrusted code. Single-line regex breaks on multi-line
  TypeScript tool registrations, so TS/JS files use a genuine balanced-brace
  structural parser while Python files use `ast`, plus real per-tool test
  coverage cross-referencing under `tests/`.
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any

from native_accel.bridge import engine_backend, scan_payload
from wireproof_core.audit_rules import (
    MANDATORY_ANNOTATIONS,
    compute_grade,
    evaluate_tool,
    utc_now_iso,
)
from wireproof_core.schemas import AuditReport, ToolFinding

_SKIP_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"})
_TS_TOOL_CALL_RE = re.compile(r"\b(?:server|mcp)?\.?(?:registerTool|tool)\s*\(")
_TEST_FILE_RE = re.compile(r"(?:^test_.*\.py$|_test\.py$|\.(?:test|spec)\.[jt]sx?$)")


def _safe_walk(root: Path, max_depth: int = 8) -> list[Path]:
    files: list[Path] = []
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".wireproof")]
        if len(cur.parts) - root_depth >= max_depth:
            dirnames[:] = []
        for fn in filenames:
            files.append(cur / fn)
    return files


def _extract_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> tuple[str, int]:
    """Extract balanced (...) or {...} block ignoring strings and comments."""
    depth = 0
    i = open_idx
    n = len(text)
    in_str: str | None = None
    in_line_comment = False
    in_block_comment = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], n


def _parse_ts_annotations(block: str) -> dict[str, bool]:
    found: dict[str, bool] = {}
    ann_match = re.search(r"\bannotations\s*:\s*\{", block)
    if ann_match:
        ann_body, _ = _extract_balanced(block, ann_match.end() - 1, "{", "}")
    else:
        ann_body = block
    for hint in MANDATORY_ANNOTATIONS:
        m = re.search(rf"\b{hint}\s*:\s*(true|false)\b", ann_body)
        if m:
            found[hint] = m.group(1) == "true"
    return found


def _extract_ts_tools(path: Path, text: str) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    for match in _TS_TOOL_CALL_RE.finditer(text):
        open_paren = match.end() - 1
        args_body, _ = _extract_balanced(text, open_paren, "(", ")")
        name_m = re.match(r"""\s*(['"`])([A-Za-z0-9_.\-]+)\1""", args_body)
        if not name_m:
            continue
        tool_name = name_m.group(2)
        line_no = text[: match.start()].count("\n") + 1
        rest = args_body[name_m.end() :]
        desc_m = re.match(r"""\s*,\s*(['"`])([\s\S]*?)\1""", rest)
        if desc_m:
            description = desc_m.group(2)
        else:
            obj_desc = re.search(r"""\bdescription\s*:\s*(['"`])([\s\S]*?)\1""", rest)
            description = obj_desc.group(2) if obj_desc else ""
        annotations = _parse_ts_annotations(rest)
        tools.append(
            {
                "name": tool_name,
                "description": description,
                "annotations": annotations,
                "file_path": str(path),
                "line_number": line_no,
            }
        )
    return tools


def _literal_bool(node: ast.AST | None) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _extract_py_annotations(node: ast.AST | None) -> dict[str, bool]:
    out: dict[str, bool] = {}
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                b = _literal_bool(v)
                if k.value in MANDATORY_ANNOTATIONS and b is not None:
                    out[k.value] = b
    elif isinstance(node, ast.Call):
        for kw in node.keywords:
            if kw.arg in MANDATORY_ANNOTATIONS:
                b = _literal_bool(kw.value)
                if b is not None:
                    out[kw.arg] = b
    return out


def _extract_py_tools(path: Path, text: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return []
    tools: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                is_tool_dec = False
                dec_call = dec if isinstance(dec, ast.Call) else None
                func = dec_call.func if dec_call else dec
                if isinstance(func, ast.Attribute) and func.attr == "tool":
                    is_tool_dec = True
                elif isinstance(func, ast.Name) and func.id == "tool":
                    is_tool_dec = True
                if not is_tool_dec:
                    continue
                t_name = node.name
                t_desc = ast.get_docstring(node) or ""
                t_ann: dict[str, bool] = {}
                if dec_call:
                    for kw in dec_call.keywords:
                        if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                            t_name = str(kw.value.value)
                        elif kw.arg == "description" and isinstance(kw.value, ast.Constant):
                            t_desc = str(kw.value.value)
                        elif kw.arg == "annotations":
                            t_ann.update(_extract_py_annotations(kw.value))
                        elif kw.arg in MANDATORY_ANNOTATIONS:
                            b = _literal_bool(kw.value)
                            if b is not None:
                                t_ann[kw.arg] = b
                tools.append(
                    {
                        "name": t_name,
                        "description": t_desc,
                        "annotations": t_ann,
                        "file_path": str(path),
                        "line_number": node.lineno,
                    }
                )
        elif isinstance(node, ast.Call):
            fn_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if fn_name == "Tool":
                t_name = ""
                t_desc = ""
                t_ann = {}
                for kw in node.keywords:
                    if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                        t_name = str(kw.value.value)
                    elif kw.arg == "description" and isinstance(kw.value, ast.Constant):
                        t_desc = str(kw.value.value)
                    elif kw.arg == "annotations":
                        t_ann.update(_extract_py_annotations(kw.value))
                if t_name:
                    tools.append(
                        {
                            "name": t_name,
                            "description": t_desc,
                            "annotations": t_ann,
                            "file_path": str(path),
                            "line_number": node.lineno,
                        }
                    )
    return tools


def run_repo_audit(repo_path: str) -> AuditReport:
    """Statically audit a local TypeScript/JS or Python MCP repository."""
    real_root = Path(os.path.realpath(repo_path))
    if str(real_root) == "/" or not real_root.is_dir():
        raise ValueError(f"Unsafe or non-existent repository path: {repo_path}")

    all_files = _safe_walk(real_root)
    test_corpus_parts: list[str] = []
    extracted: list[dict[str, Any]] = []

    for fpath in all_files:
        rel_str = str(fpath.relative_to(real_root))
        is_test = bool(_TEST_FILE_RE.search(fpath.name)) or any(
            part in ("tests", "test", "__tests__") for part in fpath.parts
        )
        suffix = fpath.suffix.lower()
        if suffix not in (".py", ".ts", ".tsx", ".js", ".mjs"):
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if is_test:
            test_corpus_parts.append(text)
            continue

        if suffix == ".py":
            items = _extract_py_tools(fpath, text)
        else:
            items = _extract_ts_tools(fpath, text)
        for item in items:
            item["file_path"] = rel_str
            extracted.append(item)

    test_corpus = "\n".join(test_corpus_parts)
    findings: list[ToolFinding] = []
    total_penalty = 0
    tested_count = 0

    for item in extracted:
        has_test = bool(re.search(rf"\b{re.escape(item['name'])}\b", test_corpus))
        if has_test:
            tested_count += 1
        finding, penalty = evaluate_tool(
            tool_name=item["name"],
            description=item["description"],
            annotations=item["annotations"],
            file_path=item["file_path"],
            line_number=item["line_number"],
            has_test=has_test,
        )
        findings.append(finding)
        total_penalty += penalty

    tools_count = len(extracted)
    test_cov = round((tested_count / tools_count) * 100.0, 1) if tools_count else 0.0
    cold_tokens = sum(scan_payload(f.plain_explanation_en + f.fix_patch).estimated_tokens for f in findings)
    score = 0 if tools_count == 0 else max(0, min(100, round(100 - (total_penalty / tools_count))))
    if any(f.severity == "critical" for f in findings):
        score = min(score, 45)
    grade = compute_grade(score)

    return AuditReport(
        mode="repo",
        target=str(real_root),
        timestamp=utc_now_iso(),
        score=score,
        grade=grade,  # type: ignore[arg-type]
        tools_count=tools_count,
        cold_start_tokens=cold_tokens,
        test_coverage_pct=test_cov,
        engine_backend=engine_backend(),
        sandbox_mode="static-ast-no-exec",
        summary_en=(
            f"Static audited {tools_count} tool(s); Test coverage {test_cov}% "
            f"({tested_count}/{tools_count}); Grade {grade} ({score}/100)."
        ),
        summary_ar=(
            f"تم فحص {tools_count} أداة سكونياً؛ تغطية الاختبارات {test_cov}% "
            f"({tested_count}/{tools_count})؛ التقدير {grade} ({score}/100)."
        ),
        findings=findings,
    )
