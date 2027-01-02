"""Shared constants, dataclasses, and path/AST utility helpers for taint analysis."""

from __future__ import annotations

import ast
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SHARED_DIR = Path(__file__).resolve().parent.parent

SCHEMA_VERSION = "2.0.0"
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 2_000
MAX_FUNCTIONS = 10_000
MAX_ITERATIONS = 5
DEFAULT_MAX_DEPTH = 6
MAX_EDGES_PER_FN = 64

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "target",
        "vendor",
        "fixtures",
        "_shared",
    }
)

IGNORE_DIRECTIVE_RE = re.compile(
    r"appsec-ignore\s*:\s*([A-Za-z0-9_.,\-\s]+?)(?:\s*--\s*reason\s*:\s*(.*))?$",
    re.IGNORECASE,
)

CLASSIFICATION_RE = re.compile(r"@(pii|secret)\b", re.IGNORECASE)


@dataclass(frozen=True)
class TaintState:
    source_line: int
    source_label: str
    sanitized_for: frozenset[str] = field(default_factory=frozenset)
    call_chain: tuple[str, ...] = field(default_factory=tuple)
    param_idx: int | None = None
    classification: str = ""  # "", "pii", or "secret"

    def is_tainted_for(self, sink_tag: str) -> bool:
        if "all" in self.sanitized_for:
            return False
        if sink_tag in self.sanitized_for:
            return False
        return True

    def with_sanitizer(self, tags: frozenset[str]) -> "TaintState":
        return TaintState(
            self.source_line,
            self.source_label,
            self.sanitized_for | tags,
            self.call_chain,
            self.param_idx,
            self.classification,
        )

    def with_chain(self, caller: str) -> "TaintState":
        if caller in self.call_chain:
            return self
        return TaintState(
            self.source_line,
            self.source_label,
            self.sanitized_for,
            self.call_chain + (caller,),
            self.param_idx,
            self.classification,
        )


@dataclass(frozen=True)
class ParamSink:
    param_idx: int
    rule_id: str
    severity: str
    cwe: str
    sink_tag: str
    title: str
    sink_file: str
    sink_scope: str
    sink_line: int
    sink_name: str
    sanitized_for: frozenset[str] = field(default_factory=frozenset)
    call_chain: tuple[str, ...] = field(default_factory=tuple)
    owasp_agentic: str = ""


@dataclass
class FnSummary:
    returns_source: TaintState | None = None
    returns_from_params: dict[int, frozenset[str]] = field(default_factory=dict)
    param_sinks: list[ParamSink] = field(default_factory=list)


@dataclass
class FnInfo:
    key: str  # "<rel_path>:<name>"
    rel_path: str
    module_name: str
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    raw_lines: list[str]
    param_names: list[str]
    imports: dict[str, str]  # local alias -> dotted module/symbol


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _line_classification(raw_lines: list[str], line_no: int) -> str:
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(raw_lines):
            m = CLASSIFICATION_RE.search(raw_lines[idx])
            if m:
                return m.group(1).lower()
    return ""


def _escalate_severity(severity: str, cls_tag: str) -> str:
    if not cls_tag:
        return severity
    order = ["info", "low", "medium", "high", "critical"]
    if severity not in order:
        return severity
    idx = min(len(order) - 1, order.index(severity) + 1)
    return order[idx]


def _parse_inline_ignore(raw_lines: list[str], line_no: int, rule_id: str) -> bool:
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(raw_lines):
            m = IGNORE_DIRECTIVE_RE.search(raw_lines[idx])
            if not m:
                continue
            ids = {tok.strip().upper() for tok in m.group(1).split(",") if tok.strip()}
            if "ALL" in ids or rule_id.upper() in ids:
                return True
    return False


def _module_name_from_rel(rel_posix: str) -> str:
    p = rel_posix
    if p.endswith(".py"):
        p = p[:-3]
    if p.endswith("/__init__"):
        p = p[: -len("/__init__")]
    return p.replace("/", ".").strip(".")


def _collect_py_files(repo: Path, include_tests: bool) -> list[tuple[Path, str]]:
    items: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            rel = full.relative_to(repo).as_posix()
            if not include_tests and rel.lower().startswith("evals/fixtures/"):
                continue
            items.append((full, rel))
    return items


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    best: dict[tuple[str, int, str, str], dict[str, Any]] = {}
    for f in findings:
        key = (str(f["file"]), int(f["sink_line"]), str(f["rule_id"]), str(f.get("source", "")))
        prev = best.get(key)
        if prev is None or len(f.get("call_chain", [])) < len(prev.get("call_chain", [])):
            best[key] = f
    out = list(best.values())
    out.sort(key=lambda f: (f["file"], f["sink_line"], f["rule_id"]))
    return out
