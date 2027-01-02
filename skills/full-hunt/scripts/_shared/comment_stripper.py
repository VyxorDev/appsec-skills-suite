#!/usr/bin/env python3
"""Line-preserving stdlib comment stripper for Python and C-family/JS/TS/Go/Rust/Java."""

from __future__ import annotations

import io
import tokenize
from pathlib import Path

C_STYLE_EXTENSIONS = frozenset(
    {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".c", ".h", ".cpp", ".cc", ".hpp", ".java", ".php"}
)
HASH_STYLE_EXTENSIONS = frozenset({".sh", ".bash", ".zsh", ".rb"})


def _strip_python_comments(text: str) -> str:
    lines = text.splitlines(keepends=True)
    if not lines:
        return text
    char_lines = [list(ln) for ln in lines]
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError):
        return _strip_python_comments_fallback(text)

    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            row = tok.start[0] - 1
            col_start = tok.start[1]
            col_end = tok.end[1]
            if 0 <= row < len(char_lines):
                for col in range(col_start, min(col_end, len(char_lines[row]))):
                    if char_lines[row][col] not in ("\r", "\n"):
                        char_lines[row][col] = " "
    return "".join("".join(cl) for cl in char_lines)


def _strip_python_comments_fallback(text: str) -> str:
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        in_str: str | None = None
        escaped = False
        chars = list(line)
        for i, ch in enumerate(chars):
            if escaped:
                escaped = False
                continue
            if in_str is not None:
                if ch == "\\":
                    escaped = True
                elif ch == in_str:
                    in_str = None
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "#":
                for j in range(i, len(chars)):
                    if chars[j] not in ("\r", "\n"):
                        chars[j] = " "
                break
        out.append("".join(chars))
    return "".join(out)


def _strip_c_style_comments(text: str) -> str:
    n = len(text)
    out: list[str] = []
    i = 0
    state = "code"  # code | line_comment | block_comment | single_str | double_str | backtick_str

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if state == "code":
            if ch == "/" and nxt == "/":
                out.append("  ")
                i += 2
                state = "line_comment"
            elif ch == "/" and nxt == "*":
                out.append("  ")
                i += 2
                state = "block_comment"
            elif ch == '"':
                out.append(ch)
                i += 1
                state = "double_str"
            elif ch == "'":
                out.append(ch)
                i += 1
                state = "single_str"
            elif ch == "`":
                out.append(ch)
                i += 1
                state = "backtick_str"
            else:
                out.append(ch)
                i += 1
        elif state == "line_comment":
            if ch in ("\r", "\n"):
                out.append(ch)
                state = "code"
            else:
                out.append(" ")
            i += 1
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                out.append("  ")
                i += 2
                state = "code"
            elif ch in ("\r", "\n"):
                out.append(ch)
                i += 1
            else:
                out.append(" ")
                i += 1
        else:
            # Inside string literal: preserve verbatim including escapes
            out.append(ch)
            if ch == "\\" and nxt:
                out.append(nxt)
                i += 2
                continue
            quote = '"' if state == "double_str" else ("'" if state == "single_str" else "`")
            if ch == quote:
                state = "code"
            i += 1

    return "".join(out)


def _strip_hash_style_comments(text: str) -> str:
    """Line-preserving `#` comment stripper for shell/Ruby (preserves shebang line 1)."""
    out: list[str] = []
    for idx, line in enumerate(text.splitlines(keepends=True)):
        if idx == 0 and line.startswith("#!"):
            out.append(line)
            continue
        in_str: str | None = None
        escaped = False
        chars = list(line)
        for i, ch in enumerate(chars):
            if escaped:
                escaped = False
                continue
            if in_str is not None:
                if ch == "\\" and in_str != "'":
                    escaped = True
                elif ch == in_str:
                    in_str = None
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "#" and (i == 0 or chars[i - 1].isspace() or chars[i - 1] in ";|&"):
                for j in range(i, len(chars)):
                    if chars[j] not in ("\r", "\n"):
                        chars[j] = " "
                break
        out.append("".join(chars))
    return "".join(out)


def strip_comments_preserve_lines(text: str, rel_path: str) -> str:
    """Replace comments with spaces while keeping line numbers identical."""
    suffix = Path(rel_path).suffix.lower()
    if suffix == ".py":
        return _strip_python_comments(text)
    if suffix in C_STYLE_EXTENSIONS:
        return _strip_c_style_comments(text)
    if suffix in HASH_STYLE_EXTENSIONS:
        return _strip_hash_style_comments(text)
    return text


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    parser = argparse.ArgumentParser(description="Line-preserving comment stripper (Python and C-family/JS/TS/Go/Rust/Java).")
    parser.add_argument("--file", help="Input source file path (reads stdin if omitted).")
    parser.add_argument("--ext", default=".py", help="Extension hint when reading from stdin (default: .py).")
    args = parser.parse_args(argv)

    if args.file:
        path = Path(args.file)
        if not path.is_file():
            print(f"ERROR: file not found: {path}", file=sys.stderr)
            return 1
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        sys.stdout.write(strip_comments_preserve_lines(text, path.name))
    else:
        text = sys.stdin.read()
        hint = args.ext if args.ext.startswith(".") else f".{args.ext}"
        sys.stdout.write(strip_comments_preserve_lines(text, f"stdin{hint}"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
