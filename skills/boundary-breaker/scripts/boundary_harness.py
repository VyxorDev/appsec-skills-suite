#!/usr/bin/env python3
"""Deterministic boundary corpus generator and bounded differential test harness."""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "0.1.0"
MAX_OUTPUT_CHARS = 2000

CRASH_MARKERS: tuple[str, ...] = (
    "Traceback (most recent call last):",
    "panicked at",
    "Segmentation fault",
    "Unhandled exception",
)


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def _normalize_stdout(text: str) -> str:
    return text.replace("\r\n", "\n").strip()


def _detect_crash_marker(combined_output: str) -> str | None:
    for marker in CRASH_MARKERS:
        if marker in combined_output:
            return marker
    return None


def _write_case_file(files_dir: Path, filename: str, data: bytes) -> str:
    files_dir.mkdir(parents=True, exist_ok=True)
    target = files_dir / filename
    target.write_bytes(data)
    return f"files/{filename}"


def _build_text_cases(files_dir: Path) -> list[dict[str, Any]]:
    specs = [
        ("utf8_clean", "text", "utf8_clean.txt", b"key=value\n", None, True),
        ("utf8_bom", "text", "utf8_bom.txt", b"\xef\xbb\xbfkey=value\n", "utf8_clean", True),
        ("crlf_mixed", "text", "crlf_mixed.txt", b"key=value\r\nsecond=ok\n", None, True),
        ("empty", "text", "empty.txt", b"", None, True),
        ("long_line", "text", "long_line.txt", b"key=" + (b"A" * 65536) + b"\n", None, True),
        ("null_byte", "text", "null_byte.txt", b"key=val\x00ue\n", None, False),
    ]
    cases: list[dict[str, Any]] = []
    for case_id, category, filename, payload, baseline, expect_clean in specs:
        rel_path = _write_case_file(files_dir, filename, payload)
        cases.append(
            {
                "case_id": case_id,
                "category": category,
                "mode": "file",
                "path": rel_path,
                "baseline_case_id": baseline,
                "expect_clean_handling": expect_clean,
            }
        )
    return cases


def _build_binary_cases(files_dir: Path) -> list[dict[str, Any]]:
    specs = [
        ("invalid_utf8", "binary", "invalid_utf8.bin", b"\xff\xfe\x80\x81\xc0\xaf\xed\xa0\x80\n", None, False),
        ("truncated_header", "binary", "truncated_header.bin", b"\x89PN", None, False),
        ("zero_bytes", "binary", "zero_bytes.bin", b"\x00" * 64, None, False),
    ]
    cases: list[dict[str, Any]] = []
    for case_id, category, filename, payload, baseline, expect_clean in specs:
        rel_path = _write_case_file(files_dir, filename, payload)
        cases.append(
            {
                "case_id": case_id,
                "category": category,
                "mode": "file",
                "path": rel_path,
                "baseline_case_id": baseline,
                "expect_clean_handling": expect_clean,
            }
        )
    return cases


def _build_path_cases(out_dir: Path) -> list[dict[str, Any]]:
    cases = [
        {
            "case_id": "posix_baseline",
            "category": "path",
            "mode": "value",
            "value": "dir/sub/file.txt",
            "baseline_case_id": None,
            "expect_clean_handling": True,
        },
        {
            "case_id": "backslash_sep",
            "category": "path",
            "mode": "value",
            "value": "dir\\sub\\file.txt",
            "baseline_case_id": "posix_baseline",
            "expect_clean_handling": True,
        },
        {
            "case_id": "mixed_separators",
            "category": "path",
            "mode": "value",
            "value": "dir/sub\\file.txt",
            "baseline_case_id": "posix_baseline",
            "expect_clean_handling": True,
        },
        {
            "case_id": "trailing_dot",
            "category": "path",
            "mode": "value",
            "value": "dir/sub/file.txt.",
            "baseline_case_id": None,
            "expect_clean_handling": False,
        },
        {
            "case_id": "trailing_space",
            "category": "path",
            "mode": "value",
            "value": "dir/sub/file.txt ",
            "baseline_case_id": None,
            "expect_clean_handling": False,
        },
        {
            "case_id": "extended_win_prefix",
            "category": "path",
            "mode": "value",
            "value": "\\\\?\\C:\\temp\\item.txt",
            "baseline_case_id": None,
            "expect_clean_handling": False,
        },
        {
            "case_id": "dotdot_segment",
            "category": "path",
            "mode": "value",
            "value": "dir/sub/../file.txt",
            "baseline_case_id": None,
            "expect_clean_handling": False,
        },
        {
            "case_id": "reserved_win_name",
            "category": "path",
            "mode": "value",
            "value": "CON.txt",
            "baseline_case_id": None,
            "expect_clean_handling": False,
        },
    ]
    path_cases_file = out_dir / "path_cases.json"
    path_cases_file.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    return cases


def cmd_generate_corpus(args: argparse.Namespace) -> int:
    out_dir = Path(args.out).resolve()
    files_dir = out_dir / "files"
    out_dir.mkdir(parents=True, exist_ok=True)

    profile = args.profile
    cases: list[dict[str, Any]] = []
    if profile in ("text", "all"):
        cases.extend(_build_text_cases(files_dir))
    if profile in ("binary", "all"):
        cases.extend(_build_binary_cases(files_dir))
    if profile in ("path", "all"):
        cases.extend(_build_path_cases(out_dir))

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "profile": profile,
        "case_count": len(cases),
        "cases": cases,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"GENERATED: profile={profile} cases={len(cases)} manifest={manifest_path}")
    return 0


def _load_known_fingerprints(known_path: str | None) -> set[str]:
    if not known_path:
        return set()
    path = Path(known_path).resolve()
    if not path.is_file():
        raise ValueError(f"--known file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    fps = data.get("fingerprints", [])
    if not isinstance(fps, list):
        raise ValueError("--known JSON 'fingerprints' must be an array.")
    return {str(fp) for fp in fps}


def _build_cmd(template: list[str], mode: str, value: str) -> list[str]:
    token = "{file}" if mode == "file" else "{value}"
    return [part.replace(token, value) for part in template]


def _format_safe_repro(
    template: list[str],
    mode: str,
    case: dict[str, Any],
    corpus_dir: Path,
    target_file: str,
) -> str:
    """Format a portable repro_command without leaking absolute local temp paths."""
    safe_tokens: list[str] = []
    exe_norm = str(Path(sys.executable).resolve()).lower()
    corpus_norm = str(corpus_dir.resolve()).lower()
    cwd_norm = str(Path.cwd().resolve()).lower()

    placeholder = (
        f"<corpus>/{case['path']}" if mode == "file" else str(case["value"])
    )

    for raw in template:
        tok = raw.replace("{file}" if mode == "file" else "{value}", placeholder)
        try:
            resolved_low = str(Path(raw).resolve()).lower()
        except OSError:
            resolved_low = ""

        if resolved_low and resolved_low == exe_norm:
            safe_tokens.append("python")
        elif "{file}" in raw or "{value}" in raw:
            safe_tokens.append(tok)
        elif target_file and resolved_low and (
            resolved_low.startswith(corpus_norm) or resolved_low.startswith(cwd_norm)
        ):
            p = Path(raw)
            if p.is_absolute():
                safe_tokens.append(target_file if p.name == Path(target_file).name else p.name)
            else:
                safe_tokens.append(raw.replace("\\", "/"))
        elif Path(raw).is_absolute():
            safe_tokens.append(target_file if target_file and Path(raw).name == Path(target_file).name else Path(raw).name)
        else:
            safe_tokens.append(tok)

    return shlex.join(safe_tokens)


def _build_findings(
    anomalies: list[dict[str, Any]],
    repo_name: str,
    target_file: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, item in enumerate(anomalies, start=1):
        atype = item["anomaly_type"]
        severity = "medium" if atype in ("crash", "hang") else "low"
        obs_parts: list[str] = [f"exit_code={item['returncode']}"]
        if item.get("detail"):
            obs_parts.append(item["detail"])
        if item.get("stderr"):
            obs_parts.append(f"stderr: {item['stderr']}")
        elif item.get("stdout"):
            obs_parts.append(f"stdout: {item['stdout']}")

        findings.append(
            {
                "schema_version": SCHEMA_VERSION,
                "id": f"BND-{idx:04d}",
                "title": f"Boundary {atype}: {item['case_id']}",
                "skill_source": "boundary-breaker",
                "category": "parser-edge-case",
                "severity": severity,
                "confidence": "medium",
                "status": "lead",
                "target": {
                    "repo": repo_name,
                    "commit": "",
                    "file": target_file,
                    "line_start": None,
                    "line_end": None,
                    "symbol": None,
                },
                "evidence": {
                    "summary": (
                        f"Case '{item['case_id']}' ({item['category']}) triggered {atype}. "
                        f"Fingerprint: {item['fingerprint']}. "
                        "Confirm whether this is a real bug or expected rejection before upgrading from lead."
                    ),
                    "repro_command": item["repro_command"],
                    "observed_output": _truncate("\n".join(obs_parts)),
                    "patch_reference": None,
                },
                "chain_links": [],
                "scrubbed": False,
            }
        )
    return findings


def cmd_run_matrix(args: argparse.Namespace, cmd_template: list[str]) -> int:
    if not cmd_template:
        print("ERROR: missing target command after '--'", file=sys.stderr)
        return 1
    if args.timeout <= 0:
        print("ERROR: --timeout must be > 0", file=sys.stderr)
        return 1

    corpus_dir = Path(args.corpus).resolve()
    manifest_path = corpus_dir / "manifest.json"
    if not manifest_path.is_file():
        print(f"ERROR: manifest.json not found in {corpus_dir}", file=sys.stderr)
        return 1

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        known_fps = _load_known_fingerprints(args.known)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    mode = args.mode
    cases = [c for c in manifest.get("cases", []) if c.get("mode") == mode]
    if not cases:
        print(f"ERROR: no cases with mode={mode!r} in {manifest_path}", file=sys.stderr)
        return 1

    ordered_cases = sorted(cases, key=lambda c: (0 if not c.get("baseline_case_id") else 1, c["case_id"]))
    baseline_results: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []
    suppressed_count = 0

    repo_name = args.repo or "local-target"
    target_file = (args.target_file or "").replace("\\", "/")
    fp_prefix = target_file or "target"

    for case in ordered_cases:
        case_id = str(case["case_id"])
        category = str(case.get("category", mode))
        if mode == "file":
            arg_val = str((corpus_dir / case["path"]).resolve())
        else:
            arg_val = str(case["value"])

        cmd = _build_cmd(cmd_template, mode, arg_val)
        safe_repro = _format_safe_repro(cmd_template, mode, case, corpus_dir, target_file)

        anomaly_type: str | None = None
        detail = ""
        returncode: int | None = None
        stdout = ""
        stderr = ""

        try:
            proc = subprocess.run(
                cmd,
                timeout=args.timeout,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                check=False,
            )
            returncode = proc.returncode
            stdout = _truncate(proc.stdout)
            stderr = _truncate(proc.stderr)
            combined = f"{proc.stdout}\n{proc.stderr}"
            marker = _detect_crash_marker(combined)
            if returncode < 0:
                anomaly_type = "crash"
                detail = f"terminated by signal {-returncode}"
            elif marker is not None:
                anomaly_type = "crash"
                detail = f"detected crash marker: {marker}"
        except subprocess.TimeoutExpired as exc:
            anomaly_type = "hang"
            detail = f"timed out after {args.timeout}s"
            stdout = _truncate(
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            stderr = _truncate(
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )

        norm_stdout = _normalize_stdout(stdout)
        baseline_id = case.get("baseline_case_id")
        if anomaly_type is None and baseline_id and baseline_id in baseline_results:
            base = baseline_results[baseline_id]
            if base["anomaly_type"] is None and base["returncode"] == 0:
                if returncode != base["returncode"]:
                    anomaly_type = "differential_mismatch"
                    detail = (
                        f"exit code {returncode} != baseline {baseline_id!r} exit code {base['returncode']}"
                    )
                elif norm_stdout != base["norm_stdout"]:
                    anomaly_type = "differential_mismatch"
                    detail = (
                        f"stdout differs from baseline {baseline_id!r}: "
                        f"got {norm_stdout!r} vs baseline {base['norm_stdout']!r}"
                    )

        fingerprint = f"{fp_prefix}:{case_id}"
        entry = {
            "case_id": case_id,
            "category": category,
            "mode": mode,
            "baseline_case_id": baseline_id,
            "returncode": returncode,
            "anomaly_type": anomaly_type,
            "detail": detail,
            "fingerprint": fingerprint,
            "repro_command": safe_repro,
            "stdout": stdout,
            "stderr": stderr,
            "norm_stdout": norm_stdout,
        }
        baseline_results[case_id] = entry
        results.append({k: v for k, v in entry.items() if k != "norm_stdout"})

        if anomaly_type is not None:
            if fingerprint in known_fps:
                suppressed_count += 1
            else:
                anomalies.append({k: v for k, v in entry.items() if k != "norm_stdout"})

    payload = {
        "schema_version": SCHEMA_VERSION,
        "corpus": corpus_dir.name,
        "mode": mode,
        "repo": repo_name,
        "target_file": target_file,
        "timeout": args.timeout,
        "total_cases": len(cases),
        "suppressed_count": suppressed_count,
        "anomaly_count": len(anomalies),
        "results": results,
        "anomalies": anomalies,
    }
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.emit_findings:
        findings = _build_findings(anomalies, repo_name=repo_name, target_file=target_file)
        findings_path = Path(args.emit_findings).resolve()
        findings_path.parent.mkdir(parents=True, exist_ok=True)
        findings_path.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    print(
        f"MATRIX: mode={mode} total={len(cases)} anomalies={len(anomalies)} "
        f"suppressed={suppressed_count} out={out_path}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    raw = list(argv if argv is not None else sys.argv[1:])
    cmd_template: list[str] = []
    if "--" in raw:
        sep = raw.index("--")
        raw_args = raw[:sep]
        cmd_template = raw[sep + 1 :]
    else:
        raw_args = raw

    parser = argparse.ArgumentParser(
        description="Generate deterministic boundary inputs and run bounded differential checks."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate-corpus", help="Generate deterministic corpus and manifest.json.")
    gen.add_argument("--profile", choices=["text", "path", "binary", "all"], default="all")
    gen.add_argument("--out", required=True, help="Output directory for generated corpus.")

    run = sub.add_parser("run-matrix", help="Execute target command against corpus cases.")
    run.add_argument("--corpus", required=True, help="Corpus directory containing manifest.json.")
    run.add_argument("--mode", choices=["file", "value"], required=True)
    run.add_argument("--timeout", type=float, default=5.0, help="Per-case timeout in seconds (default: 5.0).")
    run.add_argument("--repo", help="Target repo name recorded in emitted findings.")
    run.add_argument("--target-file", help="Target relative file path recorded in emitted findings.")
    run.add_argument("--known", help="Optional known-findings.json ledger for deduplication.")
    run.add_argument("--out", required=True, help="Output path for matrix results JSON.")
    run.add_argument("--emit-findings", help="Optional path to emit schema-compliant findings JSON array.")

    args = parser.parse_args(raw_args)
    if args.command == "generate-corpus":
        return cmd_generate_corpus(args)
    return cmd_run_matrix(args, cmd_template)


if __name__ == "__main__":
    raise SystemExit(main())
