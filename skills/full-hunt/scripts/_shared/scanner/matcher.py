"""Rule execution engine with comment stripping, ReDoS timeout guards, and caching."""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import sys
import time
from typing import Any

from .context import _context_suppresses_hit
from .filter import _check_inline_suppression, _line_matches_diff, compute_fp_v1
from .loader import (
    CONFIG_EXTENSIONS,
    DEFAULT_FILE_TIMEOUT_SEC,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_TEST_FILE_GLOBS,
    RAW_SCAN_RULE_IDS,
    SHARED_DIR,
    _find_symbol,
    _is_binary,
    _load_scan_cache,
    _make_snippet,
    _matches_any_glob,
    _rules_digest,
    _save_scan_cache,
)

if str(SHARED_DIR) not in sys.path:
    sys.path.insert(0, str(SHARED_DIR))

from comment_stripper import strip_comments_preserve_lines  # noqa: E402


def _build_raw_hit(
    rule: dict[str, Any],
    rel: str,
    line_start: int,
    line_end: int,
    symbol: str | None,
    line_text: str,
    fp_legacy: str,
    raw_lines: list[str],
) -> dict[str, Any]:
    return {
        "rule_id": rule["id"],
        "pack": rule["_pack"],
        "title": rule["title"],
        "category": rule["category"],
        "severity": rule["default_severity"],
        "line_start": line_start,
        "line_end": line_end,
        "symbol": symbol,
        "line_text": line_text,
        "fp_legacy": fp_legacy,
        "snippet": _make_snippet(raw_lines, line_start - 1),
        "capability_provides": list(rule.get("capability_provides", [])),
        "capability_requires": list(rule.get("capability_requires", [])),
        "triage_questions": list(rule.get("triage_questions", [])),
        "remediation_hint": rule.get("remediation_hint", ""),
        "cwe": rule.get("cwe", ""),
        "owasp": rule.get("owasp", ""),
        "owasp_agentic": rule.get("owasp_agentic", ""),
        "confidence": rule.get("confidence", "low"),
    }


def _match_rule_in_file(
    rule: dict[str, Any],
    rel: str,
    raw_text: str,
    raw_lines: list[str],
    searchable: str,
    search_lines: list[str],
    is_config: bool,
    ast_cache: dict[str, tuple[ast.Module | None, set[int]]],
    seen_keys: set[tuple[str, int]],
) -> list[dict[str, Any]]:
    guard_re = rule["_guard_re"]
    rule_raw = rule["id"] in RAW_SCAN_RULE_IDS
    if rule_raw:
        active_text = raw_text
        if rule["id"] == "AGENT-UNI-001" and active_text.startswith("\ufeff"):
            active_text = " " + active_text[1:]
        active_lines = active_text.splitlines()
    else:
        active_text = searchable
        active_lines = search_lines

    hits: list[dict[str, Any]] = []
    if rule["id"] == "IAC-DOCKER-ROOT-001":
        if not (guard_re is not None and guard_re.search(raw_text) is not None):
            match = rule["_re"].search(raw_text)
            if match is not None:
                line_no = raw_text.count("\n", 0, match.start()) + 1
                line_text = raw_lines[line_no - 1] if 0 <= line_no - 1 < len(raw_lines) else ""
                hits.append(
                    _build_raw_hit(
                        rule, rel, line_no, line_no, None, line_text, f"{rel}:{rule['id']}", raw_lines
                    )
                )
        return hits

    if rule.get("multiline"):
        for match in rule["_re"].finditer(active_text):
            line_start = active_text.count("\n", 0, match.start()) + 1
            end_pos = max(match.start(), match.end() - 1)
            line_end = max(line_start, active_text.count("\n", 0, end_pos) + 1)
            if guard_re is not None:
                win_start = max(0, line_start - 13)
                win_end = min(len(active_lines), line_end + 12)
                if guard_re.search("\n".join(active_lines[win_start:win_end])) is not None:
                    continue
            dedup_key = (rule["id"], line_start)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            line_text = raw_lines[line_start - 1] if 0 <= line_start - 1 < len(raw_lines) else ""
            symbol = _find_symbol(raw_lines, line_start - 1) if not is_config else None
            hits.append(
                _build_raw_hit(
                    rule, rel, line_start, line_end, symbol, line_text, f"{rel}:{rule['id']}:{symbol or line_start}", raw_lines
                )
            )
        return hits

    for idx, sline in enumerate(active_lines):
        line_no = idx + 1
        if rule["_re"].search(sline) is None:
            continue
        if guard_re is not None:
            win_start = max(0, idx - 12)
            win_end = min(len(active_lines), idx + 13)
            if guard_re.search("\n".join(active_lines[win_start:win_end])) is not None:
                continue
        if _context_suppresses_hit(rule["id"], rel, line_no, raw_lines, raw_text, ast_cache, active_lines):
            continue
        dedup_key = (rule["id"], line_no)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        line_text = raw_lines[idx] if 0 <= idx < len(raw_lines) else ""
        symbol = _find_symbol(raw_lines, idx) if not is_config else None
        hits.append(
            _build_raw_hit(
                rule, rel, line_no, line_no, symbol, line_text, f"{rel}:{rule['id']}:{symbol or line_no}", raw_lines
            )
        )
    return hits


def scan_repo(
    repo: Path,
    repo_name: str,
    rel_files: list[str],
    rules: list[dict[str, Any]],
    known_fps: set[str],
    include_tests: bool = False,
    baseline_fps: set[str] | None = None,
    diff_lines: dict[str, set[int]] | None = None,
    suppressed_out: list[dict[str, Any]] | None = None,
    matched_baseline_out: set[str] | None = None,
    *,
    jobs: int = 1,
    cache_dir: Path | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    file_timeout: float = DEFAULT_FILE_TIMEOUT_SEC,
    telemetry_out: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Scan repository files against compiled rules with optional caching and parallelism."""
    repo = repo.resolve()
    t_start = time.monotonic()
    active_baseline = baseline_fps or set()
    rules_sig = _rules_digest(rules)
    can_cache = cache_dir is not None and diff_lines is None
    loaded_cache = _load_scan_cache(cache_dir) if can_cache else {}
    cached_files_in: dict[str, Any] = (
        loaded_cache.get("files", {}) if loaded_cache.get("rules_digest") == rules_sig else {}
    )
    cached_files_out: dict[str, Any] = {}

    def _scan_one_file(
        rel: str,
    ) -> tuple[list[dict[str, Any]], list[tuple[str, str, int, str, str]], set[str], dict[str, Any]]:
        f_start = time.monotonic()
        meta: dict[str, Any] = {
            "file": rel,
            "elapsed_ms": 0.0,
            "size_bytes": 0,
            "rule_ms": {},
            "cache_hit": False,
            "skipped_oversized": False,
            "timed_out": False,
            "raw_hits": None,
        }
        if not include_tests and _matches_any_glob(rel, DEFAULT_TEST_FILE_GLOBS):
            return [], [], set(), meta
        if diff_lines is not None and not diff_lines.get(rel):
            return [], [], set(), meta
        full = (repo / rel).resolve()
        try:
            full.relative_to(repo)
        except ValueError:
            return [], [], set(), meta
        if not full.is_file():
            return [], [], set(), meta
        try:
            size_bytes = full.stat().st_size
        except OSError:
            return [], [], set(), meta
        meta["size_bytes"] = size_bytes
        if max_file_bytes > 0 and size_bytes > max_file_bytes:
            meta["skipped_oversized"] = True
            meta["elapsed_ms"] = (time.monotonic() - f_start) * 1000.0
            return [], [], set(), meta
        if _is_binary(full):
            return [], [], set(), meta

        applicable = [
            r
            for r in rules
            if _matches_any_glob(rel, r["file_globs"]) and not _matches_any_glob(rel, r.get("exclude_globs", []))
        ]
        if not applicable:
            return [], [], set(), meta

        try:
            raw_bytes = full.read_bytes()
        except OSError:
            return [], [], set(), meta
        file_hash = hashlib.sha256(raw_bytes).hexdigest()

        raw_hits: list[dict[str, Any]]
        if can_cache and rel in cached_files_in and cached_files_in[rel].get("sha256") == file_hash:
            meta["cache_hit"] = True
            raw_hits = list(cached_files_in[rel].get("hits", []))
            cached_files_out[rel] = cached_files_in[rel]
        else:
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            name_low = rel.rsplit("/", 1)[-1].lower()
            suffix = Path(rel).suffix.lower()
            is_config = suffix in CONFIG_EXTENSIONS or name_low.startswith("dockerfile")
            searchable = raw_text if is_config else strip_comments_preserve_lines(raw_text, rel)
            raw_lines = raw_text.splitlines()
            search_lines = searchable.splitlines()
            ast_cache: dict[str, tuple[ast.Module | None, set[int]]] = {}
            raw_hits = []
            seen_keys: set[tuple[str, int]] = set()

            for rule in applicable:
                if file_timeout > 0 and (time.monotonic() - f_start) > file_timeout:
                    meta["timed_out"] = True
                    break
                r_start = time.monotonic()
                raw_hits.extend(
                    _match_rule_in_file(
                        rule, rel, raw_text, raw_lines, searchable, search_lines, is_config, ast_cache, seen_keys
                    )
                )
                r_ms = (time.monotonic() - r_start) * 1000.0
                if r_ms > 0.0:
                    meta["rule_ms"][rule["id"]] = meta["rule_ms"].get(rule["id"], 0.0) + r_ms
            if can_cache and not meta["timed_out"]:
                cached_files_out[rel] = {"sha256": file_hash, "hits": raw_hits}

        file_cands: list[dict[str, Any]] = []
        file_supp: list[tuple[str, str, int, str, str]] = []
        file_matched_base: set[str] = set()
        raw_lines_lazy: list[str] | None = None
        for hit in raw_hits:
            ls, le = int(hit["line_start"]), int(hit["line_end"])
            if not _line_matches_diff(diff_lines, rel, ls, le):
                continue
            if raw_lines_lazy is None:
                raw_lines_lazy = raw_bytes.decode("utf-8", errors="replace").splitlines()
            inline_reason = _check_inline_suppression(raw_lines_lazy, ls, hit["rule_id"])
            if inline_reason is not None:
                file_supp.append((hit["rule_id"], rel, ls, "inline", inline_reason))
                continue
            line_text = hit.get("line_text", "")
            fp_v1 = compute_fp_v1(hit["rule_id"], rel, line_text)
            if fp_v1 in active_baseline:
                file_matched_base.add(fp_v1)
                file_supp.append((hit["rule_id"], rel, ls, "baseline", "matched baseline fp_v1"))
                continue
            fp = hit["fp_legacy"]
            if fp in known_fps:
                file_supp.append((hit["rule_id"], rel, ls, "known", "matched known-findings.json"))
                continue
            snippet_hash = hashlib.sha256(" ".join(line_text.strip().split()).encode("utf-8")).hexdigest()[:16]
            file_cands.append(
                {
                    "card_id": "",
                    "repo": repo_name,
                    "rule_id": hit["rule_id"],
                    "pack": hit["pack"],
                    "title": hit["title"],
                    "category": hit["category"],
                    "severity": hit["severity"],
                    "file": rel,
                    "line_start": ls,
                    "line_end": le,
                    "symbol": hit["symbol"],
                    "snippet": hit["snippet"],
                    "fingerprint": fp,
                    "fp_v1": fp_v1,
                    "snippet_hash": snippet_hash,
                    "capability_provides": hit["capability_provides"],
                    "capability_requires": hit["capability_requires"],
                    "triage_questions": hit["triage_questions"],
                    "remediation_hint": hit["remediation_hint"],
                    "cwe": hit.get("cwe", ""),
                    "owasp": hit.get("owasp", ""),
                    "owasp_agentic": hit.get("owasp_agentic", ""),
                    "confidence": hit.get("confidence", "low"),
                }
            )
        meta["elapsed_ms"] = (time.monotonic() - f_start) * 1000.0
        return file_cands, file_supp, file_matched_base, meta

    worker_count = (os.cpu_count() or 1) if jobs == 0 else max(1, int(jobs))
    if worker_count > 1 and len(rel_files) > 1:
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            per_file_results = list(pool.map(_scan_one_file, rel_files))
    else:
        per_file_results = [_scan_one_file(rel) for rel in rel_files]

    candidates: list[dict[str, Any]] = []
    suppressed = 0
    file_timings: list[dict[str, Any]] = []
    rule_totals: dict[str, float] = {}
    cache_hits = 0
    cache_misses = 0
    oversized_files: list[str] = []
    timed_out_files: list[str] = []
    total_bytes = 0

    for file_cands, file_supp, file_matched_base, meta in per_file_results:
        for item in file_cands:
            item["card_id"] = f"CARD-{len(candidates) + 1:04d}"
            candidates.append(item)
        for rule_id, rel, ls, stype, reason in file_supp:
            suppressed += 1
            if suppressed_out is not None:
                suppressed_out.append(
                    {"rule_id": rule_id, "file": rel, "line": ls, "suppression_type": stype, "reason": reason}
                )
        if matched_baseline_out is not None:
            matched_baseline_out.update(file_matched_base)
        total_bytes += int(meta["size_bytes"])
        if meta["cache_hit"]:
            cache_hits += 1
        elif meta["size_bytes"] > 0 and not meta["skipped_oversized"]:
            cache_misses += 1
        if meta["skipped_oversized"]:
            oversized_files.append(meta["file"])
        if meta["timed_out"]:
            timed_out_files.append(meta["file"])
        if meta["elapsed_ms"] > 0:
            file_timings.append(
                {
                    "file": meta["file"],
                    "elapsed_ms": round(meta["elapsed_ms"], 2),
                    "size_bytes": meta["size_bytes"],
                    "cache_hit": meta["cache_hit"],
                }
            )
        for rid, ms in meta["rule_ms"].items():
            rule_totals[rid] = rule_totals.get(rid, 0.0) + ms

    if can_cache:
        _save_scan_cache(cache_dir, rules_sig, cached_files_out)

    if telemetry_out is not None:
        total_ms = (time.monotonic() - t_start) * 1000.0
        file_timings.sort(key=lambda x: x["elapsed_ms"], reverse=True)
        slowest_rules = sorted(
            ({"rule_id": k, "elapsed_ms": round(v, 2)} for k, v in rule_totals.items()),
            key=lambda x: x["elapsed_ms"],
            reverse=True,
        )
        telemetry_out.update(
            {
                "total_ms": round(total_ms, 2),
                "jobs": worker_count,
                "total_bytes": total_bytes,
                "cache_enabled": can_cache,
                "cache_hits": cache_hits,
                "cache_misses": cache_misses,
                "skipped_oversized_count": len(oversized_files),
                "skipped_oversized": oversized_files[:20],
                "timed_out_count": len(timed_out_files),
                "timed_out_files": timed_out_files[:20],
                "slowest_files": file_timings[:10],
                "slowest_rules": slowest_rules[:10],
            }
        )

    return candidates, suppressed


def _to_findings(candidates: list[dict[str, Any]], repo_name: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, c in enumerate(candidates, start=1):
        rec: dict[str, Any] = {
            "schema_version": "0.1.0",
            "id": f"RULE-{idx:04d}",
            "title": f"[{c['rule_id']}] {c['title']} ({c['file']})",
            "skill_source": "scan-rules",
            "category": c["category"],
            "severity": c["severity"],
            "confidence": c.get("confidence", "low"),
            "status": "lead",
            "target": {
                "repo": repo_name,
                "commit": "",
                "file": c["file"],
                "line_start": c["line_start"],
                "line_end": c["line_end"],
                "symbol": c["symbol"],
            },
            "evidence": {
                "summary": f"Rule {c['rule_id']} matched at {c['file']}:{c['line_start']}. Hint: {c['remediation_hint']}",
                "repro_command": None,
                "observed_output": None,
                "patch_reference": None,
            },
            "chain_links": [],
            "scrubbed": False,
        }
        if c.get("cwe"):
            rec["cwe"] = c["cwe"]
        if c.get("owasp"):
            rec["owasp"] = c["owasp"]
        if c.get("owasp_agentic"):
            rec["owasp_agentic"] = c["owasp_agentic"]
        if c.get("remediation_hint"):
            rec["remediation"] = c["remediation_hint"]
        records.append(rec)
    return records
