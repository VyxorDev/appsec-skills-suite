#!/usr/bin/env python3
"""Export schema-validated finding JSON records to OASIS SARIF 2.1.0."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import html as _html
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from validate_finding import DEFAULT_SCHEMA_PATH, load_json, validate_finding  # noqa: E402

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "appsec-skills-suite"
TOOL_VERSION = "4.0.0"
TOOL_INFO_URI = "https://github.com/VyxorDev/appsec-skills-suite"

CONFIDENCE_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}
SEVERITY_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SOURCE_PRIORITY: dict[str, int] = {"ast-taint": 3, "scan-secrets": 2, "audit-workflows": 2, "scan-rules": 1}


def dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge overlapping findings targeting the same file/line/CWE, preferring taint/higher severity."""
    merged: dict[tuple[str, int, str], dict[str, Any]] = {}
    for rec in findings:
        if not isinstance(rec, dict):
            continue
        target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
        uri = _normalize_posix_uri(str(target.get("file") or rec.get("file") or ""), "")
        line_raw = target.get("line_start") or rec.get("sink_line") or rec.get("line") or 0
        line_no = int(line_raw) if isinstance(line_raw, int) and not isinstance(line_raw, bool) else 0
        cwe = str(rec.get("cwe") or "").strip().upper()
        dedup_tag = cwe if cwe.startswith("CWE-") else str(rec.get("category") or rec.get("rule_id") or rec.get("id") or "")
        key = (uri, line_no, dedup_tag)

        def _score(item: dict[str, Any]) -> tuple[int, int, int]:
            sev = SEVERITY_RANK.get(str(item.get("severity", "medium")).lower(), 2)
            src = _SOURCE_PRIORITY.get(str(item.get("skill_source", "")).lower(), 1)
            conf = CONFIDENCE_RANK.get(str(item.get("confidence", "medium")).lower(), 2)
            return (sev, src, conf)

        prev = merged.get(key)
        if prev is None:
            copy = dict(rec)
            src_name = str(copy.get("skill_source") or "unknown")
            rid = str(copy.get("id") or copy.get("rule_id") or "")
            copy.setdefault("merged_sources", [src_name])
            copy.setdefault("merged_ids", [rid] if rid else [])
            merged[key] = copy
            continue

        winner, loser = (rec, prev) if _score(rec) > _score(prev) else (prev, rec)
        win_copy = dict(winner)
        sources = list(dict.fromkeys(list(prev.get("merged_sources", [prev.get("skill_source", "unknown")])) + [str(rec.get("skill_source", "unknown"))]))
        ids = list(dict.fromkeys(list(prev.get("merged_ids", [prev.get("id", "")])) + [str(rec.get("id") or rec.get("rule_id") or "")]))
        win_copy["merged_sources"] = [s for s in sources if s]
        win_copy["merged_ids"] = [i for i in ids if i]
        # Preserve snippet or remediation if winner lacks them
        if not win_copy.get("remediation") and loser.get("remediation"):
            win_copy["remediation"] = loser["remediation"]
        if not win_copy.get("snippet") and loser.get("snippet"):
            win_copy["snippet"] = loser["snippet"]
        merged[key] = win_copy

    out = list(merged.values())
    out.sort(
        key=lambda r: (
            -SEVERITY_RANK.get(str(r.get("severity", "medium")).lower(), 2),
            _normalize_posix_uri(str((r.get("target") or {}).get("file") or r.get("file") or ""), ""),
            int((r.get("target") or {}).get("line_start") or r.get("line") or 0),
        )
    )
    return out


def build_html_report(
    findings: list[dict[str, Any]],
    *,
    repo_name: str = "",
    title: str = "AppSec Audit Report",
    metadata: dict[str, Any] | None = None,
    unified_diff: str = "",
) -> str:
    """Render a self-contained offline single-file HTML report with severity filters, snippets, and remediation."""
    esc = _html.escape
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    cards_html: list[str] = []
    for idx, rec in enumerate(findings, start=1):
        sev = _normalize_severity(rec.get("severity"))
        counts[sev] = counts.get(sev, 0) + 1
        target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
        evidence = rec.get("evidence") if isinstance(rec.get("evidence"), dict) else {}
        fpath = _normalize_posix_uri(str(target.get("file") or rec.get("file") or "unknown"), repo_name)
        line_start = target.get("line_start") or rec.get("line") or ""
        loc = f"{fpath}:{line_start}" if line_start else fpath
        cwe = str(rec.get("cwe") or "").strip()
        src = str(rec.get("skill_source") or "scan")
        merged_srcs = rec.get("merged_sources")
        if isinstance(merged_srcs, list) and len(merged_srcs) > 1:
            src = " + ".join(str(s) for s in merged_srcs)
        conf = str(rec.get("confidence") or "medium")
        rec_title = str(rec.get("title") or rec.get("id") or f"Finding {idx}")
        summary = str(evidence.get("summary") or rec.get("detail") or "")
        remediation = str(rec.get("remediation") or rec.get("remediation_hint") or summary or "Review and remediate.")
        snippet = str(rec.get("snippet") or evidence.get("observed_output") or "")
        search_blob = f"{rec_title} {fpath} {cwe} {src} {sev} {remediation}".lower()
        cwe_badge = f'<span class="badge cwe">{esc(cwe)}</span>' if cwe else ""
        snippet_block = f'<pre class="snippet">{esc(snippet)}</pre>' if snippet else ""
        cards_html.append(
            f'<article class="card sev-{esc(sev)}" data-sev="{esc(sev)}" data-q="{esc(search_blob)}">'
            f'<header class="card-hd" onclick="this.parentElement.classList.toggle(\'open\')">'
            f'<span class="badge b-{esc(sev)}">{esc(sev.upper())}</span>'
            f'{cwe_badge}'
            f'<span class="title">{esc(rec_title)}</span>'
            f'<span class="loc">{esc(loc)}</span>'
            f'</header>'
            f'<div class="card-bd">'
            f'<div class="meta">Source: <b>{esc(src)}</b> &middot; Confidence: <b>{esc(conf)}</b> &middot; Location: <code>{esc(loc)}</code></div>'
            f'<p class="summary">{esc(summary)}</p>'
            f'{snippet_block}'
            f'<div class="remed"><strong>Remediation:</strong> {esc(remediation)}</div>'
            f'</div></article>'
        )

    meta_items = [f"Repo: <b>{esc(repo_name or 'workspace')}</b>", f"Total: <b>{len(findings)}</b>"]
    if metadata:
        for k, v in metadata.items():
            if isinstance(v, (str, int, float, bool)):
                meta_items.append(f"{esc(str(k))}: <b>{esc(str(v))}</b>")
    diff_section = (
        f'<section class="diff-box"><h2>Patch Diff</h2><pre class="diff">{esc(unified_diff)}</pre></section>'
        if unified_diff.strip()
        else ""
    )
    body_cards = "\n".join(cards_html) if cards_html else '<p class="empty">No findings detected.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --line:#334155; --fg:#f1f5f9; --muted:#94a3b8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.45; }}
  .wrap {{ max-width:1100px; margin:0 auto; padding:24px; }}
  h1 {{ margin:0 0 6px; font-size:1.5rem; }}
  .meta-bar {{ color:var(--muted); font-size:.9rem; margin-bottom:18px; display:flex; flex-wrap:wrap; gap:14px; }}
  .controls {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:18px; }}
  .pill {{ border:1px solid var(--line); background:var(--card); color:var(--fg); padding:6px 12px; border-radius:999px; cursor:pointer; font-size:.82rem; }}
  .pill.active {{ background:#38bdf8; color:#0f172a; border-color:#38bdf8; font-weight:600; }}
  #q {{ margin-left:auto; padding:7px 12px; border-radius:8px; border:1px solid var(--line); background:var(--card); color:var(--fg); min-width:240px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; margin-bottom:10px; overflow:hidden; }}
  .card-hd {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; padding:12px 14px; cursor:pointer; }}
  .card-bd {{ display:none; padding:0 14px 14px; border-top:1px solid var(--line); }}
  .card.open .card-bd {{ display:block; }}
  .title {{ font-weight:600; flex:1; min-width:200px; }}
  .loc {{ font-family:ui-monospace,Consolas,monospace; font-size:.8rem; color:var(--muted); }}
  .badge {{ padding:2px 8px; border-radius:6px; font-size:.72rem; font-weight:700; letter-spacing:.03em; }}
  .b-critical {{ background:#7f1d1d; color:#fecaca; }}
  .b-high {{ background:#7c2d12; color:#fed7aa; }}
  .b-medium {{ background:#713f12; color:#fef08a; }}
  .b-low {{ background:#1e3a8a; color:#bfdbfe; }}
  .b-info {{ background:#334155; color:#e2e8f0; }}
  .cwe {{ background:#0f172a; border:1px solid var(--line); color:#93c5fd; }}
  .meta {{ color:var(--muted); font-size:.82rem; margin:10px 0 6px; }}
  .summary {{ margin:6px 0 10px; font-size:.9rem; }}
  .snippet,.diff {{ background:#020617; border:1px solid var(--line); border-radius:8px; padding:10px; overflow-x:auto; font-family:ui-monospace,Consolas,monospace; font-size:.8rem; }}
  .remed {{ background:#0c4a6e33; border-left:3px solid #38bdf8; padding:8px 12px; border-radius:4px; font-size:.88rem; margin-top:8px; }}
  .empty {{ color:var(--muted); text-align:center; padding:32px; background:var(--card); border-radius:10px; }}
  .diff-box {{ margin-top:24px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>{esc(title)}</h1>
  <div class="meta-bar">{' &middot; '.join(meta_items)}</div>
  <div class="controls">
    <button class="pill active" data-f="all" onclick="setSev('all',this)">All ({len(findings)})</button>
    <button class="pill" data-f="critical" onclick="setSev('critical',this)">Critical ({counts['critical']})</button>
    <button class="pill" data-f="high" onclick="setSev('high',this)">High ({counts['high']})</button>
    <button class="pill" data-f="medium" onclick="setSev('medium',this)">Medium ({counts['medium']})</button>
    <button class="pill" data-f="low" onclick="setSev('low',this)">Low ({counts['low']})</button>
    <button class="pill" data-f="info" onclick="setSev('info',this)">Info ({counts['info']})</button>
    <input id="q" type="search" placeholder="Filter by rule, file, CWE, or text..." oninput="applyFilters()">
  </div>
  <main id="list">{body_cards}</main>
  {diff_section}
</div>
<script>
let curSev = 'all';
function setSev(s, btn) {{
  curSev = s;
  document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}}
function applyFilters() {{
  const q = (document.getElementById('q').value || '').trim().toLowerCase();
  document.querySelectorAll('.card').forEach(c => {{
    const okSev = curSev === 'all' || c.dataset.sev === curSev;
    const okQ = !q || (c.dataset.q || '').includes(q);
    c.style.display = (okSev && okQ) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""

SEVERITY_TO_SECURITY_SCORE: dict[str, str] = {
    "info": "1.0",
    "low": "3.5",
    "medium": "5.5",
    "high": "8.0",
    "critical": "9.5",
}

SEVERITY_TO_LEVEL: dict[str, str] = {
    "info": "note",
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}


def _normalize_posix_uri(raw_path: str, fallback_repo: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned or fallback_repo or "unknown"


def _fingerprint(rule_id: str, uri: str, line_start: int | None, symbol: str | None, finding_id: str) -> str:
    basis = f"{rule_id}:{uri}:{line_start or 0}:{symbol or ''}:{finding_id}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:32]


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "medium").lower().strip()
    return val if val in SEVERITY_TO_LEVEL else "medium"


def to_schema_findings(
    records: list[dict[str, Any]],
    repo_name: str,
    skill_source: str = "scan-rules",
    default_category: str = "security-finding",
) -> list[dict[str, Any]]:
    """Convert raw engine findings (mcp_audit, audit_agent_configs, audit_nhi, ast_taint, etc.) into schema-valid records."""
    out: list[dict[str, Any]] = []
    for idx, raw in enumerate(records, start=1):
        if not isinstance(raw, dict):
            continue
        # Already schema-shaped?
        if {"schema_version", "id", "target", "evidence", "chain_links", "scrubbed"} <= set(raw.keys()):
            out.append(raw)
            continue
        rule_id = str(raw.get("rule_id") or raw.get("id") or f"FIND-{idx:04d}")
        title = str(raw.get("title") or rule_id)
        sev = _normalize_severity(raw.get("severity"))
        file_val = str(raw.get("file") or raw.get("source") or "").replace("\\", "/")
        line_raw = raw.get("line") or raw.get("sink_line") or raw.get("line_start")
        line_int = line_raw if isinstance(line_raw, int) and not isinstance(line_raw, bool) and line_raw >= 1 else None
        symbol = raw.get("symbol") or raw.get("subject") or raw.get("scope")
        symbol_str = str(symbol) if symbol is not None and str(symbol).strip() else None
        summary = str(raw.get("detail") or raw.get("description") or title)
        rec: dict[str, Any] = {
            "schema_version": "0.3.0",
            "id": f"{rule_id}-{idx:04d}",
            "title": title,
            "skill_source": skill_source,
            "category": str(raw.get("category") or rule_id.lower() or default_category),
            "severity": sev,
            "confidence": str(raw.get("confidence", "high")) if str(raw.get("confidence", "high")) in ("low", "medium", "high") else "high",
            "status": "lead",
            "target": {
                "repo": repo_name or "target-repo",
                "commit": "",
                "file": file_val,
                "line_start": line_int,
                "line_end": line_int,
                "symbol": symbol_str,
            },
            "evidence": {
                "summary": summary,
                "repro_command": None,
                "observed_output": None,
                "patch_reference": None,
            },
            "chain_links": [],
            "scrubbed": False,
        }
        if raw.get("cwe"):
            rec["cwe"] = str(raw["cwe"])
        if raw.get("owasp"):
            rec["owasp"] = str(raw["owasp"])
        if raw.get("owasp_agentic"):
            rec["owasp_agentic"] = str(raw["owasp_agentic"])
        if raw.get("nist_ai_ssdf"):
            rec["nist_ai_ssdf"] = str(raw["nist_ai_ssdf"])
        if raw.get("nhi_id"):
            rec["nhi_id"] = str(raw["nhi_id"])
        if raw.get("reachability") in ("reachable", "dev-only", "unused", "unknown"):
            rec["reachability"] = raw["reachability"]
        if raw.get("remediation"):
            rec["remediation"] = str(raw["remediation"])
        out.append(rec)
    return out


def enrich_blame_owners(findings: list[dict[str, Any]], repo: Path) -> list[dict[str, Any]]:
    """Attach git-blame last commit author to findings for PR routing (safe fallback if not a git repo)."""
    blame_cache: dict[tuple[str, int], str] = {}
    out: list[dict[str, Any]] = []
    for rec in findings:
        copy = dict(rec)
        target = copy.get("target") if isinstance(copy.get("target"), dict) else {}
        rel = _normalize_posix_uri(str(target.get("file") or copy.get("file") or ""), "")
        line_raw = target.get("line_start") or copy.get("line") or 0
        line_no = int(line_raw) if isinstance(line_raw, int) and not isinstance(line_raw, bool) and line_raw >= 1 else 0
        if rel and line_no >= 1 and (repo / rel).is_file():
            key = (rel, line_no)
            if key not in blame_cache:
                owner = ""
                try:
                    proc = subprocess.run(
                        ["git", "blame", "-L", f"{line_no},{line_no}", "--porcelain", "--", rel],
                        cwd=repo,
                        shell=False,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        capture_output=True,
                        timeout=5,
                        check=False,
                    )
                    if proc.returncode == 0:
                        author = ""
                        mail = ""
                        for ln in proc.stdout.splitlines():
                            if ln.startswith("author "):
                                author = ln[7:].strip()
                            elif ln.startswith("author-mail "):
                                mail = ln[12:].strip().strip("<>")
                        if author and author.lower() != "not committed yet":
                            owner = f"{author} <{mail}>" if mail else author
                except (OSError, subprocess.SubprocessError):
                    owner = ""
                blame_cache[key] = owner
            if blame_cache[key]:
                copy["owner"] = blame_cache[key]
        out.append(copy)
    return out


def build_markdown_report(findings: list[dict[str, Any]], *, title: str = "AppSec Security Summary") -> str:
    """Render a compact GitHub-ready Markdown summary table for PR comments."""
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for rec in findings:
        sv = _normalize_severity(rec.get("severity"))
        counts[sv] = counts.get(sv, 0) + 1
    lines = [
        f"## {title}",
        "",
        f"**Total:** {len(findings)} | Critical: {counts['critical']} | High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']} | Info: {counts['info']}",
        "",
    ]
    if not findings:
        lines.append("No security findings detected.")
        return "\n".join(lines) + "\n"
    has_owner = any(rec.get("owner") for rec in findings)
    if has_owner:
        lines.extend(["| Severity | Location | Finding | CWE | Owner | Remediation |", "| --- | --- | --- | --- | --- | --- |"])
    else:
        lines.extend(["| Severity | Location | Finding | CWE | Remediation |", "| --- | --- | --- | --- | --- |"])
    for rec in findings:
        sev = _normalize_severity(rec.get("severity")).upper()
        target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
        fpath = _normalize_posix_uri(str(target.get("file") or rec.get("file") or ""), "")
        ln = target.get("line_start") or rec.get("line") or ""
        loc = f"`{fpath}:{ln}`" if ln else f"`{fpath}`"
        ftitle = str(rec.get("title") or rec.get("id") or "Finding").replace("|", "\\|")
        cwe = str(rec.get("cwe") or "-").replace("|", "\\|")
        rem = str(rec.get("remediation") or rec.get("remediation_hint") or (rec.get("evidence") or {}).get("summary") or "-").replace("|", "\\|")
        if has_owner:
            owner = str(rec.get("owner") or "-").replace("|", "\\|")
            lines.append(f"| {sev} | {loc} | {ftitle} | {cwe} | {owner} | {rem} |")
        else:
            lines.append(f"| {sev} | {loc} | {ftitle} | {cwe} | {rem} |")
    return "\n".join(lines) + "\n"


def build_junit_xml(findings: list[dict[str, Any]], *, suite_name: str = "appsec-skills-suite") -> str:
    """Render findings as valid JUnit XML for CI test-result tabs."""
    ts = ET.Element(
        "testsuite",
        attrib={"name": suite_name, "tests": str(max(1, len(findings))), "failures": str(len(findings)), "errors": "0"},
    )
    if not findings:
        ET.SubElement(ts, "testcase", attrib={"classname": suite_name, "name": "security-scan"})
    else:
        for idx, rec in enumerate(findings, start=1):
            sev = _normalize_severity(rec.get("severity")).upper()
            target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
            fpath = _normalize_posix_uri(str(target.get("file") or rec.get("file") or "unknown"), "")
            ln = target.get("line_start") or rec.get("line") or ""
            loc = f"{fpath}:{ln}" if ln else fpath
            cname = str(rec.get("skill_source") or suite_name)
            tname = f"{rec.get('id') or idx} [{sev}] {loc}"
            tc = ET.SubElement(ts, "testcase", attrib={"classname": cname, "name": tname})
            fail = ET.SubElement(tc, "failure", attrib={"type": str(rec.get("cwe") or sev), "message": str(rec.get("title") or tname)})
            rem = str(rec.get("remediation") or (rec.get("evidence") or {}).get("summary") or "")
            owner = f"\nOwner: {rec['owner']}" if rec.get("owner") else ""
            fail.text = f"Location: {loc}\nSeverity: {sev}\nRemediation: {rem}{owner}"
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(ts, encoding="unicode") + "\n"


def _sarif_result_key(res: dict[str, Any]) -> str:
    fps = res.get("partialFingerprints")
    if isinstance(fps, dict) and fps.get("primaryLocationLineHash"):
        return str(fps["primaryLocationLineHash"])
    rid = str(res.get("ruleId") or "")
    locs = res.get("locations") or []
    uri = ""
    line = 0
    if locs and isinstance(locs[0], dict):
        phys = locs[0].get("physicalLocation") or {}
        uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
        line = int((phys.get("region") or {}).get("startLine") or 0)
    return f"{rid}|{uri}|{line}"


def diff_sarif_reports(
    old_sarif: dict[str, Any],
    new_sarif: dict[str, Any],
    *,
    history_path: Path | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Compare two SARIF 2.1.0 reports -> new, fixed, persisting findings and MTTR stats."""
    def _extract(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
        items: dict[str, dict[str, Any]] = {}
        for run in doc.get("runs", []) if isinstance(doc, dict) else []:
            for r in run.get("results", []) if isinstance(run, dict) else []:
                if isinstance(r, dict):
                    items[_sarif_result_key(r)] = r
        return items

    old_map = _extract(old_sarif)
    new_map = _extract(new_sarif)
    old_keys, new_keys = set(old_map.keys()), set(new_map.keys())
    added_keys = sorted(new_keys - old_keys)
    fixed_keys = sorted(old_keys - new_keys)
    persisting_keys = sorted(old_keys & new_keys)

    now_dt = (
        datetime.datetime.fromisoformat(now_iso.replace("Z", "+00:00"))
        if now_iso
        else datetime.datetime.now(datetime.timezone.utc)
    )
    now_str = now_dt.isoformat().replace("+00:00", "Z")
    mttr_hours: float | None = None

    if history_path is not None:
        hist: dict[str, Any] = {"first_seen": {}, "resolved_hours": []}
        if history_path.is_file():
            try:
                loaded = json.loads(history_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    hist["first_seen"] = dict(loaded.get("first_seen", {}))
                    hist["resolved_hours"] = list(loaded.get("resolved_hours", []))
            except (OSError, json.JSONDecodeError):
                pass
        for k in old_keys | new_keys:
            hist["first_seen"].setdefault(k, now_str)
        for k in fixed_keys:
            fs = hist["first_seen"].pop(k, None)
            if isinstance(fs, str):
                try:
                    dt_fs = datetime.datetime.fromisoformat(fs.replace("Z", "+00:00"))
                    hrs = max(0.0, (now_dt - dt_fs).total_seconds() / 3600.0)
                    hist["resolved_hours"].append(round(hrs, 2))
                except ValueError:
                    pass
        if hist["resolved_hours"]:
            mttr_hours = round(sum(hist["resolved_hours"]) / len(hist["resolved_hours"]), 2)
        history_path.parent.mkdir(parents=True, exist_ok=True)
        history_path.write_text(json.dumps(hist, indent=2) + "\n", encoding="utf-8")

    def _brief(r: dict[str, Any]) -> dict[str, Any]:
        locs = r.get("locations") or []
        uri, line = "", 0
        if locs and isinstance(locs[0], dict):
            phys = locs[0].get("physicalLocation") or {}
            uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
            line = int((phys.get("region") or {}).get("startLine") or 0)
        return {
            "ruleId": r.get("ruleId", ""),
            "level": r.get("level", ""),
            "file": uri,
            "line": line,
            "message": str((r.get("message") or {}).get("text") or ""),
        }

    return {
        "schema_version": "1.0.0",
        "new_count": len(added_keys),
        "fixed_count": len(fixed_keys),
        "persisting_count": len(persisting_keys),
        "mttr_hours": mttr_hours,
        "new": [_brief(new_map[k]) for k in added_keys],
        "fixed": [_brief(old_map[k]) for k in fixed_keys],
        "persisting": [_brief(new_map[k]) for k in persisting_keys],
    }


def build_sarif(
    findings: list[dict[str, Any]],
    category: str = "appsec-skills-suite",
    framework: str = "none",
    framework_posture: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    rule_max_score: dict[str, float] = {}
    results: list[dict[str, Any]] = []
    norm_category = (category or "appsec-skills-suite").strip().rstrip("/")

    for rec in findings:
        skill_source = rec["skill_source"]
        category_tag = rec["category"]
        severity = rec["severity"]
        rule_id = f"{skill_source}/{category_tag}"
        score_str = SEVERITY_TO_SECURITY_SCORE[severity]
        score_val = float(score_str)

        cwe = rec.get("cwe") or rec.get("evidence", {}).get("cwe") or ""
        owasp_ag = rec.get("owasp_agentic") or rec.get("evidence", {}).get("owasp_agentic") or ""
        nist_ssdf = rec.get("nist_ai_ssdf") or rec.get("evidence", {}).get("nist_ai_ssdf") or ""
        remediation = rec.get("remediation") or rec.get("evidence", {}).get("summary", "")

        if rule_id not in rules_by_id:
            tags = ["security", skill_source, category_tag]
            if isinstance(cwe, str) and cwe.upper().startswith("CWE-"):
                tags.append(f"external/cwe/{cwe.lower()}")
            if isinstance(owasp_ag, str) and owasp_ag.upper().startswith("ASI"):
                tags.append(f"owasp/agentic/{owasp_ag.upper()}")
            if isinstance(nist_ssdf, str) and nist_ssdf.strip():
                for ctrl in [c.strip() for c in nist_ssdf.split(",") if c.strip()]:
                    tags.append(f"nist/ai-ssdf/{ctrl.upper()}")
            help_uri = f"{TOOL_INFO_URI}#rule-{rule_id.replace('/', '-')}"
            if isinstance(cwe, str) and cwe.upper().startswith("CWE-"):
                cwe_num = cwe.split("-", 1)[1].strip()
                if cwe_num.isdigit():
                    help_uri = f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"{skill_source}: {category_tag}"},
                "helpUri": help_uri,
                "help": {"text": str(remediation), "markdown": f"**Remediation:** {remediation}\n\nReference: {help_uri}"},
                "properties": {
                    "security-severity": score_str,
                    "tags": tags,
                },
            }
            rule_max_score[rule_id] = score_val
        else:
            existing_tags = rules_by_id[rule_id]["properties"]["tags"]
            if isinstance(owasp_ag, str) and owasp_ag.upper().startswith("ASI"):
                t = f"owasp/agentic/{owasp_ag.upper()}"
                if t not in existing_tags:
                    existing_tags.append(t)
            if isinstance(nist_ssdf, str) and nist_ssdf.strip():
                for ctrl in [c.strip() for c in nist_ssdf.split(",") if c.strip()]:
                    t = f"nist/ai-ssdf/{ctrl.upper()}"
                    if t not in existing_tags:
                        existing_tags.append(t)
            if score_val > rule_max_score[rule_id]:
                rules_by_id[rule_id]["properties"]["security-severity"] = score_str
                rule_max_score[rule_id] = score_val

        target = rec["target"]
        evidence = rec["evidence"]
        uri = _normalize_posix_uri(target["file"], target["repo"])
        line_start = target.get("line_start")
        line_end = target.get("line_end")

        physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if isinstance(line_start, int) and not isinstance(line_start, bool) and line_start >= 1:
            region: dict[str, int] = {"startLine": line_start}
            if (
                isinstance(line_end, int)
                and not isinstance(line_end, bool)
                and line_end >= line_start
            ):
                region["endLine"] = line_end
            physical["region"] = region

        msg_text = f"{rec['title']} — {evidence['summary']}"
        result_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": SEVERITY_TO_LEVEL[severity],
            "message": {"text": msg_text},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(
                    rule_id, uri, line_start, target.get("symbol"), rec["id"]
                )
            },
            "properties": {
                "finding_id": rec["id"],
                "skill_source": skill_source,
                "confidence": rec["confidence"],
                "status": rec["status"],
                "scrubbed": rec["scrubbed"],
                "chain_links": list(rec["chain_links"]),
            },
        }
        results.append(result_obj)

    run_obj: dict[str, Any] = {
        "automationDetails": {"id": f"{norm_category}/"},
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "informationUri": TOOL_INFO_URI,
                "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
            }
        },
        "results": results,
    }
    if framework_posture is not None:
        run_obj["properties"] = {"framework_posture": framework_posture}
    elif framework and framework != "none":
        run_obj["properties"] = {"framework": framework}

    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA_URI,
        "runs": [run_obj],
    }


def build_pr_review_comments(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build GitHub PR inline review comment payloads with concise remediation notes."""
    comments: list[dict[str, Any]] = []
    for rec in findings:
        target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
        path = _normalize_posix_uri(str(target.get("file") or ""), "")
        line_no = target.get("line_start") or rec.get("line")
        if not path or path == "unknown" or not isinstance(line_no, int) or isinstance(line_no, bool) or line_no < 1:
            continue
        sev = str(rec.get("severity", "medium")).upper()
        conf = str(rec.get("confidence", "high")).lower()
        title = str(rec.get("title") or rec.get("id") or "Security finding")
        remediation = str(
            rec.get("remediation")
            or (rec.get("evidence") or {}).get("summary")
            or "Review and remediate this finding."
        ).strip()
        cwe = str(rec.get("cwe") or "").strip()
        meta = f" ({cwe})" if cwe else ""
        body = f"**[{sev} | conf:{conf}]** {title}{meta}\n\nRemediation: {remediation}"
        comments.append(
            {
                "path": path,
                "line": line_no,
                "side": "RIGHT",
                "severity": sev.lower(),
                "confidence": conf,
                "body": body,
            }
        )
    return comments


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate finding JSON and export OASIS SARIF 2.1.0."
    )
    parser.add_argument("--input", required=True, help="Input finding JSON file (object or array).")
    parser.add_argument("--output", required=True, help="Output SARIF 2.1.0 file path.")
    parser.add_argument("--category", default="appsec-skills-suite", help="SARIF automationDetails.id category (default: appsec-skills-suite).")
    parser.add_argument(
        "--emit-pr-comments",
        default="",
        help="Optional output JSON path for GitHub PR inline review comments.",
    )
    parser.add_argument(
        "--framework",
        default="none",
        choices=("none", "owasp-agentic-2026", "nist-ai-ssdf", "all"),
        help="Optional compliance framework tag/posture enrichment.",
    )
    parser.add_argument(
        "--min-confidence",
        default="low",
        choices=("low", "medium", "high"),
        help="Filter exported SARIF results and PR comments to findings meeting this confidence level (default: low).",
    )
    parser.add_argument(
        "--format",
        default="sarif",
        choices=("sarif", "html", "junit", "md"),
        help="Output report format (default: sarif).",
    )
    parser.add_argument(
        "--dedupe",
        action="store_true",
        help="Merge overlapping findings targeting the same file/line/CWE.",
    )
    parser.add_argument(
        "--blame-owners",
        default="",
        help="Optional repository directory to enrich findings with git-blame authors.",
    )
    parser.add_argument(
        "--step-summary",
        action="store_true",
        help="Append Markdown summary table to $GITHUB_STEP_SUMMARY (when set).",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    output_path = Path(args.output)
    if not input_path.is_file():
        print(f"FAIL: input file not found: {input_path}", file=sys.stderr)
        return 1

    try:
        schema = load_json(DEFAULT_SCHEMA_PATH)
        data = load_json(input_path)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: could not load JSON: {exc}", file=sys.stderr)
        return 1

    if isinstance(data, dict):
        records = [data]
        errors = validate_finding(data, schema, "$")
    elif isinstance(data, list):
        records = data
        errors = []
        for idx, item in enumerate(data):
            errors.extend(validate_finding(item, schema, f"$[{idx}]"))
    else:
        print("FAIL: input JSON must be a finding object or array of finding objects", file=sys.stderr)
        return 1

    if errors:
        print(f"FAIL: {input_path} failed schema validation ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    min_conf_rank = CONFIDENCE_RANK.get(args.min_confidence, 1)
    if min_conf_rank > 1:
        records = [
            rec
            for rec in records
            if CONFIDENCE_RANK.get(str(rec.get("confidence", "high")).lower(), 2) >= min_conf_rank
        ]
    if args.dedupe:
        records = dedupe_findings(records)
    if args.blame_owners:
        brepo = Path(args.blame_owners).resolve()
        if brepo.is_dir():
            records = enrich_blame_owners(records, brepo)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if args.format in ("html", "junit", "md"):
        repo_name = ""
        if records and isinstance(records[0].get("target"), dict):
            repo_name = str(records[0]["target"].get("repo") or "")
        if args.format == "html":
            rendered = build_html_report(records, repo_name=repo_name, title=f"{args.category} Audit Report")
            tag = "EXPORTED_HTML"
        elif args.format == "junit":
            rendered = build_junit_xml(records, suite_name=args.category)
            tag = "EXPORTED_JUNIT"
        else:
            rendered = build_markdown_report(records, title=f"{args.category} Summary")
            tag = "EXPORTED_MD"
        output_path.write_text(rendered, encoding="utf-8")
        if args.emit_pr_comments:
            comments = build_pr_review_comments(records)
            comments_path = Path(args.emit_pr_comments).resolve()
            comments_path.parent.mkdir(parents=True, exist_ok=True)
            comments_path.write_text(json.dumps(comments, indent=2) + "\n", encoding="utf-8")
        print(f"{tag}: results={len(records)} out={output_path}")
        return 0

    posture_obj: dict[str, Any] | None = None
    if args.framework != "none":
        try:
            from map_frameworks import map_findings_to_frameworks  # noqa: E402

            posture_obj = map_findings_to_frameworks(records, framework=args.framework)
        except ImportError:
            posture_obj = None

    sarif = build_sarif(records, category=args.category, framework=args.framework, framework_posture=posture_obj)
    output_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    if args.emit_pr_comments:
        comments = build_pr_review_comments(records)
        comments_path = Path(args.emit_pr_comments).resolve()
        comments_path.parent.mkdir(parents=True, exist_ok=True)
        comments_path.write_text(json.dumps(comments, indent=2) + "\n", encoding="utf-8")
    if args.step_summary:
        import os as _os

        sum_path = _os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if sum_path:
            sp = Path(sum_path)
            sp.parent.mkdir(parents=True, exist_ok=True)
            with sp.open("a", encoding="utf-8") as fh:
                fh.write(build_markdown_report(records, title=f"{args.category} Summary"))
    rule_count = len(sarif["runs"][0]["tool"]["driver"]["rules"])
    print(f"EXPORTED: rules={rule_count} results={len(records)} out={output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
