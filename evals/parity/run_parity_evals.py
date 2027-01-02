#!/usr/bin/env python3
"""Small-model parity eval: polyglot profiling, rules, comment stripping, queue, gates, and tag validation."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TMP_DIR = Path(__file__).resolve().parent / ".tmp"

PROFILER = REPO_ROOT / "shared" / "target_profiler.py"
SCAN_RULES = REPO_ROOT / "shared" / "scan_rules.py"
TRIAGE_QUEUE = REPO_ROOT / "shared" / "triage_queue.py"
CHECK_GATES = REPO_ROOT / "shared" / "check_gates.py"
CHAIN_GRAPH = REPO_ROOT / "skills" / "chain-weaver" / "scripts" / "chain_graph.py"
VARIANT_HELPER = REPO_ROOT / "skills" / "patch-variant-hunter" / "scripts" / "variant_helper.py"
VALIDATE_FINDING = REPO_ROOT / "shared" / "validate_finding.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_polyglot_workspace(ws: Path) -> None:
    _write(
        ws / "src" / "routes.py",
        (
            "import subprocess\n"
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "def list_users(name, db):\n"
            '    db.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n'
            "    subprocess.run(\n"
            '        f"echo {name}",\n'
            "        shell=True,\n"
            "    )\n"
        ),
    )
    _write(
        ws / "web" / "Widget.tsx",
        (
            'import React from "react";\n'
            "// decoys should be ignored: dangerouslySetInnerHTML={}\n"
            "/* block comment: element.innerHTML = userInput; */\n"
            "export function Widget(props: any) {\n"
            '  window.parent.postMessage(props.msg, "*");\n'
            "  return <div dangerouslySetInnerHTML={{ __html: props.html }} />;\n"
            "}\n"
        ),
    )
    _write(
        ws / "web" / "js" / "client.js",
        (
            "export function loadData(text, pattern) {\n"
            "  const m = /foo/.exec(text);\n"
            "  const m2 = pattern.exec(text);\n"
            "  fetch('/api/status');\n"
            "  return [m, m2];\n"
            "}\n"
        ),
    )
    _write(
        ws / "src" / "app_test.js",
        "export function helper(cmd) { return child_process.exec(cmd); }\n",
    )
    _write(
        ws / "pkg" / "helper.go",
        (
            "package pkg\n"
            'import ("io"; "os/exec")\n'
            "// legacy: legacySinkCall(input)\n"
            "func RealHandler(input string) {\n"
            "    legacySinkCall(input)\n"
            '    exec.Command("sh", "-c", input)\n'
            "    _, _ = io.ReadAll(nil)\n"
            "}\n"
            "func CommentOnlyHandler() {\n"
            "    // legacySinkCall(ignored)\n"
            "}\n"
        ),
    )
    _write(
        ws / ".github" / "workflows" / "pr.yml",
        (
            "name: pr-check\n"
            "on: [pull_request_target]\n"
            "jobs:\n"
            "  check:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            '      - run: echo "${{ github.event.issue.title }}"\n'
        ),
    )
    _write(
        ws / "Dockerfile",
        "FROM python:3.12-slim\nWORKDIR /app\nCMD [\"python\", \"src/routes.py\"]\n",
    )


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    ws = TMP_DIR / "polyglot_app"
    audit_dir = TMP_DIR / "audit_state"
    audit_dir.mkdir(parents=True, exist_ok=True)

    try:
        _build_polyglot_workspace(ws)

        # 1. target_profiler detects all archetypes and emits ordered_commands
        plan_path = audit_dir / "audit-plan.json"
        pr = _run([sys.executable, str(PROFILER), "--repo", str(ws), "--out", str(plan_path)])
        assert pr.returncode == 0, f"profiler failed: {pr.stdout}{pr.stderr}"
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        for arch in ("python-web", "js-ts-web", "cicd-iac", "systems-native"):
            assert arch in plan["archetypes"], f"Missing archetype {arch!r} in {plan['archetypes']}"
        assert plan["ordered_commands"] and all("command" in c for c in plan["ordered_commands"])
        results.append(("PASS", "target_profiler detected python-web, js-ts-web, cicd-iac, systems-native"))

        # 2. scan_rules flags real bugs across all 4 stacks and skips comment decoys
        cands_path = audit_dir / "candidates.json"
        cards_path = audit_dir / "triage-cards.json"
        sr = _run(
            [
                sys.executable,
                str(SCAN_RULES),
                "--repo",
                str(ws),
                "--packs",
                "auto",
                "--plan",
                str(plan_path),
                "--out",
                str(cands_path),
                "--emit-cards",
                str(cards_path),
            ]
        )
        assert sr.returncode == 0, f"scan_rules failed: {sr.stdout}{sr.stderr}"
        cands = json.loads(cands_path.read_text(encoding="utf-8"))["candidates"]
        rule_ids = {c["rule_id"] for c in cands}
        for expected in ("WEB-SQL-001", "WEB-CMD-001", "JS-XSS-001", "JS-POSTMSG-001", "CI-PRT-001", "CI-EXPR-001", "IAC-DOCKER-ROOT-001", "SYS-GO-CMD-001", "SYS-GO-READ-001"):
            assert expected in rule_ids, f"Missing rule {expected!r} in {sorted(rule_ids)}"
        # Ensure RegExp.exec() and frontend fetch() do NOT false-positive
        client_hits = [c["rule_id"] for c in cands if c["file"] == "web/js/client.js"]
        assert "JS-CMD-001" not in client_hits, f"RegExp.exec() falsely triggered JS-CMD-001: {client_hits}"
        assert "WEB-SSRF-001" not in client_hits, f"Frontend fetch() falsely triggered WEB-SSRF-001: {client_hits}"
        # Ensure *_test.js is skipped by default
        assert not any(c["file"] == "src/app_test.js" for c in cands), "src/app_test.js should be skipped by default"
        assert "systems_go_rust" in plan["selected_rule_packs"], f"Expected systems_go_rust in {plan['selected_rule_packs']}"
        # Ensure multi-line WEB-CMD-001 reports exact start/end span (lines 6-9)
        cmd_hits = [c for c in cands if c["rule_id"] == "WEB-CMD-001"]
        assert len(cmd_hits) == 1 and cmd_hits[0]["line_end"] > cmd_hits[0]["line_start"], (
            f"Expected multi-line WEB-CMD-001 hit, got {cmd_hits}"
        )
        # Ensure comment decoys in Widget.tsx lines 2 and 3 were skipped
        widget_lines = [c["line_start"] for c in cands if c["file"] == "web/Widget.tsx"]
        assert 2 not in widget_lines and 3 not in widget_lines, f"Comment decoy matched: {widget_lines}"
        results.append(("PASS", "scan_rules flagged Python/JS/CI/Dockerfile rules and ignored JS comment decoys"))

        # 3. triage_queue init -> 1-card next -> vague-reason rejection -> bad-tag difflib suggestion -> pause/resume -> export
        init_proc = _run([sys.executable, str(TRIAGE_QUEUE), "init", "--cards", str(cards_path), "--state-dir", str(audit_dir)])
        assert init_proc.returncode == 0, init_proc.stderr

        # Gate must BLOCK while pending > 0
        g_block = _run([sys.executable, str(CHECK_GATES), "--stage", "triage", "--dir", str(audit_dir)])
        assert g_block.returncode == 1, "check_gates triage must fail while pending > 0"
        results.append(("PASS", "check_gates --stage triage blocked while cards were pending"))

        first_card = json.loads(_run([sys.executable, str(TRIAGE_QUEUE), "next", "--state-dir", str(audit_dir)]).stdout)
        assert first_card["done"] is False and "record_command" in first_card

        # Reject vague reason (< 15 chars)
        vague = _run(
            [
                sys.executable,
                str(TRIAGE_QUEUE),
                "record",
                "--state-dir",
                str(audit_dir),
                "--card-id",
                first_card["card_id"],
                "--verdict",
                "CONFIRMED_LEAD",
                "--reason",
                "looks bad",
            ]
        )
        assert vague.returncode == 1 and "too short" in vague.stderr

        # Reject bad capability tag with difflib suggestion
        bad_tag = _run(
            [
                sys.executable,
                str(TRIAGE_QUEUE),
                "record",
                "--state-dir",
                str(audit_dir),
                "--card-id",
                first_card["card_id"],
                "--verdict",
                "CONFIRMED_LEAD",
                "--reason",
                "Verified real finding in isolated handler context.",
                "--provides",
                "leak_token",
            ]
        )
        assert bad_tag.returncode == 1 and "Did you mean:" in bad_tag.stderr and "leak_session_token" in bad_tag.stderr
        results.append(("PASS", "triage_queue rejected vague reason and suggested canonical tag via difflib"))

        # Drain queue with mix of CONFIRMED_LEAD, FALSE_POSITIVE, ESCALATE_TO_LARGE_MODEL
        verdicts_used = []
        idx = 0
        while True:
            nxt = json.loads(_run([sys.executable, str(TRIAGE_QUEUE), "next", "--state-dir", str(audit_dir)]).stdout)
            if nxt.get("done"):
                break
            if idx == 0:
                v = "CONFIRMED_LEAD"
            elif idx == 1:
                v = "FALSE_POSITIVE"
            elif idx == 2:
                v = "ESCALATE_TO_LARGE_MODEL"
            else:
                v = "CONFIRMED_LEAD"
            rec = _run(
                [
                    sys.executable,
                    str(TRIAGE_QUEUE),
                    "record",
                    "--state-dir",
                    str(audit_dir),
                    "--card-id",
                    nxt["card_id"],
                    "--verdict",
                    v,
                    "--reason",
                    f"Triaged deterministically in parity eval step {idx + 1}.",
                ]
            )
            assert rec.returncode == 0, rec.stderr
            verdicts_used.append(v)
            idx += 1

        # Confirm status resume & FALSE_POSITIVE added to known-findings.json
        status = json.loads(_run([sys.executable, str(TRIAGE_QUEUE), "status", "--state-dir", str(audit_dir)]).stdout)
        assert status["pending"] == 0 and status["escalated_count"] == 1
        known = json.loads((audit_dir / "known-findings.json").read_text(encoding="utf-8"))
        assert len(known["fingerprints"]) == 1

        # Gate must PASS now that pending == 0
        g_pass = _run([sys.executable, str(CHECK_GATES), "--stage", "triage", "--dir", str(audit_dir)])
        assert g_pass.returncode == 0, f"check_gates triage failed: {g_pass.stderr}"

        # Export & validate findings
        f_out = audit_dir / "findings-triaged.json"
        p_out = audit_dir / "primitives.json"
        e_out = audit_dir / "escalations.json"
        exp = _run(
            [
                sys.executable,
                str(TRIAGE_QUEUE),
                "export",
                "--state-dir",
                str(audit_dir),
                "--out-findings",
                str(f_out),
                "--out-primitives",
                str(p_out),
                "--out-escalations",
                str(e_out),
            ]
        )
        assert exp.returncode == 0, exp.stderr
        assert _run([sys.executable, str(VALIDATE_FINDING), str(f_out)]).returncode == 0
        exported_findings = json.loads(f_out.read_text(encoding="utf-8"))
        assert all(f["target"]["repo"] == "polyglot_app" for f in exported_findings), (
            f"Expected target.repo='polyglot_app', got {[f['target']['repo'] for f in exported_findings]}"
        )
        assert len(json.loads(e_out.read_text(encoding="utf-8"))) == 1
        results.append(("PASS", "triage_queue drained queue, updated known-findings.json, passed gate, and exported valid findings"))

        # 4. chain_graph.py --strict-tags rejects typo with difflib suggestion
        typo_prims = TMP_DIR / "typo_prims.json"
        typo_prims.write_text(
            json.dumps(
                [
                    {
                        "id": "T-1",
                        "title": "Typo test",
                        "requires": [],
                        "provides": ["leak_token"],
                        "base_severity": "low",
                        "target": {"repo": "acme/test", "commit": "", "file": "a.py", "line_start": 1, "line_end": 1, "symbol": None},
                        "evidence": {"summary": "test", "repro_command": None, "observed_output": None, "patch_reference": None},
                    }
                ],
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        tg = _run([sys.executable, str(CHAIN_GRAPH), "--input", str(typo_prims), "--strict-tags"])
        assert tg.returncode == 1 and "leak_session_token" in tg.stderr, f"Expected typo suggestion, got: {tg.stderr}"
        results.append(("PASS", "chain_graph.py --strict-tags rejected typo with difflib suggestion"))

        # 5. variant_helper.py --strip-comments ignores Go comment decoy and catches real call
        v_out = TMP_DIR / "go_variants.json"
        vh = _run(
            [
                sys.executable,
                str(VARIANT_HELPER),
                "scan-siblings",
                "--repo",
                str(ws),
                "--pattern",
                "legacySinkCall",
                "--strip-comments",
                "--out",
                str(v_out),
            ]
        )
        assert vh.returncode == 0, vh.stderr
        go_cands = [c for c in json.loads(v_out.read_text(encoding="utf-8"))["candidates"] if c["file"] == "pkg/helper.go"]
        assert len(go_cands) == 1 and go_cands[0]["line_start"] == 5, f"Unexpected Go candidates: {go_cands}"
        results.append(("PASS", "variant_helper.py --strip-comments ignored Go comments and caught line 5 call"))

        # 6. Structured capability & detection parity matrix (derived live from rule packs and MCP server)
        packs_dir = REPO_ROOT / "shared" / "rule_packs"
        pack_counts = {
            pf.stem: len(json.loads(pf.read_text(encoding="utf-8")))
            for pf in sorted(packs_dir.glob("*.json"))
        }
        mcp_text = (REPO_ROOT / "shared" / "mcp_server.py").read_text(encoding="utf-8")
        has_aibom = (REPO_ROOT / "shared" / "generate_aibom.py").is_file()
        has_cbom = (REPO_ROOT / "shared" / "generate_cbom.py").is_file()
        parity_matrix = {
            "traditional_sast_equivalent": {
                "web_api": pack_counts.get("web_api", 0),
                "js_ts_frontend": pack_counts.get("js_ts_frontend", 0),
                "systems_go_rust": pack_counts.get("systems_go_rust", 0),
                "c_ffi_memory": pack_counts.get("c_ffi_memory", 0),
                "cicd_iac": pack_counts.get("cicd_iac", 0),
                "cli_parsers": pack_counts.get("cli_parsers", 0),
            },
            "unique_ai_agentic_coverage": {
                "agent_supply_chain": pack_counts.get("agent_supply_chain", 0),
                "agentic_code": pack_counts.get("agentic_code", 0),
                "mcp_poisoning_audit": "audit_mcp_tools" in mcp_text,
                "aibom_cyclonedx_1_7": has_aibom,
                "cbom_pqc_readiness": has_cbom,
            },
        }
        assert all(v >= 15 for k, v in parity_matrix["traditional_sast_equivalent"].items() if k in ("js_ts_frontend", "cicd_iac", "cli_parsers")), parity_matrix
        assert parity_matrix["unique_ai_agentic_coverage"]["agent_supply_chain"] >= 15, parity_matrix
        assert parity_matrix["unique_ai_agentic_coverage"]["mcp_poisoning_audit"] is True
        assert parity_matrix["unique_ai_agentic_coverage"]["aibom_cyclonedx_1_7"] is True
        assert parity_matrix["unique_ai_agentic_coverage"]["cbom_pqc_readiness"] is True
        matrix_out = Path(__file__).resolve().parent / ".tmp" / "parity_matrix.json"
        matrix_out.write_text(json.dumps(parity_matrix, indent=2) + "\n", encoding="utf-8")
        results.append((
            "PASS",
            f"parity matrix verified (trad={sum(parity_matrix['traditional_sast_equivalent'].values())} rules, "
            f"ai_agentic={pack_counts.get('agent_supply_chain', 0) + pack_counts.get('agentic_code', 0)} rules + MCP/AIBOM/CBOM)",
        ))

        for status_lbl, msg in results:
            print(f"{status_lbl}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())
