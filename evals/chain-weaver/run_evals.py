#!/usr/bin/env python3
"""Automated eval suite for skills/chain-weaver."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skills" / "chain-weaver"
CHAIN_GRAPH = SKILL_DIR / "scripts" / "chain_graph.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
SKILL_VALIDATOR = REPO_ROOT / "shared" / "validate_skill.py"
FIXTURE = Path(__file__).resolve().parent / "sample_primitives.json"
TMP_DIR = Path(__file__).resolve().parent / ".tmp"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def _gadget_and_primitives() -> list[dict]:
    base_target = {
        "repo": "acme/portal",
        "commit": "2222222222222222222222222222222222222222",
        "file": "src/service.py",
        "line_start": 10,
        "line_end": 20,
        "symbol": "handler",
    }
    base_ev = {
        "summary": "Synthetic gadget/AND eval node.",
        "repro_command": None,
        "observed_output": None,
        "patch_reference": None,
    }
    return [
        {
            "id": "V-01",
            "title": "Low info leak yields cap_a",
            "node_type": "vulnerability",
            "requires": [],
            "provides": ["cap_a"],
            "base_severity": "low",
            "boundary_from": "anonymous",
            "boundary_to": "authenticated_user",
            "target": dict(base_target, file="src/step1.py"),
            "evidence": dict(base_ev),
        },
        {
            "id": "G-01",
            "title": "Intended webhook helper bridges cap_a to cap_b",
            "node_type": "gadget",
            "requires": ["cap_a"],
            "provides": ["cap_b"],
            "base_severity": "info",
            "boundary_from": "authenticated_user",
            "boundary_to": "internal_service",
            "target": dict(base_target, file="src/gadget.py"),
            "evidence": dict(base_ev),
        },
        {
            "id": "V-02",
            "title": "Multi-precondition admin action needing cap_a AND cap_b",
            "node_type": "vulnerability",
            "requires": ["cap_a", "cap_b"],
            "provides": ["privilege_escalation"],
            "base_severity": "high",
            "boundary_from": "internal_service",
            "boundary_to": "admin_plane",
            "target": dict(base_target, file="src/admin.py"),
            "evidence": dict(base_ev),
        },
        {
            "id": "V-03",
            "title": "Needs cap_b AND unmet precondition",
            "node_type": "vulnerability",
            "requires": ["cap_b", "unmet_precondition"],
            "provides": ["rce"],
            "base_severity": "high",
            "boundary_from": "internal_service",
            "boundary_to": "system",
            "target": dict(base_target, file="src/exec.py"),
            "evidence": dict(base_ev),
        },
    ]


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    try:
        chains_path = TMP_DIR / "chains.json"
        findings_path = TMP_DIR / "findings.json"

        # 1. Regression: 3-hop chain, dead-end exclusion, cycle safety
        proc = _run(
            [
                sys.executable,
                str(CHAIN_GRAPH),
                "--input",
                str(FIXTURE),
                "--output",
                str(chains_path),
                "--emit-findings",
                str(findings_path),
                "--max-depth",
                "4",
                "--scrubbed",
            ]
        )
        assert proc.returncode == 0, f"chain_graph.py failed ({proc.returncode}): {proc.stderr}"
        data = json.loads(chains_path.read_text(encoding="utf-8"))
        chains = data["chains"]
        step_lists = [c["steps"] for c in chains]
        assert step_lists == [["F-01", "F-02", "F-03"]], f"Unexpected chains: {step_lists}"
        assert chains[0]["escalated_severity"] == "critical"
        assert chains[0]["entry_assumptions"] == []
        results.append(("PASS", "Regression: exact 3-hop chain F-01 -> F-02 -> F-03 (critical)"))

        all_nodes = {nid for steps in step_lists for nid in steps}
        assert "F-04" not in all_nodes
        assert "F-05" not in all_nodes and "F-06" not in all_nodes
        results.append(("PASS", "Regression: dead-end F-04 and cycle F-05<->F-06 handled cleanly"))

        # 2. Emitted findings validate
        val_proc = _run([sys.executable, str(VALIDATOR), str(findings_path)])
        assert val_proc.returncode == 0, f"validate_finding.py failed: {val_proc.stdout}{val_proc.stderr}"
        findings = json.loads(findings_path.read_text(encoding="utf-8"))
        assert findings[0]["chain_links"] == ["F-01", "F-02", "F-03"]
        results.append(("PASS", "Emitted findings pass validate_finding.py (exit 0) with exact chain_links"))

        # 3. Gadget + cumulative AND + entry_assumptions + --strict-and
        gadget_in = TMP_DIR / "gadget_primitives.json"
        gadget_default = TMP_DIR / "gadget_default.json"
        gadget_findings = TMP_DIR / "gadget_findings.json"
        gadget_strict = TMP_DIR / "gadget_strict.json"
        gadget_in.write_text(json.dumps(_gadget_and_primitives(), indent=2) + "\n", encoding="utf-8")

        g_def = _run(
            [
                sys.executable,
                str(CHAIN_GRAPH),
                "--input",
                str(gadget_in),
                "--output",
                str(gadget_default),
                "--emit-findings",
                str(gadget_findings),
                "--max-depth",
                "4",
            ]
        )
        assert g_def.returncode == 0, f"gadget default failed: {g_def.stderr}"
        g_chains = json.loads(gadget_default.read_text(encoding="utf-8"))["chains"]
        by_steps = {tuple(c["steps"]): c for c in g_chains}
        assert ("V-01", "G-01", "V-02") in by_steps, f"Missing cumulative AND chain: {list(by_steps)}"
        assert by_steps[("V-01", "G-01", "V-02")]["node_types"]["G-01"] == "gadget"
        assert by_steps[("V-01", "G-01", "V-02")]["entry_assumptions"] == []
        assert ("V-01", "G-01", "V-03") in by_steps, f"Expected assumption chain in default mode: {list(by_steps)}"
        assert by_steps[("V-01", "G-01", "V-03")]["entry_assumptions"] == ["unmet_precondition"]

        g_val = _run([sys.executable, str(VALIDATOR), str(gadget_findings)])
        assert g_val.returncode == 0, f"gadget findings invalid: {g_val.stdout}{g_val.stderr}"
        g_f = json.loads(gadget_findings.read_text(encoding="utf-8"))
        assert any("unmet_precondition" in f["evidence"]["summary"] for f in g_f)
        assert any("Gadgets: G-01" in f["evidence"]["summary"] for f in g_f)

        g_str = _run(
            [
                sys.executable,
                str(CHAIN_GRAPH),
                "--input",
                str(gadget_in),
                "--output",
                str(gadget_strict),
                "--max-depth",
                "4",
                "--strict-and",
            ]
        )
        assert g_str.returncode == 0, f"gadget strict failed: {g_str.stderr}"
        s_chains = json.loads(gadget_strict.read_text(encoding="utf-8"))["chains"]
        s_steps = [c["steps"] for c in s_chains]
        assert s_steps == [["V-01", "G-01", "V-02"]], f"Expected only fully satisfied chain under --strict-and, got {s_steps}"
        results.append(("PASS", "Gadget bridge, cumulative AND, entry_assumptions, and --strict-and verified"))

        # 4. Mermaid output
        mer_proc = _run(
            [sys.executable, str(CHAIN_GRAPH), "--input", str(FIXTURE), "--max-depth", "4", "--mermaid"]
        )
        assert mer_proc.returncode == 0 and mer_proc.stdout.strip().startswith("flowchart LR")
        results.append(("PASS", "Mermaid output starts with flowchart LR"))

        # 5. AAIF SKILL.md validation
        sv = _run([sys.executable, str(SKILL_VALIDATOR), str(SKILL_DIR)])
        assert sv.returncode == 0, f"validate_skill failed: {sv.stdout}{sv.stderr}"
        results.append(("PASS", "SKILL.md passed AAIF validation"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())
