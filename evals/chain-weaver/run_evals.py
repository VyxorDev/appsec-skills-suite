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
SKILL_MD = SKILL_DIR / "SKILL.md"
CHAIN_GRAPH = SKILL_DIR / "scripts" / "chain_graph.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
FIXTURE = Path(__file__).resolve().parent / "sample_primitives.json"
TMP_DIR = Path(__file__).resolve().parent / ".tmp"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def _check_frontmatter(skill_md: Path) -> None:
    content = skill_md.read_text(encoding="utf-8")
    lines = content.splitlines()
    assert len(lines) < 200, f"SKILL.md has {len(lines)} lines (must be < 200)"
    assert lines and lines[0].strip() == "---", "SKILL.md missing opening YAML frontmatter delimiter"
    try:
        end_idx = lines.index("---", 1)
    except ValueError as exc:
        raise AssertionError("SKILL.md missing closing YAML frontmatter delimiter") from exc

    fm_lines = lines[1:end_idx]
    fm_keys: dict[str, str] = {}
    for line in fm_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        assert ":" in stripped, f"Malformed frontmatter line: {line!r}"
        key, value = stripped.split(":", 1)
        fm_keys[key.strip()] = value.strip()

    assert fm_keys.get("name") == "chain-weaver", f"Unexpected frontmatter name: {fm_keys.get('name')!r}"
    assert fm_keys.get("description"), "Frontmatter description must be non-empty"


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    try:
        chains_path = TMP_DIR / "chains.json"
        findings_path = TMP_DIR / "findings.json"

        # 1. Run chain discovery + emit findings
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

        # 2. Exact 3-hop chain discovered (F-01 -> F-02 -> F-03)
        step_lists = [c["steps"] for c in chains]
        assert step_lists == [["F-01", "F-02", "F-03"]], f"Unexpected chains: {step_lists}"
        assert chains[0]["escalated_severity"] == "critical", (
            f"Expected critical escalated severity, got {chains[0]['escalated_severity']!r}"
        )
        results.append(("PASS", "Discovered exact 3-hop chain F-01 -> F-02 -> F-03 (critical)"))

        # 3. Dead-end F-04 excluded
        all_nodes = {nid for steps in step_lists for nid in steps}
        assert "F-04" not in all_nodes, "Dead-end F-04 appeared in discovered chains"
        results.append(("PASS", "Isolated dead-end F-04 excluded from chains"))

        # 4. Cyclic nodes F-05 <-> F-06 handled safely without crashing or repeating nodes
        for steps in step_lists:
            assert len(steps) == len(set(steps)), f"Repeated node in path: {steps}"
        assert "F-05" not in all_nodes and "F-06" not in all_nodes, (
            f"Non-escalating cycle leaked into chains: {step_lists}"
        )
        results.append(("PASS", "Cyclic primitives F-05 <-> F-06 terminated cleanly without repeats"))

        # 5. Emitted findings pass schema validator and preserve chain_links
        val_proc = _run([sys.executable, str(VALIDATOR), str(findings_path)])
        assert val_proc.returncode == 0, (
            f"validate_finding.py failed ({val_proc.returncode}): {val_proc.stdout}{val_proc.stderr}"
        )
        findings = json.loads(findings_path.read_text(encoding="utf-8"))
        assert len(findings) == 1, f"Expected 1 emitted finding, got {len(findings)}"
        assert findings[0]["chain_links"] == ["F-01", "F-02", "F-03"], (
            f"chain_links mismatch: {findings[0]['chain_links']}"
        )
        assert findings[0]["status"] == "lead", f"Expected lead status, got {findings[0]['status']!r}"
        assert findings[0]["skill_source"] == "chain-weaver"
        assert findings[0]["category"] == "exploit-chain"
        results.append(("PASS", "Emitted findings pass validate_finding.py (exit 0) with exact chain_links"))

        # 6. Mermaid output check
        mer_proc = _run(
            [
                sys.executable,
                str(CHAIN_GRAPH),
                "--input",
                str(FIXTURE),
                "--max-depth",
                "4",
                "--mermaid",
            ]
        )
        assert mer_proc.returncode == 0, f"chain_graph.py --mermaid failed: {mer_proc.stderr}"
        mer_out = mer_proc.stdout.strip()
        assert mer_out.startswith(("flowchart LR", "graph LR")), (
            f"Unexpected Mermaid header: {mer_out.splitlines()[:1]}"
        )
        assert "F_01" in mer_out and "F_02" in mer_out and "F_03" in mer_out
        assert "-->|" in mer_out
        results.append(("PASS", "Mermaid output starts with flowchart LR and renders chain edges"))

        # 7. SKILL.md length & frontmatter check
        _check_frontmatter(SKILL_MD)
        line_count = len(SKILL_MD.read_text(encoding="utf-8").splitlines())
        results.append(("PASS", f"SKILL.md valid frontmatter (name, description) and {line_count} lines (< 200)"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())
