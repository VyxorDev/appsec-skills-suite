#!/usr/bin/env python3
"""Eval suite for shared/policy_loader.py and rich SARIF 2.1.0 automationDetails/help."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCAN_RULES = REPO_ROOT / "shared" / "scan_rules.py"
POLICY_LOADER = REPO_ROOT / "shared" / "policy_loader.py"
EXPORT_SARIF = REPO_ROOT / "shared" / "export_sarif.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-policy-"))
    try:
        repo = tmp / "repo"
        (repo / "generated").mkdir(parents=True)
        (repo / "app.py").write_text(
            'url = "https://internal.corp.local/admin"\n'
            'def f(db, n):\n'
            '    db.execute(f"SELECT {n}")\n',
            encoding="utf-8",
        )
        (repo / "generated" / "gen.py").write_text('url = "https://internal.corp.local/gen"\n', encoding="utf-8")
        (repo / ".appsec.toml").write_text(
            '[scan]\n'
            'exclude_paths = ["generated/**"]\n'
            'fail_on = "high"\n\n'
            '[severity_overrides]\n'
            '"WEB-SQL-001" = "low"\n\n'
            '[[custom_rules]]\n'
            'id = "ORG-CUSTOM-001"\n'
            'title = "Disallowed internal endpoint"\n'
            'severity = "high"\n'
            'cwe = "CWE-200"\n'
            'owasp_agentic = "ASI04"\n'
            'globs = ["*.py"]\n'
            'regex = "internal\\\\.corp\\\\.local"\n'
            'remediation = "Route through API gateway."\n',
            encoding="utf-8",
        )

        out_json = tmp / "scan.json"
        p = _run([sys.executable, str(SCAN_RULES), "--repo", str(repo), "--packs", "web_api", "--out", str(out_json)])
        assert p.returncode == 2, f"Expected exit 2 from policy fail_on=high, got {p.returncode}: {p.stderr}"
        cands = json.loads(out_json.read_text(encoding="utf-8"))["candidates"]
        by_rule = {(c["rule_id"], c["file"]): c["severity"] for c in cands}
        assert ("ORG-CUSTOM-001", "app.py") in by_rule and by_rule[("ORG-CUSTOM-001", "app.py")] == "high", by_rule
        assert ("ORG-CUSTOM-001", "generated/gen.py") not in by_rule, "exclude_paths failed"
        assert by_rule[("WEB-SQL-001", "app.py")] == "low", "severity_override failed"

        # Invalid regex rejected cleanly
        bad_pol = tmp / "bad.toml"
        bad_pol.write_text(
            '[[custom_rules]]\nid = "BAD-1"\ntitle = "bad"\nseverity = "high"\nregex = "[unclosed"\n',
            encoding="utf-8",
        )
        pb = _run([sys.executable, str(POLICY_LOADER), "--policy", str(bad_pol)])
        assert pb.returncode == 1 and "invalid regex" in pb.stderr.lower(), pb.stderr

        # Rich SARIF automationDetails.id + help.markdown + tags
        finding_in = tmp / "finding.json"
        finding_in.write_text(
            json.dumps(
                [
                    {
                        "schema_version": "0.1.0",
                        "id": "F-1",
                        "title": "Test",
                        "skill_source": "scan-rules",
                        "category": "command-injection",
                        "severity": "high",
                        "confidence": "high",
                        "status": "verified",
                        "cwe": "CWE-78",
                        "owasp_agentic": "ASI05",
                        "remediation": "Use shell=False.",
                        "target": {"repo": "demo", "commit": "", "file": "app.py", "line_start": 1, "line_end": 1, "symbol": None},
                        "evidence": {"summary": "bad", "repro_command": None, "observed_output": None, "patch_reference": None},
                        "chain_links": [],
                        "scrubbed": True,
                    }
                ]
            ),
            encoding="utf-8",
        )
        sarif_out = tmp / "out.sarif"
        ps = _run([sys.executable, str(EXPORT_SARIF), "--input", str(finding_in), "--output", str(sarif_out), "--category", "appsec-matrix-py311"])
        assert ps.returncode == 0, ps.stderr
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        run0 = sarif["runs"][0]
        assert run0["automationDetails"]["id"] == "appsec-matrix-py311/", run0.get("automationDetails")
        rule0 = run0["tool"]["driver"]["rules"][0]
        assert "Use shell=False." in rule0["help"]["markdown"]
        assert "external/cwe/cwe-78" in rule0["properties"]["tags"]
        assert "owasp/agentic/ASI05" in rule0["properties"]["tags"]

        print("PASS: .appsec.toml policy (custom rule, override, exclude_paths, fail_on, bad regex rejection) verified")
        print("PASS: rich SARIF 2.1.0 (automationDetails.id, help.markdown, CWE/ASI tags) verified")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
