#!/usr/bin/env python3
"""Paired vulnerable vs. patched regression matrix across 100% of shared/rule_packs/*.json."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RULE_PACKS_DIR = REPO_ROOT / "shared" / "rule_packs"
FIXTURES_DIR = REPO_ROOT / "evals" / "fixtures"
SCAN_RULES = REPO_ROOT / "shared" / "scan_rules.py"


def _scan_single_fixture(pack_name: str, fixture_path: Path) -> set[str]:
    """Run scan_rules.py against a single fixture file inside an isolated temp dir."""
    with tempfile.TemporaryDirectory(prefix="appsec-reg-") as tmp:
        tmp_dir = Path(tmp)
        repo_dir = tmp_dir / "repo"
        repo_dir.mkdir(parents=True, exist_ok=True)

        # Preserve Dockerfile glob matching for *.Dockerfile fixtures
        if fixture_path.suffix.lower() == ".dockerfile":
            dest_name = "Dockerfile"
        else:
            dest_name = fixture_path.name
        shutil.copyfile(fixture_path, repo_dir / dest_name)

        out_json = tmp_dir / "out.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCAN_RULES),
                "--repo",
                str(repo_dir),
                "--packs",
                pack_name,
                "--include-tests",
                "--out",
                str(out_json),
            ],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"scan_rules failed on {fixture_path}: {proc.stderr.strip() or proc.stdout.strip()}"
            )
        data = json.loads(out_json.read_text(encoding="utf-8"))
        return {c["rule_id"] for c in data.get("candidates", [])}


def main() -> int:
    pack_files = sorted(RULE_PACKS_DIR.glob("*.json"))
    if not pack_files:
        print("FAIL: no rule packs found", file=sys.stderr)
        return 1

    tp = 0
    fn = 0
    fp = 0
    tn = 0
    total_rules = 0
    missing: list[str] = []
    failures: list[tuple[str, str, str, list[str]]] = []

    for pack_file in pack_files:
        pack_name = pack_file.stem
        rules = json.loads(pack_file.read_text(encoding="utf-8"))
        for rule in rules:
            total_rules += 1
            rule_id = rule["id"]
            rule_dir = FIXTURES_DIR / pack_name / rule_id
            vuln_files = sorted(rule_dir.glob("vulnerable.*")) if rule_dir.is_dir() else []
            patch_files = sorted(rule_dir.glob("patched.*")) if rule_dir.is_dir() else []

            if not vuln_files or not patch_files:
                missing.append(f"{pack_name}/{rule_id} (vuln={len(vuln_files)}, patched={len(patch_files)})")
                continue

            vuln_path = vuln_files[0]
            patch_path = patch_files[0]

            vuln_hits = _scan_single_fixture(pack_name, vuln_path)
            if rule_id in vuln_hits:
                tp += 1
            else:
                fn += 1
                failures.append((pack_name, rule_id, vuln_path.relative_to(REPO_ROOT).as_posix(), sorted(vuln_hits)))

            patch_hits = _scan_single_fixture(pack_name, patch_path)
            if rule_id not in patch_hits:
                tn += 1
            else:
                fp += 1
                failures.append((pack_name, rule_id, patch_path.relative_to(REPO_ROOT).as_posix(), sorted(patch_hits)))

    if missing:
        print(f"FAIL: missing regression fixtures for {len(missing)} rule(s):", file=sys.stderr)
        for item in missing:
            print(f"  - {item}", file=sys.stderr)
        return 1

    recall = (tp / (tp + fn)) * 100.0 if (tp + fn) else 0.0
    precision = (tp / (tp + fp)) * 100.0 if (tp + fp) else 0.0

    print(
        f"REGRESSION_MATRIX: packs={len(pack_files)} rules={total_rules} "
        f"TP={tp} FN={fn} FP={fp} TN={tn} Recall={recall:.1f}% Precision={precision:.1f}%"
    )

    if failures:
        print(f"FAIL: {len(failures)} regression failure(s):", file=sys.stderr)
        for pack_name, rule_id, rel_path, observed in failures:
            print(f"  - ({pack_name}, {rule_id}, {rel_path}, observed={observed})", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
