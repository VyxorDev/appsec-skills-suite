#!/usr/bin/env python3
"""3-file regression matrix (vulnerable=TP, patched=TN, benign_edge=TN) across 100% of rule packs."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RULE_PACKS_DIR = REPO_ROOT / "shared" / "rule_packs"
FIXTURES_DIR = REPO_ROOT / "evals" / "fixtures"

SHARED_DIR = REPO_ROOT / "shared"
if str(SHARED_DIR) not in sys.path:
    sys.path.insert(0, str(SHARED_DIR))

from scanner import _load_rule_packs, scan_repo  # noqa: E402


def _dest_rel_for_fixture(pack_name: str, fixture_path: Path) -> str:
    suffix = fixture_path.suffix.lower()
    if suffix == ".dockerfile":
        return "Dockerfile"
    if suffix == ".cursorrules":
        return ".cursorrules"
    if pack_name == "cicd_iac" and suffix in (".yml", ".yaml"):
        return f".github/workflows/{fixture_path.name}"
    return fixture_path.name


def _scan_single_fixture(pack_name: str, rules: list[dict], fixture_path: Path) -> set[str]:
    """Run scanner directly against a single fixture file inside an isolated temp dir."""
    with tempfile.TemporaryDirectory(prefix="appsec-reg-") as tmp:
        repo_dir = Path(tmp) / "repo"
        rel = _dest_rel_for_fixture(pack_name, fixture_path)
        dest = repo_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(fixture_path, dest)
        candidates, _ = scan_repo(repo_dir, "fixture", [rel], rules, set(), include_tests=True)
        return {c["rule_id"] for c in candidates}


def main() -> int:
    pack_files = sorted(RULE_PACKS_DIR.glob("*.json"))
    if not pack_files:
        print("FAIL: no rule packs found", file=sys.stderr)
        return 1

    tp = fn = fp = tn = benign_tn = benign_fp = total_rules = 0
    missing: list[str] = []
    failures: list[tuple[str, str, str, str, list[str]]] = []

    for pack_file in pack_files:
        pack_name = pack_file.stem
        rules_raw = json.loads(pack_file.read_text(encoding="utf-8"))
        compiled = _load_rule_packs(pack_name, None)
        for rule in rules_raw:
            total_rules += 1
            rule_id = rule["id"]
            rule_dir = FIXTURES_DIR / pack_name / rule_id
            vuln_files = sorted(rule_dir.glob("vulnerable.*")) if rule_dir.is_dir() else []
            patch_files = sorted(rule_dir.glob("patched.*")) if rule_dir.is_dir() else []
            benign_files = sorted(rule_dir.glob("benign_edge.*")) if rule_dir.is_dir() else []

            if not vuln_files or not patch_files or not benign_files:
                missing.append(
                    f"{pack_name}/{rule_id} (vuln={len(vuln_files)}, patched={len(patch_files)}, benign_edge={len(benign_files)})"
                )
                continue

            vuln_path, patch_path, benign_path = vuln_files[0], patch_files[0], benign_files[0]

            vuln_hits = _scan_single_fixture(pack_name, compiled, vuln_path)
            if rule_id in vuln_hits:
                tp += 1
            else:
                fn += 1
                failures.append((pack_name, rule_id, "vulnerable", vuln_path.relative_to(REPO_ROOT).as_posix(), sorted(vuln_hits)))

            patch_hits = _scan_single_fixture(pack_name, compiled, patch_path)
            if rule_id not in patch_hits:
                tn += 1
            else:
                fp += 1
                failures.append((pack_name, rule_id, "patched", patch_path.relative_to(REPO_ROOT).as_posix(), sorted(patch_hits)))

            benign_hits = _scan_single_fixture(pack_name, compiled, benign_path)
            if rule_id not in benign_hits:
                benign_tn += 1
            else:
                benign_fp += 1
                failures.append((pack_name, rule_id, "benign_edge", benign_path.relative_to(REPO_ROOT).as_posix(), sorted(benign_hits)))

    if missing:
        print(f"FAIL: missing 3-file regression fixtures for {len(missing)} rule(s):", file=sys.stderr)
        for item in missing:
            print(f"  - {item}", file=sys.stderr)
        return 1

    total_fp = fp + benign_fp
    total_tn = tn + benign_tn
    recall = (tp / (tp + fn)) * 100.0 if (tp + fn) else 0.0
    precision = (tp / (tp + total_fp)) * 100.0 if (tp + total_fp) else 0.0

    print(
        f"REGRESSION_MATRIX: packs={len(pack_files)} rules={total_rules} fixtures={total_rules * 3} "
        f"TP={tp} FN={fn} FP={total_fp} (patched_FP={fp}, benign_FP={benign_fp}) "
        f"TN={total_tn} (patched_TN={tn}, benign_TN={benign_tn}) "
        f"Recall={recall:.1f}% Precision={precision:.1f}%"
    )

    if failures:
        print(f"FAIL: {len(failures)} regression failure(s):", file=sys.stderr)
        for pack_name, rule_id, kind, rel_path, observed in failures:
            print(f"  - ({pack_name}, {rule_id}, {kind}, {rel_path}, observed={observed})", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
