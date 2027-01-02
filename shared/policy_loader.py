#!/usr/bin/env python3
"""Strict stdlib Policy-as-Code loader for .appsec.toml (zero external dependencies)."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path
from typing import Any

VALID_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
VALID_OWASP_AGENTIC = frozenset({f"ASI{i:02d}" for i in range(1, 11)})
VALID_FRAMEWORKS = frozenset({"owasp-agentic-2026", "nist-ai-ssdf", "all"})


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def load_policy(policy_path: Path | None) -> dict[str, Any]:
    """Load and strictly validate a .appsec.toml policy file. Returns empty defaults if missing."""
    defaults: dict[str, Any] = {
        "scan": {"exclude_paths": [], "fail_on": None},
        "baseline": {"max_age_days": None, "require_reason": False, "require_owner": False},
        "severity_overrides": {},
        "licenses": {"deny": [], "warn_unknown": True},
        "posture": {
            "max_unmitigated_critical": 0,
            "enabled_frameworks": ["owasp-agentic-2026", "nist-ai-ssdf"],
        },
        "custom_rules": [],
    }
    if policy_path is None or not policy_path.is_file():
        return defaults

    try:
        raw = tomllib.loads(policy_path.read_text(encoding="utf-8-sig"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Invalid policy TOML {policy_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Policy {policy_path} must be a TOML table.")

    # [scan]
    scan_tbl = raw.get("scan", {})
    if not isinstance(scan_tbl, dict):
        raise ValueError("Policy '[scan]' must be a table.")
    excl = scan_tbl.get("exclude_paths", [])
    if not isinstance(excl, list) or not all(isinstance(x, str) and x.strip() for x in excl):
        raise ValueError("Policy '[scan].exclude_paths' must be an array of non-empty strings.")
    fail_on = scan_tbl.get("fail_on")
    if fail_on is not None:
        if not isinstance(fail_on, str) or fail_on.lower() not in (VALID_SEVERITIES | {"none"}):
            raise ValueError(f"Policy '[scan].fail_on' has invalid severity: {fail_on!r}")
        fail_on = fail_on.lower()

    # [baseline]
    baseline_raw = raw.get("baseline", {})
    if not isinstance(baseline_raw, dict):
        raise ValueError("Policy '[baseline]' must be a table.")
    max_age_days = baseline_raw.get("max_age_days")
    if max_age_days is not None:
        if not isinstance(max_age_days, int) or isinstance(max_age_days, bool) or max_age_days < 1:
            raise ValueError("Policy '[baseline].max_age_days' must be a positive integer.")
    require_reason = baseline_raw.get("require_reason", False)
    if not isinstance(require_reason, bool):
        raise ValueError("Policy '[baseline].require_reason' must be a boolean.")
    require_owner = baseline_raw.get("require_owner", False)
    if not isinstance(require_owner, bool):
        raise ValueError("Policy '[baseline].require_owner' must be a boolean.")

    # [severity_overrides]
    overrides_raw = raw.get("severity_overrides", {})
    if not isinstance(overrides_raw, dict):
        raise ValueError("Policy '[severity_overrides]' must be a table.")
    overrides: dict[str, str] = {}
    for rid, sev in overrides_raw.items():
        if not isinstance(sev, str) or sev.lower() not in VALID_SEVERITIES:
            raise ValueError(f"Policy severity_overrides[{rid!r}] has invalid severity {sev!r} (allowed: {sorted(VALID_SEVERITIES)})")
        overrides[str(rid).strip()] = sev.lower()

    # [licenses]
    lic_raw = raw.get("licenses", {})
    if not isinstance(lic_raw, dict):
        raise ValueError("Policy '[licenses]' must be a table.")
    deny_list = lic_raw.get("deny", [])
    if not isinstance(deny_list, list) or not all(isinstance(x, str) and x.strip() for x in deny_list):
        raise ValueError("Policy '[licenses].deny' must be an array of non-empty strings.")
    warn_unknown = lic_raw.get("warn_unknown", True)
    if not isinstance(warn_unknown, bool):
        raise ValueError("Policy '[licenses].warn_unknown' must be a boolean.")

    # [posture]
    posture_raw = raw.get("posture", {})
    if not isinstance(posture_raw, dict):
        raise ValueError("Policy '[posture]' must be a table.")
    max_crit = posture_raw.get("max_unmitigated_critical", 0)
    if not isinstance(max_crit, int) or isinstance(max_crit, bool) or max_crit < 0:
        raise ValueError("Policy '[posture].max_unmitigated_critical' must be a non-negative integer.")
    en_fw = posture_raw.get("enabled_frameworks", ["owasp-agentic-2026", "nist-ai-ssdf"])
    if not isinstance(en_fw, list) or not all(isinstance(x, str) and x in VALID_FRAMEWORKS for x in en_fw):
        raise ValueError(f"Policy '[posture].enabled_frameworks' must contain only valid frameworks: {sorted(VALID_FRAMEWORKS)}")

    # [[custom_rules]]
    custom_raw = raw.get("custom_rules", [])
    if not isinstance(custom_raw, list):
        raise ValueError("Policy '[[custom_rules]]' must be an array of tables.")
    seen_ids: set[str] = set()
    custom_rules: list[dict[str, Any]] = []
    for idx, rule in enumerate(custom_raw):
        if not isinstance(rule, dict):
            raise ValueError(f"Policy custom_rules[{idx}] must be a table.")
        rid = str(rule.get("id", "")).strip()
        if not rid:
            raise ValueError(f"Policy custom_rules[{idx}] missing non-empty 'id'.")
        if rid in seen_ids:
            raise ValueError(f"Policy duplicate custom_rules id: {rid!r}")
        seen_ids.add(rid)

        title = str(rule.get("title", "")).strip()
        if not title:
            raise ValueError(f"Policy custom_rules[{rid!r}] missing non-empty 'title'.")

        sev = str(rule.get("severity", "")).lower().strip()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Policy custom_rules[{rid!r}] invalid severity {sev!r}")

        regex_str = rule.get("regex")
        if not isinstance(regex_str, str) or not regex_str:
            raise ValueError(f"Policy custom_rules[{rid!r}] missing non-empty 'regex'.")
        try:
            compiled = re.compile(regex_str, re.MULTILINE)
        except re.error as exc:
            raise ValueError(f"Policy custom_rules[{rid!r}] invalid regex {regex_str!r}: {exc}") from exc

        globs = rule.get("globs", ["*"])
        if not isinstance(globs, list) or not globs or not all(isinstance(g, str) and g.strip() for g in globs):
            raise ValueError(f"Policy custom_rules[{rid!r}] 'globs' must be a non-empty array of strings.")

        owasp_ag = rule.get("owasp_agentic")
        if owasp_ag is not None:
            if not isinstance(owasp_ag, str) or owasp_ag not in VALID_OWASP_AGENTIC:
                raise ValueError(f"Policy custom_rules[{rid!r}] invalid owasp_agentic {owasp_ag!r}")
        nist_ssdf = rule.get("nist_ai_ssdf")
        if nist_ssdf is not None and (not isinstance(nist_ssdf, str) or not nist_ssdf.strip()):
            raise ValueError(f"Policy custom_rules[{rid!r}] invalid nist_ai_ssdf {nist_ssdf!r}")

        custom_rules.append(
            {
                "id": rid,
                "title": title,
                "category": str(rule.get("category", "org-custom")).strip() or "org-custom",
                "default_severity": sev,
                "cwe": str(rule.get("cwe", "")).strip(),
                "owasp_agentic": owasp_ag or "",
                "nist_ai_ssdf": nist_ssdf.strip() if isinstance(nist_ssdf, str) else "",
                "file_globs": [g.strip() for g in globs],
                "exclude_globs": [],
                "pattern": regex_str,
                "exclude_guard": None,
                "remediation_hint": str(rule.get("remediation", "")).strip(),
                "capability_provides": [],
                "capability_requires": [],
                "triage_questions": ["Is this match an approved exception to org policy?"],
                "_pack": "policy",
                "_re": compiled,
                "_guard_re": None,
            }
        )

    return {
        "scan": {"exclude_paths": [p.replace("\\", "/") for p in excl], "fail_on": fail_on},
        "baseline": {
            "max_age_days": max_age_days,
            "require_reason": require_reason,
            "require_owner": require_owner,
        },
        "severity_overrides": overrides,
        "licenses": {"deny": [d.strip() for d in deny_list], "warn_unknown": warn_unknown},
        "posture": {"max_unmitigated_critical": max_crit, "enabled_frameworks": list(en_fw)},
        "custom_rules": custom_rules,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Validate and dump an .appsec.toml policy file.")
    parser.add_argument("--policy", required=True, help="Path to .appsec.toml.")
    args = parser.parse_args(argv)
    p = Path(args.policy).resolve()
    if not p.is_file():
        print(f"ERROR: policy file not found: {p}", file=sys.stderr)
        return 1
    try:
        loaded = load_policy(p)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    out = {
        "scan": loaded["scan"],
        "baseline": loaded["baseline"],
        "severity_overrides": loaded["severity_overrides"],
        "licenses": loaded["licenses"],
        "posture": loaded["posture"],
        "custom_rule_ids": [r["id"] for r in loaded["custom_rules"]],
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
