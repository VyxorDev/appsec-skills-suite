#!/usr/bin/env python3
"""ReDoS regression guard across all rule packs (fails if any rule exceeds 0.2s on adversarial inputs)."""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
RULE_PACKS_DIR = REPO_ROOT / "shared" / "rule_packs"
MAX_RULE_SECONDS = 0.2

# Adversarial payloads targeting nested quantifiers, multiline blocks, whitespace runs, and unclosed delimiters.
ADVERSARIAL_PAYLOADS: tuple[tuple[str, str], ...] = (
    (
        "yml_run_multiline",
        "  - run: |\n" + ("    echo " + "x" * 40 + "\n") * 25 + "    echo done\n",
    ),
    (
        "yml_run_indented_tabs",
        "\trun: echo start\n" + ("\t\t" + "a" * 30 + "\n") * 20,
    ),
    (
        "yml_on_unclosed",
        "on: [" + "push, " * 300 + "\n",
    ),
    (
        "long_spaces",
        "a" + " " * 2500 + "b\n",
    ),
    (
        "repeated_args",
        "foo(" + "arg, " * 500 + "x\n",
    ),
    (
        "repeated_quotes",
        '"' + "a" * 800 + "\n" + "b" * 800 + "\n",
    ),
    (
        "sql_fstring_long",
        "cursor.execute(" + " " * 500 + 'f"SELECT ' + "col, " * 200 + "\n",
    ),
    (
        "curl_pipe_long",
        "curl " + "-fsSL " * 200 + "https://example.com/" + "a" * 300 + "\n",
    ),
    (
        "path_segments_long",
        "open(" + "dir/" * 400 + "file.txt\n",
    ),
    (
        "html_script_long",
        "<script>" + " " * 500 + "eval(" + "x" * 500 + "\n",
    ),
)


def main() -> int:
    pack_files = sorted(RULE_PACKS_DIR.glob("*.json"))
    assert pack_files, f"No rule packs found in {RULE_PACKS_DIR}"

    rules_checked = 0
    slow: list[tuple[str, str, str, str, float]] = []
    worst: tuple[float, str, str] = (0.0, "", "")

    for pf in pack_files:
        rules = json.loads(pf.read_text(encoding="utf-8"))
        for rule in rules:
            rules_checked += 1
            rule_id = str(rule["id"])
            flags = re.MULTILINE if rule.get("multiline") else 0
            for field in ("pattern", "exclude_guard"):
                pat = rule.get(field)
                if not pat:
                    continue
                rx = re.compile(pat, flags)
                for payload_name, payload in ADVERSARIAL_PAYLOADS:
                    t0 = time.monotonic()
                    rx.search(payload)
                    elapsed = time.monotonic() - t0
                    if elapsed > worst[0]:
                        worst = (elapsed, f"{rule_id}.{field}", payload_name)
                    if elapsed > MAX_RULE_SECONDS:
                        slow.append((pf.stem, rule_id, field, payload_name, elapsed))

    if slow:
        print(f"FAIL: {len(slow)} rule/payload check(s) exceeded {MAX_RULE_SECONDS:.2f}s:", file=sys.stderr)
        for pack, rid, field, pname, dt in slow:
            print(f"  - {pack}/{rid}.{field} on {pname}: {dt:.4f}s", file=sys.stderr)
        return 1

    print(
        f"PASS: redos-guard checked {rules_checked} rules x {len(ADVERSARIAL_PAYLOADS)} payloads "
        f"(worst={worst[0]:.4f}s on {worst[1]} / {worst[2]})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
