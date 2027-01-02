#!/usr/bin/env python3
"""Optional live OSS benchmark runner with pinned commit SHAs (never run in air-gapped ci.yml)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SHARED_DIR = REPO_ROOT / "shared"
if str(SHARED_DIR) not in sys.path:
    sys.path.insert(0, str(SHARED_DIR))

from benchmark import run_recall_benchmark  # noqa: E402

# Verified 40-char commit SHAs resolved via `git ls-remote` on 2027-01-02.
PINNED_REPOS: tuple[dict[str, object], ...] = (
    {
        "name": "pallets/flask",
        "url": "https://github.com/pallets/flask.git",
        "commit": "49943b5a94413a530761350f04e896f76e8d620e",
        "kind": "clean-oss",
        "packs": "web_api,cli_parsers",
        "expected_cwes": [],
    },
    {
        "name": "psf/requests",
        "url": "https://github.com/psf/requests.git",
        "commit": "c184a0aa7339f34552864ca8adcd1b9b5191e9ea",
        "kind": "clean-oss",
        "packs": "web_api,cli_parsers",
        "expected_cwes": [],
    },
    {
        "name": "expressjs/express",
        "url": "https://github.com/expressjs/express.git",
        "commit": "2b40687138943154feb41dbf378b3c795db54c72",
        "kind": "clean-oss",
        "packs": "web_api,js_ts_frontend",
        "expected_cwes": [],
    },
    {
        "name": "OWASP/NodeGoat",
        "url": "https://github.com/OWASP/NodeGoat.git",
        "commit": "c5cb68a7084e4ae7dcc60e6a98768720a81841e8",
        "kind": "vulnerable-ref",
        "packs": "web_api,js_ts_frontend",
        "expected_cwes": ["CWE-78", "CWE-79", "CWE-94", "CWE-601"],
    },
    {
        "name": "we45/Vulnerable-Flask-App",
        "url": "https://github.com/we45/Vulnerable-Flask-App.git",
        "commit": "b6a4f97afd466e83e1f60781494252dec1c37039",
        "kind": "vulnerable-ref",
        "packs": "web_api,cli_parsers",
        "expected_cwes": ["CWE-502", "CWE-89", "CWE-1336"],
    },
)


def _clone_pinned(url: str, commit: str, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--quiet"], cwd=dest, check=True)
    subprocess.run(["git", "remote", "add", "--", "origin", url], cwd=dest, check=True)
    subprocess.run(["git", "fetch", "--depth", "1", "--", "origin", commit], cwd=dest, check=True)
    subprocess.run(["git", "checkout", "--quiet", "--", commit], cwd=dest, check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run pinned real-world OSS benchmarks (network required for --run-live).")
    parser.add_argument("--list", action="store_true", help="List pinned repositories and exit offline (default).")
    parser.add_argument("--run-live", action="store_true", help="Clone pinned commits into a temp dir and benchmark them.")
    parser.add_argument("--out", default="", help="Optional JSON output report path.")
    args = parser.parse_args(argv)

    if not args.run_live:
        print(json.dumps({"schema_version": "1.0.0", "mode": "manifest", "repos": list(PINNED_REPOS)}, indent=2))
        return 0

    results = []
    with tempfile.TemporaryDirectory(prefix="appsec-oss-bench-") as tmp:
        root = Path(tmp)
        for spec in PINNED_REPOS:
            name = str(spec["name"])
            dest = root / name.replace("/", "_")
            print(f"Fetching {name}@{str(spec['commit'])[:12]} ...", flush=True)
            try:
                _clone_pinned(str(spec["url"]), str(spec["commit"]), dest)
                rep = run_recall_benchmark(
                    dest,
                    expected_cwes=list(spec["expected_cwes"]),  # type: ignore[arg-type]
                    packs=str(spec["packs"]),
                    include_tests=False,
                )
                rep["kind"] = spec["kind"]
                rep["commit"] = spec["commit"]
                rep["finding_density_per_file"] = round(
                    rep["merged_findings"] / max(1, rep["files_scanned"]), 4
                )
                results.append(rep)
                print(
                    f"  DONE {name}: files={rep['files_scanned']} merged={rep['merged_findings']} "
                    f"density={rep['finding_density_per_file']} recall={rep['cwe_recall']} rate={rep['files_per_sec']} files/s"
                )
            except (OSError, subprocess.CalledProcessError) as exc:
                results.append({"repo": name, "commit": spec["commit"], "kind": spec["kind"], "error": str(exc)})
            finally:
                if dest.exists():
                    shutil.rmtree(dest, ignore_errors=True)

    payload = {"schema_version": "1.0.0", "mode": "live", "results": results}
    if args.out:
        out_p = Path(args.out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
