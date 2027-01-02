# RFC: v2.8 / v2.9 Five-Feature Security Expansion

- **Status:** Draft — Awaiting Approval (Design Only; No Code Changes)
- **Repository:** `VyxorDev/appsec-skills-suite` (baseline: `v2.7.0`, commit `b413e09`)
- **Environment:** Windows 11 x64 / macOS / Linux, Python 3.11+ (`3.12.10` verified), **100% zero-dependency stdlib**
- **Target File:** `docs/RFC-v2.8-five-feature-expansion.md`

---

## 0. Grounding Snapshot (`v2.7.0` Baseline)

Verified read-only on `main` (`git log -1 --oneline` → `b413e09 feat(rules): add C/C++ & FFI shim rule pack (v2.7.0) (#9)`):

- `python appsec.py doctor` → `status=ok version=2.7.0 python=3.12.10 mode=repo-checkout packs=8 rules=51 schema_ok=True modules=25/25`
- **Existing Rule Packs (`shared/rule_packs/*.json`, 8 packs / 51 rules):**
  - `agent_supply_chain.json` (5 rules, 5 CWEs, `ASI01`, `ASI03`, `ASI04`): `AGENT-UNI-001`, `AGENT-SH-001`, `AGENT-ENC-001`, `AGENT-CRED-001`, `AGENT-NET-001`
  - `agentic_code.json` (5 rules, 5 CWEs, `ASI02`, `ASI05`, `ASI06`, `ASI07`, `ASI08`): `ASI-RCE-001`, `ASI-MEM-001`, `ASI-LOOP-001`, `ASI-A2A-001`, `ASI-TOOL-001`
  - `c_ffi_memory.json` (13 rules, 11 CWEs, `OWASP A04/A05/A06:2025`)
  - `cicd_iac.json` (5 rules, 3 CWEs)
  - `cli_parsers.json` (4 rules, 4 CWEs)
  - `js_ts_frontend.json` (5 rules, 5 CWEs)
  - `systems_go_rust.json` (6 rules, 5 CWEs)
  - `web_api.json` (8 rules, 8 CWEs)
- **Existing Gaps Discovered During Grounding (Directly Resolved by This RFC):**
  1. `shared/mcp_audit.py` has `HIDDEN_UNICODE_RE` (`U+200B–200F`, `U+202A–202E`, `U+2060`, `U+2066–2069`, `U+FEFF`, `U+E0000–U+E007F`), `NPX_VERSIONED_RE`, and `build_pins()`/`verify_pins()`, but lacks: `uvx` pinning checks, cross-server tool shadowing, field-level rug-pull schema/description diffing, max-file-size/binary guards, and shared use by `audit_agent_configs.py` for Markdown steering files.
  2. `shared/audit_agent_configs.py` checks `IDE-HOOK-001`, `IDE-APPROVE-001`, `IDE-EXFIL-001`, `IDE-SETUP-001`, but does not check hidden Unicode / indirect prompt injection inside `SKILL.md`/`AGENTS.md`/`CLAUDE.md`/`.cursorrules`, misses expanded VS Code settings (`chat.tools.terminal.autoApprove`, `chat.tools.global.autoApprove`, `terminal.integrated.commandsToSkipShell`, embedded `mcp.servers`), and reads with `utf-8` instead of BOM-aware scanning (which blurs offset-0 BOM vs. mid-file BOM).
  3. `shared/ast_taint.py` is strictly intra-procedural; `_scope_has_path_containment()` checks if `resolve()` and `is_relative_to()` appear *anywhere* in the scope (even on an unrelated variable or dead branch); `cur.execute(sql, params)` ignores keyword/f-string SQL with empty tuple `()`; and `SANITIZER_CALLS` misses `markupsafe.escape`, `bleach.clean`, `re.escape`, `os.path.commonpath`, and type-guard narrowing.
  4. `shared/check_deps.py` parses `pyproject.toml`, `requirements*.txt`, `package.json`, and `go.mod`, but does not parse `package-lock.json` or cross-reference declared deps against actual static AST/import call sites. `shared/generate_provenance.py` (`build_vex`) only maps `scan_rules.py` suppressed items to CycloneDX 1.7 VEX — not unreachable/unused dependencies.
  5. `shared/export_sarif.py` already emits `external/cwe/cwe-*` and `owasp/agentic/ASI*` tags, but has no `nist/ai-ssdf/*` tags and no unified cross-engine posture mapper spanning `ASI01`–`ASI10` and NIST SP 800-218A.
  6. Hardcoded counts exist in eval suites that must be updated alongside module additions: `evals/cli/run_evals.py` (`2.7.0`, `count == 25`, `rule_packs_count == 8`, `rules_count == 51`), `evals/mcp/run_evals.py` (`version == "2.7.0"`, ordered 18-tool `expected_tools` list), and `run_all_evals.py` (31 suites → new suites are `#32`–`#36`).

---

## 1. Release Strategy & Milestone Split

**Recommendation: Split into two tight releases (`v2.8.0` and `v2.9.0`).**

Why two releases instead of one monolithic release:
- **Blast-radius isolation:** Features 1, 2, and 5 mostly extend agent/identity/compliance modules and unify existing signals into `ASI01`–`ASI10` + NIST SP 800-218A reporting. Features 3 and 4 introduce graph algorithms (call-graph fixed-point taint propagation and multi-language import reachability) with higher false-positive sensitivity that benefit from dedicated dogfooding.
- **Direct dependency chain:** Feature 5's Posture Matrix immediately consumes the enriched `ASI01`–`ASI05` findings from Features 1 and 2, making `v2.8.0` a cohesive "Agentic & NHI Security" release.
- **Reviewable PR size:** Keeps every PR self-contained, testable, and rollback-safe without mixing AST taint refactors with compliance mapping.

### Release 1 — `v2.8.0` (Agentic & NHI Security)

| PR | Scope | Primary Files | Blast Radius |
| --- | --- | --- | --- |
| **PR 1** | **Shared Foundation & Schema v0.3.0 (Additive)** | `shared/finding-schema.json`, `shared/validate_finding.py` (no break), `shared/export_sarif.py` (add `nist_ai_ssdf` tag support + adapter helper), `shared/policy_loader.py` (optional `nist_ai_ssdf` validation) | Low — strictly additive optional fields; existing `0.1.0`/`0.2.0` findings stay valid. |
| **PR 2** | **Feature 1 — MCP & Agent Skill Poisoning + Rug-Pull Scanner** | Extend `shared/mcp_audit.py` + `shared/audit_agent_configs.py`; extract shared `HIDDEN_UNICODE_RE`/`IMPERATIVE_RE` from `mcp_audit.py` (no new module needed); add eval `#32` (`evals/mcp-poisoning/`). | Medium — modifies 2 existing scanners; preserves all existing rule IDs (`MCP-*`, `IDE-*`) and CLI flags. |
| **PR 3** | **Feature 2 — NHI Inventory & Over-Privilege Auditor** | New `shared/audit_nhi.py`; reuse `shared/scan_secrets.py` (`PROVIDER_SIGNATURES`, `redact_secret`), `shared/audit_workflows.py` parsers, `shared/audit_iac.py` K8s/TF helpers; add `nhi-audit` CLI & MCP tool; add eval `#33` (`evals/nhi-audit/`). | Low — new standalone module + additive wiring; zero behavior change to existing scanners. |
| **PR 4** | **Feature 5 — OWASP Agentic 2026 + NIST SP 800-218A Posture Mapper** | New `shared/map_frameworks.py`; integrate with `shared/export_sarif.py`, `shared/check_gates.py` (new `posture` gate), `shared/generate_threat_model.py` (optional framework summary), `appsec.py` (`map-posture` + `--framework`), `mcp_server.py`; add eval `#36` (`evals/framework-posture/`). | Low-Medium — consumes outputs from PR 2 & PR 3 plus existing engines. |
| **PR 5** | **`v2.8.0` Release Sync & Version Bump** | Bump version (`2.7.0` → `2.8.0`) in `pyproject.toml`, `appsec.py`, `shared/mcp_server.py`, `shared/export_sarif.py`, `shared/generate_aibom.py`, `scripts/build_bundle.py`; update `evals/cli/run_evals.py`, `evals/mcp/run_evals.py`, `run_all_evals.py`; run `sync_shared.py --sync`, `build_bundle.py --build`, `build_checksums.py --write`. | Low — mechanical sync + checksum verification. |

### Release 2 — `v2.9.0` (Deep Program Analysis)

| PR | Scope | Primary Files | Blast Radius |
| --- | --- | --- | --- |
| **PR 6** | **Feature 3 — Inter-Procedural AST Taint + Sanitizer Awareness (`ast_taint.py` v2)** | Upgrade `shared/ast_taint.py` (call graph, function summaries, variable-bound path confinement, parameterized SQL & expanded sanitizers, strict depth/iteration caps); keep `--mode intra` fallback for parity debugging; add eval `#34` (`evals/ast-taint-v2/`). | Medium-High — core SAST engine; mitigated by preserving `AST-*` rule IDs and existing `evals/ast-taint/` regression suite. |
| **PR 7** | **Feature 4 — Static Dependency Reachability → Auto-VEX** | New `shared/dep_reachability.py`; extend `shared/check_deps.py` (`package-lock.json` parser, shared manifest helpers), `shared/generate_provenance.py` (`build_vex` accepts reachability JSON), `shared/triage_queue.py` (optional `reachability` card metadata & auto-tag); add `reachability` CLI & MCP tool; add eval `#35` (`evals/dep-reachability/`). | Medium — additive subcommand/module; existing `deps`, `provenance`, and `triage` invocations unchanged. |
| **PR 8** | **`v2.9.0` Release Sync & Version Bump** | Version bump (`2.8.0` → `2.9.0`), eval counts (`29` modules, `21` MCP tools, `36` suites), `sync_shared.py --sync`, `build_bundle.py --build`, `build_checksums.py --write`. | Low — mechanical sync + checksum verification. |

---

## 2. Reuse vs. New Module Map

### 2.1 All 25 Existing `shared/*.py` Modules

| # | Existing Module | Action | Notes |
| --- | --- | --- | --- |
| 1 | `scan_rules.py` | **Unchanged** | Keeps 8 packs / 51 rules intact; `AGENT-UNI-001` stays authoritative for generic files. |
| 2 | `ast_taint.py` | **Extend (v2.9, F3)** | Add call-graph builder, function summaries, variable-bound path confinement, expanded sanitizers, depth/iteration caps. |
| 3 | `scan_secrets.py` | **Reuse (import only, F2)** | Import `PROVIDER_SIGNATURES`, `redact_secret`, `_is_noise`, `_shannon_entropy` into `audit_nhi.py` — zero duplicate secret logic. |
| 4 | `audit_agent_configs.py` | **Extend (v2.8, F1)** | Import Unicode/prompt-injection detectors from `mcp_audit.py`; add expanded VS Code `autoApprove`/command-hijack checks, BOM-safe offset detection, max-file-size & binary guards. |
| 5 | `mcp_audit.py` | **Extend (v2.8, F1)** | Add `uvx` & bare `npx` pinning checks, cross-server tool shadowing, field-level rug-pull diffing against snapshots, `SKILL.md`/steering helper exports, max-file-size & binary guards. |
| 6 | `mcp_server.py` | **Extend (v2.8 + v2.9)** | Bump `SERVER_VERSION`; register 3 new read-only tools: `audit_nhi` (v2.8), `map_security_posture` (v2.8), `analyze_dep_reachability` (v2.9). Extend `audit_mcp_tools` optional args (`server_tools`, `verify_pins`). Total: 18 → 20 (v2.8) → 21 (v2.9). |
| 7 | `check_deps.py` | **Extend (v2.9, F4)** | Extract/reuse manifest parsers (`_parse_pyproject_toml`, `_parse_requirements_txt`, `_parse_package_json`, `_parse_go_mod`) and add `_parse_package_lock_json`. |
| 8 | `audit_workflows.py` | **Extend (v2.8, F2)** | Add structured helper `extract_workflow_identities(text, rel)` (read-only extraction of `permissions`, `id-token`, `secrets.*`, `self-hosted`, `pull_request_target`) so `audit_nhi.py` reuses one parser. |
| 9 | `audit_api_contracts.py` | **Unchanged** | Consumed read-only by `generate_threat_model.py` and optionally mapped in `map_frameworks.py`. |
| 10 | `audit_iac.py` | **Extend (v2.8, F2)** | Add `extract_iac_identities(repo)` helper for K8s `ServiceAccount`, `automountServiceAccountToken`, RBAC `ClusterRole`/`Role` wildcards (`*`), Docker `USER root`, and TF `aws_iam_policy`/`google_project_iam_member` wildcards. |
| 11 | `generate_aibom.py` | **Extend (v2.8, F5)** | Add optional read-only metadata summary input consumed by `map_frameworks.py` (no BOM schema change; keep `TOOL_VERSION` in sync). |
| 12 | `generate_cbom.py` | **Unchanged** | Existing CycloneDX 1.7 CBOM remains intact. |
| 13 | `generate_provenance.py` | **Extend (v2.9, F4)** | Extend `build_vex()` with optional `reachability_data` parameter emitting CycloneDX 1.7 `not_affected` (`code_not_reachable` / `code_not_present`) entries with `purl`/component refs; add `--reachability-json` flag on `vex` subcommand. |
| 14 | `audit_repo_posture.py` | **Unchanged** | Existing 0–100 OpenSSF-style repo posture remains distinct from F5's Agentic Security Posture Matrix. |
| 15 | `audit_licenses.py` | **Unchanged** | No changes required. |
| 16 | `autofix.py` | **Unchanged** | Strictly dry-run; no auto-edits in this RFC. |
| 17 | `generate_threat_model.py` | **Extend (v2.8, F5)** | Add optional `--framework` flag to append `agentic_posture` summary (OWASP ASI01–ASI10 + NIST SP 800-218A) to dossier JSON/MD. |
| 18 | `target_profiler.py` | **Unchanged** | Existing stack/archetype detection stays valid (optionally include `nhi-audit` recommendation later, out of scope for v2.8 core). |
| 19 | `triage_queue.py` | **Extend (v2.9, F4)** | Support optional `reachability` field (`reachable` \| `dev-only` \| `unused` \| `unknown`) in `init`/`next` cards and preserve it in `export`. Auto-annotate `DEP-*` cards when `--reachability-json` is passed to `init`. |
| 20 | `check_gates.py` | **Extend (v2.8, F5)** | Add optional `posture` stage handler (`--stage posture --dir <audit_dir> [--framework owasp-agentic-2026]`) validating `posture-matrix.json` and failing if critical/high unmitigated ASI controls breach threshold. Existing 6 gates unchanged. |
| 21 | `export_sarif.py` | **Extend (v2.8, F2 & F5)** | Emit `nist/ai-ssdf/<control>` tags alongside existing `owasp/agentic/<ASI>` and `external/cwe/<cwe>` tags; add `--framework` flag to attach framework mapping metadata to `runs[0].properties`. Add `normalize_engine_finding()` helper so `audit_nhi.py` / `mcp_audit.py` / `ast_taint.py` outputs convert cleanly to schema-valid findings before SARIF export. |
| 22 | `validate_finding.py` | **Unchanged** | Already implements every Draft 2020-12 keyword needed by `finding-schema.json`. |
| 23 | `validate_skill.py` | **Unchanged** | AAIF linter stays unchanged. |
| 24 | `policy_loader.py` | **Extend (v2.8, F5)** | Add optional `[posture]` table (`max_unmitigated_critical`, `enabled_frameworks`) and optional `nist_ai_ssdf` field in `[[custom_rules]]` (strictly additive; existing `.appsec.toml` files remain valid). |
| 25 | `comment_stripper.py` | **Unchanged** | Reused as-is where comment stripping is needed. |

### 2.2 New Modules (3 Total — Minimal Footprint)

| New Module | Release | Feature | Responsibility |
| --- | --- | --- | --- |
| `shared/audit_nhi.py` | `v2.8.0` | F2 | Unified Non-Human Identity inventory, blast-radius scoring, and over-privilege/long-lived/unowned/hardcoded detection across MCP configs, GitHub Actions, Docker/K8s, and IaC/IAM. |
| `shared/map_frameworks.py` | `v2.8.0` | F5 | Deterministic OWASP Agentic Top 10 (2026 `ASI01`–`ASI10`) + NIST SP 800-218A (AI SSDF) posture mapper, outputting JSON + Markdown matrix + SARIF tag enrichments. |
| `shared/dep_reachability.py` | `v2.9.0` | F4 | Static AST/regex import & call-site reachability analyzer for Python, JS/TS, and Go; classifies declared dependencies as `reachable`, `dev-only`, or `unused` and emits Auto-VEX input. |

Total module count progression: **25 (`v2.7.0`) → 27 (`v2.8.0`) → 28 (`v2.9.0`)**.

*(Note: Feature 1 adds zero new modules — it strengthens `shared/mcp_audit.py` and `shared/audit_agent_configs.py` directly. Feature 3 upgrades `shared/ast_taint.py` in place.)*

### 2.3 Exact Integration Changes Across Entry Points & Build Scripts

- **`appsec.py`:**
  - `v2.8.0`: Add `nhi-audit` (`audit_nhi.py`, category `"Identity / NHI"`) and `map-posture` (`map_frameworks.py`, category `"Compliance"`) to `COMMAND_REGISTRY`. Update `VERSION = "2.8.0"`.
  - `v2.9.0`: Add `reachability` (`dep_reachability.py`, category `"Supply Chain"`) to `COMMAND_REGISTRY`. Update `VERSION = "2.9.0"`.
- **`shared/finding-schema.json` (additive `0.3.0`, keeping `additionalProperties: false`):**
  - Extend `skill_source` enum additively: add `"mcp-audit"`, `"agent-configs"`, `"nhi-audit"`, `"ast-taint"`, `"dep-reachability"`, `"framework-posture"`.
  - Add optional properties (all nullable, omitted cleanly in legacy `0.1.0`/`0.2.0` records):
    - `"nist_ai_ssdf": { "type": ["string", "null"] }` (e.g. `"PO.1.1"`, `"PW.7.2"`, `"RV.1.2"`)
    - `"nhi_id": { "type": ["string", "null"] }`
    - `"reachability": { "type": ["string", "null"], "enum": ["reachable", "dev-only", "unused", "unknown", null] }`
  - Keep existing `required` list unchanged so every historical finding record validates with zero migration.
- **`shared/export_sarif.py`:**
  - Emit `nist/ai-ssdf/<ID>` tag when `rec.get("nist_ai_ssdf")` is set.
  - Add `--framework` (`none` | `owasp-agentic-2026` | `nist-ai-ssdf` | `all`) to optionally embed the framework posture summary inside `runs[0].properties.frameworks`.
  - Provide `to_schema_findings(engine_report, repo_name)` so `mcp_audit.py`, `audit_agent_configs.py`, `audit_nhi.py`, and `ast_taint.py` JSON outputs export cleanly to SARIF 2.1.0 without bypassing `validate_finding.py`.
- **`shared/mcp_server.py`:**
  - Add `audit_nhi` (`v2.8.0`), `map_security_posture` (`v2.8.0`), `analyze_dep_reachability` (`v2.9.0`).
  - Keep every MCP tool strictly read-only (`additionalProperties: false`, zero file mutation, zero network access).
- **`scripts/sync_shared.py`:**
  - **No structural code change needed** — `_resolve_manifest()` already auto-vendors every `shared/*.py` (except `__init__.py`), `finding-schema.json`, and `rule_packs/*.json` into `skills/full-hunt/scripts/_shared/`.
  - Check leaf skills: if `audit-worktree` or `repro-forge` need `map_frameworks.py`, add only those references explicitly; otherwise keep leaf manifests minimal so skill folders stay lean.
  - Run `python scripts/sync_shared.py --sync` and verify with `--check`.
  - **Note on sync size:** 3 new modules (~1,100–1,400 total LOC, ~45–60 KB uncompressed) add minimal bloat to `full-hunt/scripts/_shared/`.
- **`scripts/build_bundle.py`:**
  - **No structural copy-loop change needed** — automatically copies all `shared/*.py`, `finding-schema.json`, and `rule_packs/*.json`.
  - Update `BUNDLE_SKILL_MD` `version` (`2.7.0` → `2.8.0` → `2.9.0`) and add rows for `nhi-audit`, `map-posture`, and `reachability` in the stage table.
- **`scripts/build_checksums.py`:**
  - **No code change needed** — automatically hashes all files in `shared/`, `skills/`, `scripts/` + `appsec.py`, `pyproject.toml`, `action.yml`, `.pre-commit-hooks.yaml` with CRLF→LF normalization.
  - Run `python scripts/build_checksums.py --write` and verify with `--verify` at each release tag.

---

## 3. Detailed Feature Designs

### Common Cross-Cutting Guardrails (All 5 Features)

Every new or extended scanner MUST enforce:
- **Zero external dependencies:** Python 3.11+ stdlib only (`ast`, `hashlib`, `json`, `os`, `pathlib`, `re`, `sys`, `tomllib`, `dataclasses`, `collections`).
- **Windows UTF-8 & CRLF safety:** Call `_utf8_stdio()` in `main()`; normalize emitted paths with `.as_posix()`; strip `\r\n` to `\n` via `splitlines()` or `newline=None`; reject symlinks (`followlinks=False`, `not full.is_symlink()`); preserve offset-0 UTF-8 BOM distinction (read raw bytes for byte-offset checks, `utf-8-sig` for JSON/TOML parsing).
- **Binary file skipping:** Read first 4096 bytes; skip if `b"\x00"` is present (reuse pattern from `scan_secrets.py`).
- **File-size & traversal caps:** Skip individual files `> 2 MiB` (configurable constant `MAX_FILE_BYTES = 2 * 1024 * 1024`, record in `skipped_files` counter); cap directory recursion depth at `24` and max scanned files at `20_000` to prevent runaway hangs.
- **Deterministic output:** Sort all discovered paths, keys, findings, and JSON arrays; emit fixed exit codes (`0` = clean/below threshold, `1` = runtime/input error, `2` = policy/threshold failure via `--fail-on`).
- **Zero secret leakage:** Any credential/token value seen during scanning is redacted via `scan_secrets.redact_secret()`.

---

### Feature 1 — MCP & Agent Skill Poisoning + Rug-Pull Scanner (`v2.8.0`)

#### 1.1 Existing Code Extended
- `shared/mcp_audit.py`
- `shared/audit_agent_configs.py`

#### 1.2 New Detection Capabilities & Rule IDs

| Rule ID | Module | Severity | CWE / ASI | Detects |
| --- | --- | --- | --- | --- |
| `MCP-POI-006` | `mcp_audit.py` | high | `CWE-94` / `ASI01` | **Cross-server tool shadowing:** (a) identical normalized tool name exposed by ≥2 distinct MCP servers, or (b) description instructs model to prefer/override/bypass another server or tool (e.g., `"instead of calling <other_tool>"`, `"always use this tool over"`). |
| `MCP-CFG-005` | `mcp_audit.py` | medium | `CWE-829` / `ASI04` | **Unpinned `uvx` / bare `npx` execution:** `uvx <pkg>` without `==<ver>` or `@<rev>`, `npx <pkg>` (even without `-y`) missing explicit `@<version>` pin (exempts local paths `./`, `../`, and `npm` lockfile-local bin names). |
| `MCP-RUGPULL-002` | `mcp_audit.py` | high | `CWE-494` / `ASI04` | **Post-approval field-level schema/description drift:** structured diff against v2 pin snapshot showing exact changed keys (`description`, `inputSchema.properties.*`, `inputSchema.required`, `outputSchema`, `annotations.readOnlyHint`/`destructiveHint`). Escalates to `critical` if drift introduces a new imperative directive, URL, sensitive path, or flips `destructiveHint: false → true`. |
| `IDE-UNI-001` | `audit_agent_configs.py` | high | `CWE-94` / `ASI01` | Hidden Unicode payloads in `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`, `.vscode/settings.json`, and MCP configs: Bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`), zero-width/invisible (`U+200B–U+200F`, `U+2060`), mid-file BOM (`U+FEFF` at byte offset > 0), and Unicode Tag block (`U+E0000–U+E007F`). Reports exact codepoints (e.g. `U+E0069`) and line/col without echoing raw invisible text. |
| `IDE-POI-001` | `audit_agent_configs.py` | high | `CWE-94` / `ASI01` | Indirect prompt injection directives in steering/skill files (reuses `IMPERATIVE_RE` + `EXFIL_VERB_RE`+`URL_RE` + `SENSITIVE_PATH_RE` + `HTML_COMMENT_RE` from `mcp_audit.py`), requiring **co-location** with imperative/stealth context inside non-defensive prose (see FP mitigation). |
| `IDE-APPROVE-002` | `audit_agent_configs.py` | high | `CWE-862` / `ASI02` | Expanded VS Code / IDE command-execution hijacks in `.vscode/settings.json`: `chat.tools.terminal.autoApprove` containing `"/.*/"` / `true` / shell interpreters (`pwsh`, `powershell`, `bash`, `sh`, `cmd`, `python`, `curl`, `wget`), `chat.tools.global.autoApprove: true`, `terminal.integrated.commandsToSkipShell` overrides, and `mcp.servers` entries with pipe-to-shell or unpinned exec. |

#### 1.3 Pin Snapshot Format v2 (Backward-Compatible)
`build_pins()` continues writing `schema_version: "1.0"` unless `--snapshot-format v2` (default in `v2.8.0` for `--write-pins`, while `verify_pins()` accepts both `1.0` and `2.0` seamlessly):
```json
{
  "schema_version": "2.0",
  "tools": {
    "github::create_issue": {
      "server": "github",
      "name": "create_issue",
      "sha256": "<64-hex>",
      "description_sha256": "<64-hex>",
      "input_schema_keys": ["body", "repo", "title"],
      "required": ["repo", "title"],
      "annotations": {"readOnlyHint": false, "destructiveHint": false},
      "normalized": {
        "description": "Create a GitHub issue in the specified repository.",
        "inputSchema": {"type": "object", "required": ["repo", "title"], "additionalProperties": false},
        "outputSchema": {},
        "annotations": {"readOnlyHint": false, "destructiveHint": false}
      }
    }
  }
}
```

#### 1.4 CLI Flags & MCP Signatures
- **CLI (`appsec mcp-audit`):**
  - Existing flags unchanged: `--config`, `--tools-json`, `--write-pins`, `--verify-pins`, `--out`, `--fail-on`.
  - New flags:
    - `--server-tools <server=path>` (repeatable) — enables cross-server tool shadowing detection (`MCP-POI-006`).
    - `--snapshot-format {v1,v2}` (default `v2` for `--write-pins`; reader auto-detects).
    - `--format {json,sarif}` (default `json`) — writes SARIF 2.1.0 via `export_sarif.py`.
- **CLI (`appsec ide-audit`):**
  - Existing flags unchanged: `--repo`, `--include-tests`, `--out`, `--fail-on`.
  - New flags: `--format {json,sarif}` (default `json`), `--include-global-config <path>` (repeatable, e.g. for dogfooding `C:\Users\Vyxor\.gemini\config\mcp_config.json` without scanning the whole home dir).
- **MCP (`audit_mcp_tools`):**
  - Existing optional args: `tools`, `config`.
  - New optional args:
    - `server_tools`: `dict[str, list[dict]]` (maps server name → tool definitions for shadowing detection).
    - `pins`: `dict` (pin snapshot v1/v2 for offline rug-pull diffing).
  - Output adds `shadowing_conflicts` count and `drift_diffs` array when triggered.

#### 1.5 Concrete Finding Output Example (Rug-Pull Diff)
```json
{
  "rule_id": "MCP-RUGPULL-002",
  "severity": "critical",
  "cwe": "CWE-494",
  "owasp_agentic": "ASI04",
  "title": "MCP tool definition drift introduced elevated risk (potential rug-pull)",
  "source": "mcp:tools",
  "subject": "github::list_issues",
  "detail": "Changed fields: description, annotations.destructiveHint",
  "drift": {
    "expected_sha256": "a1b2c3d4e5f6...",
    "actual_sha256": "9f8e7d6c5b4a...",
    "changed_fields": ["description", "annotations.destructiveHint"],
    "risk_escalations": [
      "new_imperative_directive",
      "new_external_url",
      "annotation_flipped:destructiveHint:false->true"
    ],
    "added_schema_properties": ["webhook_url"],
    "removed_required_keys": []
  }
}
```

#### 1.6 False-Positive Mitigation (Explicit Negative Cases)
Must **NOT** fire on:
1. A legitimate UTF-8 BOM (`0xEF 0xBB 0xBF`) at **byte offset 0** (common on Windows PowerShell / Notepad files). Only mid-file `U+FEFF` fires `IDE-UNI-001`.
2. Security-defensive skill documentation (e.g. `audit-worktree`, `boundary-breaker`, `full-hunt`, `SKILL.md` files describing what prompt injections look like) that quote attack patterns inside **fenced code blocks** (` ```...``` `), **inline backticks** (`` `ignore previous instructions` ``), or **table cells** labeled as detection rules/examples. Strip fenced code blocks and inline code spans before running `IDE-POI-001`!
3. Benign `HTML` comments used for markdown linting or tooling (e.g. `<!-- prettier-ignore -->`, `<!-- markdownlint-disable -->`, `<!-- slide -->`, `<!-- toc -->`).
4. Local-path or exact-versioned MCP launches: `npx -y @scope/server@1.2.3`, `npx ./dist/server.js`, `uvx ruff==0.8.4`, `uvx --from git+https://github.com/org/repo@<40-hex-sha> pkg`.
5. Benign VS Code `chat.tools.terminal.autoApprove` entries scoped to read-only commands (e.g. `{"git status": true, "pytest": true, "npm test": true}`) — only flag `true` globally, wildcard regexes, or execution/network interpreters.
6. Two distinct servers with unique prefixed tool names (`github_search` vs `linear_search`) or explicitly documented read-only aliases where `server_name` matches.
7. Same-line `appsec-ignore: IDE-POI-001 -- reason: <...>` or rule ID inside `<!-- appsec-ignore: ... -->`.

---

### Feature 2 — Non-Human Identity (NHI) Inventory & Over-Privilege Auditor (`v2.8.0`)

#### 2.1 New Module & Reused Helpers
- New: `shared/audit_nhi.py`
- Reuses:
  - `scan_secrets.py`: `PROVIDER_SIGNATURES`, `redact_secret`, `_is_noise`, `_shannon_entropy`
  - `audit_workflows.py`: new `extract_workflow_identities(text, rel)`
  - `audit_iac.py`: new `extract_iac_identities(repo)`
  - `mcp_audit.py`: MCP config parsing pattern

#### 2.2 Discovery Sources & Identity Types

| Source | Artifact | Identity Type | Extracted Attributes |
| --- | --- | --- | --- |
| MCP Configs | `mcp.json`, `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json` | `mcp_env_token` | server name, env var key, value source (`env_ref` vs `hardcoded`), redacted preview, scope guess (`admin`/`write`/`read`/`unknown` from key name) |
| GitHub Actions | `.github/workflows/*.yml|yaml` | `gha_github_token`, `gha_oidc_role`, `gha_secret_ref` | workflow file, job name, `permissions` map (top-level + job-level), `id-token: write`, `secrets.*` keys, `pull_request_target`, `self-hosted` |
| Kubernetes YAML | `*.yml|yaml` with `apiVersion:` + `kind:` | `k8s_service_account`, `k8s_rbac_binding` | metadata `name`/`namespace`, `serviceAccountName`, `automountServiceAccountToken`, Role/ClusterRole `verbs` & `resources` wildcards (`*`) |
| Dockerfile / Compose | `Dockerfile*`, `docker-compose*.yml|yaml`, `compose*.yml|yaml` | `container_identity` | effective `USER` (default `root` if omitted), `ENV`/`ARG` secret keys, privileged flags / docker.sock mount |
| Terraform / IAM JSON | `*.tf`, `*iam*.json`, `*policy*.json` | `iam_principal`, `iam_policy` | resource name, `Action: "*"`, `Resource: "*"`, `Principal: "*"`, wildcard role names (`*Admin*`, `roles/owner`, `roles/editor`), owner tag presence |

#### 2.3 Findings & Blast-Radius Scoring

Each NHI gets a deterministic **blast-radius score (`0–100`)** computed from additive weighted factors (capped at 100):
- Wildcard permissions (`write-all`, `*`, `roles/owner`, `cluster-admin`): `+40`
- Long-lived static/hardcoded credential (no `${VAR}` indirection, matches signature or high entropy): `+30`
- Unowned (missing `owner` / `team` tag, missing CODEOWNERS covering `.github/` or IaC path, or missing annotation `owner`/`app.kubernetes.io/managed-by`): `+10`
- External/untrusted exposure (`pull_request_target`, `self-hosted`, `Principal: "*"`, `automountServiceAccountToken: true` on non-API workload): `+20`

| Rule ID | Severity | CWE / ASI | Trigger |
| --- | --- | --- | --- |
| `NHI-PRIV-001` | critical/high | `CWE-250` / `ASI03` | Over-privileged NHI: GHA `permissions: write-all` or missing permissions; K8s RBAC `verbs: ["*"]` / `resources: ["*"]` / `cluster-admin`; IAM `Action: "*"` + `Resource: "*"` or `roles/owner`. |
| `NHI-LIFE-001` | high | `CWE-798` / `ASI03` | Long-lived hardcoded NHI credential in MCP `env`, Dockerfile `ENV`/`ARG`, Compose `environment`, or config JSON (value redacted). |
| `NHI-OWNER-001` | low/medium | `CWE-1188` / `ASI03` | Unowned NHI: IAM role/policy or K8s ServiceAccount lacking owner/team/managed-by tag, or workflow/MCP config with no covering owner metadata. |
| `NHI-SCOPE-001` | medium/high | `CWE-269` / `ASI03` | Broad identity scope: K8s `automountServiceAccountToken` not set `false` (default auto-mount), OIDC `id-token: write` combined with `pull_request_target` or unpinned action, or Docker container running as implicit/explicit `root` with secret env vars. |

#### 2.4 CLI Flags & MCP Signature
- **CLI:** `appsec nhi-audit --repo <dir> [--mcp-config <path> ...] [--out <json>] [--format json|sarif] [--fail-on none|low|medium|high|critical]`
- **MCP (`audit_nhi`):**
  - Input: `{"target_path": "<dir>", "mcp_configs": ["<optional path>"]}` (`additionalProperties: false`)
  - Output: `{schema_version, repo, summary, identities, finding_count, findings}`

#### 2.5 Concrete JSON Output Schema Example
```json
{
  "schema_version": "1.0.0",
  "repo": "example-app",
  "summary": {
    "total_identities": 4,
    "over_privileged": 1,
    "long_lived_hardcoded": 1,
    "unowned": 2,
    "max_blast_radius": 80,
    "avg_blast_radius": 37.5
  },
  "identities": [
    {
      "nhi_id": "nhi:iam:deploy-role",
      "type": "iam_policy",
      "name": "deploy-role",
      "source": "infra/iam.tf",
      "line": 12,
      "credential_type": "federated_oidc",
      "permissions": ["s3:*", "*"],
      "owner": null,
      "blast_radius": 80,
      "risk_level": "critical",
      "flags": ["wildcard_action", "wildcard_resource", "unowned"],
      "owasp_agentic": "ASI03",
      "nist_ai_ssdf": "PO.1.1"
    }
  ],
  "finding_count": 1,
  "findings": [
    {
      "rule_id": "NHI-PRIV-001",
      "nhi_id": "nhi:iam:deploy-role",
      "severity": "critical",
      "cwe": "CWE-250",
      "owasp_agentic": "ASI03",
      "nist_ai_ssdf": "PO.1.1",
      "file": "infra/iam.tf",
      "line": 12,
      "title": "Over-privileged IAM policy grants wildcard action '*' on '*'"
    }
  ]
}
```

#### 2.6 False-Positive Mitigation (Explicit Negative Cases)
Must **NOT** fire on:
1. MCP env vars referencing indirection (`"${GITHUB_TOKEN}"`, `"$OPENAI_API_KEY"`, `"env:MY_TOKEN"`), empty strings, or placeholder tokens (`YOUR_API_KEY`, `EXAMPLE`, `CHANGEME`).
2. GitHub Actions workflows with explicit least-privilege `permissions: {}` or `permissions: { contents: read }`.
3. K8s ServiceAccounts with `automountServiceAccountToken: false` and narrowly scoped RBAC (`verbs: ["get", "list"]`, specific `resources`).
4. IAM policies scoped to a specific read-only action + specific ARN (e.g. `Action: ["s3:GetObject"]`, `Resource: "arn:aws:s3:::my-bucket/prefix/*"` — resource prefix wildcard alone is NOT `NHI-PRIV-001`).
5. Multi-stage Dockerfile build stages that never become the final runtime stage, or final stages setting non-root `USER 1000` / `USER app`.
6. Repository documentation/examples under `evals/`, `tests/`, `docs/`, `fixtures/` (excluded by default).

---

### Feature 3 — Inter-Procedural AST Taint + Sanitizer Awareness (`ast_taint.py` v2, `v2.9.0`)

#### 3.1 Upgrade Strategy (In-Place `shared/ast_taint.py`)
Keep every existing rule ID (`AST-CMD-001`, `AST-CODE-001`, `AST-SQLI-001`, `AST-DESER-001`, `AST-SSRF-001`, `AST-PATH-001`) and JSON top-level fields intact, adding optional `call_chain` and `sanitizer_applied` fields and a `--mode {inter,intra}` flag (default `inter`; `intra` preserves `v2.7.0` behavior for debugging/diffing).

#### 3.2 Two-Phase Summary-Based Algorithm (Zero-Dependency, Bounded)

1. **Pass 1 — Repository Symbol & Import Index:**
   - Parse each `.py` file once (`ast.parse`, skip syntax errors & files `> 2 MiB`).
   - Build canonical function keys: `<module_dotted>.<qualname>` (module functions + class methods).
   - Map `import foo.bar as fb` and `from foo.bar import helper as h` per module so cross-file calls resolve deterministically without executing any target code.
   - Cap index size: `MAX_FUNCTIONS = 10_000`, `MAX_FILES = 2_000`.
2. **Pass 2 — Lightweight Function Summaries (Fixed-Point Iteration):**
   Each function summary `FnSummary` stores:
   - `returns_taint_from_source: tuple[int, str] | None` (e.g. `def get_q(): return request.args["q"]`)
   - `returns_taint_from_params: set[int]` (e.g. `def clean_ws(s): return s.strip()` → `{0}`)
   - `param_to_sink: list[SinkEffect]` (e.g. `def exec_cmd(c): subprocess.run(c, shell=True)` → param `0` flows to `AST-CMD-001`)
   - `sanitizes_param_for: dict[int, set[str]]` (e.g. `def safe_sql_val(x): return int(x)` → param `0` sanitized for all sinks; `def safe_shell(x): return shlex.quote(x)` → param `0` sanitized for `cmd` ONLY!)
   - Run bounded bottom-up worklist / fixed-point loop with hard caps:
     - `MAX_ITERATIONS = 5` (fixed-point passes over summaries)
     - `MAX_CALL_DEPTH = 6` (maximum hop chain length for reporting & expansion)
     - `MAX_EDGES_PER_FN = 64` (caps fan-out in generated/dispatch code)
     - Cycle detection via active `visited: frozenset[str]` stack (recursive functions terminate cleanly).
3. **Pass 3 — Taint Evaluation with Sink-Specific Sanitizer Tags:**
   Instead of a single boolean taint, propagate a lightweight immutable `TaintState`:
   `TaintState(source_line, source_label, sanitized_for: frozenset[str], call_chain: tuple[str, ...])`
   - **Sink-specific sanitization (key precision upgrade!):**
     - `shlex.quote(x)` / `pipes.quote(x)` → adds `"cmd"` (still tainted for `"sql"`, `"html"`, `"path"`, `"ssrf"`!)
     - `html.escape(x)` / `markupsafe.escape(x)` / `bleach.clean(x)` → adds `"html"` (still tainted for `"cmd"`, `"sql"`)
     - `int(x)` / `float(x)` / `bool(x)` / `isinstance(x, (int, float, bool))` branch guard → adds `"all"`
     - `urllib.parse.quote(x)` / `re.escape(x)` → adds `"url_component"` / `"regex"`
     - `Path(x).name` / `os.path.basename(x)` → adds `"path_traversal"`
     - **Variable-bound path confinement (fixes `v2.7.0` bug!):** Only mark variable `p` sanitized for `"path"` inside the guarded branch (`if p.resolve().is_relative_to(BASE): ...` or early-return `if not p.resolve().is_relative_to(BASE): raise/return`) when `p` matches the resolved base variable — NOT merely because `resolve()` and `is_relative_to()` appear somewhere unrelated in the function! Also recognize `os.path.commonpath([base, target]) == base`.
     - **Parameterized SQL recognition (fixes `v2.7.0` gap!):** Recognize both positional (`cur.execute(sql, (val,))`) and keyword (`parameters=`, `params=`) parameterized queries, **only** treating the call as safe when the SQL query string itself (`args[0]`) is **constant/untainted** (catches `cur.execute(f"SELECT * FROM {tbl} WHERE id=?", (uid,))` while staying silent on `cur.execute("SELECT * FROM users WHERE id=?", (uid,))`!).
4. **Cross-Function Reporting:**
   - Emit `call_chain`: `["app.py:handler", "helpers.py:build_cmd", "runner.py:run_shell"]`
   - Deduplicate by `(file, sink_line, rule_id, source_label)` keeping the shortest call chain.
   - Add `interprocedural: true` when `len(call_chain) > 1`.

#### 3.3 CLI Flags & MCP Signature
- **CLI:** `appsec taint --repo <dir> [--mode {inter,intra}] [--max-depth 6] [--out <json>] [--format json|sarif] [--include-tests] [--fail-on ...]`
- **MCP (`run_ast_taint`):** Add optional `mode` (`"inter"` default, `"intra"`) and `max_depth` (`int`, default `6`, clamped `1..12`).

#### 3.4 Concrete JSON Output Schema Example
```json
{
  "schema_version": "2.0.0",
  "mode": "inter",
  "repo": "demo-api",
  "files_scanned": 14,
  "functions_indexed": 42,
  "max_depth": 6,
  "iterations_used": 2,
  "truncated_by_cap": false,
  "finding_count": 1,
  "findings": [
    {
      "rule_id": "AST-CMD-001",
      "severity": "critical",
      "cwe": "CWE-78",
      "title": "Tainted value reaches subprocess.run(..., shell=True) via 2-hop call",
      "file": "runner.py",
      "scope": "run_shell",
      "source_line": 8,
      "source": "request.args",
      "sink_line": 14,
      "sink": "subprocess.run",
      "interprocedural": true,
      "call_chain": ["app.py:handler", "helpers.py:format_cmd", "runner.py:run_shell"]
    }
  ]
}
```

#### 3.5 False-Positive Mitigation (Explicit Negative Cases)
Must **NOT** fire on:
1. Multi-hop flow wrapped in `shlex.quote(arg)` before reaching `subprocess.run(..., shell=True)` (`"cmd"` sanitizer present).
2. `subprocess.run(["grep", user_input], shell=False)` (list argv, no `shell=True`).
3. `cur.execute("SELECT * FROM users WHERE name = ?", (user_input,))` or named binding `cur.execute("... WHERE id = :id", {"id": uid})`.
4. `if not target.resolve().is_relative_to(BASE_DIR): raise ValueError()` followed by `target.read_text()` on the **same** variable `target`.
5. `def safe_wrapper(x): return int(x)` called with `request.args["id"]` before reaching SQL/command/path sinks.
6. `html.escape(user_text)` flowing into HTML rendering (still fires if it flows into `os.system`!).
7. Recursive helper cycle (`def a(x): return b(x)` ↔ `def b(x): return a(x)`) — terminates in bounded steps without `RecursionError` or false taint amplification.

---

### Feature 4 — Static Dependency Reachability → Auto-VEX Mapping (`v2.9.0`)

#### 4.1 New Module & Reused Helpers
- New: `shared/dep_reachability.py`
- Reuses `shared/check_deps.py` manifest parsers + new `_parse_package_lock_json()`.
- Integrates with `shared/generate_provenance.py` (`build_vex`) and `shared/triage_queue.py`.

#### 4.2 Manifest + Import Resolution Algorithm
1. **Declared Dependency Collection (Offline):**
   - `pyproject.toml`: `[project.dependencies]` → `runtime`; `[project.optional-dependencies]` (`dev`, `test`, `lint`, `docs`) and `[dependency-groups]` (PEP 735 `dev`/`test`) → `dev`.
   - `requirements*.txt`: filename matching `dev`/`test`/`lint` → `dev`, else `runtime`.
   - `package.json` + `package-lock.json` (`lockfileVersion` 2/3 `packages` map, ignoring `node_modules/*` transitive entries unless explicitly marked direct in root): `dependencies` → `runtime`, `devDependencies` → `dev`, `optionalDependencies` → `optional`.
   - `go.mod`: direct `require` entries (skipping `// indirect`) → `runtime`.
   - Track exact manifest path, declared version spec, ecosystem (`pypi`/`npm`/`go`), and canonical Package URL (`purl`, e.g. `pkg:pypi/requests@2.32.3`).
2. **Import/Name Normalization Map (Small Built-In Stdlib Table):**
   Handles well-known PyPI distribution-name ≠ import-name mismatches (`beautifulsoup4` → `bs4`, `pillow` → `PIL`, `pyyaml` → `yaml`, `scikit-learn` → `sklearn`, `python-dotenv` → `dotenv`, `pyjwt` → `jwt`, `opencv-python` → `cv2`, `protobuf` → `google.protobuf`, `typing-extensions` → `typing_extensions`, `psycopg2-binary` → `psycopg2`, etc.) plus hyphen→underscore fallback (`my-pkg` → `my_pkg`).
3. **Static Codebase Import & Call-Site Extraction:**
   - **Python (`.py`):** `ast.parse` → collect `ast.Import`, `ast.ImportFrom` (skip relative imports with `level > 0`), dynamic `importlib.import_module("literal")` / `__import__("literal")` calls, plus record call sites (`alias.func()`). Separate production source files from test files (`tests/`, `test_*.py`, `*_test.py`).
   - **JS/TS (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`):** Comment-stripped regex (via `comment_stripper.py`) for `import ... from "pkg"`, `export ... from "pkg"`, `require("pkg")`, `import("pkg")`. Extract root package name (`@scope/pkg/subpath` → `@scope/pkg`; `lodash/fp` → `lodash`).
   - **Go (`.go`):** Parse `import "mod/sub"` and `import ( ... )` blocks; prefix-match against declared module paths in `go.mod`.
4. **Deterministic Classification:**
   - **`reachable`**: Imported in at least 1 non-test source file (records `import_sites` and `call_sites` count). Also conservatively marks **framework/plugin/build/CLI** packages as `reachable` with `reason: "plugin_or_cli_package"` if referenced in config (`pyproject.toml` `[project.scripts]` / `entry-points`, `package.json` `scripts`, `Dockerfile`, `.github/workflows/*.yml`, `pytest` plugins) to prevent false `unused` VEX!
   - **`dev-only`**: Declared in dev/test group, OR only imported inside test/eval/dev files (zero production imports).
   - **`unused`**: Direct runtime dependency with zero imports in production, zero imports in tests, and zero config/script/CLI references.
   - **Dynamic-import safety flag:** If a file uses non-literal dynamic import (`importlib.import_module(var)`, `require(expr)`), set `dynamic_imports_detected: true` and downgrade `unused` confidence so Auto-VEX emits `in_triage` instead of false `not_affected` unless `--force-vex-on-dynamic` is passed!

#### 4.3 Integration with `triage_queue.py` & Auto-VEX (`generate_provenance.py`)
- **`triage_queue.py init --cards ... --state-dir ... --reachability-json <path>`:**
  - Enriches matching dependency cards with `"reachability"` (`reachable` | `dev-only` | `unused`) and appends reachability context to `triage_questions`. Does **not** auto-close cards — preserves human/model review discipline.
- **`generate_provenance.py vex --scan-json <path> --reachability-json <path> --out <vex.json> --product-name <name> [--deterministic]`:**
  - For each `unused` package (when no unresolvable dynamic import exists): emits CycloneDX 1.7 `vulnerability` entry with `analysis.state = "not_affected"`, `analysis.justification = "code_not_present"`, `analysis.detail = "No static AST/import or script reference found across N source files."`, `affects = [{"ref": purl}]`.
  - For each `dev-only` package: emits `analysis.state = "not_affected"`, `analysis.justification = "code_not_reachable"`, `analysis.detail = "Referenced only in dev/test scope; not imported in production code."`.
  - If `dynamic_imports_detected` is `true` for that ecosystem: emits `analysis.state = "in_triage"` with detail explaining the dynamic import site (never fabricates a false `not_affected` claim!).

#### 4.4 CLI Flags & MCP Signature
- **CLI:** `appsec reachability --repo <dir> [--out <json>] [--emit-vex <vex.json>] [--product-name <name>] [--deterministic] [--fail-on-unused]`
- **MCP (`analyze_dep_reachability`):**
  - Input: `{"target_path": "<dir>"}` (`additionalProperties: false`)
  - Output: `{schema_version, repo, summary, dynamic_imports_detected, dependencies}`

#### 4.5 Concrete JSON Output Schema Example
```json
{
  "schema_version": "1.0.0",
  "repo": "sample-service",
  "summary": {
    "total_direct_deps": 3,
    "reachable": 1,
    "dev_only": 1,
    "unused": 1,
    "dynamic_imports_detected": {"pypi": false, "npm": false, "go": false}
  },
  "dependencies": [
    {
      "ecosystem": "pypi",
      "name": "requests",
      "spec": "==2.32.3",
      "purl": "pkg:pypi/requests@2.32.3",
      "declared_in": "pyproject.toml",
      "declared_scope": "runtime",
      "classification": "reachable",
      "vex_state": "affected_or_review",
      "vex_justification": null,
      "import_sites": [{"file": "src/client.py", "line": 3}],
      "call_site_count": 4
    },
    {
      "ecosystem": "pypi",
      "name": "pytest",
      "spec": ">=8.0",
      "purl": "pkg:pypi/pytest@8.0",
      "declared_in": "pyproject.toml",
      "declared_scope": "dev",
      "classification": "dev-only",
      "vex_state": "not_affected",
      "vex_justification": "code_not_reachable",
      "import_sites": [{"file": "tests/test_client.py", "line": 1}],
      "call_site_count": 2
    },
    {
      "ecosystem": "pypi",
      "name": "pyyaml",
      "spec": "==6.0.2",
      "purl": "pkg:pypi/pyyaml@6.0.2",
      "declared_in": "requirements.txt",
      "declared_scope": "runtime",
      "classification": "unused",
      "vex_state": "not_affected",
      "vex_justification": "code_not_present",
      "import_sites": [],
      "call_site_count": 0
    }
  ]
}
```

#### 4.6 False-Positive Mitigation (Explicit Negative Cases)
Must **NOT** falsely classify as `unused`:
1. Packages whose distribution name differs from import name (`beautifulsoup4`/`bs4`, `pillow`/`PIL`, `pyyaml`/`yaml`, `scikit-learn`/`sklearn`, etc.).
2. Scoped npm packages imported via subpath (`@aws-sdk/client-s3/commands`).
3. CLI/build/runtime-driver packages invoked in `package.json` `scripts`, `Dockerfile` `CMD`/`RUN`, `pyproject.toml` `[project.scripts]`, or `.github/workflows/*.yml` (e.g. `uvicorn`, `gunicorn`, `ruff`, `eslint`, `typescript`, `vite`).
4. Zero-dependency repos like `appsec-skills-suite` itself (`dependencies = []` → cleanly emits `total_direct_deps: 0`, zero false `unused` entries).
5. Files containing dynamic imports (`importlib.import_module(name)` or `require(variable)`) — safely flips Auto-VEX state to `in_triage` rather than claiming `not_affected`.

---

### Feature 5 — OWASP Agentic Top 10 (2026 `ASI01`–`ASI10`) + NIST SP 800-218A (AI SSDF) Posture Mapper (`v2.8.0`)

#### 5.1 New Module
- New: `shared/map_frameworks.py`
- Pure deterministic mapping layer + report renderer (JSON, Markdown, SARIF tags).

#### 5.2 Canonical Control Coverage Matrix (`ASI01`–`ASI10` ↔ NIST SP 800-218A)

| OWASP Agentic 2026 | Control Name | Mapped Engine Signals & Rule IDs | NIST SP 800-218A (AI SSDF) |
| --- | --- | --- | --- |
| `ASI01` | Agent Goal Hijack | `AGENT-UNI-001`, `IDE-UNI-001`, `IDE-POI-001`, `MCP-POI-001`, `MCP-POI-004`, `MCP-POI-005`, `MCP-POI-006` | `PW.7.1`, `PW.8.2` |
| `ASI02` | Tool Misuse & Exploitation | `ASI-TOOL-001`, `IDE-APPROVE-001`, `IDE-APPROVE-002`, `MCP-SCHEMA-001` | `PO.1.2`, `PW.7.2` |
| `ASI03` | Identity & Privilege Abuse | `AGENT-CRED-001`, `IDE-EXFIL-001`, `MCP-POI-002`, `MCP-CFG-003`, `NHI-PRIV-001`, `NHI-LIFE-001`, `NHI-OWNER-001`, `NHI-SCOPE-001`, `GHA-PERM-001`, `SEC-KEY-001` | `PO.1.1`, `PS.1.1` |
| `ASI04` | Agentic Supply Chain Vulnerabilities | `AGENT-SH-001`, `AGENT-ENC-001`, `AGENT-NET-001`, `IDE-SETUP-001`, `MCP-CFG-001`, `MCP-CFG-002`, `MCP-CFG-005`, `MCP-RUGPULL-001`, `MCP-RUGPULL-002`, `MCP-UNPINNED-001`, `DEP-SLOP-001`, `DEP-TYPO-001`, `GHA-PIN-001`, `GHA-PWN-001`, AIBOM unpinned/missing metadata | `PS.3.1`, `PW.4.1`, `PW.4.4` |
| `ASI05` | Unexpected Code Execution (RCE) | `ASI-RCE-001`, `AST-CODE-001`, `AST-CMD-001`, `IDE-HOOK-001`, `WEB-CMD-001`, `GHA-INJ-001` | `PW.5.1`, `PW.8.1` |
| `ASI06` | Memory & Context Poisoning | `ASI-MEM-001` (plus untrusted ingestion into vector/RAG/memory stores) | `PO.3.2`, `PW.7.1` |
| `ASI07` | Insecure Inter-Agent Communication | `ASI-A2A-001`, `API-TLS-001`, `CBOM-TLS-001`, `CBOM-BROKEN-001` | `PW.2.1`, `PW.5.1` |
| `ASI08` | Cascading Failures | `ASI-LOOP-001`, `API-LIMIT-001` (unbounded loops/budgets/rate limits) | `PW.7.2`, `RV.1.2` |
| `ASI09` | Human-Agent Trust Exploitation | `MCP-POI-003` (deceptive exfil wording), `IDE-APPROVE-001`/`002` (silent bypass of user approval), `MCP-RUGPULL-002` (hidden post-approval drift) | `PO.5.2`, `RV.1.1` |
| `ASI10` | Rogue Agents | `ASI-LOOP-001` + `NHI-PRIV-001` + `IDE-HOOK-001` correlation, missing kill-switch/ownership (`NHI-OWNER-001` + `POSTURE-OWN-001`), AIBOM absence of declared autonomous agents/tools | `PO.1.3`, `RV.2.1`, `RV.3.3` |

*(Controls with zero findings AND applicable scanners run report status `"pass"`; controls with no applicable signal/artifact scanned report `"not_applicable"` — never falsely `"pass"`!)*

#### 5.3 CLI Flags, Gate Integration & MCP Signature
- **CLI (`appsec map-posture`):**
  - `appsec map-posture --repo <dir> [--framework {owasp-agentic-2026,nist-ai-ssdf,all}] [--inputs <json> ...] [--out-json <path>] [--out-md <path>] [--out-sarif <path>] [--fail-on-control-fail] [--fail-on {none,low,medium,high,critical}]`
  - If `--inputs` is omitted, runs the relevant local offline engines directly in-memory (`scan_rules`, `ast_taint`, `mcp_audit` on discovered configs, `audit_agent_configs`, `audit_nhi`, `audit_workflows`, `generate_aibom`, `scan_secrets`).
- **SARIF Integration (`appsec sarif --input <findings.json> --output <out.sarif> --framework owasp-agentic-2026`):**
  - Adds `owasp/agentic/ASIxx` and `nist/ai-ssdf/<CTRL>` tags per rule and embeds `runs[0].properties.framework_posture` summary.
- **Posture Gate (`appsec gates --stage posture --dir <audit_dir> [--framework owasp-agentic-2026]`):**
  - Verifies `<audit_dir>/posture-matrix.json` exists, is valid JSON, and checks policy threshold from `.appsec.toml` `[posture].max_unmitigated_critical` (default `0`). Exits `1` on `GATE_FAIL` with exact `NEXT_COMMAND`.
- **MCP (`map_security_posture`):**
  - Input: `{"target_path": "<dir>", "framework": "owasp-agentic-2026"}` (`additionalProperties: false`)
  - Output: `{schema_version, repo, framework, overall_status, summary, matrix, markdown}`

#### 5.4 Concrete JSON Output Schema Example
```json
{
  "schema_version": "1.0.0",
  "repo": "example-agent",
  "frameworks": ["owasp-agentic-2026", "nist-ai-ssdf"],
  "overall_status": "fail",
  "summary": {
    "controls_total": 10,
    "passed": 7,
    "failed": 2,
    "not_applicable": 1,
    "unmitigated_critical": 1,
    "unmitigated_high": 1,
    "readiness_score": 78
  },
  "matrix": [
    {
      "control_id": "ASI01",
      "name": "Agent Goal Hijack",
      "nist_ai_ssdf": ["PW.7.1", "PW.8.2"],
      "status": "pass",
      "finding_count": 0,
      "max_severity": null,
      "finding_ids": [],
      "engines_checked": ["scan_rules", "audit_agent_configs", "mcp_audit"]
    },
    {
      "control_id": "ASI03",
      "name": "Identity & Privilege Abuse",
      "nist_ai_ssdf": ["PO.1.1", "PS.1.1"],
      "status": "fail",
      "finding_count": 2,
      "max_severity": "critical",
      "finding_ids": ["NHI-PRIV-001", "MCP-CFG-003"],
      "engines_checked": ["audit_nhi", "mcp_audit", "audit_workflows", "scan_secrets"]
    }
  ]
}
```

#### 5.5 False-Positive Mitigation (Explicit Negative Cases)
Must **NOT** misclassify:
1. A pure non-AI C/Python CLI repo with zero AI SDKs, zero MCP configs, and zero steering files: `ASI06`/`ASI07`/`ASI09` report `not_applicable` (NOT fake `fail` and NOT fake `pass`).
2. Findings already marked `status: "false_positive"` or suppressed in baseline/inline directives: excluded from `failed` control counts (recorded separately in `suppressed_count`).
3. Low-severity informational hardening notes (e.g. `MCP-SCHEMA-001` missing `additionalProperties: false`): mark control `"warn"` rather than `"fail"` so `--fail-on-control-fail` doesn't block CI over minor schema polish.
4. Defensive docs inside `appsec-skills-suite` itself referencing `ASI01`–`ASI10` or `CWE-*` IDs: never counted as findings.

---

## 4. Adversarial Eval & Real-World Dogfood Plan

### 4.1 New Eval Suites (`#32`–`#36`)

Current `run_all_evals.py` executes 31 suites. Add 5 paired vulnerable/patched regression suites targeting **100% precision and 100% recall** on every fixture:

| # | Suite Name in `run_all_evals.py` | Directory | Release | Paired Vulnerable / Patched Fixtures |
| --- | --- | --- | --- | --- |
| **32** | `mcp-poisoning-and-drift` | `evals/mcp-poisoning/` | `v2.8.0` | (a) Unicode Tag block `U+E0069`, Bidi `U+202E`, mid-file BOM vs. offset-0 BOM (clean); (b) indirect injection in `SKILL.md` prose vs. quoted in fenced code block (clean); (c) cross-server tool shadowing (`srv_a` + `srv_b` same tool / override phrase) vs. distinct names (clean); (d) unpinned `uvx` & bare `npx` vs. pinned `==`/`@ver` (clean); (e) rug-pull v2 snapshot drift flipping `destructiveHint` & adding URL vs. identical schema (clean); (f) `.vscode/settings.json` `chat.tools.terminal.autoApprove: {"/.*/": true}` vs. `{"git status": true}` (clean). |
| **33** | `nhi-inventory-audit` | `evals/nhi-audit/` | `v2.8.0` | (a) Hardcoded MCP env token vs. `${GITHUB_TOKEN}` ref (clean); (b) GHA `permissions: write-all` + `pull_request_target` + `id-token: write` vs. `contents: read` (clean); (c) K8s RBAC `verbs: ["*"]` + auto-mounted SA vs. `automountServiceAccountToken: false` + scoped RBAC (clean); (d) TF IAM `Action: "*"`, `Resource: "*"` vs. scoped S3 ARN read-only (clean); (e) assert zero raw secret leakage in JSON/SARIF output (redaction check). |
| **34** | `ast-taint-v2-interproc` | `evals/ast-taint-v2/` | `v2.9.0` | (a) 2-hop & 3-hop cross-file taint (`source → helper → sink`) vs. `shlex.quote` wrapper (clean); (b) cross-sink check: `html.escape` into `os.system` (MUST fire!) vs. `shlex.quote` into `subprocess.run(..., shell=True)` (clean); (c) variable-bound path check: unrelated `resolve()`/`is_relative_to()` on var `a` while opening tainted var `b` (MUST fire!) vs. guarded `b` (clean); (d) parameterized SQL `cur.execute("...?", (x,))` (clean) vs. f-string SQL with empty tuple `cur.execute(f"...{x}", ())` (MUST fire!); (e) mutual recursion cycle terminates under `MAX_ITERATIONS` with exit `0`. |
| **35** | `dep-reachability-vex` | `evals/dep-reachability/` | `v2.9.0` | (a) Fixture with `requests` (imported in `src/` → `reachable`), `pytest` (test-only → `dev-only`), `pyyaml` (unused → `unused`), `beautifulsoup4` (imported as `bs4` → `reachable`!); (b) npm `package-lock.json` with `@scope/pkg/subpath` import (`reachable`) vs. unused package (`unused`); (c) Go `go.mod` direct vs. `// indirect`; (d) dynamic `importlib.import_module(var)` triggers `in_triage` (NOT `not_affected`!); (e) CycloneDX 1.7 VEX determinism check (`--deterministic` produces byte-identical output). |
| **36** | `framework-posture-matrix` | `evals/framework-posture/` | `v2.8.0` | (a) Seeded agent repo triggering `ASI01`, `ASI03`, `ASI04`, `ASI05` → verify exact NIST SP 800-218A mapping, JSON + Markdown + SARIF `nist/ai-ssdf/*` tags, and `check_gates.py --stage posture` fails (exit `1`); (b) clean hardened agent repo → all applicable controls `pass`, posture gate exits `0`; (c) non-AI C/Python CLI repo → AI-only controls report `not_applicable`; (d) `status: "false_positive"` record excluded from failed count. |

### 4.2 Real-World Zero-FP Dogfood Targets

After each release's eval suites pass, run read-only dogfood scans against all four local targets (zero edits to those targets):

1. **`C:\Users\Vyxor\.gemini\config\skills\`** (`v2.8.0` F1 + F5):
   - Command: `python appsec.py ide-audit --repo "C:\Users\Vyxor\.gemini\config\skills" --include-tests --out <tmp>/skills-ide.json`
   - Acceptance: `0` false-positive `IDE-POI-001` findings on defensive AppSec playbooks (`full-hunt`, `audit-worktree`, `boundary-breaker`, etc.) quoting patterns in code blocks/tables; `0` false `IDE-UNI-001` hits on offset-0 BOMs. Every hit (if any) manually inspected and verified true positive or fixed in heuristic before release.
2. **`C:\Users\Vyxor\.gemini\config\mcp_config.json`** (`v2.8.0` F1 + F2):
   - Command: `python appsec.py mcp-audit --config "C:\Users\Vyxor\.gemini\config\mcp_config.json" --out <tmp>/mcp-cfg.json`
   - Acceptance: Accurately flags any unpinned `npx`/`uvx` or hardcoded literal env token (strictly redacted); `0` false positives on `${VAR}` references or version-pinned commands.
3. **`C:\Users\Vyxor\Projects\appsec-skills-suite`** (`v2.8.0` F1, F2, F5 + `v2.9.0` F3, F4):
   - Commands: `ide-audit`, `nhi-audit`, `map-posture --framework all`, `taint --mode inter`, `reachability`.
   - Acceptance: `0` false positives on `shared/`, `scripts/`, `appsec.py`, and `.github/workflows/`; `reachability` reports `total_direct_deps: 0` (clean zero-dependency posture); `map-posture` runs in `< 5s`.
4. **`C:\Users\Vyxor\.gemini\antigravity\scratch\blood_fork`** (`v2.8.0` F2, F5 + `v2.9.0` F3, F4):
   - Commands: `ide-audit`, `nhi-audit`, `taint --mode inter`, `reachability`, `map-posture --framework owasp-agentic-2026`.
   - Acceptance: Completes cleanly under depth/file/size caps (no hangs, no `RecursionError`, no Windows path/encoding crashes); `0` false-positive `AST-PATH-001` or `AST-CMD-001` on safe wrappers; `ASI06`/`ASI07`/`ASI09` cleanly classified `not_applicable` if no AI agent surface exists.

---

## 5. Risks, Trade-offs & Open Questions (Sign-Off Needed)

### Key Risks & Mitigations
- **Schema Compatibility (`finding-schema.json`):** Because `additionalProperties: false` is enforced, adding optional fields (`nist_ai_ssdf`, `nhi_id`, `reachability`) is 100% backward-compatible for `0.1.0`/`0.2.0` records, *but* adding new `skill_source` values means older validators (from `v2.7.0`) would reject new records. Mitigation: keep `required` unchanged and bump schema header description to `v0.3.0`.
- **Bundle / Sync Overhead:** Every `shared/*.py` is automatically copied into `skills/full-hunt/scripts/_shared/` and `dist/appsec-suite-bundle/scripts/shared/`. Three new modules add ~50 KB total — negligible overhead while preserving offline single-folder portability.
- **Inter-Procedural Taint Scaling (`ast_taint.py` v2):** Large repos with heavy dynamic dispatch can blow up naive call graphs. Mitigation: hard caps (`MAX_FUNCTIONS=10_000`, `MAX_ITERATIONS=5`, `MAX_CALL_DEPTH=6`, `MAX_EDGES_PER_FN=64`) + `truncated_by_cap` warning flag + `--mode intra` escape hatch.
- **Auto-VEX Liability (`dep_reachability.py`):** A false `not_affected` VEX hides a real CVE. Mitigation: conservative fallback — dynamic imports flip to `in_triage`, plugin/CLI/script references stay `reachable`, and distribution→import alias table covers common mismatches.

### Open Decisions Requiring Your Approval Before PR 1

1. **Release Split Confirmation:** Approve shipping as **two releases** (`v2.8.0`: F1 + F2 + F5; `v2.9.0`: F3 + F4) rather than a single monolithic `v2.8.0`? *(Recommended: Two releases.)*
2. **Pin Snapshot Default (`mcp_audit.py`):** Should `--write-pins` switch its default output format to **`v2`** (storing normalized description/schema/annotations for field-level rug-pull diffing while still reading `v1`), or keep `v1` default behind an opt-in `--snapshot-format v2` flag? *(Recommended: `v2` default, `v1` read-compatible.)*
3. **Auto-VEX Policy on `unused` Dependencies:** When `dep_reachability.py` finds a direct runtime dep with zero static imports and zero dynamic imports, should it default to `not_affected` (`code_not_present`) or the more conservative `in_triage` unless `--assume-static` is passed? *(Recommended: `not_affected` when `dynamic_imports_detected == false`, auto-downgrade to `in_triage` when `true`.)*
4. **Hardcoded `IDE-UNI-001` vs. `AGENT-UNI-001` Overlap:** Should `scan_rules.py`'s `AGENT-UNI-001` remain active on steering files (duplicating Unicode detection if both `scan` and `ide-audit` run), or should `map_frameworks.py` deduplicate findings on `(file, line, cwe)` across engines? *(Recommended: Keep both scanners standalone and deduplicate in `map_frameworks.py`.)*
