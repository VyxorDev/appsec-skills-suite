"""Help text formatting and shell completion generation for the unified CLI."""

from __future__ import annotations

import argparse

from .common import APP_NAME, COMMAND_REGISTRY, META_COMMANDS, VERSION


def _print_help() -> None:
    lines = [
        "usage: appsec <subcommand> [args...]",
        "",
        f"{APP_NAME} v{VERSION} — Unified zero-dependency AppSec CLI",
        "",
        "Meta commands:",
        "  --version, -V       Print version and exit",
        "  list [--json]       List all 29 subcommands grouped by category",
        "  doctor [--json]     Run non-destructive environment diagnostics",
        "  init [options]      Generate MCP config, GHA workflow, or tailored .appsec.toml (--target policy)",
        "  audit [options]     Run scan + taint + secrets + workflows, dedupe, emit SARIF/HTML/JSON + attestation",
        "  baseline audit      Inspect baseline entries for expiry warnings, owners, and reasons",
        "  attest verify       Verify a SHA-256/HMAC audit attestation manifest and locked hashes",
        "  sarif-diff          Diff two SARIF 2.1.0 files (new/fixed/persisting + MTTR stats)",
        "  watch               Lightweight mtime watcher re-scanning modified files as you code",
        "  validate-rules      Validate built-in packs and custom .appsec.toml rules (+ ReDoS check)",
        "  fuzz-rules          Mutate rule fixtures (case/ws/comments/quotes/CRLF) to detect brittle regexes",
        "  mcp-drift           Verify local/repo MCP config files against committed mcp-tools.lock.json",
        "  rule new            Scaffold a custom rule JSON entry + paired vulnerable/patched fixtures",
        "  completions         Generate zero-dep bash, zsh, or powershell tab-completion scripts",
        "  lsp                 Zero-dep stdio LSP server emitting inline diagnostics & code actions",
        "  aggregate           Merge multi-repo SARIF/posture JSONs into org score & Markdown/CSV leaderboard",
        "  explain <RULE_ID>   Print rule regex, CWE, guard, remediation hint, and minimal repro snippet",
        "  dev-audit           Audit local .git/hooks, .envrc, .npmrc, and pip.conf",
        "  export-vectors      Export all rules + TP/FP fixtures as portable JSON test vectors",
        "  serve --local       Loopback-only (127.0.0.1) HTTP interactive review viewer",
        "  hotspots            Rank top-5 code-churn x finding-density hotspot files",
        "  check-csp           Offline Content-Security-Policy evaluator (string/HTML/file)",
        "  diff-risk           Score PR git diff by blast radius (auth/crypto/CI/removed guards)",
        "  stego-scan          Flag high-entropy encoded payloads hidden in .md/.svg/.png assets",
        "  heatmap             Emit Mermaid trust-boundary crossing heatmap (DB/FS/Shell/LLM)",
        "  learn-fp            Suggest safe rule-narrowing guards from resolved baselines",
        "  mutate-rules        Score rule evasion resistance via synthetic alias/wrap mutations",
        "  consensus           Boost finding confidence where independent engines agree",
        "  dna                 Emit deterministic repo security-DNA fingerprint summary",
        "  clone-scan          Hash normalized AST function shapes for vendored-clone matching",
        "  exit-codes [--json] Print standardized deterministic exit-code matrix (0/1/2/3)",
        "",
        "Engine subcommands (pass --help after any subcommand for native flags):",
    ]
    max_len = max(len(k) for k in COMMAND_REGISTRY)
    for name, spec in COMMAND_REGISTRY.items():
        lines.append(f"  {name:<{max_len}}  [{spec.category}] {spec.description}")
    print("\n".join(lines))


def _cmd_completions(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec completions", description="Generate zero-dependency shell completion scripts.")
    parser.add_argument("shell", choices=("bash", "zsh", "powershell"), help="Target shell.")
    args = parser.parse_args(argv)
    all_cmds = sorted(set(COMMAND_REGISTRY.keys()) | set(META_COMMANDS))
    joined = " ".join(all_cmds)
    if args.shell == "bash":
        print(
            f'_appsec_completions() {{\n  local cur="${{COMP_WORDS[COMP_CWORD]}}"\n  COMPREPLY=( $(compgen -W "{joined}" -- "$cur") )\n}}\ncomplete -F _appsec_completions appsec'
        )
    elif args.shell == "zsh":
        print(f'#compdef appsec\n_appsec() {{\n  local -a cmds\n  cmds=({joined})\n  _describe "command" cmds\n}}\n_appsec "$@"')
    else:
        ps_list = ", ".join(f"'{c}'" for c in all_cmds)
        print(
            f"Register-ArgumentCompleter -Native -CommandName appsec -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  @({ps_list}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n}}"
        )
    return 0
