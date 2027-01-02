#!/usr/bin/env python3
"""Thin zero-dependency CLI entrypoint shim for VyxorDev/appsec-skills-suite.

All CLI implementation lives in `shared/cli/`. This module stays small so
`python appsec.py`, `appsec`, and `appsec-mcp` startup remains fast and
backward-compatible.
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT_DIR = Path(__file__).resolve().parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from shared.cli import (  # noqa: E402
    APP_NAME,
    COMMAND_REGISTRY,
    CommandSpec,
    EXIT_CODE_MATRIX,
    VERSION,
    _ensure_shared_on_path,
    _resolve_shared_dir,
    main,
    main_mcp,
)

__all__ = [
    "APP_NAME",
    "COMMAND_REGISTRY",
    "CommandSpec",
    "EXIT_CODE_MATRIX",
    "VERSION",
    "_ensure_shared_on_path",
    "_resolve_shared_dir",
    "main",
    "main_mcp",
]

if __name__ == "__main__":
    raise SystemExit(main())
