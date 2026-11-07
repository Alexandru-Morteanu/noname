"""Tiny .env loader — standard library only (keeps netcheck dependency-free).

netcheck reads all settings from environment variables (NFR-01: no secrets in the
repo). This is a convenience so an optional LLM key and its knobs can live in a
local, git-ignored `.env` file instead of being typed into every shell.

Rules:
  * Only `KEY=value` lines; blank lines and `#` comments are skipped.
  * A leading `export ` is tolerated; surrounding single/double quotes are stripped.
  * A variable **already set in the real environment is never overwritten**, so
    `setx` / CI / an explicit `$env:...` always win over the file.
  * It never raises: a missing or malformed `.env` is ignored, so the CLI still runs.

`.env` is in .gitignore; use `.env.example` as the committed template.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

_MAX_BYTES = 64 * 1024  # a .env should be tiny; ignore anything suspiciously large


def find_dotenv(start: Optional[Path] = None, filename: str = ".env") -> Optional[Path]:
    """Nearest `filename` at `start` or any parent (so it works from repo root or netcheck/)."""
    here = (start or Path.cwd()).resolve()
    for directory in (here, *here.parents):
        candidate = directory / filename
        if candidate.is_file():
            return candidate
    return None


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def parse_dotenv(text: str) -> "dict[str, str]":
    """Parse the contents of a .env file into a dict. Last value for a key wins."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key or not key.replace("_", "").isalnum():
            continue  # ignore anything that is not a plain KEY name
        out[key] = _unquote(value)
    return out


def load_dotenv(path: Optional[Path] = None, *, override: bool = False) -> List[str]:
    """Load a .env file into os.environ. Returns the names of the variables it set.

    Without `override`, variables already present in the environment are left alone.
    Never raises; on any problem it simply loads nothing.
    """
    try:
        target = path or find_dotenv()
        if target is None:
            return []
        if target.stat().st_size > _MAX_BYTES:
            return []
        data = parse_dotenv(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return []

    set_keys: List[str] = []
    for key, value in data.items():
        if override or key not in os.environ:
            os.environ[key] = value
            set_keys.append(key)
    return set_keys
