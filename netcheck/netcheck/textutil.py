"""Helpers for treating text from scan files as untrusted (NFR-03)."""

from __future__ import annotations

import re

# C0/C1 control characters (incl. ESC, so no ANSI injection into the terminal)
# and Unicode bidi overrides (no "trojan source" style spoofing).
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩]")
_SPACES = re.compile(r"\s{2,}")

MAX_FIELD_CHARS = 300


def clean(value: object, limit: int = MAX_FIELD_CHARS) -> str:
    """Return a single-line, control-free, length-limited version of value."""
    if value is None:
        return ""
    text = _UNSAFE.sub(" ", str(value))
    text = _SPACES.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text
