"""Errors whose message exists in English and Romanian (NFR-09: all user-facing text in both).

An error carries a message key and its values; `str(error)` is the English text (logs, JSON,
tests), and `error.text(lang)` is what the CLI and the UI show to the user.
"""

from __future__ import annotations


class LocalizedError(Exception):
    def __init__(self, key: str, **values):
        self.key = key
        self.values = values
        super().__init__(self.text("en"))

    def text(self, lang: str = "en") -> str:
        from ..explain.i18n import t  # i18n imports nothing from netcheck, so no cycle
        return t(self.key, lang, **self.values)
