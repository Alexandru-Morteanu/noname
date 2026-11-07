"""Shared presentation layer: terminal and JSON rendering used by the CLI and the UI."""

from .report import (analysis_to_dict, first_fix, most_dangerous_host, paint, render_analysis, render_recheck,
                     render_diff, render_history)

__all__ = [
    "analysis_to_dict", "first_fix", "most_dangerous_host", "paint", "render_analysis", "render_recheck",
    "render_diff", "render_history",
]
