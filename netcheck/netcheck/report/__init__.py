"""Shared presentation layer: terminal and JSON rendering used by the CLI and the UI."""

from .report import (analysis_to_dict, first_fix, fix_plan, host_high_count, most_dangerous_host, new_things,
                     paint, progress_text, render_analysis, render_fix_plan, render_receipt, render_why, render_recheck, render_diff, render_history)

__all__ = [
    "analysis_to_dict", "first_fix", "fix_plan", "host_high_count", "most_dangerous_host", "new_things",
    "paint", "progress_text", "render_analysis", "render_fix_plan", "render_receipt", "render_why", "render_recheck", "render_diff", "render_history",
]
