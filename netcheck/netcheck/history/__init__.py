"""Stage 5: local scan history, before/after diff and change alerts (FR-10/FR-13, NFR-02)."""

from .store import (HistoryError, RecheckResult, add_record, clear_history, diff, file_sha256,
                    find_record, history_dir, latest_full_scan, latest_network, load_all,
                    netcheck_home, previous_of, recheck_against, save_recheck, scans_dir, snapshot)

__all__ = [
    "HistoryError", "RecheckResult", "add_record", "clear_history", "diff", "file_sha256",
    "find_record", "history_dir", "latest_full_scan", "latest_network", "load_all",
    "netcheck_home", "previous_of", "recheck_against", "save_recheck", "scans_dir", "snapshot",
]
