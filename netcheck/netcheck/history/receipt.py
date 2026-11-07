"""I2-b: the proof receipt for "I fixed it" - what one recheck proves, in a form anyone can check.

A receipt joins a full scan and the recheck of one device made after it: both times, what
closed, what is still open, and the SHA-256 of both scan files. Re-hashing the two XML files
proves the receipt talks about exactly those scans; `fingerprint` (SHA-256 of the receipt
itself) shows it was not edited after it was made. No clock and no randomness: the same two
records always give the same receipt.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Optional

from ..core.errors import LocalizedError
from .store import HistoryError, file_sha256, scans_dir

RECEIPT_SCHEMA = 1


class ReceiptError(HistoryError, LocalizedError):
    pass


def _utc(ts) -> Optional[str]:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None


def _side(rec: dict) -> dict:
    return {"id": rec["id"], "file": rec["file"], "sha256": rec["sha256"],
            "scanned_at": rec["scanned_at"], "scanned_at_utc": _utc(rec["scanned_at"])}


def _points(findings) -> int:
    return sum(f["points"] for f in findings)


def receipt_fingerprint(receipt: dict) -> str:
    """SHA-256 of the receipt's canonical JSON, without the fingerprint field itself."""
    body = {k: v for k, v in receipt.items() if k != "fingerprint"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def proof_receipt(scan_record: dict, recheck_record: dict) -> dict:
    """The receipt for one recheck, against the full scan it was compared with.

    verdict: "fixed" (something closed, nothing left on the device), "partly_fixed",
    "not_fixed" (nothing closed), "clean" (the device had nothing to fix) or
    "unreachable" (the device did not answer, so nothing is proven).
    score_after_estimate is the network score if no other device changed since the scan;
    the official score only changes with a new full scan.
    """
    if recheck_record.get("kind") != "recheck":
        raise ReceiptError("receipt_not_recheck")
    if recheck_record.get("of") != scan_record.get("id"):
        raise ReceiptError("receipt_mismatch", recheck=recheck_record.get("id"), scan=scan_record.get("id"))

    closed, still_open = recheck_record["resolved"], recheck_record["still_open"]
    new, unconfirmed = recheck_record["new_findings"], recheck_record["unconfirmed"]
    if not recheck_record["reachable"]:
        verdict = "unreachable"
    elif closed:
        verdict = "partly_fixed" if recheck_record["findings"] else "fixed"
    else:
        verdict = "not_fixed" if recheck_record["findings"] else "clean"

    remaining = _points(scan_record["findings"]) - _points(closed) + _points(new)
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "kind": "proof_receipt",
        "ip": recheck_record["ip"],
        "network": scan_record["network"],
        "verdict": verdict,
        "before": _side(scan_record),
        "after": _side(recheck_record),
        "closed": closed,
        "still_open": still_open,
        "new_findings": new,
        "unconfirmed": unconfirmed,
        "points_closed": _points(closed),
        "score_before": scan_record["score"],
        "score_after_estimate": max(0, 100 - remaining) if recheck_record["reachable"] else scan_record["score"],
    }
    receipt["fingerprint"] = receipt_fingerprint(receipt)
    return receipt


def verify_receipt(receipt: dict, folder: Optional[Path] = None) -> dict:
    """Check a receipt: its fingerprint, and each scan file still on disk against its SHA-256.

    Per side: "match", "changed" (the file is there but differs) or "missing" (not in `folder`,
    by default the saved live scans). Returns {"fingerprint_ok": bool, "before": ..., "after": ...}.
    """
    folder = Path(folder) if folder is not None else scans_dir()
    result = {"fingerprint_ok": receipt.get("fingerprint") == receipt_fingerprint(receipt)}
    for side in ("before", "after"):
        info = receipt[side]
        path = folder / Path(info["file"]).name
        if not path.is_file():
            result[side] = "missing"
        else:
            result[side] = "match" if file_sha256(path) == info["sha256"] else "changed"
    return result
