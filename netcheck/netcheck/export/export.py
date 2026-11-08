"""FR-15: findings.csv + scores.csv for a whole folder, and a checker against an answer key."""

from __future__ import annotations

import csv
import fnmatch
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

from ..parse.nmap_xml import ScanFileError, load_scan
from ..analysis.rules import Analysis, analyze

FINDINGS_HEADER = ["file", "ip", "port", "finding_code", "severity"]
SCORES_HEADER = ["file", "network_score"]


@dataclass
class FileResult:
    name: str
    analysis: Optional[Analysis] = None
    error: Optional[str] = None
    problem: Optional[ScanFileError] = None  # the error with its Romanian text, for the CLI and the UI

    @property
    def score_text(self) -> str:
        return "ERROR" if self.analysis is None else str(self.analysis.score)


def analyze_file(path: Path) -> FileResult:
    try:
        return FileResult(path.name, analysis=analyze(load_scan(path)))
    except ScanFileError as exc:
        return FileResult(path.name, error=str(exc), problem=exc)
    except Exception as exc:  # never crash on one bad file - continue with the others
        return FileResult(path.name, error=f"unexpected error: {type(exc).__name__}: {exc}")


def scan_files(folder: Path, pattern: str = "*.xml") -> List[Path]:
    """Scan files in the folder, sorted. Hidden files are skipped: a USB stick that went
    through a Mac holds a "._name.xml" metadata file next to every real file."""
    pat = pattern.lower()
    files = [p for p in folder.iterdir()
             if p.is_file() and not p.name.startswith(".") and fnmatch.fnmatch(p.name.lower(), pat)]
    return sorted(files, key=lambda p: p.name)


def nested_scan_files(folder: Path, pattern: str = "*.xml") -> List[str]:
    """Scan files inside subfolders, which export does NOT read: relative paths, sorted.

    A Test Set that unpacks one folder too deep (testset/testset/*.xml) or groups its files
    in folders would otherwise lose rows without a word. Export never reads them (that would
    change what lands in the CSVs); the CLI and tools/check_results.py warn instead.
    Hidden folders and files are skipped and symbolic links are not followed.
    """
    pat = pattern.lower()
    found = []
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        if Path(root) == folder:
            continue
        for name in files:
            if not name.startswith(".") and fnmatch.fnmatch(name.lower(), pat):
                found.append((Path(root) / name).relative_to(folder).as_posix())
    return sorted(found)


def analyze_folder(folder: Path, pattern: str = "*.xml") -> List[FileResult]:
    return [analyze_file(p) for p in scan_files(folder, pattern)]


def analyze_path(path: Path, pattern: str = "*.xml") -> List[FileResult]:
    """A folder (the whole Test Set) or one file (the jury's live re-run)."""
    if path.is_dir():
        return analyze_folder(path, pattern)
    return [analyze_file(path)]


def finding_rows(results: List[FileResult]) -> List[List[str]]:
    rows = []
    for r in results:
        if r.analysis is None:
            continue
        for f in r.analysis.findings:
            rows.append([r.name, f.ip, "" if f.port is None else str(f.port), f.code, f.severity])
    return rows


def score_rows(results: List[FileResult]) -> List[List[str]]:
    return [[r.name, r.score_text] for r in results]


def write_csvs(results: List[FileResult], out_dir: Path) -> Tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings_path = out_dir / "findings.csv"
    scores_path = out_dir / "scores.csv"
    with findings_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(FINDINGS_HEADER)
        w.writerows(finding_rows(results))
    with scores_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(SCORES_HEADER)
        w.writerows(score_rows(results))
    return findings_path, scores_path


# --------------------------------------------------------------------------
# validation against an answer key
# --------------------------------------------------------------------------

def _read_csv(path: Path) -> List[List[str]]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        rows = [[c.strip() for c in row] for row in csv.reader(fh) if any(c.strip() for c in row)]
    return rows[1:] if rows else []


@dataclass
class ValidationReport:
    missing: List[Tuple[str, ...]] = field(default_factory=list)
    extra: List[Tuple[str, ...]] = field(default_factory=list)
    score_mismatch: List[Tuple[str, str, str]] = field(default_factory=list)  # file, expected, got
    expected_rows: int = 0
    matched_rows: int = 0
    expected_files: int = 0
    matched_scores: int = 0

    @property
    def ok(self) -> bool:
        return not (self.missing or self.extra or self.score_mismatch)


def validate(results: List[FileResult], expected_findings: Path, expected_scores: Path) -> ValidationReport:
    exp_f = Counter(tuple(r[:5]) for r in _read_csv(expected_findings))
    got_f = Counter(tuple(r) for r in finding_rows(results))
    rep = ValidationReport()
    rep.missing = sorted((exp_f - got_f).elements())
    rep.extra = sorted((got_f - exp_f).elements())
    rep.expected_rows = sum(exp_f.values())
    rep.matched_rows = sum((exp_f & got_f).values())

    exp_s = {r[0]: r[1] for r in _read_csv(expected_scores) if len(r) >= 2}
    got_s = dict(score_rows(results))
    rep.expected_files = len(exp_s)
    for name, expected in sorted(exp_s.items()):
        got = got_s.get(name, "<file not found>")
        if got == expected:
            rep.matched_scores += 1
        else:
            rep.score_mismatch.append((name, expected, got))
    return rep
