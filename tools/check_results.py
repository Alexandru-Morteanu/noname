#!/usr/bin/env python3
"""Sanity checks on findings.csv / scores.csv before the Test Set upload (PLAN.md §15.1).

  python3 -I tools/check_results.py RESULTS_DIR TESTSET_DIR --code NETCHECK_PROJECT_DIR

Checks the files the way the jury will read them: exact headers, LF only, no BOM,
one score row per scan file, no finding rows for ERROR files, known codes with the
catalog severity, an empty port only for UNKNOWN_DEVICE, and every score equal to
100 minus the points of its findings. Exit 0 = all good, 1 = something to look at.
It only reads; it never changes a CSV.
"""

import argparse
import csv
import io
import sys
from pathlib import Path

FINDINGS_HEADER = ["file", "ip", "port", "finding_code", "severity"]
SCORES_HEADER = ["file", "network_score"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results")
    ap.add_argument("testset")
    ap.add_argument("--code", required=True, help="the netcheck project folder whose catalog to use")
    args = ap.parse_args()

    sys.path.insert(0, str(Path(args.code).resolve()))
    from netcheck.analysis.rules import CATALOG  # the catalog of the exact commit that produced the files

    problems, notes = [], []
    results, testset = Path(args.results), Path(args.testset)

    def read(name, header):
        raw = (results / name).read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            problems.append(f"{name}: starts with a BOM")
        if b"\r" in raw:
            problems.append(f"{name}: contains CR (must be LF only)")
        rows = list(csv.reader(io.StringIO(raw.decode("utf-8"))))
        if not rows or rows[0] != header:
            problems.append(f"{name}: header is {rows[0] if rows else 'missing'}, expected {header}")
        return rows[1:]

    findings = read("findings.csv", FINDINGS_HEADER)
    scores = read("scores.csv", SCORES_HEADER)

    scan_files = sorted(p.name for p in testset.iterdir()
                        if p.is_file() and not p.name.startswith(".") and p.name.lower().endswith(".xml"))
    others = sorted(p.name for p in testset.iterdir()
                    if not p.name.startswith(".") and not p.name.lower().endswith(".xml"))
    if others:
        notes.append(f"non-.xml entries in the Test Set folder (not exported): {', '.join(others)}")
    # scan files one folder too deep are not exported: never let them go missing quietly
    nested = sorted(str(p.relative_to(testset)) for p in testset.rglob("*")
                    if p.is_file() and p.parent != testset and p.name.lower().endswith(".xml")
                    and not any(part.startswith(".") for part in p.relative_to(testset).parts))
    if nested:
        problems.append(f"{len(nested)} .xml file(s) in subfolders were NOT exported: {', '.join(nested[:10])}"
                        " - run on the folder that holds them")

    score_of = {}
    for row in scores:
        if len(row) != 2:
            problems.append(f"scores.csv: bad row {row}")
            continue
        name, value = row
        if name in score_of:
            problems.append(f"scores.csv: {name} appears twice")
        score_of[name] = value
        if value != "ERROR" and not (value.isdigit() and 0 <= int(value) <= 100):
            problems.append(f"scores.csv: {name} has score {value!r}")
    missing = [n for n in scan_files if n not in score_of]
    extra = [n for n in score_of if n not in scan_files]
    if missing:
        problems.append(f"scores.csv: no row for {', '.join(missing)}")
    if extra:
        problems.append(f"scores.csv: rows for files not in the folder: {', '.join(extra)}")

    points = {n: 0 for n in score_of}
    for row in findings:
        if len(row) != 5:
            problems.append(f"findings.csv: bad row {row}")
            continue
        name, ip, port, code, severity = row
        if score_of.get(name) == "ERROR":
            problems.append(f"findings.csv: finding for unreadable file {name}: {row}")
        if name not in score_of:
            problems.append(f"findings.csv: {name} has no score row")
        entry = CATALOG.get(code)
        if entry is None:
            problems.append(f"findings.csv: unknown code {code!r}: {row}")
            continue
        if severity != entry.severity:
            problems.append(f"findings.csv: {code} must be {entry.severity!r}, got {severity!r}: {row}")
        if (port == "") != (code == "UNKNOWN_DEVICE"):
            problems.append(f"findings.csv: port {port!r} is wrong for {code}: {row}")
        elif port and not (port.isdigit() and 0 <= int(port) <= 65535):
            problems.append(f"findings.csv: port {port!r} is not a port number: {row}")
        points[name] = points.get(name, 0) + entry.points

    for name, value in score_of.items():
        if value.isdigit() and int(value) != max(0, 100 - points.get(name, 0)):
            problems.append(f"{name}: score {value} but its findings give {max(0, 100 - points[name])}")

    errors = sorted(n for n, v in score_of.items() if v == "ERROR")
    print(f"files: {len(scan_files)} scan file(s), {len(score_of)} score row(s), {len(findings)} finding row(s)")
    print(f"ERROR files: {', '.join(errors) if errors else 'none'}")
    for n in notes:
        print(f"NOTE: {n}")
    for p in problems:
        print(f"PROBLEM: {p}")
    print("CHECKS PASSED" if not problems else f"{len(problems)} PROBLEM(S) - look before uploading")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
