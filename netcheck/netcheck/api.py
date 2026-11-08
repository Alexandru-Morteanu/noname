"""One call per UI screen: plain, JSON-safe dicts for Home, a device, a finding and History.

The UI (FR-11) renders what these return and computes nothing itself: every score, finding,
text and order comes from the same functions as the CLI and the CSV, so they cannot disagree.
Nothing here raises for a bad scan file: the result is {"ok": False, "error": {"en", "ro"}},
ready to show (live check 5). Scan text (hostnames, titles, banners) is returned as data;
the UI escapes it. Live scans stay in the CLI, where the guardrail and sudo live.

    home(path, lang)                 score, band, "fix this first", next fixes, devices, change alert
    device(path, ip, lang)           one device and its findings, worst first
    finding(path, ip, code, port, lang)   explanation, steps, comparison, "why", helper card
    history(network, lang)           stored scans, score trend, what changed last time
    receipt(ref, lang)               proof receipt of a recheck, checked against the saved scans
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Union

from .analysis.rules import Analysis, analyze
from .analysis.why import why
from .core.models import Finding, Host, ip_sort_key
from .explain.explain import explain_finding, helper_card
from .explain.i18n import LANGS, t
from .history import (HistoryError, diff, file_sha256, find_record, load_all, load_rechecks, names_for,
                      previous_of, proof_receipt, verify_receipt)
from .parse.devices import device_label, guess_device_type, mask_mac
from .parse.nmap_xml import ScanFileError, load_scan
from .report.report import (first_fix, fix_plan, host_high_count, host_points, most_dangerous_host, new_things, priority,
                            score_band)

PathLike = Union[str, Path]


def _both(key: str, **values) -> Dict[str, str]:
    return {lang: t(key, lang, **values) for lang in LANGS}


def _error(exc: Exception, name: Optional[str] = None) -> dict:
    """A user-facing error in both languages; with a file name, the same sentence as the CLI."""
    text = {lang: exc.text(lang) if hasattr(exc, "text") else str(exc) for lang in LANGS}
    if name:
        text = {lang: t("cannot_analyse", lang, name=name, reason=text[lang]) for lang in LANGS}
    return {"ok": False, "error": text}


def _load(path: PathLike):
    """(analysis, sha256) or raises ScanFileError."""
    analysis = analyze(load_scan(path))
    return analysis, file_sha256(Path(path))


def _band(analysis: Analysis) -> dict:
    """Traffic light from the standard score; any high finding shows at most "needs attention"
    (PLAN.md #27), so a score of 80 with an open camera never looks "good"."""
    style, key = score_band(analysis.score)
    if style == "good" and any(f.severity == "high" for f in analysis.findings):
        style, key = "medium", "band_medium"
    return {"level": style, "label": _both(key)}


def _host(analysis: Analysis, ip: str) -> Optional[Host]:
    return next((h for h in analysis.scan.hosts if h.ip == ip), None)


def _device_row(analysis: Analysis, h: Host, names: Dict[str, str], gateway: Optional[str], lang: str) -> dict:
    found = [f for f in analysis.findings if f.ip == h.ip]
    kind = guess_device_type(h, gateway, analysis.scan.self_ip)
    worst = min(found, key=priority).severity if found else None
    return {
        "ip": h.ip,
        "name": names.get(h.ip) or h.hostname or h.vendor or device_label(kind, lang),
        "named_by_user": h.ip in names,
        "device_type": kind,
        "device_type_label": device_label(kind, lang),
        "vendor": h.vendor,
        "hostname": h.hostname,
        "mac_masked": mask_mac(h.mac) if h.mac else None,
        "risk_points": sum(f.points for f in found),
        "worst_severity": worst,
        "findings": len(found),
        "open_ports": len(h.open_ports),
        "unknown": any(f.code == "UNKNOWN_DEVICE" for f in found),
    }


def _devices(analysis: Analysis, names: Dict[str, str], gateway: Optional[str], lang: str) -> List[dict]:
    """Worst first, the same order as "most dangerous device": points, high findings, IP."""
    pts, highs = host_points(analysis), host_high_count(analysis)
    hosts = sorted(analysis.scan.hosts,
                   key=lambda h: (-pts.get(h.ip, 0), -highs.get(h.ip, 0), ip_sort_key(h.ip)))
    return [_device_row(analysis, h, names, gateway, lang) for h in hosts]


def _finding_text(f: Finding, host: Optional[Host], lang: str, gateway: Optional[str]) -> dict:
    e = explain_finding(f, host, lang, gateway)
    return {"ip": f.ip, "port": f.port, "protocol": f.protocol, "code": f.code, "severity": f.severity,
            "points": f.points, "title": e.title, "explanation": e.text, "steps": e.steps,
            "analogy": e.analogy, "effort": e.effort, "references": e.refs}


def _alert(analysis: Analysis, sha: str, lang: str, gateway: Optional[str]) -> Optional[dict]:
    """FR-13 on Home: what is new since the previous scan, if this scan is in the history."""
    record = next((r for r in load_all() if r.get("sha256") == sha), None)
    prev = previous_of(record) if record else None
    if prev is None:
        return None
    things = new_things(diff(prev, record), lang, gateway)
    return None if things["nothing_new"] else things


def home(path: PathLike, lang: str = "en", gateway: Optional[str] = None,
         network: Optional[str] = None) -> dict:
    """Everything the Home screen shows, for one scan file (the jury question in one call)."""
    try:
        analysis, sha = _load(path)
    except ScanFileError as exc:
        return _error(exc, Path(path).name)
    names = names_for([h.ip for h in analysis.scan.hosts], network)
    plan = fix_plan(analysis, lang, gateway)
    worst = most_dangerous_host(analysis)
    # the same "what first" as the CLI and `ask`: the worst problem on the most dangerous device
    first, rest = None, plan
    picked = first_fix(analysis, lang, gateway)
    if picked is not None:
        f = picked[0]
        key = (f.ip, f.port, f.code)
        row = next((p for p in plan if (p["ip"], p["port"], p["code"]) == key), {})
        rest = [p for p in plan if (p["ip"], p["port"], p["code"]) != key]
        first = dict(row, **_finding_text(f, _host(analysis, f.ip), lang, gateway))
        # the preview for this fix alone, from today's score (the plan's running score assumes its own order)
        total = sum(x.points for x in analysis.findings)
        first.update(score_before=analysis.score, score_after=max(0, 100 - (total - f.points)),
                     points_gained=f.points)
    return {
        "ok": True,
        "file": analysis.scan.file,
        "scanned_at": analysis.scan.start,
        "score": analysis.score,
        "band": _band(analysis),
        "most_dangerous_ip": worst.ip if worst else None,
        "fix_first": first,
        "next_fixes": rest[:3],
        "total_fixes": len(plan),
        "devices": _devices(analysis, names, gateway, lang),
        "alert": _alert(analysis, sha, lang, gateway),
    }


def device(path: PathLike, ip: str, lang: str = "en", gateway: Optional[str] = None,
           network: Optional[str] = None) -> dict:
    """One device: who it is, its open ports and its findings, worst first."""
    try:
        analysis, _ = _load(path)
    except ScanFileError as exc:
        return _error(exc, Path(path).name)
    h = _host(analysis, ip)
    if h is None:
        return {"ok": False, "error": _both("why_nothing")}
    found = sorted((f for f in analysis.findings if f.ip == ip), key=priority)
    row = _device_row(analysis, h, names_for([ip], network), gateway, lang)
    return dict(row, ok=True,
                ports=[{"protocol": p.protocol, "port": p.portid, "service": p.service.name,
                        "product": p.service.product, "version": p.service.version}
                       for p in sorted(h.open_ports, key=lambda p: (p.protocol, p.portid))],
                finding_list=[_finding_text(f, h, lang, gateway) for f in found])


def finding(path: PathLike, ip: str, code: str, port: Optional[int] = None, lang: str = "en",
            gateway: Optional[str] = None) -> dict:
    """The Fix screen: explanation, steps, comparison, "Why do we say this?" (I4), helper card (I3)."""
    try:
        analysis, _ = _load(path)
    except ScanFileError as exc:
        return _error(exc, Path(path).name)
    f = next((f for f in analysis.findings if f.ip == ip and f.code == code and f.port == port), None)
    if f is None:
        return {"ok": False, "error": _both("why_nothing")}
    h = _host(analysis, ip)
    return dict(_finding_text(f, h, lang, gateway), ok=True,
                why=why(f, analysis.scan, lang), helper_card=helper_card(f, h, lang, gateway))


def history(network: Optional[str] = None, lang: str = "en", gateway: Optional[str] = None) -> dict:
    """The History screen: stored scans of one network (default: the latest), trend, last change."""
    records = load_all(network)
    if network is None and records:
        network = records[-1]["network"]
        records = load_all(network)
    rows, prev = [], None
    for r in records:
        rows.append({"id": r["id"], "file": r["file"], "scanned_at": r["scanned_at"], "score": r["score"],
                     "findings": len(r["findings"]),
                     "change": None if prev is None else r["score"] - prev["score"]})
        prev = r
    last = None
    if len(records) >= 2:
        d = diff(records[-2], records[-1])
        last = dict(d.as_dict(), new_things=new_things(d, lang, gateway))
    return {"ok": True, "network": network, "scans": rows, "trend": [r["score"] for r in records],
            "last_change": last, "rechecks": len(load_rechecks())}


def receipt(ref: Optional[str] = None, lang: str = "en") -> dict:
    """The proof receipt of a recheck (default: the latest), checked against the saved scan files."""
    rechecks = load_rechecks()
    if ref:
        rechecks = [r for r in rechecks if r["id"].startswith(ref) or r["id"].startswith("recheck-" + ref)]
        if len(rechecks) != 1:
            return {"ok": False, "error": _both("receipt_unknown", ref=ref)}
    if not rechecks:
        return {"ok": False, "error": _both("receipt_none")}
    rec = rechecks[-1]
    try:
        r = proof_receipt(find_record(rec["of"], rec["network"]), rec)
    except HistoryError as exc:
        return _error(exc)
    return {"ok": True, "receipt": r, "check": verify_receipt(r),
            "verdict": _both(f"receipt_verdict_{r['verdict']}")}
