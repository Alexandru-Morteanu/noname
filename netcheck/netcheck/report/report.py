"""Terminal and JSON rendering. Colour is never the only signal (labels always printed)."""

from __future__ import annotations

import os
import shutil
import sys
import textwrap
import time
from typing import Dict, List, Optional

from ..parse.devices import device_label, guess_device_type, is_random_mac, mask_mac
from ..explain.explain import LANGS, EFFORT_RANK, explain_finding
from ..explain.i18n import t
from ..core.models import Finding, Host
from ..analysis.rules import CATALOG, SEVERITY_ORDER, Analysis, http_title

_COLORS = {"high": "31", "medium": "33", "low": "36", "info": "37", "good": "32", "bold": "1", "dim": "2"}
_CATALOG_ORDER = {code: i for i, code in enumerate(CATALOG)}


def _use_color(stream=sys.stdout) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"


def paint(text: str, style: str, enabled: Optional[bool] = None) -> str:
    if enabled is None:
        enabled = _use_color()
    code = _COLORS.get(style)
    return f"\033[{code}m{text}\033[0m" if enabled and code else text


def score_band(score: int) -> tuple:
    """(colour style, i18n key) - green >= 80, yellow >= 50, red below."""
    if score >= 80:
        return "good", "band_good"
    if score >= 50:
        return "medium", "band_medium"
    return "high", "band_high"


def priority(f: Finding):
    """Most dangerous first: severity, then catalog order, then address."""
    return (SEVERITY_ORDER[f.severity], _CATALOG_ORDER.get(f.code, 99), f.sort_key)


def host_points(analysis: Analysis) -> Dict[str, int]:
    pts: Dict[str, int] = {}
    for f in analysis.findings:
        pts[f.ip] = pts.get(f.ip, 0) + f.points
    return pts


def host_high_count(analysis: Analysis) -> Dict[str, int]:
    """Number of 'high' severity findings per device (D2 tie-break)."""
    highs: Dict[str, int] = {}
    for f in analysis.findings:
        if f.severity == "high":
            highs[f.ip] = highs.get(f.ip, 0) + 1
    return highs


def most_dangerous_host(analysis: Analysis) -> Optional[Host]:
    """The device the owner should look at first.

    Tie-break (D2): total risk points, then the number of high-severity findings
    (one high beats two mediums that happen to sum to the same points), then the
    lowest IP so the choice is deterministic.
    """
    pts = host_points(analysis)
    if not pts or max(pts.values()) == 0:
        return None
    highs = host_high_count(analysis)
    return max(
        analysis.scan.hosts,
        key=lambda h: (pts.get(h.ip, 0), highs.get(h.ip, 0), [-x for x in h.sort_key]),
    )


def first_fix(analysis: Analysis, lang: str = "en", gateway: Optional[str] = None):
    """(finding, explanation): the worst problem on the most dangerous device, or None.

    Same device as most_dangerous_host(), so "which device?" and "what first?" agree.
    """
    worst = most_dangerous_host(analysis)
    if worst is None:
        return None
    f = min((f for f in analysis.findings if f.ip == worst.ip and f.points > 0), key=priority)
    return f, explain_finding(f, worst, lang, gateway)


def fix_plan(analysis: Analysis, lang: str = "en", gateway: Optional[str] = None) -> List[dict]:
    """I1-b: an ordered list of fixes, each with its score preview and effort.

    One fix = one finding worth points. Ordered by biggest point gain first, then
    by least effort, then by the usual "most dangerous" priority. `score_before`
    and `score_after` are the standard score with the fixes above this one already
    applied, so the list reads top to bottom as a running total.

    Deterministic: the order and the numbers depend only on the findings, never on
    dict iteration order or a clock.
    """
    scored = [f for f in analysis.findings if f.points > 0]
    hosts_by_ip = {h.ip: h for h in analysis.scan.hosts}
    # order the fixes: most points first, then easiest, then most-dangerous priority
    ordered = sorted(
        scored,
        key=lambda f: (-f.points, EFFORT_RANK.get(f.code, 3), priority(f)),
    )

    remaining = sum(f.points for f in scored)
    running = max(0, 100 - remaining)  # == analysis.score
    plan: List[dict] = []
    for f in ordered:
        ex = explain_finding(f, hosts_by_ip.get(f.ip), lang, gateway)
        before = running
        running = min(100, running + f.points)
        plan.append({
            "ip": f.ip,
            "port": f.port,
            "protocol": f.protocol,
            "code": f.code,
            "severity": f.severity,
            "where": f.where,
            "title": ex.title,
            "first_step": ex.steps[0] if ex.steps else "",
            "effort": ex.effort,
            "points_gained": f.points,
            "score_before": before,
            "score_after": running,
        })
    return plan


def render_fix_plan(analysis: Analysis, lang: str = "en", gateway: Optional[str] = None,
                    color: Optional[bool] = None) -> str:
    """Terminal view of fix_plan: biggest win first, with the running score preview."""
    c = (lambda text, style: paint(text, style, color))
    plan = fix_plan(analysis, lang, gateway)
    out = [c(t("fix_plan", lang), "bold")]
    if not plan:
        out.append("  " + c(t("fix_plan_empty", lang), "good"))
        return "\n".join(out)
    for i, step in enumerate(plan, 1):
        sev = c(f"[{t('sev_' + step['severity'], lang):<6}]", step["severity"])
        out.append(f"  {i}. {sev} {step['where']:<20} {step['title']}")
        preview = t("fix_plan_step", lang, before=step["score_before"], after=step["score_after"],
                    effort=step["effort"])
        gain = t("fix_plan_gain", lang, gain=step["points_gained"])
        out.append(c(f"       {preview}  ({gain})", "good"))
        if step["first_step"]:
            out.extend(_wrap(step["first_step"], 7, "-> "))
    return "\n".join(out)


def _wrap(text: str, indent: int, first_prefix: str = "") -> List[str]:
    width = max(60, min(shutil.get_terminal_size((110, 20)).columns, 120))
    pad = " " * indent
    return textwrap.wrap(text, width=width, initial_indent=pad + first_prefix,
                         subsequent_indent=pad + " " * len(first_prefix), break_on_hyphens=False) or [pad]


def _table(rows: List[List[str]], indent: str = "  ") -> List[str]:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return [indent + "  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() for r in rows]


def render_analysis(analysis: Analysis, gateway: Optional[str] = None, color: Optional[bool] = None,
                    lang: str = "en", explain: bool = True) -> str:
    c = (lambda text, style: paint(text, style, color))
    scan = analysis.scan
    hosts_by_ip = {h.ip: h for h in scan.hosts}
    self_ip = scan.self_ip
    out: List[str] = []

    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(scan.start)) if scan.start else t("unknown_time", lang)
    out.append(c(f"netcheck · {scan.file}", "bold"))
    out.append(t("scanned", lang, when=when, ver=scan.nmap_version or "?", n=len(scan.hosts)))
    out.append("")
    style, band = score_band(analysis.score)
    out.append(f"  {t('score', lang)}  " + c(f"{analysis.score}/100  {t(band, lang)}", style))
    worst = most_dangerous_host(analysis)
    if worst is not None:
        out.append("  " + t("most_dangerous", lang, ip=worst.ip, name=worst.hostname or worst.vendor or t("unnamed", lang),
                             kind=device_label(guess_device_type(worst, gateway, self_ip), lang),
                             pts=host_points(analysis)[worst.ip]))
    ff = first_fix(analysis, lang, gateway)
    if ff is not None:
        f, ex = ff
        out.append("  " + c(f"{t('do_first', lang)}: ", "bold") + f"{ex.title} ({f.where}) - {ex.steps[0]}")
    out.append("")

    # devices
    hosts = sorted(scan.hosts, key=lambda h: h.sort_key)
    out.append(c(f"{t('devices', lang)} ({len(hosts)})", "bold"))
    if hosts:
        rows = [[t("col_ip", lang), t("col_mac", lang), t("col_vendor", lang), t("col_host", lang), t("col_type", lang)]]
        for h in hosts:
            vendor = h.vendor or (t("private_mac", lang) if is_random_mac(h.mac) else "-")
            rows.append([h.ip, mask_mac(h.mac), vendor, h.hostname or "-",
                         device_label(guess_device_type(h, gateway, self_ip), lang)])
        table = _table(rows)
        out.append(c(table[0], "dim"))
        for h, line in zip(hosts, table[1:]):
            out.append(line)
            for p in sorted(h.ports, key=lambda p: (p.protocol, p.portid)):
                extra = [p.service.tunnel.upper()] if p.service.tunnel else []
                title = http_title(p)
                if title:
                    extra.append(f'title "{title}"')
                detail = "  ".join(x for x in [p.service.name or "?", p.service.describe(), *extra] if x)
                line_p = f"      {p.label:<10} {p.state:<14} {detail}"
                out.append(line_p if p.is_open else c(f"{line_p}  {t('not_open', lang)}", "dim"))
    out.append("")

    # findings
    findings = sorted(analysis.findings, key=priority)
    head = c(f"{t('findings', lang)} ({len(findings)})", "bold")
    out.append(head + (f"  - {t('most_first', lang)}" if findings else ""))
    if not findings:
        out.append("  " + c(t("no_findings", lang), "good"))
    for f in findings:
        ex = explain_finding(f, hosts_by_ip.get(f.ip), lang, gateway)
        sev = c(f"[{t('sev_' + f.severity, lang):<6} -{f.points:>2}]", f.severity)
        out.append(f"  {sev} {f.where:<20} {f.code:<22} {ex.title}")
        if explain:
            out.extend(_wrap(ex.text, 17))
            if ex.analogy:
                out.extend(c(line, "dim") for line in _wrap(ex.analogy, 17))
            out.append(f"{'':17}{t('how_to_fix', lang)}:")
            for i, step in enumerate(ex.steps, 1):
                out.extend(_wrap(step, 19, f"{i}. "))
        out.append(c(f"  {'':14} {t('evidence', lang)}: {f.evidence}", "dim"))
        if explain and ex.refs:
            out.append(c(f"  {'':14} {t('refs', lang)}: {'; '.join(ex.refs)}", "dim"))
        if explain:
            out.append("")
    return "\n".join(out).rstrip()


def analysis_to_dict(analysis: Analysis, gateway: Optional[str] = None) -> dict:
    """Everything the UI needs, both languages included."""
    scan = analysis.scan
    pts = host_points(analysis)
    hosts_by_ip = {h.ip: h for h in scan.hosts}
    self_ip = scan.self_ip
    hosts = []
    for h in sorted(scan.hosts, key=lambda h: h.sort_key):
        kind = guess_device_type(h, gateway, self_ip)
        hosts.append({
            "ip": h.ip,
            "mac_masked": mask_mac(h.mac),
            "vendor": h.vendor,
            "hostname": h.hostname,
            "device_type": kind,
            "device_type_label": {lang: device_label(kind, lang) for lang in LANGS},
            "is_self": h.ip == self_ip,
            "risk_points": pts.get(h.ip, 0),
            "ports": [
                {
                    "protocol": p.protocol,
                    "port": p.portid,
                    "state": p.state,
                    "service": p.service.name,
                    "product": p.service.product,
                    "version": p.service.version,
                    "tunnel": p.service.tunnel,
                    "http_title": http_title(p),
                }
                for p in sorted(h.ports, key=lambda p: (p.protocol, p.portid))
            ],
        })

    findings = []
    for f in sorted(analysis.findings, key=priority):
        exs = {lang: explain_finding(f, hosts_by_ip.get(f.ip), lang, gateway) for lang in LANGS}
        findings.append({
            "ip": f.ip,
            "port": f.port,
            "protocol": f.protocol,
            "code": f.code,
            "severity": f.severity,
            "points": f.points,
            "evidence": f.evidence,
            "title": {lang: e.title for lang, e in exs.items()},
            "explanation": {lang: e.text for lang, e in exs.items()},
            "analogy": {lang: e.analogy for lang, e in exs.items()},
            "fix_steps": {lang: e.steps for lang, e in exs.items()},
            "references": exs["en"].refs,
        })

    worst = most_dangerous_host(analysis)
    ff = first_fix(analysis, "en", gateway)
    return {
        "file": scan.file,
        "scan_start": scan.start,
        "network_score": analysis.score,
        "most_dangerous_ip": worst.ip if worst else None,
        "first_fix": {"ip": ff[0].ip, "port": ff[0].port, "code": ff[0].code} if ff else None,
        "hosts": hosts,
        "findings": findings,
    }


# --------------------------------------------------------------------------
# history (FR-10) and alerts (FR-13)
# --------------------------------------------------------------------------

def _when(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "?"


# I5-b: service name -> the risk line that explains a newly opened port in plain words.
# Only a hint for the "something new" view; the authoritative findings still come
# from the rules engine on a full analysis.
def _port_risk_sentence(service: Optional[str], lang: str) -> str:
    from ..explain.explain import ANALOGIES
    from ..analysis.rules import SERVICE_RULES, SMB_SERVICES
    name = (service or "").lower()
    code = None
    for c, names, _proto in SERVICE_RULES:
        if name in names:
            code = c
            break
    if code is None and name in SMB_SERVICES:
        code = "SMB_EXPOSED"
    if code is None:
        return ""
    return ANALOGIES.get(code, {}).get(lang, "")


def new_things(d, lang: str = "en", gateway: Optional[str] = None) -> dict:
    """I5-b: "I just plugged in something new" - the new devices and newly opened
    ports of a history diff, as plain sentences a non-technical person understands.

    Reuses history.diff (d.new_devices, d.opened_ports); invents nothing.
    """
    from ..history.store import describe_host, describe_port

    devices = []
    for h in d.new_devices:
        name = h.get("hostname") or h.get("vendor")
        where = f"{h['ip']} ({name})" if name else h["ip"]
        open_ports = []
        for p in h.get("open_ports", []):
            what = f"{p['protocol']}/{p['port']}" + (f" ({p['service']})" if p.get("service") else "")
            open_ports.append({
                "protocol": p["protocol"],
                "port": p["port"],
                "service": p.get("service"),
                "what": what,
                "risk": _port_risk_sentence(p.get("service"), lang),
            })
        devices.append({
            "ip": h["ip"],
            "sentence": t("new_device_plain", lang, where=where),
            "detail": describe_host(h),
            "open_ports": open_ports,
        })

    ports = []
    for p in d.opened_ports:
        what = f"{p['protocol']}/{p['port']}" + (f" ({p['service']})" if p.get("service") else "")
        risk = _port_risk_sentence(p.get("service"), lang)
        ports.append({
            "ip": p["ip"],
            "protocol": p["protocol"],
            "port": p["port"],
            "service": p.get("service"),
            "sentence": t("new_port_plain", lang, ip=p["ip"], what=what),
            "risk": risk,
            "detail": describe_port(p),
        })

    nothing = not devices and not ports
    return {
        "nothing_new": nothing,
        "summary": t("new_nothing", lang) if nothing else "",
        "new_devices": devices,
        "new_ports": ports,
    }


def _finding_title(code: str, lang: str) -> str:
    from ..explain.explain import TEXTS  # local import keeps module start-up light
    return TEXTS.get(code, {}).get(lang, {}).get("title", code)


def render_diff(d, lang: str = "en", color: Optional[bool] = None) -> str:
    c = (lambda text, style: paint(text, style, color))
    old, new = d.old, d.new
    out = [c(t("changes", lang), "bold") + f"  {old['file']} ({_when(old['scanned_at'])})  ->  "
           f"{new['file']} ({_when(new['scanned_at'])})"]

    delta = d.score_delta
    if delta > 0:
        trend = c(f"+{delta} ▲ {t('better', lang)}", "good")
    elif delta < 0:
        trend = c(f"{delta} ▼ {t('worse', lang)}", "high")
    else:
        trend = t("same", lang)
    out.append(f"  {t('score_trend', lang)}: {old['score']} -> {new['score']}  ({trend})")
    out.append("")

    out.append(c(f"  ✔ {t('resolved', lang)} ({len(d.resolved)})", "good" if d.resolved else "dim"))
    for f in d.resolved:
        where = f"{f['ip']}:{f['port']}" if f["port"] is not None else f["ip"]
        out.append(f"      [{t('tag_resolved', lang)} -{f['points']:>2}] {where:<20} {f['code']:<22} {_finding_title(f['code'], lang)}")
    out.append(c(f"  ✖ {t('new_findings', lang)} ({len(d.new_findings)})", "high" if d.new_findings else "dim"))
    for f in d.new_findings:
        where = f"{f['ip']}:{f['port']}" if f["port"] is not None else f["ip"]
        out.append(f"      [{t('tag_new', lang)} -{f['points']:>2}] {where:<20} {f['code']:<22} {_finding_title(f['code'], lang)}")
    out.append("")

    from ..history.store import describe_host, describe_port
    sections = (
        ("new_devices", [describe_host(h) for h in d.new_devices]),
        ("removed_devices", [describe_host(h) for h in d.removed_devices]),
        ("opened_ports", [describe_port(p) for p in d.opened_ports]),
        ("closed_ports", [describe_port(p) for p in d.closed_ports]),
    )
    for key, items in sections:
        out.append(f"  {t(key, lang)}: " + (", ".join(items) if items else t("none", lang)))
    out.append("")

    out.append(c(t("alerts", lang), "bold"))
    if not d.alerts:
        out.append("  " + c(t("no_alerts", lang), "good"))
    for kind, what in d.alerts:
        key = "alert_device" if kind == "device" else "alert_port"
        out.append("  " + c("[!] ", "medium") + t(key, lang, what=what))
    return "\n".join(out)


def render_history(records: List[dict], lang: str = "en", color: Optional[bool] = None) -> str:
    c = (lambda text, style: paint(text, style, color))
    if not records:
        return t("history_empty", lang)
    out = []
    by_net: Dict[str, List[dict]] = {}
    for r in records:
        by_net.setdefault(r["network"], []).append(r)
    for net, recs in by_net.items():
        out.append(c(f"{t('history', lang)}  {net}", "bold"))
        rows = [["#", "ID", t("hist_col_scanned", lang), t("hist_col_file", lang), t("score_trend", lang),
                 t("hist_col_findings", lang), t("hist_col_change", lang)]]
        prev = None
        for i, r in enumerate(recs, 1):
            change = ""
            if prev is not None:
                delta = r["score"] - prev["score"]
                change = f"▲ +{delta}" if delta > 0 else (f"▼ {delta}" if delta < 0 else "=")
            rows.append([str(i), r["id"], _when(r["scanned_at"]), r["file"], str(r["score"]), str(len(r["findings"])), change])
            prev = r
        out.extend(_table(rows))
        out.append("  " + t("score_trend", lang) + ": " + " -> ".join(str(r["score"]) for r in recs))
        out.append("")
    return "\n".join(out).rstrip()


# nmap phase name (prefix) -> i18n key; anything else is shown as nmap names it
_PHASES = (("ARP Ping Scan", "phase_discovery"), ("Ping Scan", "phase_discovery"),
           ("Parallel DNS", "phase_dns"), ("System DNS", "phase_dns"), ("SYN Stealth Scan", "phase_tcp"),
           ("Connect Scan", "phase_tcp"), ("UDP Scan", "phase_udp"), ("Service scan", "phase_service"),
           ("NSE", "phase_scripts"), ("Script Pre-Scan", "phase_scripts"), ("Script Post-Scan", "phase_scripts"))


def _clock(seconds) -> str:
    seconds = int(seconds or 0)
    return f"{seconds // 60}:{seconds % 60:02d}"


def progress_text(p, lang: str = "en") -> str:
    """One line for a running scan (scanner.ScanProgress), e.g.
    "Scanning... 1:05 · identifying services 45% · ~0:40 left" - for the CLI and the UI."""
    if not p.started or not p.task:
        phase = t("phase_starting", lang)
    else:
        key = next((k for prefix, k in _PHASES if p.task.startswith(prefix)), None)
        phase = t(key, lang) if key else p.task
    if p.percent is not None:
        phase += f" {p.percent:.0f}%"
    line = t("progress", lang, elapsed=_clock(p.elapsed), phase=phase)
    if p.remaining:
        line += " · " + t("progress_left", lang, left=_clock(p.remaining))
    return line


def render_why(w: dict, lang: str = "en", color: Optional[bool] = None) -> str:
    """I4-b: one finding traced back to the scan - the rule, the scan lines, each condition."""
    c = (lambda text, style: paint(text, style, color))
    where = f"{w['ip']}:{w['port']}" if w["port"] is not None else w["ip"]
    out = [c(f"{t('why', lang)}  {where}  {w['code']}", "bold"), "  " + w["rule"]]
    for e in w["entries"]:
        what = " ".join(x for x in (e["product"], e["version"]) if x)
        line = f"    {e['protocol']}/{e['port']:<6} {e['state']:<14} {e['service'] or '-':<16} {what}"
        if e["title"]:
            line += f'  "{e["title"]}"'
        out.append(c(line, "dim"))
    for check in w["checks"]:
        out.append("  " + (c("✔", "good") if check["ok"] else c("✖", "high")) + " " + check["text"])
    return "\n".join(out)


def render_receipt(receipt: dict, lang: str = "en", check: Optional[dict] = None,
                   color: Optional[bool] = None) -> str:
    """I2-b: the proof receipt as text. `check` is the result of history.verify_receipt, if any."""
    c = (lambda text, style: paint(text, style, color))
    verdict = receipt["verdict"]
    style = {"fixed": "good", "clean": "good", "partly_fixed": "medium"}.get(verdict, "high")
    out = [c(t("receipt", lang, ip=receipt["ip"]), "bold"), "  " + c(t(f"receipt_verdict_{verdict}", lang), style), ""]
    for side in ("before", "after"):
        info = receipt[side]
        line = f"  {t(f'receipt_{side}', lang) + ':':<9} {_when(info['scanned_at'])}  {info['file']}"
        out.append(line)
        status = (check or {}).get(side)
        mark = {"match": c("✔ " + t("receipt_file_match", lang), "good"),
                "changed": c("✖ " + t("receipt_file_changed", lang), "high"),
                "missing": c(t("receipt_file_missing", lang), "dim")}.get(status, "")
        out.append(f"            SHA-256 {info['sha256']}" + (f"  {mark}" if mark else ""))
    out.append("")
    sections = (
        ("✔", "receipt_closed", receipt["closed"], "good"),
        ("✖", "recheck_still_open", receipt["still_open"], "high"),
        ("⚠", "recheck_new", receipt["new_findings"], "high"),
    )
    for mark, key, items, sec_style in sections:
        out.append(c(f"  {mark} {t(key, lang)} ({len(items)})", sec_style if items else "dim"))
        for f in items:
            where = f"{f['ip']}:{f['port']}" if f["port"] is not None else f["ip"]
            out.append(f"      {where:<20} {f['code']:<22} {_finding_title(f['code'], lang)}")
    if receipt["unconfirmed"]:
        out.append("  " + c(t("recheck_unreachable", lang), "medium"))
    out.append("")
    out.append("  " + t("receipt_score", lang, before=receipt["score_before"], after=receipt["score_after_estimate"]))
    out.append(c(f"  {t('receipt_fingerprint', lang)}: {receipt['fingerprint']}", "dim"))
    if check is not None and not check["fingerprint_ok"]:
        out.append("  " + c(t("receipt_edited", lang), "high"))
    return "\n".join(out)


def render_recheck(rec: dict, lang: str = "en", color: Optional[bool] = None) -> str:
    """The proof for "I fixed it": one device scanned again, compared with the last full scan."""
    c = (lambda text, style: paint(text, style, color))
    out = [c(t("recheck", lang, ip=rec["ip"], when=_when(rec["of_scanned_at"])), "bold")]
    if not rec["reachable"]:
        out.append("  " + c(t("recheck_unreachable", lang), "medium"))
    sections = (
        ("✔", "recheck_resolved", rec["resolved"], "good"),
        ("✖", "recheck_still_open", rec["still_open"], "high"),
        ("⚠", "recheck_new", rec["new_findings"], "high"),
    )
    for mark, key, items, style in sections:
        out.append(c(f"  {mark} {t(key, lang)} ({len(items)})", style if items else "dim"))
        for f in items:
            where = f"{f['ip']}:{f['port']}" if f["port"] is not None else f["ip"]
            out.append(f"      {where:<20} {f['code']:<22} {_finding_title(f['code'], lang)}")
    if rec["reachable"] and not rec["findings"]:
        out.append("  " + c(t("recheck_all_clear", lang), "good"))
    out.append("")
    out.append(c(t("recheck_note", lang), "dim"))
    return "\n".join(out)
