"""netcheck command line.

  netcheck detect                      FR-01  interface, subnet, gateway
  netcheck scan [TARGET] --confirm     FR-02/03/04  guarded live scan (nmap), saved to history + alerts
  netcheck recheck IP --confirm        one device again after a fix: resolved / still open (device-only)
  netcheck analyze FILE                FR-03/05/06/07/08/09  offline analysis with RO/EN explanations and fixes
  netcheck plan FILE                   I1  best next fix: ordered fix plan with a score preview
  netcheck why FILE [IP]               I4  "why do we say this?": each finding traced to the scan
  netcheck api [--port N] [--data DIR] FR-11  local JSON API for the UI; Swagger at /api/docs, spec at /api/openapi.json
  netcheck export FOLDER -o OUT        FR-15  findings.csv + scores.csv for a folder
  netcheck validate FOLDER             compare with expected_findings.csv / expected_scores.csv
  netcheck diff OLD.xml NEW.xml        FR-10/13  what changed between two scan files
  netcheck history add|list|diff|receipt|name|clear  local scan history (FR-10/13), proof receipt (I2),
                                       device names (I7), delete-my-history (NFR-02)
  netcheck sanitize IN OUT             NFR-02/10  copy a scan with MACs and hostnames masked (lab fixtures)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .export import analyze_folder, analyze_path, nested_scan_files, validate, write_csvs
from .history import (HistoryError, add_recheck, add_record, all_names, clear_history, diff, file_sha256,
                      find_record, forget_name, get_name, last_scan_with, latest_network, load_all, load_rechecks,
                      netcheck_home, previous_of, proof_receipt, recheck_record, set_name, snapshot, verify_receipt)
from .core.models import ip_sort_key
from .explain.i18n import LANGS, default_lang, t
from .core.errors import LocalizedError
from .core.textutil import clean
from .core.dotenv import load_dotenv
from .discovery.netinfo import NetDetectError, team_hotspot, detect_network, lab_networks, wifi_ssid
from .parse.nmap_xml import ScanFileError, load_scan
from .parse.inventory import collect as inventory_collect
from .qa import answer as qa_answer, answer_to_dict as qa_answer_to_dict
from .qa import PolishConfig, polish as qa_polish, scan_fact_tokens as qa_scan_facts, expand as qa_expand
from .qa import compose as qa_compose
from .qa.qa import _route_context as _qa_route_context
from .report import analysis_to_dict, fix_plan, paint, progress_text, render_analysis, render_diff, render_fix_plan, render_history, render_receipt, render_recheck, render_why
from .report.html_report import render_report
from .analysis.rules import analyze
from .analysis.why import why
from .parse.sanitize import SanitizeError, sanitize_file
from .scan.scanner import (MAX_RATE, ScanError, build_command, display_command, find_nmap, run_scan, top_tcp_ports,
                           windows_needs_uac)
from .scan.scope import ScopeError, build_allowlist, check_target

EXIT_OK, EXIT_ERROR, EXIT_REFUSED = 0, 1, 3


def _err(msg: str, lang: str = "en") -> None:
    print(paint(t("label_error", lang), "high", sys.stderr.isatty()) + msg, file=sys.stderr)


def _msg(exc: Exception, lang: str) -> str:
    """The user-facing text of an error, in the chosen language when it has one (NFR-09)."""
    return exc.text(lang) if isinstance(exc, LocalizedError) else str(exc)


def _load_analysis(path):
    """(analysis, sha256) or raises ScanFileError."""
    analysis = analyze(load_scan(path))
    return analysis, file_sha256(Path(path))


def _store_and_compare(analysis, sha, lang, network=None, gateway=None, quiet_first=False) -> None:
    record, added = add_record(snapshot(analysis, sha, network, gateway))
    print(t("hist_saved" if added else "hist_already", lang, file=analysis.scan.file, score=analysis.score,
            id=record["id"], network=record["network"]))
    prev = previous_of(record)
    if prev is None:
        if not quiet_first:
            print("  " + t("first_scan", lang))
        return
    print()
    print(render_diff(diff(prev, record), lang))


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def cmd_detect(args) -> int:
    try:
        info = detect_network()
    except NetDetectError as exc:
        _err(_msg(exc, args.lang), args.lang)
        return EXIT_ERROR
    d = info.as_dict()
    if args.json:
        print(json.dumps(d, indent=2))
        return EXIT_OK
    print(t("det_interface", args.lang, value=d["interface"]))
    print(t("det_address", args.lang, value=d["address"]))
    print(t("det_subnet", args.lang, value=d["network"], count=d["hosts_in_subnet"]))
    print(t("det_gateway", args.lang, value=d["gateway"] or "-"))
    print(t("det_allowlist", args.lang, value=d["network"]))
    if d["lab_networks"]:
        print(t("det_lab", args.lang, value=", ".join(d["lab_networks"])))
    if d["other_networks"]:
        print(paint(t("label_warning", args.lang), "high", sys.stdout.isatty())
              + t("det_other", args.lang, value=", ".join(d["other_networks"])))
    return EXIT_OK


class _Stop(Exception):
    """A refusal or error that was already printed; carries the exit code."""

    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


def _refuse(msg: str, lang: str = "en") -> _Stop:
    print(paint(t("label_refused", lang), "high", sys.stdout.isatty()) + msg)
    return _Stop(EXIT_REFUSED)


def _guarded_target(target_text, allow, interface, lang="en"):
    """FR-02, shared by scan and recheck: one network only, allowlist, target in scope.

    Returns (netinfo or None, target network). Prints and raises _Stop before any process starts.
    """
    detected = info = None
    lab = ()
    try:
        info = detect_network(interface)
        detected, lab = info.network, info.lab_networks
    except NetDetectError as exc:
        if interface:
            raise _refuse(_msg(exc, lang), lang)
        lab = lab_networks()  # setup D: no real network, only the local Docker lab
        if not lab:
            _err(t("no_network", lang, detail=_msg(exc, lang)), lang)
            raise _Stop(EXIT_REFUSED)

    if info is not None and info.other_networks and not interface:
        raise _refuse(t("refuse_second_network", lang, others=", ".join(info.other_networks), iface=info.interface), lang)

    try:
        allowlist = build_allowlist(allow or (), detected, lab)
        target_text = target_text or (str(detected) if detected else "")
        if not target_text:
            raise ScopeError("scope_no_target")
        target = check_target(target_text, allowlist)
    except ScopeError as exc:
        raise _refuse(_msg(exc, lang), lang)

    if info is not None and target.subnet_of(info.network):  # the hotspot, not a local Docker lab network
        ssid, hotspot = wifi_ssid(info.interface), team_hotspot()
        if ssid is None:
            print(paint(t("label_warning", lang), "medium", sys.stdout.isatty())
                  + t("warn_wifi_unknown", lang, iface=info.interface, hotspot=hotspot), flush=True)
        elif ssid != hotspot:  # exact name: another team's RSH-… hotspot is not ours
            raise _refuse(t("refuse_wrong_wifi", lang, ssid=clean(ssid, 64), hotspot=hotspot), lang)
    print(t("in_scope", lang, target=target, allowlist=", ".join(str(a) for a in allowlist)), flush=True)
    return info, target


def _nmap_command(info, target, rate):
    """The nmap argument list (raises ScanError)."""
    nmap = find_nmap()
    # pin nmap to the hotspot interface (nmap uses its own device names on Windows)
    iface = info.interface if info and target.subnet_of(info.network) and os.name == "posix" else None
    own = info.address if info else None  # never scan the scanner laptop itself
    return build_command(nmap, target, top_tcp_ports(nmap), rate, iface, own)


def _run_live(cmd, target, rate, out=None, lang="en"):
    """Run nmap (only nmap gets root) and return (path, analysis, sha256); raises ScanError/ScanFileError."""
    out_dir = Path(out) if out else netcheck_home() / "scans"
    print(t("scanning", lang, target=target, rate=min(rate, MAX_RATE)))
    if cmd[0] == "sudo":
        print(t("sudo_note", lang), flush=True)
    elif windows_needs_uac():
        print(t("uac_note", lang), flush=True)
    shown = _ProgressLine(args_lang=lang)
    try:
        path = run_scan(cmd, out_dir, on_progress=shown.update)
    finally:
        shown.finish()
    analysis, sha = _load_analysis(path)
    return path, analysis, sha


class _ProgressLine:
    """Live scan progress: one line rewritten in place on a terminal; on a pipe or a log,
    one line per nmap phase. Nothing is printed before nmap starts, so a sudo password
    prompt is never overwritten."""

    def __init__(self, args_lang: str = "en", stream=None):
        self.lang, self.stream = args_lang, stream or sys.stdout
        self.tty = self.stream.isatty()
        self.width = 0
        self.task = None
        self.last = None

    def update(self, p) -> None:
        if not p.started:
            return
        self.last = p
        text = progress_text(p, self.lang)
        if self.tty:
            self.stream.write("\r" + text.ljust(self.width))
            self.width = max(self.width, len(text))
            self.stream.flush()
        elif p.task != self.task:
            self.stream.write(text + "\n")
            self.stream.flush()
        self.task = p.task

    def finish(self) -> None:
        if self.last is None:
            return
        if self.tty:
            self.stream.write("\r" + " " * self.width + "\r")
        self.stream.write(t("progress_done", self.lang, elapsed=_clock(self.last.elapsed)) + "\n")
        self.stream.flush()


def _clock(seconds) -> str:
    seconds = int(seconds or 0)
    return f"{seconds // 60}:{seconds % 60:02d}"


def _dry_run(cmd, lang="en") -> int:
    print(t("dry_run", lang))
    print("  " + display_command(cmd))
    print(t("dry_run_hint", lang))
    return EXIT_OK


def cmd_scan(args) -> int:
    # 1. one network only, allowlist and target - checked before anything else
    try:
        info, target = _guarded_target(args.target, args.allow, args.interface, args.lang)
    except _Stop as stop:
        return stop.code

    # 2. nmap command
    try:
        cmd = _nmap_command(info, target, args.rate)
    except ScanError as exc:
        _err(str(exc), args.lang)
        return EXIT_ERROR
    if not args.confirm:
        return _dry_run(cmd, args.lang)

    # 3. live scan - only nmap runs privileged
    try:
        path, analysis, sha = _run_live(cmd, target, args.rate, args.out, args.lang)
    except (ScanError, ScanFileError) as exc:
        _err(_msg(exc, args.lang), args.lang)
        return EXIT_ERROR
    gateway = str(info.gateway) if info and info.gateway else None
    print(t("saved_scan", args.lang, path=path) + "\n")
    print(render_analysis(analysis, gateway=gateway, lang=args.lang))
    print()
    _store_and_compare(analysis, sha, args.lang, network=str(target), gateway=gateway)
    return EXIT_OK


def cmd_recheck(args) -> int:
    """Scan ONE device again after a fix and compare it with that device in the last full scan.

    Stored apart from the network history (device-only), so the network score, trend and
    alerts never change because of a recheck.
    """
    try:
        info, target = _guarded_target(args.ip, args.allow, args.interface, args.lang)
        if target.num_addresses != 1:
            raise _refuse(t("refuse_range", args.lang, target=target), args.lang)
        ip = str(target.network_address)
        if info is not None and ip == str(info.address):
            raise _refuse(t("refuse_self", args.lang, ip=ip), args.lang)
    except _Stop as stop:
        return stop.code

    base = last_scan_with(ip, args.network)
    if base is None:
        _err(t("recheck_no_base", args.lang, ip=ip), args.lang)
        return EXIT_ERROR

    try:
        cmd = _nmap_command(info, target, args.rate)
    except ScanError as exc:
        _err(str(exc), args.lang)
        return EXIT_ERROR
    if not args.confirm:
        return _dry_run(cmd, args.lang)

    try:
        path, analysis, sha = _run_live(cmd, target, args.rate, args.out, args.lang)
    except (ScanError, ScanFileError) as exc:
        _err(_msg(exc, args.lang), args.lang)
        return EXIT_ERROR
    rec = add_recheck(recheck_record(analysis, sha, ip, base))
    if args.json:
        print(json.dumps(rec, indent=2, ensure_ascii=False))
    else:
        print(t("saved_scan", args.lang, path=path) + "\n")
        print(render_recheck(rec, args.lang))
    return EXIT_OK


def cmd_analyze(args) -> int:
    try:
        analysis = analyze(load_scan(args.file))
    except ScanFileError as exc:
        if args.json:
            print(json.dumps({"file": Path(args.file).name, "error": str(exc), "network_score": "ERROR"}, indent=2))
        else:
            _err(t("cannot_analyse", args.lang, name=Path(args.file).name, reason=_msg(exc, args.lang)), args.lang)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(analysis_to_dict(analysis, args.gateway), indent=2, ensure_ascii=False))
    else:
        print(render_analysis(analysis, gateway=args.gateway, lang=args.lang, explain=not args.short))
    return EXIT_OK


def _print_file_results(results, lang: str = "en") -> None:
    for r in results:
        if r.analysis is None:
            print(f"  {r.name:<32} {paint('ERROR', 'high', sys.stdout.isatty())}  {r.problem.text(lang) if r.problem else r.error}")
        else:
            print(f"  {r.name:<32} score {r.analysis.score:>3}   {len(r.analysis.findings)} finding(s)")


def cmd_export(args) -> int:
    target = Path(args.folder)
    if not target.is_dir() and not target.is_file():
        _err(f"{target} is not a folder or a file")
        return EXIT_ERROR
    results = analyze_path(target, args.pattern)
    if not results:
        _err(f"no files matching {args.pattern!r} in {target}")
        if target.is_dir():
            _warn_nested(target, args.pattern, getattr(args, "lang", None) or "en")  # e.g. unpacked one folder too deep
        return EXIT_ERROR
    out_dir = Path(args.out) if args.out else Path.cwd()
    f_path, s_path = write_csvs(results, out_dir)
    _print_file_results(results, args.lang)
    rows = sum(len(r.analysis.findings) for r in results if r.analysis)
    print(f"\nWrote {f_path} ({rows} rows) and {s_path} ({len(results)} files)")
    if target.is_dir():
        _warn_nested(target, args.pattern, getattr(args, "lang", None) or "en")
    return EXIT_OK


def _warn_nested(folder: Path, pattern: str, lang: str = "en") -> None:
    """Loud warning when scan files sit in subfolders: they are not in the CSVs."""
    nested = nested_scan_files(folder, pattern)
    if not nested:
        return
    shown = ", ".join(nested[:10]) + (" ..." if len(nested) > 10 else "")
    print(paint(t("nested_files", lang, n=len(nested), files=shown), "high", sys.stdout.isatty()), flush=True)


def cmd_validate(args) -> int:
    folder = Path(args.folder)
    exp_f = Path(args.findings) if args.findings else folder / "expected_findings.csv"
    exp_s = Path(args.scores) if args.scores else folder / "expected_scores.csv"
    for p in (exp_f, exp_s):
        if not p.is_file():
            _err(f"answer key not found: {p}")
            return EXIT_ERROR
    results = analyze_folder(folder, args.pattern)
    _print_file_results(results)
    _warn_nested(folder, args.pattern)
    rep = validate(results, exp_f, exp_s)
    color = sys.stdout.isatty()
    print()
    print(f"Findings: {rep.matched_rows}/{rep.expected_rows} expected rows matched, "
          f"{len(rep.missing)} missing, {len(rep.extra)} extra")
    print(f"Scores  : {rep.matched_scores}/{rep.expected_files} files correct")
    for row in rep.missing:
        print(paint("  MISSING ", "high", color) + ",".join(row))
    for row in rep.extra:
        print(paint("  EXTRA   ", "medium", color) + ",".join(row))
    for name, exp, got in rep.score_mismatch:
        print(paint("  SCORE   ", "high", color) + f"{name}: expected {exp}, got {got}")
    print(paint("PASS - matches the answer key exactly", "good", color) if rep.ok
          else paint("FAIL - does not match the answer key", "high", color))
    return EXIT_OK if rep.ok else EXIT_ERROR


def cmd_sanitize(args) -> int:
    try:
        macs, hosts = sanitize_file(args.input, args.output)
    except SanitizeError as exc:
        _err(str(exc))
        return EXIT_ERROR
    print(f"Wrote {args.output}: {macs} MAC address(es) masked, {hosts} hostname(s) replaced; "
          "findings and score checked unchanged. Safe to commit as a fixture.")
    return EXIT_OK


def cmd_ask(args) -> int:
    """FR-12: grounded Q&A over one scan file. Deterministic, scan-only answers."""
    try:
        analysis = analyze(load_scan(args.file))
    except ScanFileError as exc:
        _err(t("cannot_analyse", args.lang, name=Path(args.file).name, reason=_msg(exc, args.lang)), args.lang)
        return EXIT_ERROR
    # LLM layer. The *router* runs by default whenever a key is configured, so natural
    # phrasings the keywords miss ("how do I improve safety?") still land on the right
    # grounded answer. *Multi-query* (also default-on with a key, disable with --single)
    # expands the question into a few reformulations and merges the grounded answers.
    # The *rewording* (warmer prose) stays behind --polish. Either way the facts and the
    # grounding decision come from the deterministic builders.
    config = PolishConfig.from_env()
    use_multiquery = config.enabled and config.multiquery and not args.single
    ans = qa_answer(analysis, args.question, lang=args.lang, gateway=args.gateway,
                    use_router=config.enabled, use_multiquery=use_multiquery)
    used_llm = False
    composed = False
    text = ans.text
    hostnames = [h.hostname for h in analysis.scan.hosts if h.hostname]
    facts = qa_scan_facts(analysis)

    # Idea A composer: a multi-part merged answer is rewritten into one fluent paragraph
    # (default-on with a key; its own grounded-output gate + fallback to the union text).
    if config.enabled and ans.intent == "multi" and not args.single:
        text, composed = qa_compose(ans, args.question, lang=args.lang, config=config,
                                    redact=hostnames, scan_facts=facts)
        used_llm = composed

    # --polish: warm rewording for a single-intent answer (the composer already handles
    # multi). Needs a key; the built-in answer is always the fallback.
    if args.polish and not composed:
        if not config.enabled:
            _err("--polish needs NETCHECK_LLM_API_KEY; showing the built-in answer", args.lang)
        else:
            text, used_llm = qa_polish(ans, args.question, lang=args.lang, config=config,
                                       redact=hostnames, scan_facts=facts)
    if args.json:
        payload = qa_answer_to_dict(ans)
        payload["display_text"] = text
        payload["polished"] = used_llm
        payload["composed"] = composed
        payload["multiquery"] = use_multiquery
        if use_multiquery:
            # transparency for the UI/demo: show the reformulations the LLM produced.
            # expand() is cached, so this does not add a real second round-trip.
            try:
                payload["reformulations"] = qa_expand(args.question, args.lang,
                                                       _qa_route_context(analysis), config)
            except Exception:  # noqa: BLE001 - transparency only, never fail the answer
                payload["reformulations"] = [args.question]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return EXIT_OK
    color = sys.stdout.isatty()
    print(text)
    if not ans.grounded:
        print(paint("  " + t("ask_no_evidence", args.lang), "dim", color))
    elif ans.refs:
        print(paint("  " + t("ask_based_on", args.lang, refs=", ".join(ans.refs)), "dim", color))
    if used_llm:
        print(paint("  " + t("ask_polished", args.lang), "dim", color))
    return EXIT_OK


def cmd_plan(args) -> int:
    """I1-b: "best next fix" - the ordered fix plan with a score preview per step."""
    try:
        analysis = analyze(load_scan(args.file))
    except ScanFileError as exc:
        _err(t("cannot_analyse", args.lang, name=Path(args.file).name, reason=_msg(exc, args.lang)), args.lang)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(fix_plan(analysis, args.lang, args.gateway), indent=2, ensure_ascii=False))
    else:
        print(render_fix_plan(analysis, args.lang, args.gateway))
    return EXIT_OK


def cmd_why(args) -> int:
    """I4-b: "Why do we say this?" - each finding next to the scan lines and the rule that fired."""
    try:
        scan = load_scan(args.file)
    except ScanFileError as exc:
        _err(t("cannot_analyse", args.lang, name=Path(args.file).name, reason=_msg(exc, args.lang)), args.lang)
        return EXIT_ERROR
    findings = [f for f in analyze(scan).findings
                if (not args.ip or f.ip == args.ip) and (not args.code or f.code == args.code.upper())]
    answers = [why(f, scan, args.lang) for f in findings]
    if args.json:
        print(json.dumps(answers, indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(render_why(w, args.lang) for w in answers) or t("why_nothing", args.lang))
    return EXIT_OK


def cmd_api(args) -> int:
    """Local JSON API for the UI (OpenAPI/Swagger at /api/openapi.json), or write the spec with --spec."""
    from .server import OPENAPI, make_server
    if args.spec:
        text = json.dumps(OPENAPI, indent=2, ensure_ascii=False) + "\n"
        if args.spec == "-":
            sys.stdout.write(text)
        else:
            Path(args.spec).write_text(text, encoding="utf-8")
            print(t("api_spec_written", args.lang, path=args.spec))
        return EXIT_OK
    here = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
    folders = [Path(d) for d in args.data] if args.data else [here / "validation", here / "lab"]
    folders.append(netcheck_home() / "scans")
    try:
        server = make_server(folders, args.port)
    except OSError as exc:
        _err(t("api_port_busy", args.lang, port=args.port, reason=exc.strerror or exc), args.lang)
        return EXIT_ERROR
    port = server.server_address[1]
    print(t("api_running", args.lang, url=f"http://127.0.0.1:{port}"), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return EXIT_OK


def cmd_report(args) -> int:
    """FR-14: one-page HTML report, printable to PDF."""
    try:
        analysis = analyze(load_scan(args.file))
    except ScanFileError as exc:
        _err(t("cannot_analyse", args.lang, name=Path(args.file).name, reason=_msg(exc, args.lang)), args.lang)
        return EXIT_ERROR
    html_text = render_report(analysis, gateway=args.gateway, lang=args.lang)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html_text, encoding="utf-8")
        print(f"Wrote {out} - open it in a browser and use Print > Save as PDF to share it.")
    else:
        sys.stdout.write(html_text)
    return EXIT_OK


def cmd_inventory(args) -> int:
    """Developer aid: distinct services/states/versions/titles across a folder or file."""
    target = Path(args.path)
    if not target.exists():
        _err(f"{target} does not exist")
        return EXIT_ERROR
    rows = inventory_collect(target)
    if not rows:
        print("No services found (no readable scan files).")
        return EXIT_OK
    header = ["proto", "state", "service", "product", "version", "tunnel", "title", "count"]
    table = [header] + [[r.protocol, r.state, r.service, r.product, r.version, r.tunnel,
                         (r.title[:40] if r.title else ""), str(r.count)] for r in rows]
    widths = [max(len(row[i]) for row in table) for i in range(len(header))]
    for i, row in enumerate(table):
        line = "  ".join(c.ljust(widths[j]) for j, c in enumerate(row)).rstrip()
        print(paint(line, "dim", sys.stdout.isatty()) if i == 0 else line)
    return EXIT_OK


def cmd_diff(args) -> int:
    """Compare two scan files directly (nothing is stored)."""
    snaps = []
    for path in (args.old, args.new):
        try:
            analysis, sha = _load_analysis(path)
        except (ScanFileError, OSError) as exc:
            _err(t("cannot_analyse", args.lang, name=Path(path).name, reason=_msg(exc, args.lang)), args.lang)
            return EXIT_ERROR
        snaps.append(snapshot(analysis, sha, network="compare"))
    d = diff(*snaps)
    if args.json:
        print(json.dumps(d.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_diff(d, args.lang))
    return EXIT_OK


def cmd_history_add(args) -> int:
    status = EXIT_OK
    for path in args.files:
        try:
            analysis, sha = _load_analysis(path)
        except (ScanFileError, OSError) as exc:
            _err(t("not_added", args.lang, name=Path(path).name, reason=_msg(exc, args.lang)), args.lang)
            status = EXIT_ERROR
            continue
        _store_and_compare(analysis, sha, args.lang, network=args.network)
        print()
    return status


def cmd_history_list(args) -> int:
    records = load_all(args.network)
    if args.json:
        print(json.dumps([{k: r[k] for k in ("id", "network", "file", "scanned_at", "score")} | {"findings": len(r["findings"])}
                          for r in records], indent=2))
    else:
        print(render_history(records, args.lang))
    return EXIT_OK


def cmd_history_diff(args) -> int:
    network = args.network or latest_network()
    try:
        if args.old and args.new:
            old, new = find_record(args.old, network), find_record(args.new, network)
        elif args.old or args.new:
            raise HistoryError("hist_two_or_none")
        else:
            records = load_all(network)
            if len(records) < 2:
                raise HistoryError("hist_need_two")
            old, new = records[-2], records[-1]
    except HistoryError as exc:
        _err(_msg(exc, args.lang), args.lang)
        return EXIT_ERROR
    d = diff(old, new)
    if args.json:
        print(json.dumps(d.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_diff(d, args.lang))
    return EXIT_OK


def cmd_history_receipt(args) -> int:
    """I2-b: the proof receipt of a recheck (default: the latest), checked against the saved scans."""
    rechecks = load_rechecks()
    if args.ref:
        rechecks = [r for r in rechecks if r["id"].startswith(args.ref) or r["id"].startswith("recheck-" + args.ref)]
        if len(rechecks) != 1:
            _err(t("receipt_unknown", args.lang, ref=args.ref), args.lang)
            return EXIT_ERROR
    elif not rechecks:
        _err(t("receipt_none", args.lang), args.lang)
        return EXIT_ERROR
    rec = rechecks[-1]
    try:
        receipt = proof_receipt(find_record(rec["of"], rec["network"]), rec)
    except HistoryError as exc:
        _err(_msg(exc, args.lang), args.lang)
        return EXIT_ERROR
    check = verify_receipt(receipt)
    if args.json:
        print(json.dumps({"receipt": receipt, "check": check}, indent=2, ensure_ascii=False))
    else:
        print(render_receipt(receipt, args.lang, check))
    return EXIT_OK


def cmd_history_name(args) -> int:
    """I7-b: name a device (or forget its name); with no IP, list the names."""
    try:
        if not args.ip:
            names = all_names(args.network)
            if args.json:
                print(json.dumps(names, indent=2, ensure_ascii=False))
            elif not names:
                print(t("names_none", args.lang))
            else:
                for ip in sorted(names, key=ip_sort_key):
                    print(f"  {ip:<16} {names[ip]}")
        elif args.forget:
            print(t("name_forgot" if forget_name(args.ip, args.network) else "name_not_set", args.lang, ip=args.ip))
        elif args.name:
            print(t("name_set", args.lang, ip=args.ip, name=set_name(args.ip, " ".join(args.name), args.network)))
        else:
            name = get_name(args.ip, args.network)
            print(name if name else t("name_not_set", args.lang, ip=args.ip))
    except HistoryError as exc:
        _err(_msg(exc, args.lang), args.lang)
        return EXIT_ERROR
    return EXIT_OK


def cmd_history_clear(args) -> int:
    count = len(load_all())
    print(t("clear_intro", args.lang, count=count, home=netcheck_home()))
    if not args.yes:
        if not sys.stdin.isatty():
            _err(t("clear_need_yes", args.lang), args.lang)
            return EXIT_ERROR
        if input(t("clear_prompt", args.lang)).strip().lower() != "yes":
            print(t("clear_nothing", args.lang))
            return EXIT_OK
    print(t("clear_done", args.lang, count=clear_history()))
    return EXIT_OK


# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    lang = argparse.ArgumentParser(add_help=False)
    lang.add_argument("--lang", choices=LANGS, default=default_lang(),
                      help="language for explanations: en or ro (default: $NETCHECK_LANG or en)")

    ap = argparse.ArgumentParser(prog="netcheck", description="Secure Networks, Simply Explained - local network checker")
    ap.add_argument("--version", action="version", version=f"netcheck {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("detect", parents=[lang], help="show the active interface, subnet and gateway (FR-01)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("scan", parents=[lang], help="guarded live scan with nmap (FR-02/FR-04)")
    p.add_argument("target", nargs="?", help="IPv4 address or CIDR (default: the detected subnet)")
    p.add_argument("--allow", action="append", metavar="CIDR",
                   help="explicit allowlist entry inside the detected subnet or a local Docker lab network "
                        "(repeatable; default: detected subnet)")
    p.add_argument("--interface", metavar="IF",
                   help="the hotspot interface, when the laptop is also on another network")
    p.add_argument("--confirm", action="store_true", help="really run the live scan (otherwise dry run)")
    p.add_argument("--rate", type=int, default=MAX_RATE, help=f"max packets/second (capped at {MAX_RATE})")
    p.add_argument("--out", help="folder for scan XML files (default: $NETCHECK_HOME/scans)")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("recheck", parents=[lang],
                       help="scan ONE device again after a fix and show what is resolved (device-only, network history unchanged)")
    p.add_argument("ip", help="IPv4 address of the device (must be in the last full scan)")
    p.add_argument("--allow", action="append", metavar="CIDR", help="same as for scan")
    p.add_argument("--interface", metavar="IF", help="same as for scan")
    p.add_argument("--network", help="history group to compare with (default: the latest scan that saw this device)")
    p.add_argument("--confirm", action="store_true", help="really run the live scan (otherwise dry run)")
    p.add_argument("--rate", type=int, default=MAX_RATE, help=f"max packets/second (capped at {MAX_RATE})")
    p.add_argument("--out", help="folder for scan XML files (default: $NETCHECK_HOME/scans)")
    p.add_argument("--json", action="store_true", help="machine-readable result for the UI")
    p.set_defaults(func=cmd_recheck)

    p = sub.add_parser("analyze", parents=[lang], help="analyse one nmap XML file offline (FR-05..09)")
    p.add_argument("file")
    p.add_argument("--json", action="store_true", help="machine-readable output for the UI (both languages)")
    p.add_argument("--short", action="store_true", help="hide explanations and fixes")
    p.add_argument("--gateway", help="gateway IP, improves the device-type guess")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("export", parents=[lang], help="write findings.csv and scores.csv for a folder or one file (FR-15)")
    p.add_argument("folder", help="folder of scan files (hidden files skipped), or one scan file")
    p.add_argument("-o", "--out", help="output folder (default: current folder)")
    p.add_argument("--pattern", default="*.xml", help="file pattern (default: *.xml)")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("validate", help="compare a folder's results with its answer key")
    p.add_argument("folder")
    p.add_argument("--findings", help="expected findings CSV (default: FOLDER/expected_findings.csv)")
    p.add_argument("--scores", help="expected scores CSV (default: FOLDER/expected_scores.csv)")
    p.add_argument("--pattern", default="*.xml")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("sanitize", help="copy a scan file with MACs and hostnames masked, to commit as a fixture")
    p.add_argument("input", help="raw scan file (stays untouched)")
    p.add_argument("output", help="new file to write (never overwritten)")
    p.set_defaults(func=cmd_sanitize)

    p = sub.add_parser("ask", parents=[lang], help="ask a plain-language question about one scan (FR-12)")
    p.add_argument("question", help="e.g. \"which device is most dangerous?\" or \"what about 192.168.1.40?\"")
    p.add_argument("file", help="the scan file to answer from")
    p.add_argument("--gateway", help="gateway IP, improves the device-type guess")
    p.add_argument("--polish", action="store_true",
                   help="reword the answer with the optional assistant (needs NETCHECK_LLM_API_KEY; "
                        "the built-in answer is always the fallback)")
    p.add_argument("--single", action="store_true",
                   help="disable multi-query expansion: resolve the question in a single shot "
                        "(multi-query is otherwise on when NETCHECK_LLM_API_KEY is set)")
    p.add_argument("--json", action="store_true", help="machine-readable answer for the UI")
    p.set_defaults(func=cmd_ask)

    p = sub.add_parser("plan", parents=[lang], help="best next fix: ordered fix plan with a score preview (I1)")
    p.add_argument("file", help="the scan file to plan from")
    p.add_argument("--gateway", help="gateway IP, improves the device-type guess")
    p.add_argument("--json", action="store_true", help="machine-readable plan for the UI")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("why", parents=[lang], help='"Why do we say this?": each finding traced to the scan (I4)')
    p.add_argument("file", help="the scan file")
    p.add_argument("ip", nargs="?", help="only this device")
    p.add_argument("--code", help="only this finding code, e.g. HTTP_ADMIN_CLEARTEXT")
    p.add_argument("--json", action="store_true", help="machine-readable, for the UI")
    p.set_defaults(func=cmd_why)

    p = sub.add_parser("api", parents=[lang], help="local JSON API for the UI, with an OpenAPI (Swagger) spec")
    p.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default 8765; 0 = any free port)")
    p.add_argument("--data", action="append", metavar="DIR",
                   help="folder of scan files the UI may open (repeatable; default: the Validation Set and the lab "
                        "fixtures). $NETCHECK_HOME/scans is always added")
    p.add_argument("--spec", metavar="FILE", help="only write the OpenAPI spec to FILE ('-' = stdout) and exit")
    p.set_defaults(func=cmd_api)

    p = sub.add_parser("report", parents=[lang], help="one-page HTML report, printable to PDF (FR-14)")
    p.add_argument("file", help="the scan file to report on")
    p.add_argument("-o", "--out", help="output HTML file (default: stdout)")
    p.add_argument("--gateway", help="gateway IP, improves the device-type guess")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("inventory", help="dev aid: list distinct services/versions/titles in a folder or file")
    p.add_argument("path", help="folder of scan files, or one scan file")
    p.set_defaults(func=cmd_inventory)

    p = sub.add_parser("diff", parents=[lang], help="what changed between two scan files (FR-10/13)")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    hp = sub.add_parser("history", help="local scan history (FR-10/13, NFR-02)")
    hsub = hp.add_subparsers(dest="history_command", required=True)

    p = hsub.add_parser("add", parents=[lang], help="store scan file(s) and show changes vs the previous scan")
    p.add_argument("files", nargs="+")
    p.add_argument("--network", help="group name (default: the range from the nmap command line)")
    p.set_defaults(func=cmd_history_add)

    p = hsub.add_parser("list", parents=[lang], help="all stored scans with the score trend")
    p.add_argument("--network")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history_list)

    p = hsub.add_parser("diff", parents=[lang], help="compare two stored scans (default: the last two)")
    p.add_argument("old", nargs="?", help="number from `history list` or scan id")
    p.add_argument("new", nargs="?")
    p.add_argument("--network")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history_diff)

    p = hsub.add_parser("receipt", parents=[lang], help="proof receipt of a recheck: times, what closed, SHA-256 of both scans")
    p.add_argument("ref", nargs="?", help="recheck id or id prefix (default: the latest recheck)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history_receipt)

    p = hsub.add_parser("name", parents=[lang], help="name a device so later scans show it (I7); no IP lists the names")
    p.add_argument("ip", nargs="?")
    p.add_argument("name", nargs="*", help='e.g. "Mum\'s tablet"')
    p.add_argument("--forget", action="store_true", help="remove the name of IP")
    p.add_argument("--network", help="only on this network, e.g. 192.168.43.0/24 (default: every network)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history_name)

    p = hsub.add_parser("clear", parents=[lang], help="delete my history (all records and saved live scans)")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    p.set_defaults(func=cmd_history_clear)
    return ap


def _force_utf8_output() -> None:
    """Romanian text (ș, ț, ă, â, î) must print on any console, including a Windows
    code page like cp1251 that cannot encode it (NFR-09). Reconfigure stdout/stderr
    to UTF-8 when possible; ignore if the stream does not support it."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def main(argv=None) -> int:
    _force_utf8_output()
    # Load a local, git-ignored .env (if any) before anything reads the environment.
    # Real environment variables always win; a missing/bad .env is ignored.
    load_dotenv()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        _err("interrupted")
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
