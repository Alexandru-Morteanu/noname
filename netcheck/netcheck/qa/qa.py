"""Deterministic, grounded answers to user questions about one scan (FR-12).

Design:
  * Every answer is built from the Analysis (the parsed scan + findings + score).
    No value appears in an answer unless it is in the scan - no invented ports, CVEs,
    phone numbers or advice the scan cannot support (NFR-06).
  * When the question is about something the scan does not measure (passwords, Wi-Fi
    encryption, the internet), the assistant says so and suggests what would help.
  * Intent is matched by keywords in English and Romanian. The matcher is intentionally
    simple and explainable; an optional LLM layer can reword the text later, but the
    facts and the "I don't know" decision stay here so they are identical on every run.

Public API:
  answer(analysis, question, lang="en", gateway=None) -> Answer
  answer_to_dict(ans) -> dict      (for the UI / JSON)
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import List, Optional

from ..analysis.rules import Analysis, service_name
from ..core.models import Host
from ..explain.explain import explain_finding
from ..parse.devices import device_label, guess_device_type
from ..report.report import first_fix, host_points, most_dangerous_host, priority

LANGS = ("en", "ro")

# Fixed ordering for merged multi-query answers: most actionable first. Keeps the
# merged text byte-identical regardless of the order reformulations arrived in.
_INTENT_RANK = {
    "most_dangerous": 0,
    "first_fix": 1,
    "findings": 2,
    "about_ip": 3,
    "about_port": 4,
    "score": 5,
    "list_devices": 6,
    "count_devices": 7,
}

# Intent keywords. Order matters: the first intent whose keywords match wins.
_INTENTS = (
    ("most_dangerous", ("most dangerous", "most risky", "worst device", "biggest risk", "riskiest",
                        "cel mai periculos", "cel mai riscant", "cel mai mare risc")),
    ("first_fix", ("fix first", "what should i do first", "what do i do first", "where do i start",
                   "first step", "what to fix", "ce fac mai intai", "ce fac mai întâi", "de unde incep",
                   "de unde încep", "prima data", "prima dată", "mai intai", "mai întâi", "ce rezolv")),
    ("score", ("score", "how safe", "how secure", "rating", "scor", "cat de sigur", "cât de sigur", "nota")),
    ("count_devices", ("how many device", "number of device", "cate dispozitive", "câte dispozitive")),
    ("list_devices", ("what devices", "which devices", "list devices", "what is connected", "what's connected",
                      "ce dispozitive", "ce e conectat", "ce este conectat")),
    ("findings", ("what is wrong", "what's wrong", "what problems", "which problems", "any problems",
                  "what did you find", "ce probleme", "ce e in neregula", "ce e în neregulă", "ce ai gasit", "ce ai găsit")),
)

# Questions the scan cannot answer, matched so we can say so honestly.
_CANNOT = (
    ("password", "parol"),
    ("wifi password", "parola wi"),
    ("encrypt", "wpa", "wpa2", "wpa3", "criptare", "criptat"),
    ("virus", "malware", "infected", "infectat"),
    ("internet", "online", "from outside", "din exterior", "de pe internet"),
    ("who is", "who's using", "cine foloseste", "cine folosește", "cine e"),
)


@dataclass
class Answer:
    text: str
    grounded: bool                  # True when built from scan facts; False = "scan can't say"
    intent: str
    evidence: List[str] = field(default_factory=list)   # scan facts the answer rests on
    refs: List[str] = field(default_factory=list)       # ip:port / code references


# --------------------------------------------------------------------------
# small i18n table (kept local so qa has no dependency on interface strings)
# --------------------------------------------------------------------------

_T = {
    "no_findings": {
        "en": "Good news: this scan found nothing from the catalog exposed, so the network score is {score}/100.",
        "ro": "Veste bună: această scanare nu a găsit nimic expus din catalog, deci scorul rețelei este {score}/100.",
    },
    "most_dangerous": {
        "en": "The most dangerous device is {ip} ({name}, {kind}) with {pts} risk points. It has {n} finding(s): {codes}.",
        "ro": "Cel mai periculos dispozitiv este {ip} ({name}, {kind}), cu {pts} puncte de risc. Are {n} problemă(e): {codes}.",
    },
    "first_fix": {
        "en": "Start with {ip}{port}: {title}. First step: {step}",
        "ro": "Începe cu {ip}{port}: {title}. Primul pas: {step}",
    },
    "score": {
        "en": "The network score is {score}/100 ({band}). It starts at 100 and loses points for each finding; this scan has {n} finding(s).",
        "ro": "Scorul rețelei este {score}/100 ({band}). Pornește de la 100 și pierde puncte pentru fiecare problemă; această scanare are {n} problemă(e).",
    },
    "count_devices": {
        "en": "The scan saw {n} device(s) up on the network.",
        "ro": "Scanarea a văzut {n} dispozitiv(e) active în rețea.",
    },
    "list_devices": {
        "en": "The scan saw {n} device(s): {items}.",
        "ro": "Scanarea a văzut {n} dispozitiv(e): {items}.",
    },
    "findings_some": {
        "en": "This scan found {n} finding(s), most serious first: {items}.",
        "ro": "Această scanare a găsit {n} problemă(e), cele mai grave primele: {items}.",
    },
    "about_device_none": {
        "en": "Device {ip} is in the scan and nothing from the catalog is exposed on it.",
        "ro": "Dispozitivul {ip} este în scanare și nu are nimic expus din catalog.",
    },
    "about_device_some": {
        "en": "Device {ip} ({kind}) has {n} finding(s): {items}.",
        "ro": "Dispozitivul {ip} ({kind}) are {n} problemă(e): {items}.",
    },
    "about_port": {
        "en": "On {ip} port {port} is {state}, service {service}. {verdict}",
        "ro": "Pe {ip} portul {port} este {state}, serviciu {service}. {verdict}",
    },
    "port_finding": {
        "en": "This is a finding: {title} ({code}).",
        "ro": "Aceasta este o problemă: {title} ({code}).",
    },
    "port_ok": {
        "en": "It is not flagged by the catalog.",
        "ro": "Nu este semnalat de catalog.",
    },
    "port_nowhere": {
        "en": "The scan did not see port {port} on any device, so nothing is exposed on it.",
        "ro": "Scanarea nu a văzut portul {port} pe niciun dispozitiv, deci nu e nimic expus pe el.",
    },
    "ip_not_found": {
        "en": "The scan has no device with IP {ip}, so I cannot answer about it.",
        "ro": "Scanarea nu are niciun dispozitiv cu IP {ip}, deci nu pot răspunde despre el.",
    },
    "cannot": {
        "en": "This scan cannot answer that - it only sees open ports and services, not passwords, Wi-Fi "
              "encryption, viruses or traffic from the internet. A live scan on your own network plus the device's "
              "own settings would be needed.",
        "ro": "Această scanare nu poate răspunde la asta - vede doar porturile și serviciile deschise, nu parole, "
              "criptarea Wi-Fi, viruși sau traficul din internet. Ar fi nevoie de o scanare live în rețeaua ta și de "
              "setările dispozitivului.",
    },
    "unknown": {
        "en": "I can only answer from what this scan shows: the score, the devices, the open ports and the "
              "findings. Try asking \"which device is most dangerous?\", \"what should I fix first?\", \"what "
              "devices are connected?\" or about one IP or port.",
        "ro": "Pot răspunde doar din ce arată scanarea: scorul, dispozitivele, porturile deschise și problemele. "
              "Încearcă „care dispozitiv e cel mai periculos?”, „ce rezolv mai întâi?”, „ce dispozitive sunt "
              "conectate?” sau despre un anume IP ori port.",
    },
}


def _tr(key: str, lang: str, **kw) -> str:
    entry = _T[key]
    return (entry.get(lang) or entry["en"]).format(**kw)


def _band(score: int, lang: str) -> str:
    if score >= 80:
        return "GOOD" if lang == "en" else "BINE"
    if score >= 50:
        return "NEEDS ATTENTION" if lang == "en" else "NECESITĂ ATENȚIE"
    return "AT RISK" if lang == "en" else "ÎN PERICOL"


def _device_name(h: Host, lang: str) -> str:
    return h.hostname or h.vendor or ("unnamed device" if lang == "en" else "dispozitiv fără nume")


def _ips_in(text: str) -> List[str]:
    out = []
    for m in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        try:
            ipaddress.ip_address(m)
            out.append(m)
        except ValueError:
            continue
    return out


def _port_in(text: str) -> Optional[int]:
    # "port 554", "port-554", ":554", and Romanian "portul 554" / "portului 554"
    m = re.search(r"(?:\bport(?:ul|ului|urile|uri)?\s*[-:#]?\s*|:)(\d{1,5})\b", text)
    if m:
        p = int(m.group(1))
        if 0 < p <= 65535:
            return p
    return None


def _match(text: str, groups) -> Optional[str]:
    for name, keys in groups:
        if any(k in text for k in keys):
            return name
    return None


def _cannot(text: str) -> bool:
    return any(any(k in text for k in group) for group in _CANNOT)


# --------------------------------------------------------------------------
# answer builders
# --------------------------------------------------------------------------

def _finding_line(analysis: Analysis, f, host, lang, gateway) -> str:
    ex = explain_finding(f, host, lang, gateway)
    return f"{f.where} {ex.title}"


def _answer_most_dangerous(analysis, lang, gateway) -> Answer:
    worst = most_dangerous_host(analysis)
    if worst is None:
        return Answer(_tr("no_findings", lang, score=analysis.score), True, "most_dangerous",
                      evidence=[f"score={analysis.score}"])
    fs = sorted(analysis.findings_for(worst.ip), key=priority)
    codes = ", ".join(dict.fromkeys(f.code for f in fs))  # unique, order kept
    kind = device_label(guess_device_type(worst, gateway, analysis.scan.self_ip), lang)
    text = _tr("most_dangerous", lang, ip=worst.ip, name=_device_name(worst, lang), kind=kind,
               pts=host_points(analysis)[worst.ip], n=len(fs), codes=codes)
    return Answer(text, True, "most_dangerous",
                  evidence=[f"{worst.ip} risk_points={host_points(analysis)[worst.ip]}"],
                  refs=[f.where for f in fs])


def _answer_first_fix(analysis, lang, gateway) -> Answer:
    ff = first_fix(analysis, lang, gateway)
    if ff is None:
        return Answer(_tr("no_findings", lang, score=analysis.score), True, "first_fix",
                      evidence=[f"score={analysis.score}"])
    f, ex = ff
    port = f":{f.port}" if f.port is not None else ""
    text = _tr("first_fix", lang, ip=f.ip, port=port, title=ex.title, step=ex.steps[0])
    return Answer(text, True, "first_fix", evidence=[f.evidence], refs=[f.where])


def _answer_score(analysis, lang) -> Answer:
    text = _tr("score", lang, score=analysis.score, band=_band(analysis.score, lang), n=len(analysis.findings))
    return Answer(text, True, "score", evidence=[f"score={analysis.score}", f"findings={len(analysis.findings)}"])


def _answer_count_devices(analysis, lang) -> Answer:
    n = len(analysis.scan.hosts)
    return Answer(_tr("count_devices", lang, n=n), True, "count_devices", evidence=[f"hosts={n}"])


def _answer_list_devices(analysis, lang, gateway) -> Answer:
    hosts = sorted(analysis.scan.hosts, key=lambda h: h.sort_key)
    self_ip = analysis.scan.self_ip
    items = "; ".join(f"{h.ip} ({device_label(guess_device_type(h, gateway, self_ip), lang)})" for h in hosts)
    return Answer(_tr("list_devices", lang, n=len(hosts), items=items or "-"), True, "list_devices",
                  evidence=[h.ip for h in hosts])


def _answer_findings(analysis, lang, gateway) -> Answer:
    fs = sorted(analysis.findings, key=priority)
    if not fs:
        return Answer(_tr("no_findings", lang, score=analysis.score), True, "findings",
                      evidence=[f"score={analysis.score}"])
    by_ip = {h.ip: h for h in analysis.scan.hosts}
    items = "; ".join(_finding_line(analysis, f, by_ip.get(f.ip), lang, gateway) for f in fs[:8])
    if len(fs) > 8:
        items += " …"
    return Answer(_tr("findings_some", lang, n=len(fs), items=items), True, "findings",
                  refs=[f.where for f in fs])


def _answer_about_ip(analysis, ip, lang, gateway) -> Answer:
    host = next((h for h in analysis.scan.hosts if h.ip == ip), None)
    if host is None:
        return Answer(_tr("ip_not_found", lang, ip=ip), False, "about_ip", evidence=[])
    fs = sorted(analysis.findings_for(ip), key=priority)
    kind = device_label(guess_device_type(host, gateway, analysis.scan.self_ip), lang)
    if not fs:
        return Answer(_tr("about_device_none", lang, ip=ip), True, "about_ip", evidence=[ip])
    items = "; ".join(_finding_line(analysis, f, host, lang, gateway) for f in fs)
    return Answer(_tr("about_device_some", lang, ip=ip, kind=kind, n=len(fs), items=items), True, "about_ip",
                  evidence=[ip], refs=[f.where for f in fs])


_STATE_RO = {"open": "deschis", "closed": "închis", "filtered": "filtrat", "open|filtered": "deschis sau filtrat",
             "closed|filtered": "închis sau filtrat", "unfiltered": "nefiltrat"}


def _answer_about_port(analysis, ip, portid, lang, gateway) -> Answer:
    host = next((h for h in analysis.scan.hosts if h.ip == ip), None)
    if host is None:
        return Answer(_tr("ip_not_found", lang, ip=ip), False, "about_port", evidence=[])
    port = next((p for p in host.ports if p.portid == portid), None)
    if port is None:
        verdict = ("This port was not seen open in the scan." if lang == "en"
                   else "Acest port nu a fost văzut deschis în scanare.")
        return Answer(_tr("about_port", lang, ip=ip, port=portid, state="not seen" if lang == "en" else "nevăzut",
                          service="-", verdict=verdict), True, "about_port", evidence=[ip])
    f = next((f for f in analysis.findings_for(ip) if f.port == portid), None)
    if f is not None:
        ex = explain_finding(f, host, lang, gateway)
        verdict = _tr("port_finding", lang, title=ex.title, code=f.code)
        refs = [f.where]
    else:
        verdict = _tr("port_ok", lang)
        refs = []
    state = _STATE_RO.get(port.state, port.state) if lang == "ro" else port.state
    text = _tr("about_port", lang, ip=ip, port=portid, state=state, service=service_name(port) or "?",
               verdict=verdict)
    return Answer(text, True, "about_port", evidence=[f"{ip} {port.label} {port.state}"], refs=refs)


def _answer_about_port_anywhere(analysis, portid, lang, gateway) -> Answer:
    """A port without an IP ("is it safe that my printer has port 9100 open?"): every device that has it."""
    hosts = [h for h in sorted(analysis.scan.hosts, key=lambda h: h.sort_key)
             if any(p.portid == portid for p in h.ports)]
    if not hosts:
        return Answer(_tr("port_nowhere", lang, port=portid), True, "about_port", evidence=[])
    parts = [_answer_about_port(analysis, h.ip, portid, lang, gateway) for h in hosts]
    return Answer(" ".join(a.text for a in parts), True, "about_port",
                  evidence=[e for a in parts for e in a.evidence], refs=[r for a in parts for r in a.refs])


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------

def _dispatch(analysis, route, lang, gateway) -> Optional[Answer]:
    """Run the deterministic answer builder for a resolved route, or None if the route
    is 'cannot'/unresolved. Facts come only from these builders - never from the router."""
    kind = route.kind
    if kind == "about_port" and route.port is not None:
        if route.ip:
            return _answer_about_port(analysis, route.ip, route.port, lang, gateway)
        return _answer_about_port_anywhere(analysis, route.port, lang, gateway)
    if kind == "about_ip" and route.ip:
        return _answer_about_ip(analysis, route.ip, lang, gateway)
    if kind == "intent":
        builders = {
            "most_dangerous": lambda: _answer_most_dangerous(analysis, lang, gateway),
            "first_fix": lambda: _answer_first_fix(analysis, lang, gateway),
            "score": lambda: _answer_score(analysis, lang),
            "count_devices": lambda: _answer_count_devices(analysis, lang),
            "list_devices": lambda: _answer_list_devices(analysis, lang, gateway),
            "findings": lambda: _answer_findings(analysis, lang, gateway),
        }
        build = builders.get(route.intent)
        if build is not None:
            return build()
    return None


def _keyword_route(analysis, q, lang):
    """The deterministic matcher as a Route-like decision. Never fails, never needs a
    network. This is the safety net under the optional LLM router."""
    from .router import Route  # local import avoids a cycle at module load

    ips = _ips_in(q)
    port = _port_in(q)
    if ips:
        if port is not None:
            return Route(kind="about_port", ip=ips[0], port=port, source="keyword")
        return Route(kind="about_ip", ip=ips[0], source="keyword")
    if port is not None:
        return Route(kind="about_port", ip=None, port=port, source="keyword")
    intent = _match(q, _INTENTS)
    if intent:
        return Route(kind="intent", intent=intent, source="keyword")
    if _cannot(q):
        return Route(kind="cannot", source="keyword")
    return Route(kind="unknown", source="keyword")


def _route_context(analysis):
    from .router import RouteContext
    return RouteContext(
        ips=tuple(h.ip for h in analysis.scan.hosts),
        ports=tuple(sorted({p.portid for h in analysis.scan.hosts for p in h.ports})),
        hostnames=tuple(h.hostname for h in analysis.scan.hosts if h.hostname),
    )


def _resolve_one(analysis, question, lang, gateway, use_router):
    """Resolve ONE phrasing to a grounded Answer. Router first (if on), then the
    deterministic keyword matcher as the always-available safety net. Returns an Answer
    (which may be the honest 'cannot'/'unknown')."""
    q = (question or "").strip().lower()
    if not q:
        return Answer(_tr("unknown", lang), False, "unknown")

    route = None
    if use_router:
        try:
            from .router import route as llm_route
            route = llm_route(question, lang, _route_context(analysis))
        except Exception:  # noqa: BLE001 - any router failure -> deterministic fallback
            route = None

    if route is not None:
        if route.kind == "cannot":
            return Answer(_tr("cannot", lang), False, "cannot")
        resolved = _dispatch(analysis, route, lang, gateway)
        if resolved is not None:
            return resolved
        # router gave something that did not resolve -> fall through to keywords

    kw = _keyword_route(analysis, q, lang)
    if kw.kind == "cannot":
        return Answer(_tr("cannot", lang), False, "cannot")
    if kw.kind == "unknown":
        return Answer(_tr("unknown", lang), False, "unknown")
    resolved = _dispatch(analysis, kw, lang, gateway)
    if resolved is not None:
        return resolved
    return Answer(_tr("unknown", lang), False, "unknown")


def _answer_route_key(ans: Answer):
    """A stable identity for de-duplicating merged answers by WHICH grounded thing they
    describe (not by their prose). Same intent + same refs == same route."""
    return (ans.intent, tuple(ans.refs))


def _merge_answers(answers, lang: str) -> Answer:
    """Deterministically merge the grounded answers from several reformulations.

    - Drop ungrounded pieces (cannot/unknown) unless EVERY piece was ungrounded, in
      which case return a single honest cannot/unknown (never fabricate coverage).
    - De-duplicate by resolved route, so two reformulations that hit the same intent
      collapse to one.
    - Order the surviving pieces by a FIXED key (intent rank, then refs) so the merged
      text is byte-identical regardless of the order the reformulations arrived in.
    - Union evidence and refs (deduped, sorted). The LLM chose WHAT to fetch; this code
      decides order, dedup and what may appear. No prose is generated here (that is the
      separate, deferred composer).
    """
    grounded = [a for a in answers if a.grounded and a.intent not in ("cannot", "unknown")]
    if not grounded:
        # prefer an explicit "cannot" over a vague "unknown" if any branch said so
        for a in answers:
            if a.intent == "cannot":
                return Answer(_tr("cannot", lang), False, "cannot")
        return Answer(_tr("unknown", lang), False, "unknown")

    # dedup by route, keeping first occurrence
    unique = {}
    for a in grounded:
        unique.setdefault(_answer_route_key(a), a)
    ordered = sorted(unique.values(), key=lambda a: (_INTENT_RANK.get(a.intent, 99), tuple(a.refs)))

    if len(ordered) == 1:
        return ordered[0]

    text = " ".join(a.text for a in ordered)
    evidence = sorted({e for a in ordered for e in a.evidence})
    refs = sorted({r for a in ordered for r in a.refs})
    return Answer(text, True, "multi", evidence=evidence, refs=refs)


def answer(analysis: Analysis, question: str, lang: str = "en", gateway: Optional[str] = None,
           use_router: bool = False, use_multiquery: bool = False) -> Answer:
    """Answer one question about `analysis`, grounded only in the scan.

    Routing (which grounded answer to run) can come from two places:
      * the deterministic keyword matcher (default, offline, identical every run);
      * an optional LLM *intent router* (`use_router=True` and NETCHECK_LLM_API_KEY set)
        that handles phrasings the keywords miss ("how do I improve safety?").

    With `use_multiquery=True` (and a key), the question is first expanded into a few
    reformulations; each is resolved (router + keyword fallback) and the grounded
    answers are merged DETERMINISTICALLY (see _merge_answers). The LLM only widens which
    grounded pieces are retrieved; it never writes a fact and never changes their order.

    If the router/expansion is off, errors, or returns nothing that resolves, behaviour
    degrades to the single deterministic keyword answer - never to a guess.
    """
    if lang not in LANGS:
        lang = "en"
    q = (question or "").strip()
    if not q:
        return Answer(_tr("unknown", lang), False, "unknown")

    if use_multiquery:
        try:
            from .multiquery import expand
            phrasings = expand(question, lang, _route_context(analysis))
        except Exception:  # noqa: BLE001 - expansion failure -> single query
            phrasings = [question]
        if len(phrasings) > 1:
            pieces = [_resolve_one(analysis, p, lang, gateway, use_router) for p in phrasings]
            return _merge_answers(pieces, lang)

    return _resolve_one(analysis, question, lang, gateway, use_router)


def answer_to_dict(ans: Answer) -> dict:
    return {
        "text": ans.text,
        "grounded": ans.grounded,
        "intent": ans.intent,
        "evidence": ans.evidence,
        "references": ans.refs,
    }
