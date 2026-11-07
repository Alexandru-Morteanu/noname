"""Layer 1b (agentic): an optional LLM *intent router* for the Q&A input.

The deterministic keyword matcher in `qa.py` cannot catch every natural phrasing of a
question ("how do I improve safety?", "make my network safer", "what's my weak spot?").
This module lets an LLM do the fuzzy NLP it is good at - **classification only** - while
every fact still comes from the deterministic answer builders in `qa.py`.

What the router does and does NOT do:

  * It ONLY chooses *which* grounded answer to run, from a fixed, known list of
    intents (plus "a specific IP/port" and "the scan cannot answer this"). It never
    writes prose, never invents a fact, never sees the raw scan - only the question,
    the list of intent names, and the set of IPs/ports the scan actually contains.
  * Its output is validated against that fixed list. Anything unexpected -> we fall
    back to the deterministic matcher. An unknown intent name, a hallucinated IP that
    the scan does not contain, malformed JSON, a network error, or no API key: all
    fall back. So with the LLM off or misbehaving, behaviour is exactly the keyword
    matcher's - deterministic and offline.
  * Privacy: device hostnames are never sent. The router sees IPs and ports (already
    on the owner's own LAN) and the user's question with hostnames redacted.

Public API:
  route(question, lang, context, config=None, client=None) -> Route
  Route(kind, intent=None, ip=None, port=None, source="llm"|"keyword"|"fallback")
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Set

from .polish import LLMClient, HTTPLLMClient, PolishConfig, _redact

# The closed set of intents the router may choose. Kept in lockstep with qa._INTENTS
# and the answer builders; a value outside this set is rejected.
INTENTS = ("most_dangerous", "first_fix", "score", "count_devices", "list_devices", "findings")

_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


@dataclass(frozen=True)
class RouteContext:
    """The small, non-identifying facts the router is allowed to see about a scan."""
    ips: tuple = ()
    ports: tuple = ()
    hostnames: tuple = ()   # for redaction only - never sent to the model


@dataclass(frozen=True)
class Route:
    kind: str                       # "intent" | "about_ip" | "about_port" | "cannot"
    intent: Optional[str] = None    # set when kind == "intent"
    ip: Optional[str] = None        # set when kind in ("about_ip", "about_port")
    port: Optional[int] = None      # set when kind == "about_port"
    source: str = "llm"             # "llm" | "keyword" | "fallback" (for transparency)


_SYSTEM = {
    "en": ("You are a router for a home-network scan assistant. Read the user's question and choose the ONE "
           "best action from a fixed list. You do NOT answer the question and you do NOT invent anything - you "
           "only classify. Reply with a single JSON object and nothing else.\n"
           "Actions:\n"
           "- most_dangerous: which device is the most risky / the weak spot.\n"
           "- first_fix: what to do first / how to improve safety / make the network safer / where to start.\n"
           "- score: how safe/secure the network is overall, the rating.\n"
           "- count_devices: how many devices are on the network.\n"
           "- list_devices: what/which devices are connected.\n"
           "- findings: what problems/issues were found overall.\n"
           "- about_ip: the question is about one device; include its ip (must be one of the given IPs).\n"
           "- about_port: the question is about one port; include ip (optional) and port.\n"
           "- cannot: the scan cannot answer this (passwords, Wi-Fi encryption, viruses, internet traffic, "
           "who is using it) or it is unrelated to the scan.\n"
           'JSON shape: {"action": "<one action>", "ip": "<ip or empty>", "port": <number or null>}'),
    "ro": ("Ești un router pentru un asistent de scanare a rețelei de acasă. Citește întrebarea și alege O "
           "SINGURĂ acțiune dintr-o listă fixă. NU răspunzi la întrebare și NU inventezi nimic - doar "
           "clasifici. Răspunde cu un singur obiect JSON și nimic altceva.\n"
           "Acțiuni:\n"
           "- most_dangerous: care dispozitiv e cel mai riscant / punctul slab.\n"
           "- first_fix: ce fac mai întâi / cum îmbunătățesc siguranța / cum fac rețeaua mai sigură / de unde încep.\n"
           "- score: cât de sigură e rețeaua în ansamblu, nota.\n"
           "- count_devices: câte dispozitive sunt în rețea.\n"
           "- list_devices: ce/care dispozitive sunt conectate.\n"
           "- findings: ce probleme au fost găsite în ansamblu.\n"
           "- about_ip: întrebarea e despre un dispozitiv; include ip (dintre IP-urile date).\n"
           "- about_port: întrebarea e despre un port; include ip (opțional) și port.\n"
           "- cannot: scanarea nu poate răspunde (parole, criptare Wi-Fi, viruși, trafic de internet, cine "
           "folosește) sau e fără legătură cu scanarea.\n"
           'Forma JSON: {"action": "<o acțiune>", "ip": "<ip sau gol>", "port": <număr sau null>}'),
}


def _build_prompt(question: str, lang: str, context: RouteContext) -> str:
    red = _redact(question, context.hostnames, lang)
    ips = ", ".join(context.ips) if context.ips else "-"
    ports = ", ".join(str(p) for p in context.ports) if context.ports else "-"
    label = {"en": ("Question", "IPs in this scan", "Ports in this scan"),
             "ro": ("Întrebare", "IP-uri în această scanare", "Porturi în această scanare")}[lang]
    return f"{label[0]}: {red}\n{label[1]}: {ips}\n{label[2]}: {ports}"


def _parse(raw: str, context: RouteContext) -> Optional[Route]:
    """Turn the model's reply into a validated Route, or None to trigger fallback.

    Rejects: non-JSON, unknown action, an IP the scan does not contain, a port
    outside 1-65535. Rejection is safe - the caller falls back to the keyword matcher.
    """
    text = (raw or "").strip()
    # tolerate a fenced ```json block or leading prose: grab the first {...}
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except (ValueError, TypeError):
        return None
    action = str(obj.get("action", "")).strip()
    ip = str(obj.get("ip", "") or "").strip()
    port_raw = obj.get("port", None)

    if action == "cannot":
        return Route(kind="cannot", source="llm")
    if action in INTENTS:
        return Route(kind="intent", intent=action, source="llm")
    if action == "about_ip":
        if ip and ip in context.ips:
            return Route(kind="about_ip", ip=ip, source="llm")
        return None  # an IP not in the scan is a hallucination -> fall back
    if action == "about_port":
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            return None
        if not (0 < port <= 65535):
            return None
        if ip and ip not in context.ips:
            return None
        return Route(kind="about_port", ip=ip or None, port=port, source="llm")
    return None  # unknown action


def route(question: str, lang: str, context: RouteContext,
          config: Optional[PolishConfig] = None,
          client: Optional[LLMClient] = None) -> Optional[Route]:
    """Classify `question` into a Route using the LLM, or return None to tell the
    caller to use its deterministic keyword matcher.

    None is returned whenever the LLM is off, errors, or produces anything that does
    not validate - so the deterministic path is always the safety net.
    """
    config = config or PolishConfig.from_env()
    if lang not in ("en", "ro"):
        lang = "en"
    if not config.enabled:
        return None
    try:
        client = client or HTTPLLMClient(config)
        raw = client.complete(_SYSTEM[lang], _build_prompt(question, lang, context))
    except Exception:  # noqa: BLE001 - any error -> deterministic fallback
        return None
    return _parse(raw, context)
