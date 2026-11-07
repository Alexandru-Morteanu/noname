"""Layer 1c (agentic): optional LLM *multi-query expansion* for the Q&A input.

A single phrasing of a question often lands on only one grounded answer, even when the
user clearly wants several ("is my house safe for my kids?" really asks about the most
dangerous device AND any camera/privacy problems AND default passwords). This module
lets an LLM generate a few REFORMULATIONS of the question. Each reformulation is routed
(by the existing deterministic router) to a grounded answer-builder, and the results are
merged deterministically in qa.answer().

What this does and does NOT do:

  * It ONLY rewrites the *question* into alternative phrasings. It never writes an
    answer, never invents a fact, and cannot widen the answer space: every
    reformulation still has to pass the router's closed intent set downstream, so an
    out-of-scope rewrite simply fails to resolve and is dropped.
  * It always includes the ORIGINAL question first, so the user's own wording is never
    lost and a degraded expansion (no key, bad JSON, network error) collapses to exactly
    today's single-query behaviour.
  * Privacy: device hostnames are redacted from the question before it is sent, exactly
    as the router does.

Public API:
  expand(question, lang, context, config=None, client=None) -> list[str]
"""

from __future__ import annotations

import json
import re
from typing import List, Optional

from .polish import LLMClient, HTTPLLMClient, PolishConfig, _redact
from .router import RouteContext

_MAX_CHARS = 200  # a reformulation longer than this is noise; drop/truncate it


_SYSTEM = {
    "en": ("You help a home-network scan assistant understand a question. Rewrite the user's question into a "
           "few DIFFERENT short phrasings that a non-technical person might use to ask about the SAME network "
           "scan - cover the different things they might mean (the most dangerous device, what to fix first, "
           "the overall score, the list of devices, the problems found). Do NOT answer, do NOT invent devices "
           "or numbers, stay about this one scan. Reply with ONLY a JSON array of short strings."),
    "ro": ("Ajuți un asistent de scanare a rețelei de acasă să înțeleagă o întrebare. Rescrie întrebarea "
           "utilizatorului în câteva formulări scurte DIFERITE pe care le-ar folosi o persoană non-tehnică "
           "despre ACEEAȘI scanare - acoperă lucrurile pe care le-ar putea avea în minte (cel mai periculos "
           "dispozitiv, ce să repare întâi, scorul general, lista dispozitivelor, problemele găsite). NU "
           "răspunde, NU inventa dispozitive sau numere, rămâi la această scanare. Răspunde DOAR cu un tablou "
           "JSON de șiruri scurte."),
}


def _build_prompt(question: str, lang: str, context: RouteContext, n: int) -> str:
    red = _redact(question, context.hostnames, lang)
    label = {"en": ("Question", "Give at most"),
             "ro": ("Întrebare", "Dă cel mult")}[lang]
    unit = {"en": "reformulations", "ro": "reformulări"}[lang]
    return f"{label[0]}: {red}\n{label[1]} {n} {unit}."


def _parse(raw: str, original: str, n: int) -> List[str]:
    """Return a clean, capped list of reformulations - always starting with `original`.

    Any parse failure yields just [original], so expansion can only ADD phrasings, never
    lose the user's own wording or break the single-query path.
    """
    out: List[str] = [original]
    text = (raw or "").strip()
    m = re.search(r"\[.*\]", text, re.DOTALL)  # tolerate prose / fences around the array
    if not m:
        return out
    try:
        items = json.loads(m.group(0))
    except (ValueError, TypeError):
        return out
    if not isinstance(items, list):
        return out
    seen = {original.strip().lower()}
    for item in items:
        if not isinstance(item, str):
            continue
        cand = item.strip()
        if not cand or len(cand) > _MAX_CHARS:
            continue
        key = cand.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(cand)
        if len(out) >= n:
            break
    return out


def expand(question: str, lang: str, context: RouteContext,
           config: Optional[PolishConfig] = None,
           client: Optional[LLMClient] = None) -> List[str]:
    """Return up to `config.multiquery_n` phrasings of `question`, original first.

    Degrades to `[question]` whenever multi-query is off, there is no key, the model
    errors, or the reply does not parse - so the caller's single-query path is always
    the safe default.
    """
    question = (question or "").strip()
    config = config or PolishConfig.from_env()
    if lang not in ("en", "ro"):
        lang = "en"
    if not question or not config.enabled or not config.multiquery or config.multiquery_n <= 1:
        return [question] if question else []
    try:
        client = client or HTTPLLMClient(config)
        raw = client.complete(_SYSTEM[lang], _build_prompt(question, lang, context, config.multiquery_n))
    except Exception:  # noqa: BLE001 - any error -> single query, deterministic
        return [question]
    return _parse(raw, question, config.multiquery_n)
