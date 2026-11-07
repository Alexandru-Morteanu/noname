"""Layer 2b (agentic, Idea A): compose a merged multi-query answer into one fluent
paragraph - the "investigation orchestrator" finish.

`_merge_answers` (qa.py) deterministically unions several grounded answers into one
`multi` Answer whose text is just the pieces concatenated ("A. B. C."). That is correct
but reads like a list. This module asks an LLM to rewrite that union as a single calm
paragraph a non-technical person can follow - and then runs the SAME grounded-output
gate the polish layer uses, so the fluent version is held to the identical guarantee:

  deterministic fact-check (no number / IP / CVE / link / phone the scan lacks)
  + semantic judge (the paragraph must not contradict the merged answer's meaning)
  + ONE feedback-fed retry (circuit breaker) if either gate rejects
  -> otherwise fall back to the deterministic merged text.

So the LLM only *phrases* an answer whose facts, ordering and selection were already
decided by code. Off / no key / any failure -> the merged text is returned unchanged,
and the result is identical to the pre-composer behaviour.

Public API:
  compose(merged, question, lang, analysis_facts, config=None, client=None,
          redact=(), scan_facts=None) -> (text, used_llm)
"""

from __future__ import annotations

from typing import Iterable, Optional, Set, Tuple

from .qa import Answer
from .polish import (LLMClient, HTTPLLMClient, PolishConfig, _redact, allowed_tokens,
                     judge_semantics, rejection_reason, _cache_dir, _cache_key, _cache_read, _cache_write)

MAX_SENTENCES = 5   # a composed multi-part answer may be a touch longer than a reword
MAX_CHARS = 700


_SYSTEM = {
    "en": ("You combine several short, already-correct statements about a home-network scan into ONE calm, "
           "friendly paragraph for a non-technical person. Keep every fact exactly as given; do NOT add any "
           "number, port, IP address, CVE id, link, email or phone number that is not already present; do NOT "
           "invent devices or problems and do NOT say anything is fixed or safe unless the statements do. You "
           "may reorder for flow and use gentler words. At most five short sentences, no markdown, plain language."),
    "ro": ("Combini mai multe afirmații scurte și deja corecte despre scanarea unei rețele de acasă într-UN "
           "singur paragraf calm și prietenos pentru o persoană non-tehnică. Păstrează exact toate faptele; NU "
           "adăuga niciun număr, port, adresă IP, identificator CVE, link, email sau număr de telefon care nu "
           "este deja prezent; NU inventa dispozitive sau probleme și NU spune că ceva e reparat sau sigur dacă "
           "afirmațiile nu o spun. Poți reordona pentru fluență și folosi cuvinte mai blânde. Cel mult cinci "
           "propoziții scurte, fără markdown, limbaj simplu."),
}


def _build_prompt(merged_text: str, question: str, lang: str, redact: Iterable[str] = ()) -> str:
    red = lambda s: _redact(s, redact, lang)  # noqa: E731
    label = {"en": ("Question", "Statements to combine"),
             "ro": ("Întrebare", "Afirmații de combinat")}[lang]
    return f"{label[0]}: {red(question)}\n{label[1]}: {red(merged_text)}"


def _build_retry_prompt(merged_text: str, question: str, lang: str, bad: str, reason: str,
                        redact: Iterable[str] = ()) -> str:
    head = {
        "en": (f"Your previous paragraph was rejected because {reason}. Write it again, combining ONLY the "
               "statements below, adding no number, port, IP, link, CVE, email or phone that is not already "
               "there, and changing no meaning. Your rejected attempt was:"),
        "ro": (f"Paragraful tău anterior a fost respins pentru că {reason}. Scrie-l din nou, combinând DOAR "
               "afirmațiile de mai jos, fără să adaugi vreun număr, port, IP, link, CVE, email sau telefon care "
               "nu există deja și fără să schimbi sensul. Încercarea respinsă a fost:"),
    }[lang]
    return f"{head}\n\"{bad}\"\n\n{_build_prompt(merged_text, question, lang, redact)}"


def compose(merged: Answer, question: str, lang: str = "en",
            config: Optional[PolishConfig] = None,
            client: Optional[LLMClient] = None,
            redact: Optional[Iterable[str]] = None,
            scan_facts: Optional[Tuple[Set[str], Set[str]]] = None,
            cache: bool = True) -> Tuple[str, bool]:
    """Return (text, used_llm). `text` is a fluent one-paragraph rewrite of the merged
    answer that PASSED the grounded-output gate, or `merged.text` unchanged otherwise.

    Only runs for a genuine multi-part answer (intent == "multi"); anything else is
    returned as-is (a single-intent answer is already one clean sentence - the polish
    layer handles that case). Results are cached on disk (keyed on the merged answer and
    language), so a repeated question composes identically and works for a stable demo.
    """
    config = config or PolishConfig.from_env()
    if lang not in ("en", "ro"):
        lang = "en"
    # compose only a real union; never touch cannot/unknown or a single-intent answer
    if (not config.enabled or not merged.grounded or merged.intent != "multi"
            or not (merged.text or "").strip()):
        return merged.text, False

    redact = list(redact or [])
    allowed = allowed_tokens(merged)
    # distinct cache namespace so a composed answer never collides with a polished one
    key = "compose-" + _cache_key(merged, lang)

    def verify(text: str) -> Optional[str]:
        reason = rejection_reason(text, merged, allowed, redact, scan_facts,
                                  max_chars=MAX_CHARS, max_sentences=MAX_SENTENCES)
        if reason is not None:
            return reason
        if config.judge:
            faithful, why = judge_semantics(merged.text, text, lang, client, redact,
                                            facts=[*merged.evidence, *merged.refs])
            if not faithful:
                return why or "the paragraph changed the meaning of the answer"
        return None

    if cache:
        cached = _cache_read(config, key)
        if cached is not None:
            # re-validate deterministically on read (the judge is a live gate only)
            ok = rejection_reason(cached, merged, allowed, redact, scan_facts,
                                  max_chars=MAX_CHARS, max_sentences=MAX_SENTENCES) is None
            return (cached, True) if ok else (merged.text, False)

    try:
        client = client or HTTPLLMClient(config)
        candidate = (client.complete(_SYSTEM[lang], _build_prompt(merged.text, question, lang, redact)) or "").strip()
        reason = verify(candidate)
        if reason is not None and config.retry_feedback:
            retry = (client.complete(_SYSTEM[lang],
                                     _build_retry_prompt(merged.text, question, lang, candidate, reason, redact)) or "").strip()
            if verify(retry) is None:
                candidate, reason = retry, None
    except Exception:  # noqa: BLE001 - any error -> deterministic merged text
        return merged.text, False

    if reason is not None:
        return merged.text, False  # gate rejected -> fall back to the union text
    if cache:
        _cache_write(config, key, candidate)
    return candidate, True
