"""LLM-first Q&A (used when a key is configured).

Design (the architecture the team settled on):
  * The LLM answers the user's PLAIN question. There is no deterministic intent
    classifier picking a canned template - routing/retrieval only *adds context*.
  * Grounding is a CONTEXT PACK of scan facts (the whole analysis: score, each device
    with its open ports/services, every finding with evidence and fix steps) handed to
    the model. The model is told to answer only from that pack and to say plainly when
    the pack does not contain the answer.
  * Verification is the LLM-as-JUDGE (semantic), not hardcoded number/IP/CVE token
    checks. A one-feedback-retry circuit breaker re-asks once if the judge rejects.
  * Fail-closed to the deterministic answer: if the LLM errors, or the judge rejects
    twice (or cannot confirm the answer is supported), we return the deterministic
    `answer()` result instead of an unverified LLM claim - so we never free-form about
    the network. Privacy: device hostnames are redacted from everything sent out.

Public API:
  answer_llm(analysis, question, lang="en", gateway=None, config=None, client=None,
             redact=None, cache=True) -> (text, used_llm, grounded)
"""

from __future__ import annotations

import hashlib
import json
from typing import Iterable, List, Optional, Tuple

from .polish import (HTTPLLMClient, LLMClient, PolishConfig, _redact,
                     _cache_dir, _cache_read, _cache_write)

MAX_CHARS = 900          # a free answer may be a short paragraph or a few steps
MAX_RETRIES = 1          # circuit breaker: exactly one judge-fed retry


# --------------------------------------------------------------------------
# grounded context pack (deterministic retrieval - facts only, no template answer)
# --------------------------------------------------------------------------

def build_context(analysis, gateway: Optional[str] = None, lang: str = "en",
                  focus_ip: Optional[str] = None) -> str:
    """A compact, plain-text pack of the scan's facts for the model to answer FROM.

    Everything here is already in the scan/analysis; nothing is invented. When
    `focus_ip` is given (the question is about one device/door) that device is listed
    first and in full, but the whole network summary is always included so the model can
    answer broader questions too. Hostnames are NOT put in the pack (privacy).
    """
    from ..report import analysis_to_dict
    d = analysis_to_dict(analysis, gateway)
    lines: List[str] = [f"Network score: {d['network_score']}/100.",
                        f"Devices seen: {len(d['hosts'])}."]

    def host_block(h: dict) -> List[str]:
        label = h["device_type_label"].get(lang, h["device_type_label"]["en"])
        ports = ", ".join(
            f"{p['protocol']}/{p['port']} {p['service']}".strip()
            for p in h["ports"] if p["state"] == "open"
        ) or "no open ports"
        out = [f"- device {h['ip']} ({label}; maker {h.get('vendor') or 'unknown'}): {ports}"]
        return out

    hosts = d["hosts"]
    if focus_ip:
        hosts = sorted(hosts, key=lambda h: h["ip"] != focus_ip)  # focus device first
    for h in hosts:
        lines += host_block(h)

    if d["findings"]:
        lines.append("Findings (most serious first):")
        for f in d["findings"]:
            where = f["ip"] if f["port"] is None else f"{f['ip']}:{f['port']}"
            title = f["title"].get(lang, f["title"]["en"])
            expl = f["explanation"].get(lang, f["explanation"]["en"])
            steps = f["fix_steps"].get(lang, f["fix_steps"]["en"])
            lines.append(f"- [{f['severity']}] {where} {f['code']}: {title}")
            lines.append(f"    what it means: {expl}")
            lines.append(f"    evidence: {f['evidence']}")
            if steps:
                lines.append("    fix steps: " + " | ".join(f"{i+1}. {s}" for i, s in enumerate(steps)))
    else:
        lines.append("No findings from the catalog were exposed.")
    return "\n".join(lines)


_SYSTEM = {
    "en": ("You are a calm, plain-spoken assistant for a non-technical person about a scan of THEIR OWN home "
           "network. Answer the user's question directly and in plain words. Use ONLY the SCAN FACTS provided - "
           "never invent a device, port, service, finding, number or address that is not in them. General "
           "how-to knowledge about securing a kind of device is fine (where a setting usually lives, what it may "
           "be called, standard values like 127.0.0.1 or 0.0.0.0), but any claim about THIS network must come "
           "from the facts. If the facts do not contain the answer, say so plainly and briefly. Never ask for or "
           "repeat passwords; never suggest attacking or accessing devices that are not theirs. Keep it short: a "
           "few sentences or a short numbered list, no markdown headings."),
    "ro": ("Ești un asistent calm și pe înțeles pentru o persoană non-tehnică, despre scanarea PROPRIEI rețele de "
           "acasă. Răspunde direct la întrebare, pe înțeles. Folosește DOAR FAPTELE DIN SCANARE oferite - nu "
           "inventa niciodată un dispozitiv, port, serviciu, constatare, număr sau adresă care nu e în ele. "
           "Cunoștințe generale despre cum securizezi un tip de dispozitiv sunt ok (unde stă de obicei o setare, "
           "cum se poate numi, valori standard ca 127.0.0.1 sau 0.0.0.0), dar orice afirmație despre ACEASTĂ "
           "rețea trebuie să vină din fapte. Dacă faptele nu conțin răspunsul, spune asta scurt și clar. Nu cere "
           "și nu repeta parole; nu sugera atacarea dispozitivelor care nu sunt ale ei. Scurt: câteva propoziții "
           "sau o listă numerotată scurtă, fără titluri markdown."),
}


def _user_prompt(question: str, context: str, lang: str, redact: Iterable[str]) -> str:
    label = {"en": ("SCAN FACTS", "QUESTION"), "ro": ("FAPTE DIN SCANARE", "ÎNTREBARE")}[lang]
    return f"{label[0]}:\n{_redact(context, redact, lang)}\n\n{label[1]}: {_redact(question, redact, lang)}"


# --------------------------------------------------------------------------
# judge: is the answer supported by the scan facts? (semantic, fail-closed here)
# --------------------------------------------------------------------------

_JUDGE_SYSTEM = {
    "en": ("You check an ASSISTANT ANSWER against the SCAN FACTS about someone's home network. Decide if every "
           "claim the answer makes ABOUT THIS NETWORK (which devices exist, which ports/services are open, what "
           "was found, the score) is supported by the facts. General how-to advice and standard values "
           "(127.0.0.1, 0.0.0.0, usual setting names) are allowed and need no support. An honest 'the scan does "
           "not show that' is supported. NOT supported means the answer states a network fact that the facts "
           "contradict or do not contain (an invented device, port, finding, or number about this network). "
           'Reply with ONE JSON object only: {"supported": true|false, "reason": "<short>"}'),
    "ro": ("Verifici un RĂSPUNS AL ASISTENTULUI față de FAPTELE DIN SCANARE despre rețeaua de acasă a cuiva. "
           "Decide dacă fiecare afirmație pe care o face răspunsul DESPRE ACEASTĂ REȚEA (ce dispozitive există, "
           "ce porturi/servicii sunt deschise, ce s-a găsit, scorul) este susținută de fapte. Sfaturile generale "
           "și valorile standard (127.0.0.1, 0.0.0.0, nume uzuale de setări) sunt permise și nu au nevoie de "
           "susținere. Un onest „scanarea nu arată asta” e susținut. NU e susținut dacă răspunsul afirmă un fapt "
           "despre rețea pe care faptele îl contrazic sau nu îl conțin (dispozitiv, port, constatare sau număr "
           'inventat). Răspunde cu UN obiect JSON: {"supported": true|false, "reason": "<scurt>"}'),
}


def _judge(answer: str, context: str, lang: str, client: LLMClient,
           redact: Iterable[str]) -> Tuple[bool, Optional[str]]:
    """Return (supported, reason). Fail-CLOSED on this path: any error / malformed /
    missing verdict returns (False, ...) so the caller falls back to the deterministic
    answer rather than show an unverified LLM claim about the network."""
    label = {"en": ("SCAN FACTS", "ASSISTANT ANSWER"), "ro": ("FAPTE DIN SCANARE", "RĂSPUNSUL ASISTENTULUI")}[lang]
    prompt = f"{label[0]}:\n{_redact(context, redact, lang)}\n\n{label[1]}:\n{_redact(answer, redact, lang)}"
    try:
        raw = client.complete(_JUDGE_SYSTEM[lang], prompt)
    except Exception:  # noqa: BLE001 - judge unreachable -> fail closed to deterministic
        return False, "judge unavailable"
    m = _first_json(raw)
    if m is None:
        return False, "judge gave no verdict"
    val = m.get("supported")
    if val is True:
        return True, None
    return False, str(m.get("reason", "") or "the answer was not supported by the scan")


def _first_json(raw: str) -> Optional[dict]:
    import re
    match = re.search(r"\{.*\}", raw or "", re.DOTALL)
    if not match:
        return None
    try:
        obj = json.loads(match.group(0))
        return obj if isinstance(obj, dict) else None
    except (ValueError, TypeError):
        return None


def _too_long(text: str) -> bool:
    return len(text) > MAX_CHARS


# --------------------------------------------------------------------------
# cache (keyed on question + context + lang, so a repeated question is stable)
# --------------------------------------------------------------------------

def _cache_key(question: str, context: str, lang: str) -> str:
    blob = json.dumps({"q": question, "ctx": context, "lang": lang}, ensure_ascii=False, sort_keys=True)
    return "freeform-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------

def answer_llm(analysis, question: str, lang: str = "en", gateway: Optional[str] = None,
               config: Optional[PolishConfig] = None, client: Optional[LLMClient] = None,
               redact: Optional[Iterable[str]] = None, cache: bool = True,
               focus_ip: Optional[str] = None) -> Tuple[Optional[str], bool, bool]:
    """Answer `question` with the LLM, grounded in a scan-facts context pack and verified
    by the judge. Returns (text, used_llm, supported).

    - used_llm is True only when an accepted LLM answer is returned.
    - On no key / LLM error / judge rejection after the retry, returns (None, False, False)
      so the caller falls back to the deterministic `answer()`.
    """
    config = config or PolishConfig.from_env()
    if lang not in ("en", "ro"):
        lang = "en"
    question = (question or "").strip()
    if not question or not config.enabled:
        return None, False, False

    redact = list(redact or [])
    context = build_context(analysis, gateway, lang, focus_ip)
    key = _cache_key(question, context, lang)

    if cache:
        cached = _cache_read(config, key)
        if cached is not None:
            return cached, True, True  # a cached answer already passed the judge

    try:
        client = client or HTTPLLMClient(config)
        candidate = (client.complete(_SYSTEM[lang], _user_prompt(question, context, lang, redact)) or "").strip()
        attempts = 0
        while True:
            reason = None
            if not candidate:
                reason = "empty answer"
            elif _too_long(candidate):
                reason = f"longer than {MAX_CHARS} characters"
            else:
                low = candidate.lower()
                for term in redact:
                    if term and term.strip() and term.lower() in low:
                        reason = "it named a device by hostname, which must stay on this computer"
                        break
            if reason is None:
                supported, why = _judge(candidate, context, lang, client, redact)
                if supported:
                    break
                reason = why or "not supported by the scan facts"
            if attempts >= MAX_RETRIES:
                return None, False, False  # fail closed -> deterministic fallback
            attempts += 1
            retry = _retry_prompt(question, context, lang, candidate, reason, redact)
            candidate = (client.complete(_SYSTEM[lang], retry) or "").strip()
    except Exception:  # noqa: BLE001 - any client/network error -> deterministic fallback
        return None, False, False

    if cache:
        _cache_write(config, key, candidate)
    return candidate, True, True


def _retry_prompt(question: str, context: str, lang: str, bad: str, reason: str,
                  redact: Iterable[str]) -> str:
    head = {
        "en": (f"Your previous answer was rejected because {reason}. Answer again using ONLY the SCAN FACTS "
               "below; do not state any device, port, finding or number about this network that is not in them. "
               "If the facts do not contain the answer, say so plainly. Your rejected answer was:"),
        "ro": (f"Răspunsul tău anterior a fost respins pentru că {reason}. Răspunde din nou folosind DOAR FAPTELE "
               "DIN SCANARE de mai jos; nu afirma niciun dispozitiv, port, constatare sau număr despre această "
               "rețea care nu e în ele. Dacă faptele nu conțin răspunsul, spune asta clar. Răspunsul respins a fost:"),
    }[lang]
    return f"{head}\n\"{bad}\"\n\n{_user_prompt(question, context, lang, redact)}"
