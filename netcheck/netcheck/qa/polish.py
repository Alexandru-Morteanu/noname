"""Layer 2 (D4): optional LLM polish for a deterministic Q&A answer.

The facts and the "the scan cannot answer that" decision are made in `qa.py` and
never change. This module may only *reword* an answer's prose to make it warmer or
clearer. Everything here is designed so the product is identical with or without an
LLM:

  * **Off by default.** Polish runs only when `NETCHECK_LLM_API_KEY` is set
    (organizer question 19: template text by default, LLM optional with fallback).
  * **Grounded, verified output.** The model sees only the small evidence object,
    never the raw scan. Before anything is shown, `validate_polish` checks that the
    reworded text introduces no new number, IP, port, CVE id, URL, email or phone
    number, and keeps the length limit. On any failure, or any error, the original
    template answer is returned (NFR-06: never invent, always a fallback).
  * **No identifying data leaves the machine.** Device hostnames are replaced with a
    neutral placeholder in everything sent to the LLM (answer text, facts, and the
    user's own question); the user still sees the real name locally. A reworded text
    that somehow echoes a hostname is rejected (defence in depth).
  * **Deterministic demo.** Results are cached on disk, keyed by the evidence, the
    language and the original text, so a question reads the same way twice and works
    offline once cached. Temperature 0 is requested from the model as well.
  * **Fail-closed, one shot by default.** A rejected rewording is discarded and the
    template is shown - there is no retry unless `NETCHECK_LLM_RETRY` is set, which
    enables exactly ONE extra attempt whose prompt states precisely why the first was
    rejected. Even then, a second failure falls back to the template. Off for the
    deterministic demo.

Public API:
  polish(ans, question, lang, config=None, client=None, cache=None) -> (text, used_llm)
  validate_polish(candidate, original, allowed_tokens) -> bool
  rejection_reason(candidate, original, allowed_tokens) -> str | None
  PolishConfig.from_env()
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Protocol, Set, Tuple

from .qa import Answer

# ---- patterns we refuse to let a model introduce if the evidence doesn't have them ----
_NUMBER = re.compile(r"\d+")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{3,7}\b", re.IGNORECASE)
_URL = re.compile(r"\bhttps?://\S+|\bwww\.\S+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?\d[\d\s().-]{6,}\d)(?!\d)")
_SENTENCE_END = re.compile(r"[.!?]+(?:\s|$)")

MAX_SENTENCES = 3
MAX_CHARS = 600


def _env_flag(name: str) -> bool:
    """A boolean from an env var: 1/true/yes/on (any case) is True; anything else False."""
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class PolishConfig:
    api_key: Optional[str] = None
    model: str = "gpt-4o-mini"
    endpoint: str = "https://api.openai.com/v1/chat/completions"
    timeout: float = 8.0
    cache_dir: Optional[str] = None
    retry_feedback: bool = False   # off by default -> one attempt, deterministic demo

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    @classmethod
    def from_env(cls) -> "PolishConfig":
        return cls(
            api_key=os.environ.get("NETCHECK_LLM_API_KEY") or None,
            model=os.environ.get("NETCHECK_LLM_MODEL", "gpt-4o-mini"),
            endpoint=os.environ.get("NETCHECK_LLM_ENDPOINT", "https://api.openai.com/v1/chat/completions"),
            timeout=float(os.environ.get("NETCHECK_LLM_TIMEOUT", "8")),
            cache_dir=os.environ.get("NETCHECK_LLM_CACHE") or None,
            retry_feedback=_env_flag("NETCHECK_LLM_RETRY"),
        )


class LLMClient(Protocol):
    """Anything that turns a (system, user) prompt into one line of prose."""

    def complete(self, system: str, user: str) -> str: ...


# --------------------------------------------------------------------------
# token allow-list and validation
# --------------------------------------------------------------------------

def _digit_runs(text: str) -> Set[str]:
    """Every maximal run of digits in the text (so '554' and '8008' are distinct)."""
    return set(_NUMBER.findall(text))


def allowed_tokens(ans: Answer) -> Set[str]:
    """The digit runs the model is allowed to use: those already in the answer text
    and in its evidence / references. Anything else is treated as invented."""
    tokens: Set[str] = set()
    for source in [ans.text, *ans.evidence, *ans.refs]:
        tokens |= _digit_runs(source)
    return tokens


def validate_polish(candidate: str, original: Answer, allowed: Set[str],
                    redact: Iterable[str] = ()) -> bool:
    """True only if `candidate` is a safe rewording of `original`.

    Rejects: empty text, anything too long, any new number (not in `allowed`), any
    CVE id / URL / email / phone number at all, and any redacted hostname echoed back.
    """
    return rejection_reason(candidate, original, allowed, redact) is None


def rejection_reason(candidate: str, original: Answer, allowed: Set[str],
                     redact: Iterable[str] = ()) -> Optional[str]:
    """None if `candidate` is a safe rewording, otherwise a short, specific reason
    (used both to reject and, when retrying, to tell the model exactly what to fix).

    This is the single source of truth; `validate_polish` is just "reason is None".
    """
    text = (candidate or "").strip()
    if not text:
        return "the text was empty"
    if len(text) > MAX_CHARS:
        return f"the text was longer than {MAX_CHARS} characters"
    if len(_SENTENCE_END.findall(text)) > MAX_SENTENCES:
        return f"there were more than {MAX_SENTENCES} sentences"
    # defence in depth: the model never sees a hostname, so it must never emit one
    low = text.lower()
    for term in redact:
        if term and term.strip() and term.lower() in low:
            return "it contained a device hostname, which must stay on this computer"
    # categorically forbidden: the scan cannot produce these, so neither may the polish
    if _CVE.search(text):
        return "it contained a CVE id, which the scan never provides"
    if _URL.search(text):
        return "it contained a link/URL, which the scan never provides"
    if _EMAIL.search(text):
        return "it contained an email address, which the scan never provides"
    # IPs are validated on their own below; remove them first so a dotted IPv4 is not
    # mistaken for a phone number by the phone pattern.
    without_ips = _IP.sub(" ", text)
    if _PHONE.search(without_ips):
        return "it contained a phone number, which the scan never provides"
    # every number in the candidate must already be allowed by the evidence
    new_numbers = sorted(run for run in _digit_runs(text) if run not in allowed)
    if new_numbers:
        return f"it introduced number(s) not in the facts: {', '.join(new_numbers)}"
    # every IP must be one the original mentioned (IPs are made of allowed runs, but
    # this stops the model stitching allowed runs into a new address)
    original_ips = set(_IP.findall(original.text)) | {
        ip for src in (*original.evidence, *original.refs) for ip in _IP.findall(src)
    }
    new_ips = sorted(ip for ip in _IP.findall(text) if ip not in original_ips)
    if new_ips:
        return f"it introduced IP address(es) not in the facts: {', '.join(new_ips)}"
    return None


# --------------------------------------------------------------------------
# prompt
# --------------------------------------------------------------------------

# Privacy: a device hostname (e.g. "johns-iphone") is identifying and must not
# leave the machine. Before anything is sent to the LLM, hostnames are replaced
# with a neutral placeholder; the user still sees the real name locally.
_PLACEHOLDER = {"en": "the device", "ro": "dispozitivul"}


def _redact(text: str, terms: Iterable[str], lang: str) -> str:
    """Replace each term (case-insensitive, whole-word where possible) with a neutral
    placeholder. Longer terms first so a hostname is not half-replaced by a substring."""
    if not text:
        return text
    placeholder = _PLACEHOLDER.get(lang, _PLACEHOLDER["en"])
    for term in sorted({t for t in terms if t and t.strip()}, key=len, reverse=True):
        text = re.sub(rf"(?<!\w){re.escape(term)}(?!\w)", placeholder, text, flags=re.IGNORECASE)
    return text


_SYSTEM = {
    "en": ("You rewrite one short answer about a home-network scan so it is warm, calm and easy for a "
           "non-technical person. Rules: keep every fact exactly as given; do not add numbers, ports, IP "
           "addresses, CVE ids, links, emails or phone numbers that are not already in the text; at most three "
           "short sentences; no markdown; plain language. If you cannot improve it, repeat it unchanged."),
    "ro": ("Rescrii un răspuns scurt despre scanarea unei rețele de acasă ca să fie cald, calm și ușor de înțeles "
           "de o persoană non-tehnică. Reguli: păstrează exact toate faptele date; nu adăuga numere, porturi, "
           "adrese IP, identificatori CVE, linkuri, emailuri sau numere de telefon care nu sunt deja în text; cel "
           "mult trei propoziții scurte; fără markdown; limbaj simplu. Dacă nu îl poți îmbunătăți, repetă-l neschimbat."),
}


def _build_user_prompt(ans: Answer, question: str, lang: str, redact: Iterable[str] = ()) -> str:
    red = lambda s: _redact(s, redact, lang)  # noqa: E731
    evidence = "; ".join(red(e) for e in ans.evidence) if ans.evidence else "-"
    refs = ", ".join(red(r) for r in ans.refs) if ans.refs else "-"
    label = {"en": ("Question", "Answer to reword", "Scan facts", "References"),
             "ro": ("Întrebare", "Răspuns de reformulat", "Fapte din scanare", "Referințe")}[lang]
    return (f"{label[0]}: {red(question)}\n"
            f"{label[1]}: {red(ans.text)}\n"
            f"{label[2]}: {evidence}\n"
            f"{label[3]}: {refs}")


def _build_retry_prompt(ans: Answer, question: str, lang: str, bad: str, reason: str,
                        redact: Iterable[str] = ()) -> str:
    """A second-attempt prompt that tells the model exactly why attempt 1 was rejected.
    Used only when retry_feedback is on and the first candidate failed validation.
    `bad` is the model's own (already redacted-in / redacted-out) text; `reason` is
    machine-generated and carries no hostname."""
    head = {
        "en": (f"Your previous rewrite was rejected because {reason}. "
               "Rewrite it again using ONLY the facts below; do not add any number, port, IP, link, "
               "CVE, email or phone number that is not already in the facts. Your rejected attempt was:"),
        "ro": (f"Reformularea ta anterioară a fost respinsă pentru că {reason}. "
               "Reformuleaz-o din nou folosind DOAR faptele de mai jos; nu adăuga niciun număr, port, IP, "
               "link, CVE, email sau număr de telefon care nu este deja în fapte. Încercarea respinsă a fost:"),
    }[lang]
    return f"{head}\n\"{bad}\"\n\n{_build_user_prompt(ans, question, lang, redact)}"


# --------------------------------------------------------------------------
# cache
# --------------------------------------------------------------------------

def _cache_dir(config: PolishConfig) -> Path:
    if config.cache_dir:
        return Path(config.cache_dir)
    home = os.environ.get("NETCHECK_HOME")
    base = Path(home) if home else Path.home() / ".netcheck"
    return base / "llm-cache"


def _cache_key(ans: Answer, lang: str) -> str:
    blob = json.dumps({"text": ans.text, "evidence": ans.evidence, "refs": ans.refs, "lang": lang},
                      ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _cache_read(config: PolishConfig, key: str) -> Optional[str]:
    path = _cache_dir(config) / f"{key}.txt"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _cache_write(config: PolishConfig, key: str, text: str) -> None:
    d = _cache_dir(config)
    try:
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{key}.txt").write_text(text, encoding="utf-8")
    except OSError:
        pass  # a demo cache failure must never break the answer


# --------------------------------------------------------------------------
# default HTTP client (stdlib only, OpenAI-compatible chat completions)
# --------------------------------------------------------------------------

class HTTPLLMClient:
    """Minimal OpenAI-compatible client using only the standard library.

    Any endpoint that accepts the chat-completions shape works (set NETCHECK_LLM_ENDPOINT).
    Errors raise; `polish` catches them and falls back to the template.
    """

    def __init__(self, config: PolishConfig):
        self._config = config

    def complete(self, system: str, user: str) -> str:
        import urllib.request  # local import: never needed when polish is off

        payload = json.dumps({
            "model": self._config.model,
            "temperature": 0,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }).encode("utf-8")
        req = urllib.request.Request(
            self._config.endpoint,
            data=payload,
            headers={"Authorization": f"Bearer {self._config.api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._config.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return (data["choices"][0]["message"]["content"] or "").strip()


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------

def polish(ans: Answer, question: str, lang: str = "en",
           config: Optional[PolishConfig] = None,
           client: Optional[LLMClient] = None,
           cache: bool = True,
           redact: Optional[Iterable[str]] = None) -> Tuple[str, bool]:
    """Return (text, used_llm). `text` is a validated rewording of `ans.text`, or the
    original text unchanged when polish is off, fails validation, errors, or there is
    nothing a model could safely add.

    `redact` is identifying text (device hostnames) that must NOT leave the machine:
    it is replaced with a neutral placeholder in everything sent to the LLM (the
    answer text, the facts, and the user's own question). The user still sees the
    real, unredacted answer locally - only the model's input is scrubbed.

    The original Answer object is never mutated; only its prose may change.
    """
    config = config or PolishConfig.from_env()
    if lang not in ("en", "ro"):
        lang = "en"
    # never polish an "I don't know" / cannot-answer message: it must stay exact
    if not config.enabled or not ans.grounded or ans.intent in ("cannot", "unknown"):
        return ans.text, False

    redact = list(redact or [])
    key = _cache_key(ans, lang)
    allowed = allowed_tokens(ans)

    if cache:
        cached = _cache_read(config, key)
        if cached is not None:
            # re-validate on read: a cache file could be stale or tampered with
            return (cached, True) if validate_polish(cached, ans, allowed) else (ans.text, False)

    try:
        client = client or HTTPLLMClient(config)
        candidate = (client.complete(_SYSTEM[lang], _build_user_prompt(ans, question, lang, redact)) or "").strip()
        reason = rejection_reason(candidate, ans, allowed, redact)
        if reason is not None and config.retry_feedback:
            # one retry, with specific feedback on why attempt 1 was rejected
            retry = (client.complete(_SYSTEM[lang],
                                     _build_retry_prompt(ans, question, lang, candidate, reason, redact)) or "").strip()
            if rejection_reason(retry, ans, allowed, redact) is None:
                candidate, reason = retry, None
    except Exception:  # noqa: BLE001 - any client/network/parse error -> template fallback
        return ans.text, False

    if reason is not None:
        return ans.text, False  # still invalid after the attempt(s): fail closed

    if cache:
        _cache_write(config, key, candidate)
    return candidate, True
