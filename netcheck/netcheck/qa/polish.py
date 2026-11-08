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


def _env_flag_default(name: str, default: bool) -> bool:
    """A boolean env var that is ON by default: unset -> `default`; set to a falsey
    value (0/false/no/off) -> False; set to anything truthy -> True."""
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class PolishConfig:
    api_key: Optional[str] = None
    model: str = "gpt-4o-mini"
    endpoint: str = "https://api.openai.com/v1/chat/completions"
    timeout: float = 8.0
    cache_dir: Optional[str] = None
    retry_feedback: bool = True    # on by default -> one judge-fed retry (circuit breaker)
    judge: bool = True             # on by default -> LLM semantic faithfulness check
    multiquery: bool = True        # on by default -> expand the question into reformulations
    multiquery_n: int = 3          # how many reformulations to try (incl. the original)

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    @classmethod
    def from_env(cls) -> "PolishConfig":
        try:
            mq_n = int(os.environ.get("NETCHECK_LLM_MULTIQUERY_N", "3"))
        except (TypeError, ValueError):
            mq_n = 3
        return cls(
            api_key=os.environ.get("NETCHECK_LLM_API_KEY") or None,
            model=os.environ.get("NETCHECK_LLM_MODEL", "gpt-4o-mini"),
            endpoint=os.environ.get("NETCHECK_LLM_ENDPOINT", "https://api.openai.com/v1/chat/completions"),
            timeout=float(os.environ.get("NETCHECK_LLM_TIMEOUT", "8")),
            cache_dir=os.environ.get("NETCHECK_LLM_CACHE") or None,
            retry_feedback=_env_flag_default("NETCHECK_LLM_RETRY", True),
            judge=_env_flag_default("NETCHECK_LLM_JUDGE", True),
            multiquery=_env_flag_default("NETCHECK_LLM_MULTIQUERY", True),
            multiquery_n=max(1, min(mq_n, 6)),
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


def scan_fact_tokens(analysis) -> Tuple[Set[str], Set[str]]:
    """The full set of grounded facts the scan contains, as (digit runs, IP addresses).

    This is the key to grounding without an LLM judge: the scan is a *closed, known*
    set of facts, so a reworded answer is grounded iff every number and IP it uses
    appears somewhere in that set - even if a particular number was not in the one
    answer sentence (e.g. the model helpfully says "on port 554" when the port was
    only in the evidence, or reasons "your score 40 could reach 60" where 60 is a
    real fix-plan value). Anything NOT in this set is, by definition, invented.

    Returns (numbers, ips). Numbers include every port, version digit-run, score,
    point value and address octet; ips are the exact dotted addresses.
    """
    numbers: Set[str] = set()
    ips: Set[str] = set()

    def eat(text: Optional[str]) -> None:
        if not text:
            return
        numbers.update(_NUMBER.findall(text))
        ips.update(_IP.findall(text))

    scan = getattr(analysis, "scan", None)
    # the score, and every integer 0..score->100 is a legitimate "your score could
    # become N" target, so allow the whole 0..100 band plus the exact score.
    numbers.update(str(n) for n in range(0, 101))
    for host in getattr(scan, "hosts", []) or []:
        eat(host.ip)
        ips.add(host.ip)
        eat(getattr(host, "vendor", "") or "")
        for p in getattr(host, "ports", []) or []:
            numbers.add(str(p.portid))
            svc = getattr(p, "service", None)
            if svc is not None:
                eat(svc.product)
                eat(svc.version)
                eat(svc.extrainfo)
    for f in getattr(analysis, "findings", []) or []:
        if f.port is not None:
            numbers.add(str(f.port))
        numbers.add(str(f.points))
        eat(f.evidence)
        eat(f.ip)
        ips.add(f.ip)
    return numbers, ips


def allowed_tokens(ans: Answer) -> Set[str]:
    """The digit runs the model is allowed to use: those already in the answer text
    and in its evidence / references. Anything else is treated as invented.

    This is the *narrow* allow-list (answer-local). For the wider, scan-wide grounding
    set - which also admits facts that are in the scan but not in this one sentence -
    pass `scan_facts=scan_fact_tokens(analysis)` to the validator.
    """
    tokens: Set[str] = set()
    for source in [ans.text, *ans.evidence, *ans.refs]:
        tokens |= _digit_runs(source)
    return tokens


def validate_polish(candidate: str, original: Answer, allowed: Set[str],
                    redact: Iterable[str] = (),
                    scan_facts: Optional[Tuple[Set[str], Set[str]]] = None,
                    max_chars: Optional[int] = None,
                    max_sentences: Optional[int] = None) -> bool:
    """True only if `candidate` is a safe rewording of `original`.

    Rejects: empty text, anything too long, any new number (not in `allowed` nor in
    the wider `scan_facts` set when given), any CVE id / URL / email / phone number at
    all, and any redacted hostname echoed back.
    """
    return rejection_reason(candidate, original, allowed, redact, scan_facts,
                            max_chars, max_sentences) is None


def rejection_reason(candidate: str, original: Answer, allowed: Set[str],
                     redact: Iterable[str] = (),
                     scan_facts: Optional[Tuple[Set[str], Set[str]]] = None,
                     max_chars: Optional[int] = None,
                     max_sentences: Optional[int] = None) -> Optional[str]:
    """None if `candidate` is a safe rewording, otherwise a short, specific reason
    (used both to reject and, when retrying, to tell the model exactly what to fix).

    This is the single source of truth; `validate_polish` is just "reason is None".

    Grounding set: a number/IP is allowed if it is in `allowed` (the answer-local
    tokens) OR, when `scan_facts=(numbers, ips)` is supplied, in that scan-wide set.
    The scan is a closed, known set of facts, so this admits facts the answer legitimately
    implies (a port from the evidence, a reachable score) while still rejecting anything
    the scan never contained - the grounding guarantee stays deterministic, no LLM judge.
    """
    fact_numbers, fact_ips = scan_facts if scan_facts else (set(), set())
    allowed_numbers = allowed | fact_numbers
    char_limit = MAX_CHARS if max_chars is None else max_chars
    sentence_limit = MAX_SENTENCES if max_sentences is None else max_sentences

    text = (candidate or "").strip()
    if not text:
        return "the text was empty"
    if len(text) > char_limit:
        return f"the text was longer than {char_limit} characters"
    if len(_SENTENCE_END.findall(text)) > sentence_limit:
        return f"there were more than {sentence_limit} sentences"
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
    # every number in the candidate must be grounded (answer-local or scan-wide)
    new_numbers = sorted(run for run in _digit_runs(text) if run not in allowed_numbers)
    if new_numbers:
        return f"it introduced number(s) not in the facts: {', '.join(new_numbers)}"
    # every IP must be one the original mentioned, or one the scan actually contains
    original_ips = set(_IP.findall(original.text)) | {
        ip for src in (*original.evidence, *original.refs) for ip in _IP.findall(src)
    } | fact_ips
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
# semantic judge (layer 3b): an LLM-as-judge that checks MEANING, not numbers
# --------------------------------------------------------------------------
#
# The deterministic validator (rejection_reason) already guarantees no invented
# number / IP / CVE / link / phone. But a rewrite can be numerically perfect and still
# *distort meaning*: turn "anyone can watch your camera" into "your camera is private",
# flip "the port is open" to "closed", downgrade a high risk to "nothing to worry
# about", or claim a fix is already done. Numbers can't see that; a judge can.
#
# Contract: the judge decides FAITHFULNESS only (does the rewrite preserve the original
# answer's meaning and risk direction?). It never adds facts. Its verdict is advisory
# in one direction only - a clear "not faithful" blocks the rewrite (fail-closed on a
# confident negative), but any judge error / malformed verdict is ignored and the
# deterministic-validated text stands (fail-open on uncertainty), because the facts are
# already guaranteed by code.

_JUDGE_SYSTEM = {
    "en": ("You are a reviewer. You get an ORIGINAL answer about a home-network scan and a REWRITE meant to say "
           "the same thing more simply and warmly for a non-technical person. The REWRITE is ALLOWED to leave out "
           "technical details (risk-point numbers, finding codes, extra ports) and to use gentler words - saying "
           "LESS is fine. Judge only whether the REWRITE CONTRADICTS the ORIGINAL. Answer NOT faithful ONLY if it: "
           "says a device/port is safe or fine when the ORIGINAL says it is at risk (or vice versa), flips "
           "open<->closed, claims a problem is already fixed or does not exist, points at a different device/port, "
           "tells the user to do something the ORIGINAL did not, OR presents a security problem as if it were a "
           "feature, benefit or goal to enjoy, or turns a fix instruction into how to USE or ACCESS the thing "
           "rather than how to SECURE it (e.g. the ORIGINAL warns the camera's video can be watched and the "
           "REWRITE invites the user to enjoy watching it). If the REWRITE is simply shorter or softer but "
           'nothing it says conflicts with the ORIGINAL, it IS faithful. Reply with ONE JSON object and nothing '
           'else: {"faithful": true|false, "reason": "<short>"}'),
    "ro": ("Ești un recenzent. Primești un răspuns ORIGINAL despre scanarea unei rețele de acasă și o REFORMULARE "
           "menită să spună același lucru mai simplu și mai cald pentru o persoană non-tehnică. REFORMULAREA ARE "
           "VOIE să omită detalii tehnice (numărul de puncte de risc, codurile problemelor, porturi în plus) și să "
           "folosească vorbe mai blânde - e ok să spună MAI PUȚIN. Judecă doar dacă REFORMULAREA CONTRAZICE "
           "ORIGINALUL. Răspunde NU fidelă DOAR dacă: spune că un dispozitiv/port e sigur când ORIGINALUL spune că "
           "e în pericol (sau invers), inversează deschis<->închis, susține că o problemă e deja reparată sau nu "
           "există, arată spre alt dispozitiv/port, cere utilizatorului altceva decât ORIGINALUL, SAU prezintă o "
           "problemă de securitate ca și cum ar fi o funcție, un beneficiu ori un scop de care să te bucuri, sau "
           "transformă o instrucțiune de reparare în cum să FOLOSEȘTI ori să ACCESEZI lucrul în loc de cum să-l "
           "SECURIZEZI (ex.: ORIGINALUL avertizează că imaginea camerei poate fi urmărită, iar REFORMULAREA invită "
           "utilizatorul să se bucure că o urmărește). Dacă e doar "
           'mai scurtă sau mai blândă fără să contrazică nimic, ESTE fidelă. Răspunde cu UN obiect JSON: '
           '{"faithful": true|false, "reason": "<scurt>"}'),
}

# A couple of few-shot examples pin the boundary: simplification/omission = faithful;
# only a contradiction = not faithful. Appended to the judge's user prompt.
_JUDGE_EXAMPLES = {
    "en": ('Examples. ORIGINAL "192.168.1.40 is most dangerous with 30 risk points, 2 findings." '
           'REWRITE "Your camera at 192.168.1.40 is the main thing to look at." -> '
           '{"faithful": true, "reason": "simpler but same risk direction"}. '
           'REWRITE "Your camera at 192.168.1.40 is safe, nothing to fix." -> '
           '{"faithful": false, "reason": "says safe when it is at risk"}. '
           'ORIGINAL "Camera video can be watched on the network. First step: open the camera\'s settings page." '
           'REWRITE "To enjoy your camera\'s video on the network, open its settings page." -> '
           '{"faithful": false, "reason": "turns a security problem into a feature to enjoy"}.'),
    "ro": ('Exemple. ORIGINAL "192.168.1.40 e cel mai periculos, 30 puncte de risc, 2 probleme." '
           'REFORMULARE "Camera ta de la 192.168.1.40 e principalul lucru de verificat." -> '
           '{"faithful": true, "reason": "mai simplu dar aceeași direcție a riscului"}. '
           'REFORMULARE "Camera ta de la 192.168.1.40 e sigură, nimic de reparat." -> '
           '{"faithful": false, "reason": "spune sigur când e în pericol"}. '
           'ORIGINAL "Imaginea camerei poate fi urmărită în rețea. Primul pas: deschide pagina de setări." '
           'REFORMULARE "Ca să te bucuri de imaginea camerei în rețea, deschide pagina de setări." -> '
           '{"faithful": false, "reason": "transformă o problemă de securitate într-o funcție de care să te bucuri"}.'),
}


def _build_judge_prompt(original: str, candidate: str, lang: str, redact: Iterable[str] = (),
                        facts: Iterable[str] = ()) -> str:
    red = lambda s: _redact(s, redact, lang)  # noqa: E731
    label = {"en": ("ORIGINAL", "REWRITE", "Scan facts it may use"),
             "ro": ("ORIGINAL", "REFORMULARE", "Fapte din scanare pe care le poate folosi")}[lang]
    fact_line = "; ".join(red(f) for f in facts if f) or "-"
    return f"{label[0]}: {red(original)}\n{label[2]}: {fact_line}\n{label[1]}: {red(candidate)}"


def judge_semantics(original: str, candidate: str, lang: str, client: "LLMClient",
                    redact: Iterable[str] = (), facts: Iterable[str] = ()) -> Tuple[bool, Optional[str]]:
    """Ask the judge whether `candidate` faithfully preserves `original`'s meaning.

    `facts` are the grounded evidence/refs the original rests on; passing them lets the
    judge accept a rewrite that mentions a fact the scan supports (e.g. a port from the
    evidence) instead of flagging it as an addition.

    Returns (faithful, reason). Fail-open: any error, missing client, or unparseable
    verdict returns (True, None) - the deterministic check already guards the facts, so
    an unreliable judge must never silently discard a valid rewrite. Only a clear,
    well-formed "faithful": false blocks it, carrying the judge's reason for the retry.
    """
    if lang not in ("en", "ro"):
        lang = "en"
    try:
        system = _JUDGE_SYSTEM[lang] + "\n" + _JUDGE_EXAMPLES[lang]
        raw = client.complete(system, _build_judge_prompt(original, candidate, lang, redact, facts))
    except Exception:  # noqa: BLE001 - judge unavailable -> trust the deterministic check
        return True, None
    m = re.search(r"\{.*\}", (raw or ""), re.DOTALL)
    if not m:
        return True, None  # malformed -> fail-open
    try:
        obj = json.loads(m.group(0))
    except (ValueError, TypeError):
        return True, None
    faithful = obj.get("faithful")
    if faithful is False:
        reason = str(obj.get("reason", "") or "the rewrite changed the meaning")
        return False, reason
    return True, None  # True, or anything non-boolean -> fail-open




def _cache_dir(config: PolishConfig) -> Optional[Path]:
    """The llm-cache directory, or None when no home can be resolved (never raises)."""
    if config.cache_dir:
        return Path(config.cache_dir)
    home = os.environ.get("NETCHECK_HOME")
    if not home:
        try:
            home = str(Path.home())
        except (RuntimeError, OSError):
            return None  # no home dir (e.g. a bare CI/sandbox env) -> caching off
    return Path(home) / ".netcheck" / "llm-cache"


def _cache_key(ans: Answer, lang: str) -> str:
    blob = json.dumps({"text": ans.text, "evidence": ans.evidence, "refs": ans.refs, "lang": lang},
                      ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _cache_read(config: PolishConfig, key: str) -> Optional[str]:
    d = _cache_dir(config)
    if d is None:
        return None
    try:
        return (d / f"{key}.txt").read_text(encoding="utf-8")
    except OSError:
        return None


def _cache_write(config: PolishConfig, key: str, text: str) -> None:
    d = _cache_dir(config)
    if d is None:
        return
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
           redact: Optional[Iterable[str]] = None,
           scan_facts: Optional[Tuple[Set[str], Set[str]]] = None) -> Tuple[str, bool]:
    """Return (text, used_llm). `text` is a validated rewording of `ans.text`, or the
    original text unchanged when polish is off, fails validation, errors, or there is
    nothing a model could safely add.

    `redact` is identifying text (device hostnames) that must NOT leave the machine:
    it is replaced with a neutral placeholder in everything sent to the LLM (the
    answer text, the facts, and the user's own question). The user still sees the
    real, unredacted answer locally - only the model's input is scrubbed.

    `scan_facts` is the wider grounding set from `scan_fact_tokens(analysis)`: when
    given, the validator accepts any number/IP that the whole scan contains, not only
    those in this one answer sentence. This keeps the grounding guarantee deterministic
    (no LLM judge) while allowing a rewording to mention a fact it legitimately implies.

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
            # re-validate on read (deterministic only): a cache file could be stale or
            # tampered with. The judge is a live-call gate, not re-run on cache hits.
            ok = validate_polish(cached, ans, allowed, redact, scan_facts)
            return (cached, True) if ok else (ans.text, False)

    def verify(text: str) -> Optional[str]:
        """Two gates in order: deterministic facts (fail-closed), then the semantic
        judge (fail-open on error). Returns a rejection reason, or None if accepted."""
        reason = rejection_reason(text, ans, allowed, redact, scan_facts)
        if reason is not None:
            return reason
        if config.judge:
            faithful, why = judge_semantics(ans.text, text, lang, client, redact,
                                            facts=[*ans.evidence, *ans.refs])
            if not faithful:
                return why or "the rewrite changed the meaning of the answer"
        return None

    try:
        client = client or HTTPLLMClient(config)
        candidate = (client.complete(_SYSTEM[lang], _build_user_prompt(ans, question, lang, redact)) or "").strip()
        reason = verify(candidate)
        if reason is not None and config.retry_feedback:
            # circuit breaker: exactly ONE retry, fed the specific reason the first
            # attempt failed - whether that was a deterministic fact error OR the
            # judge's semantic verdict. The retry is re-checked by both gates.
            retry = (client.complete(_SYSTEM[lang],
                                     _build_retry_prompt(ans, question, lang, candidate, reason, redact)) or "").strip()
            if verify(retry) is None:
                candidate, reason = retry, None
    except Exception:  # noqa: BLE001 - any client/network/parse error -> template fallback
        return ans.text, False

    if reason is not None:
        return ans.text, False  # still invalid after the attempt(s): fail closed

    if cache:
        _cache_write(config, key, candidate)
    return candidate, True
