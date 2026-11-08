"""FR-12: grounded question-and-answer assistant.

Two paths, one grounding guarantee:
  * Offline / no key: deterministic answers built from the scan only (`answer`), never
    inventing a port/device/finding, saying plainly when the scan cannot answer. Byte-
    identical every run - this is what the CLI and the validation tests rely on.
  * With a key: the LLM answers the plain question from a scan-facts context pack
    (`answer_llm`), verified by an LLM judge with a one-feedback-retry circuit breaker,
    and falls back to the deterministic answer if the LLM errors or the judge rejects.
"""

from .qa import Answer, answer, answer_to_dict
from .polish import PolishConfig, polish, rejection_reason, validate_polish, scan_fact_tokens
from .router import Route, RouteContext, route
from .multiquery import expand
from .compose import compose
from .freeform import answer_llm, build_context

__all__ = ["Answer", "answer", "answer_to_dict", "PolishConfig", "polish", "rejection_reason",
           "validate_polish", "scan_fact_tokens", "Route", "RouteContext", "route", "expand", "compose",
           "answer_llm", "build_context"]
