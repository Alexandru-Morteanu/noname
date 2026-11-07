"""FR-12: grounded question-and-answer assistant.

Answers are produced by deterministic code from the scan only (NFR-06): the assistant
never invents a port, device, CVE or phone number, and says plainly when the scan
cannot answer. An LLM may later reword an answer, but the facts come from here, so
the assistant works offline and reads the same way every time.
"""

from .qa import Answer, answer, answer_to_dict
from .polish import PolishConfig, polish, rejection_reason, validate_polish, scan_fact_tokens
from .router import Route, RouteContext, route
from .multiquery import expand
from .compose import compose

__all__ = ["Answer", "answer", "answer_to_dict", "PolishConfig", "polish", "rejection_reason",
           "validate_polish", "scan_fact_tokens", "Route", "RouteContext", "route", "expand", "compose"]
