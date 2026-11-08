"""LLM-first Q&A path (qa/freeform.py): the LLM answers the plain question from a
scan-facts context pack, an LLM judge verifies, one feedback retry, fail-closed to the
deterministic answer. All offline with a fake client."""

import unittest
from pathlib import Path

from netcheck.analysis.rules import analyze
from netcheck.parse.nmap_xml import load_scan
from netcheck.qa.freeform import answer_llm, build_context
from netcheck.qa.polish import PolishConfig

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


def _an():
    return analyze(load_scan(FIXTURES / "V2_smart_home.xml"))


class RoutingClient:
    """Answers the ANSWER call and the JUDGE call differently (judge system prompt
    says 'supported'); records every prompt it saw."""

    def __init__(self, answers, verdicts):
        self.answers = list(answers)
        self.verdicts = list(verdicts)
        self.answer_calls = 0
        self.judge_calls = 0
        self.seen = []

    def complete(self, system, user):
        self.seen.append(system + "\n" + user)
        if "supported" in system.lower() or "susținut" in system.lower():
            v = self.verdicts[min(self.judge_calls, len(self.verdicts) - 1)]
            self.judge_calls += 1
            return v
        a = self.answers[min(self.answer_calls, len(self.answers) - 1)]
        self.answer_calls += 1
        return a


CFG = PolishConfig(api_key="k")


class BuildContextTest(unittest.TestCase):
    def test_context_has_facts(self):
        ctx = build_context(_an(), lang="en")
        self.assertIn("192.168.1.40", ctx)      # a device
        self.assertIn("CAMERA_STREAM_EXPOSED", ctx)  # a finding code
        self.assertIn("score", ctx.lower())

    def test_hostnames_redacted_at_send(self):
        # the raw pack may contain hostnames (they appear inside finding explanations),
        # but they are redacted from everything actually sent to the model. This mirrors
        # the end-to-end guarantee in test_llm_privacy.
        c = RoutingClient(["Set it to 127.0.0.1."], ['{"supported": true}'])
        answer_llm(_an(), "is the camera ok?", config=CFG, client=c,
                   redact=["ipcam", "router.lan", "smarthub"], cache=False)
        for prompt in c.seen:
            low = prompt.lower()
            self.assertNotIn("ipcam", low)
            self.assertNotIn("router.lan", low)


class AnswerLlmTest(unittest.TestCase):
    def setUp(self):
        self.an = _an()

    def test_off_without_key(self):
        text, used, ok = answer_llm(self.an, "how do I fix step 2?", config=PolishConfig(),
                                    client=RoutingClient(["x"], ['{"supported": true}']), cache=False)
        self.assertEqual((text, used, ok), (None, False, False))

    def test_supported_answer_is_returned(self):
        c = RoutingClient(["Set Redis to listen on 127.0.0.1 and turn on requirepass."],
                          ['{"supported": true}'])
        text, used, ok = answer_llm(self.an, "how do I implement step 2?", config=CFG, client=c, cache=False)
        self.assertTrue(used and ok)
        self.assertIn("127.0.0.1", text)
        self.assertEqual(c.answer_calls, 1)

    def test_rejected_then_retry_recovers(self):
        c = RoutingClient(["bad answer", "Set the listen address to 127.0.0.1."],
                          ['{"supported": false, "reason": "off topic"}', '{"supported": true}'])
        text, used, ok = answer_llm(self.an, "how do I implement step 2?", config=CFG, client=c, cache=False)
        self.assertTrue(used and ok)
        self.assertEqual(c.answer_calls, 2)         # one feedback retry
        self.assertIn("off topic", c.seen[2].lower())  # retry prompt carries the reason

    def test_rejected_twice_falls_back(self):
        c = RoutingClient(["bad", "still bad"],
                          ['{"supported": false, "reason": "no"}', '{"supported": false, "reason": "no"}'])
        text, used, ok = answer_llm(self.an, "how do I implement step 2?", config=CFG, client=c, cache=False)
        self.assertEqual((text, used, ok), (None, False, False))  # fail-closed -> caller uses deterministic

    def test_judge_fails_closed_on_malformed(self):
        # a malformed judge verdict must NOT pass on this path (fail-closed to deterministic)
        c = RoutingClient(["an answer"], ["not json"])
        text, used, ok = answer_llm(self.an, "anything?", config=CFG, client=c, cache=False)
        self.assertEqual((text, used, ok), (None, False, False))

    def test_client_error_falls_back(self):
        class Boom:
            def complete(self, system, user):
                raise RuntimeError("down")
        text, used, ok = answer_llm(self.an, "anything?", config=CFG, client=Boom(), cache=False)
        self.assertEqual((text, used, ok), (None, False, False))

    def test_hostname_never_sent(self):
        c = RoutingClient(["Set it to 127.0.0.1."], ['{"supported": true}'])
        answer_llm(self.an, "is ipcam ok?", config=CFG, client=c, redact=["ipcam"], cache=False)
        for prompt in c.seen:
            self.assertNotIn("ipcam", prompt.lower())


if __name__ == "__main__":
    unittest.main()
