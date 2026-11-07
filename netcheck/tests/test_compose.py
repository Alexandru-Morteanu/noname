"""Idea A: the LLM composer that turns a merged multi-query answer into one fluent
paragraph. It must pass the SAME grounded-output gate as polish (deterministic facts +
semantic judge + one retry) and fall back to the deterministic union text otherwise.

All tests offline with fake clients.
"""

import unittest
from pathlib import Path

from netcheck.analysis.rules import analyze
from netcheck.parse.nmap_xml import load_scan
from netcheck.qa.qa import answer, Answer, _merge_answers
from netcheck.qa.compose import compose
from netcheck.qa.polish import PolishConfig, scan_fact_tokens

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


def _analysis():
    return analyze(load_scan(FIXTURES / "V2_smart_home.xml"))


class RoutingClient:
    """Answers the compose call and the judge call differently (judge prompt says
    'reviewer'/'recenzent')."""

    def __init__(self, compose_replies, judge_replies):
        self.compose = list(compose_replies)
        self.judge = list(judge_replies)
        self.compose_calls = 0
        self.judge_calls = 0
        self.compose_users = []

    def complete(self, system, user):
        low = system.lower()
        if "reviewer" in low or "recenzent" in low:
            r = self.judge[min(self.judge_calls, len(self.judge) - 1)]
            self.judge_calls += 1
            return r
        self.compose_users.append(user)
        r = self.compose[min(self.compose_calls, len(self.compose) - 1)]
        self.compose_calls += 1
        return r


class FakeClient:
    def __init__(self, reply="", raises=None):
        self.reply, self.raises, self.calls = reply, raises, 0

    def complete(self, system, user):
        self.calls += 1
        if self.raises is not None:
            raise self.raises
        return self.reply


CFG = PolishConfig(api_key="k")


def _compose(merged, *args, **kwargs):
    # tests exercise the gate logic, not the disk cache -> always bypass the cache
    kwargs.setdefault("cache", False)
    return compose(merged, *args, **kwargs)


def _multi_answer(an):
    md = answer(an, "which device is most dangerous?", "en")
    fnd = answer(an, "what problems were found?", "en")
    merged = _merge_answers([md, fnd], "en")
    assert merged.intent == "multi"
    return merged


class ComposeGate(unittest.TestCase):
    def setUp(self):
        self.an = _analysis()
        self.merged = _multi_answer(self.an)
        self.facts = scan_fact_tokens(self.an)

    def test_only_touches_multi(self):
        single = answer(self.an, "which device is most dangerous?", "en")
        text, used = _compose(single, "q", "en", config=CFG, client=FakeClient("x"))
        self.assertFalse(used)
        self.assertEqual(text, single.text)

    def test_off_without_key(self):
        text, used = _compose(self.merged, "q", "en", config=PolishConfig(), client=FakeClient("x"))
        self.assertFalse(used)
        self.assertEqual(text, self.merged.text)

    def test_faithful_paragraph_accepted(self):
        # a fluent rewrite using only facts already in the merged text; judge says ok
        good = ("Your camera at 192.168.1.40 is the most important device to look at, and the scan "
                "found 5 issues across your network.")
        client = RoutingClient([good], ['{"faithful": true}'])
        text, used = _compose(self.merged, "q", "en", config=CFG, client=client, scan_facts=self.facts)
        self.assertTrue(used)
        self.assertEqual(text, good)

    def test_invented_number_rejected_then_fallback(self):
        # composer invents port 9999 (not in V2); deterministic check blocks; retry also bad
        bad = "Your camera has a problem on port 9999 and there are issues."
        client = RoutingClient([bad, bad], ['{"faithful": true}', '{"faithful": true}'])
        text, used = _compose(self.merged, "q", "en", config=CFG, client=client, scan_facts=self.facts)
        self.assertFalse(used)                      # gate rejected both -> union text
        self.assertEqual(text, self.merged.text)

    def test_distorted_meaning_rejected_by_judge_then_recovers(self):
        bad = "Good news: everything on your network looks completely safe."
        good = "Your camera at 192.168.1.40 is the main risk and the scan found 5 issues."
        client = RoutingClient([bad, good],
                               ['{"faithful": false, "reason": "says safe when at risk"}',
                                '{"faithful": true}'])
        text, used = _compose(self.merged, "q", "en", config=CFG, client=client, scan_facts=self.facts)
        self.assertTrue(used)
        self.assertEqual(text, good)
        self.assertEqual(client.compose_calls, 2)   # one feedback-fed retry

    def test_judge_reason_in_retry_prompt(self):
        bad = "Good news: everything is completely safe."
        good = "Your camera at 192.168.1.40 is the main risk and the scan found 5 issues."
        client = RoutingClient([bad, good],
                               ['{"faithful": false, "reason": "says safe when at risk"}',
                                '{"faithful": true}'])
        _compose(self.merged, "q", "en", config=CFG, client=client, scan_facts=self.facts)
        self.assertIn("says safe when at risk", client.compose_users[1])

    def test_client_error_falls_back(self):
        text, used = _compose(self.merged, "q", "en", config=CFG,
                             client=FakeClient(raises=RuntimeError("boom")), scan_facts=self.facts)
        self.assertFalse(used)
        self.assertEqual(text, self.merged.text)

    def test_hostname_never_sent(self):
        # the merged answer references IPs; make sure a hostname is redacted from the prompt
        client = RoutingClient(["Your camera at 192.168.1.40 is the main risk; 5 issues found."],
                               ['{"faithful": true}'])
        _compose(self.merged, "is ipcam ok?", "en", config=CFG, client=client,
                redact=["ipcam"], scan_facts=self.facts)
        self.assertNotIn("ipcam", client.compose_users[0].lower())


if __name__ == "__main__":
    unittest.main()
