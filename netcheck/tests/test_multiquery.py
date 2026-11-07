"""Layer 1c: multi-query expansion + deterministic merge.

The LLM only widens WHICH grounded pieces are retrieved; code owns the facts, the
order and the dedup. Every test is offline (fake clients) and the key property under
test is determinism: the merged answer must not depend on the order reformulations
arrive in, and offline it must equal the single-query answer.
"""

import unittest
from pathlib import Path

from netcheck.analysis.rules import analyze
from netcheck.parse.nmap_xml import load_scan
from netcheck.qa.qa import answer, _merge_answers, Answer, _route_context
from netcheck.qa.multiquery import expand, _parse
from netcheck.qa.polish import PolishConfig

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


def _analysis():
    return analyze(load_scan(FIXTURES / "V2_smart_home.xml"))


class FakeClient:
    def __init__(self, reply="", raises=None):
        self.reply, self.raises, self.calls, self.seen = reply, raises, 0, ""

    def complete(self, system, user):
        self.calls += 1
        self.seen = f"{system}\n{user}"
        if self.raises is not None:
            raise self.raises
        return self.reply


CFG = PolishConfig(api_key="test-key")


class ExpandParsing(unittest.TestCase):
    def test_original_always_first(self):
        out = _parse('["how risky am I?", "what should I fix?"]', "is my home safe?", 3)
        self.assertEqual(out[0], "is my home safe?")
        self.assertIn("how risky am I?", out)

    def test_capped_to_n(self):
        out = _parse('["a","b","c","d","e"]', "orig", 3)
        self.assertEqual(len(out), 3)          # orig + 2

    def test_dedup_against_original(self):
        out = _parse('["Orig", "orig", "new"]', "orig", 5)
        self.assertEqual(out.count("orig"), 1)
        self.assertIn("new", out)

    def test_non_array_degrades_to_original(self):
        self.assertEqual(_parse("not json", "orig", 3), ["orig"])
        self.assertEqual(_parse('{"a":1}', "orig", 3), ["orig"])

    def test_overlong_items_dropped(self):
        out = _parse('["' + "x" * 500 + '", "ok"]', "orig", 5)
        self.assertNotIn("x" * 500, out)
        self.assertIn("ok", out)

    def test_fenced_array_tolerated(self):
        out = _parse('```json\n["a","b"]\n```', "orig", 5)
        self.assertIn("a", out)


class ExpandLLM(unittest.TestCase):
    def setUp(self):
        self.ctx = _route_context(_analysis())

    def test_off_without_key(self):
        self.assertEqual(expand("q", "en", self.ctx, config=PolishConfig()), ["q"])

    def test_disabled_flag(self):
        cfg = PolishConfig(api_key="k", multiquery=False)
        self.assertEqual(expand("q", "en", self.ctx, config=cfg), ["q"])

    def test_error_degrades_to_single(self):
        c = FakeClient(raises=RuntimeError("boom"))
        self.assertEqual(expand("q", "en", self.ctx, config=CFG, client=c), ["q"])

    def test_hostname_redacted_in_prompt(self):
        c = FakeClient(reply='["a"]')
        expand("is ipcam safe?", "en", self.ctx, config=CFG, client=c)
        self.assertNotIn("ipcam", c.seen.lower())

    def test_returns_reformulations(self):
        c = FakeClient(reply='["which device is most dangerous?", "what problems were found?"]')
        out = expand("is my home safe?", "en", self.ctx, config=CFG, client=c)
        self.assertEqual(out[0], "is my home safe?")
        self.assertEqual(len(out), 3)


class MergeDeterminism(unittest.TestCase):
    def setUp(self):
        self.an = _analysis()

    def _resolve(self, q):
        # deterministic keyword resolution of a single phrasing
        return answer(self.an, q, "en")

    def test_merge_dedups_by_route(self):
        a1 = self._resolve("which device is most dangerous?")
        a2 = self._resolve("what's the riskiest device?")   # same intent -> same route
        merged = _merge_answers([a1, a2], "en")
        # both are most_dangerous -> collapse to the single answer, not duplicated
        self.assertEqual(merged.text, a1.text)

    def test_merge_unions_distinct_routes(self):
        md = self._resolve("which device is most dangerous?")
        pr = self._resolve("what problems were found?")      # findings intent
        merged = _merge_answers([md, pr], "en")
        self.assertEqual(merged.intent, "multi")
        self.assertTrue(merged.grounded)
        # the merged text contains both pieces
        self.assertIn(md.text, merged.text)
        self.assertIn(pr.text, merged.text)

    def test_merge_order_is_independent_of_input_order(self):
        md = self._resolve("which device is most dangerous?")
        pr = self._resolve("what problems were found?")
        sc = self._resolve("how safe is my network?")
        m1 = _merge_answers([md, pr, sc], "en")
        m2 = _merge_answers([sc, md, pr], "en")
        m3 = _merge_answers([pr, sc, md], "en")
        self.assertEqual(m1.text, m2.text)
        self.assertEqual(m2.text, m3.text)          # byte-identical regardless of order

    def test_ungrounded_pieces_dropped(self):
        md = self._resolve("which device is most dangerous?")
        cannot = Answer("nope", False, "cannot")
        merged = _merge_answers([md, cannot], "en")
        self.assertEqual(merged.text, md.text)      # the cannot piece is ignored

    def test_all_ungrounded_returns_cannot(self):
        c1 = Answer("x", False, "cannot")
        u1 = Answer("y", False, "unknown")
        merged = _merge_answers([u1, c1], "en")
        self.assertFalse(merged.grounded)
        self.assertEqual(merged.intent, "cannot")   # explicit cannot preferred over unknown


class AnswerWithMultiquery(unittest.TestCase):
    def setUp(self):
        self.an = _analysis()

    def test_offline_equals_single_query(self):
        # with no key, use_multiquery must behave exactly like the single path
        a_multi = answer(self.an, "which device is most dangerous?", "en", use_multiquery=True)
        a_single = answer(self.an, "which device is most dangerous?", "en", use_multiquery=False)
        self.assertEqual(a_multi.text, a_single.text)

    def test_fans_out_and_merges(self):
        # inject a fake expand that returns two phrasings hitting different intents
        import netcheck.qa.multiquery as mq
        real = mq.expand
        mq.expand = lambda q, lang, ctx, config=None, client=None: [
            q, "what problems were found?"]
        try:
            a = answer(self.an, "which device is most dangerous?", "en",
                       use_router=False, use_multiquery=True)
        finally:
            mq.expand = real
        self.assertEqual(a.intent, "multi")
        self.assertTrue(a.grounded)

    def test_single_phrasing_is_not_merged(self):
        import netcheck.qa.multiquery as mq
        real = mq.expand
        mq.expand = lambda q, lang, ctx, config=None, client=None: [q]   # no extra phrasings
        try:
            a = answer(self.an, "which device is most dangerous?", "en", use_multiquery=True)
        finally:
            mq.expand = real
        self.assertEqual(a.intent, "most_dangerous")   # not "multi"


class ConfigDefaults(unittest.TestCase):
    def test_multiquery_env_default_on(self):
        import os
        os.environ["NETCHECK_LLM_API_KEY"] = "k"
        try:
            os.environ.pop("NETCHECK_LLM_MULTIQUERY", None)
            self.assertTrue(PolishConfig.from_env().multiquery)
            os.environ["NETCHECK_LLM_MULTIQUERY"] = "0"
            self.assertFalse(PolishConfig.from_env().multiquery)
        finally:
            os.environ.pop("NETCHECK_LLM_MULTIQUERY", None)
            os.environ.pop("NETCHECK_LLM_API_KEY", None)

    def test_n_is_bounded(self):
        import os
        os.environ["NETCHECK_LLM_API_KEY"] = "k"
        try:
            os.environ["NETCHECK_LLM_MULTIQUERY_N"] = "99"
            self.assertLessEqual(PolishConfig.from_env().multiquery_n, 6)
            os.environ["NETCHECK_LLM_MULTIQUERY_N"] = "bad"
            self.assertEqual(PolishConfig.from_env().multiquery_n, 3)
        finally:
            os.environ.pop("NETCHECK_LLM_MULTIQUERY_N", None)
            os.environ.pop("NETCHECK_LLM_API_KEY", None)


if __name__ == "__main__":
    unittest.main()
