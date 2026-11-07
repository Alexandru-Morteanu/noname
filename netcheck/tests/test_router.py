"""Agentic Q&A orchestration: the optional LLM intent router (layer 1b) and the
scan-wide grounding set (widened polish validator).

The router only *classifies*; facts always come from the deterministic builders. All
tests use a fake client, so nothing here touches the network, and every test also
proves the deterministic fallback when the LLM is off / wrong / unavailable.
"""

import unittest
from pathlib import Path

from netcheck.analysis.rules import analyze
from netcheck.parse.nmap_xml import load_scan
from netcheck.qa.qa import answer
from netcheck.qa.router import Route, RouteContext, route, _parse
from netcheck.qa.polish import PolishConfig, scan_fact_tokens, allowed_tokens, rejection_reason
from netcheck.qa.qa import Answer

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


def _ctx(an):
    return RouteContext(
        ips=tuple(h.ip for h in an.scan.hosts),
        ports=tuple(sorted({p.portid for h in an.scan.hosts for p in h.ports})),
        hostnames=tuple(h.hostname for h in an.scan.hosts if h.hostname),
    )


CFG = PolishConfig(api_key="test-key")


class RouteParsing(unittest.TestCase):
    def setUp(self):
        self.ctx = _ctx(_analysis())

    def test_intent_is_parsed(self):
        r = _parse('{"action": "first_fix", "ip": "", "port": null}', self.ctx)
        self.assertEqual((r.kind, r.intent), ("intent", "first_fix"))

    def test_cannot_is_parsed(self):
        self.assertEqual(_parse('{"action":"cannot"}', self.ctx).kind, "cannot")

    def test_about_ip_requires_a_real_ip(self):
        ip = self.ctx.ips[0]
        r = _parse(f'{{"action":"about_ip","ip":"{ip}"}}', self.ctx)
        self.assertEqual((r.kind, r.ip), ("about_ip", ip))

    def test_hallucinated_ip_is_rejected(self):
        # an IP the scan does not contain -> None (caller falls back to keywords)
        self.assertIsNone(_parse('{"action":"about_ip","ip":"10.9.9.9"}', self.ctx))

    def test_about_port_parsed_and_bounds_checked(self):
        self.assertEqual(_parse('{"action":"about_port","port":554}', self.ctx).port, 554)
        self.assertIsNone(_parse('{"action":"about_port","port":99999}', self.ctx))
        self.assertIsNone(_parse('{"action":"about_port","port":"x"}', self.ctx))

    def test_unknown_action_rejected(self):
        self.assertIsNone(_parse('{"action":"delete_everything"}', self.ctx))

    def test_non_json_rejected(self):
        self.assertIsNone(_parse("I think it is about the camera", self.ctx))

    def test_fenced_json_tolerated(self):
        r = _parse('```json\n{"action":"score"}\n```', self.ctx)
        self.assertEqual(r.intent, "score")


class RouteLLM(unittest.TestCase):
    def setUp(self):
        self.an = _analysis()
        self.ctx = _ctx(self.an)

    def test_off_without_key(self):
        self.assertIsNone(route("how safe am I?", "en", self.ctx, config=PolishConfig()))

    def test_error_falls_back_to_none(self):
        c = FakeClient(raises=RuntimeError("boom"))
        self.assertIsNone(route("how safe am I?", "en", self.ctx, config=CFG, client=c))

    def test_hostname_never_sent(self):
        # V2 has hostnames like 'ipcam'/'router.lan'; the prompt must not contain them
        c = FakeClient(reply='{"action":"score"}')
        route("is ipcam safe?", "en", self.ctx, config=CFG, client=c)
        self.assertNotIn("ipcam", c.seen.lower())


class AnswerWithRouter(unittest.TestCase):
    """The headline fix: phrasings the keywords miss now resolve via the router."""

    def setUp(self):
        self.an = _analysis()

    def test_keyword_path_unchanged_when_router_off(self):
        a = answer(self.an, "how do I improve safety?", "en", use_router=False)
        self.assertEqual(a.intent, "unknown")  # the old behaviour, deterministic

    def test_router_routes_improve_safety_to_first_fix(self):
        import netcheck.qa.qa as qamod
        c = FakeClient(reply='{"action":"first_fix"}')
        orig = qamod.route if hasattr(qamod, "route") else None  # noqa
        # inject our fake client by monkeypatching the router.route used inside answer
        from netcheck.qa import router as router_mod
        real = router_mod.route
        router_mod.route = lambda q, lang, ctx, config=None, client=None: real(q, lang, ctx, config=CFG, client=c)
        try:
            a = answer(self.an, "how do I improve safety?", "en", use_router=True)
        finally:
            router_mod.route = real
        self.assertEqual(a.intent, "first_fix")
        self.assertTrue(a.grounded)

    def test_router_unresolved_falls_back_to_keywords(self):
        # router returns an about_ip with a bogus ip -> parse rejects -> None -> keywords
        from netcheck.qa import router as router_mod
        c = FakeClient(reply='{"action":"about_ip","ip":"10.9.9.9"}')
        real = router_mod.route
        router_mod.route = lambda q, lang, ctx, config=None, client=None: real(q, lang, ctx, config=CFG, client=c)
        try:
            # a question the keywords DO catch, so fallback yields a real answer
            a = answer(self.an, "which device is most dangerous?", "en", use_router=True)
        finally:
            router_mod.route = real
        self.assertEqual(a.intent, "most_dangerous")


class WidenedGrounding(unittest.TestCase):
    def setUp(self):
        self.an = _analysis()

    def test_scan_fact_tokens_include_ports_and_ips(self):
        numbers, ips = scan_fact_tokens(self.an)
        # the camera's RTSP port and its IP are in the scan
        self.assertIn("554", numbers)
        self.assertIn("192.168.1.40", ips)

    def test_number_in_scan_but_not_in_answer_is_allowed_with_facts(self):
        # an answer whose text has no port, but the scan does (554).
        ans = Answer("Your camera is the main risk.", True, "most_dangerous",
                     evidence=["192.168.1.40 risk_points=20"], refs=["192.168.1.40:554"])
        allowed = allowed_tokens(ans)
        candidate = "Your camera at 192.168.1.40 streams video on port 554."
        # without scan facts, 554 IS in refs so it's allowed; use a number only in the
        # wider scan set to prove the widening: a version digit from another device.
        facts = scan_fact_tokens(self.an)
        # 1900 is the router's UPnP port, present in the scan but not this answer
        candidate2 = "Your camera is risky; elsewhere port 1900 is also open."
        self.assertIsNotNone(rejection_reason(candidate2, ans, allowed))          # narrow: rejected
        self.assertIsNone(rejection_reason(candidate2, ans, allowed, (), facts))   # wide: allowed

    def test_truly_invented_number_still_rejected_even_with_facts(self):
        ans = Answer("Your camera is the main risk.", True, "most_dangerous",
                     evidence=["192.168.1.40 risk_points=20"], refs=["192.168.1.40:554"])
        allowed = allowed_tokens(ans)
        facts = scan_fact_tokens(self.an)
        # 8443 is NOT anywhere in V2 -> must still be rejected
        bad = "Also check port 8443 on your camera."
        self.assertIsNotNone(rejection_reason(bad, ans, allowed, (), facts))

    def test_invented_ip_still_rejected_with_facts(self):
        ans = Answer("Your camera is the main risk.", True, "most_dangerous",
                     evidence=["192.168.1.40 risk_points=20"], refs=["192.168.1.40:554"])
        facts = scan_fact_tokens(self.an)
        bad = "Check device 203.0.113.7 as well."
        self.assertIsNotNone(rejection_reason(bad, ans, allowed_tokens(ans), (), facts))


if __name__ == "__main__":
    unittest.main()
