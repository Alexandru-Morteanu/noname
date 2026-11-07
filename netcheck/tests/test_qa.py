import unittest
from pathlib import Path

from netcheck.analysis.rules import analyze
from netcheck.parse.nmap_xml import load_scan, parse_scan_bytes
from netcheck.qa import answer, answer_to_dict
from tests.helpers import host, port, scan_xml

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


def _analysis(*hosts):
    return analyze(parse_scan_bytes(scan_xml(*hosts), "t.xml"))


class QAGroundingTest(unittest.TestCase):
    def test_most_dangerous_names_a_real_device(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        ans = answer(a, "which device is the most dangerous?")
        self.assertTrue(ans.grounded)
        self.assertEqual(ans.intent, "most_dangerous")
        # the camera (.40) has the most points in V2
        self.assertIn("192.168.1.40", ans.text)
        self.assertIn("192.168.1.40:554", ans.refs)

    def test_first_fix_agrees_with_most_dangerous(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        dang = answer(a, "most dangerous device?")
        fix = answer(a, "what should I do first?")
        self.assertTrue(fix.grounded)
        self.assertEqual(fix.intent, "first_fix")
        self.assertTrue(any(r.startswith("192.168.1.40") for r in fix.refs))

    def test_first_fix_romanian(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        ans = answer(a, "ce rezolv mai intai?", lang="ro")
        self.assertEqual(ans.intent, "first_fix")
        self.assertTrue(ans.grounded)

    def test_score_question(self):
        a = analyze(load_scan(FIXTURES / "V1_home_basic.xml"))
        ans = answer(a, "how safe is my network?")
        self.assertEqual(ans.intent, "score")
        self.assertIn("90", ans.text)

    def test_about_specific_ip_and_port(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        ans = answer(a, "is it safe that 192.168.1.40 has port 554 open?")
        self.assertTrue(ans.grounded)
        self.assertEqual(ans.intent, "about_port")
        self.assertIn("rtsp", ans.text)
        self.assertIn("192.168.1.40:554", ans.refs)

    def test_unknown_ip_is_not_grounded(self):
        a = analyze(load_scan(FIXTURES / "V1_home_basic.xml"))
        ans = answer(a, "tell me about 10.9.9.9")
        self.assertFalse(ans.grounded)
        self.assertEqual(ans.evidence, [])

    def test_scan_cannot_answer_password(self):
        a = analyze(load_scan(FIXTURES / "V1_home_basic.xml"))
        ans = answer(a, "is my wifi password strong enough?")
        self.assertFalse(ans.grounded)
        self.assertEqual(ans.intent, "cannot")

    def test_unknown_question_offers_help(self):
        a = analyze(load_scan(FIXTURES / "V1_home_basic.xml"))
        ans = answer(a, "what is the meaning of life")
        self.assertFalse(ans.grounded)
        self.assertEqual(ans.intent, "unknown")

    def test_no_findings_says_so(self):
        a = analyze(load_scan(FIXTURES / "V6b_after.xml"))
        ans = answer(a, "what is wrong?")
        self.assertTrue(ans.grounded)
        self.assertIn("100", ans.text)

    def test_answer_never_invents_ports(self):
        """Grounded answers must only reference ports that exist in the scan (NFR-06)."""
        a = analyze(load_scan(FIXTURES / "V3_small_office.xml"))
        real = {f"{f.ip}:{f.port}" for f in a.findings if f.port is not None}
        for q in ("most dangerous?", "what should I fix first?", "what problems did you find?"):
            ans = answer(a, q)
            for ref in ans.refs:
                if ":" in ref:
                    self.assertIn(ref, real, f"{q!r} referenced a port not in the scan: {ref}")

    def test_deterministic(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        q = "which device is the most dangerous?"
        self.assertEqual(answer_to_dict(answer(a, q)), answer_to_dict(answer(a, q)))

    def test_empty_question(self):
        a = _analysis(host("192.168.1.1", ports=[port(23, "telnet")]))
        ans = answer(a, "   ")
        self.assertEqual(ans.intent, "unknown")


if __name__ == "__main__":
    unittest.main()
