import unittest
from pathlib import Path

from netcheck.analysis.rules import analyze
from netcheck.parse.inventory import collect
from netcheck.parse.nmap_xml import load_scan, parse_scan_bytes
from netcheck.report.html_report import render_report
from tests.helpers import host, port, scan_xml

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


def _analysis(*hosts, args="nmap 192.168.1.0/24"):
    scan = parse_scan_bytes(scan_xml(*hosts), "t.xml")
    scan.nmap_args = args
    return analyze(scan)


class HtmlReportTest(unittest.TestCase):
    def test_report_is_self_contained_html(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        html = render_report(a, lang="en")
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn("</html>", html)
        self.assertNotIn("<script", html.lower())  # no JavaScript
        self.assertIn("Network score", html)

    def test_report_shows_score_and_findings(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        html = render_report(a, lang="en")
        self.assertIn(">40<", html)                       # the network score
        self.assertIn("CAMERA_STREAM_EXPOSED", html)       # a finding code
        self.assertIn("Fix this first", html)

    def test_report_romanian(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        html = render_report(a, lang="ro")
        self.assertIn("Scorul rețelei", html)

    def test_report_escapes_scan_text(self):
        """A hostile page title must be escaped in the finding evidence, never injected (NFR-03)."""
        # contains "login" so it becomes an HTTP_ADMIN_CLEARTEXT finding, and contains
        # angle brackets (XML-escaped here) that the HTML report must re-escape.
        xml_title = "login &lt;script&gt;alert(1)&lt;/script&gt;"
        a = _analysis(host("192.168.1.5", ports=[port(80, "http", title=xml_title)],
                           hostname="x", mac="50:C7:BF:00:11:22"))
        self.assertTrue(any(f.code == "HTTP_ADMIN_CLEARTEXT" for f in a.findings))
        html = render_report(a, lang="en")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_report_no_findings(self):
        a = analyze(load_scan(FIXTURES / "V6b_after.xml"))
        html = render_report(a, lang="en")
        self.assertIn(">100<", html)


class InventoryTest(unittest.TestCase):
    def test_inventory_lists_distinct_services(self):
        rows = collect(FIXTURES)
        services = {r.service for r in rows}
        self.assertIn("rtsp", services)
        self.assertIn("ssh", services)
        # open ports sort before non-open
        states = [r.state for r in rows]
        self.assertEqual(states, sorted(states, key=lambda s: s != "open"))

    def test_inventory_single_file(self):
        rows = collect(FIXTURES / "V4_legacy.xml")
        self.assertTrue(any(r.service == "telnet" for r in rows))

    def test_inventory_skips_broken_file(self):
        # V7 is truncated; collect must not raise
        rows = collect(FIXTURES / "V7_broken.xml")
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
