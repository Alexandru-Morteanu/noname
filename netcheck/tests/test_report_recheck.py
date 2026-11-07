import unittest
from pathlib import Path

from netcheck.analysis.rules import analyze
from netcheck.history import recheck_against, save_recheck, latest_full_scan, load_all, add_record, snapshot
from netcheck.history.store import file_sha256  # noqa: F401 (kept for symmetry)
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


class RecheckLogicTest(unittest.TestCase):
    def _baseline(self):
        # device .40 with a camera stream + plain http admin
        a = _analysis(host("192.168.1.40",
                           ports=[port(554, "rtsp"), port(80, "http", title="Camera Login")],
                           vendor="Hikvision", hostname="cam"))
        rec = snapshot(a, "a" * 64)
        return rec

    def test_resolved_detected(self):
        baseline = self._baseline()
        # rescan: rtsp gone, only http admin remains
        rescan = _analysis(host("192.168.1.40", ports=[port(80, "http", title="Camera Login")],
                                vendor="Hikvision", hostname="cam"))
        r = recheck_against("192.168.1.40", rescan, baseline)
        self.assertEqual([f["code"] for f in r.resolved], ["CAMERA_STREAM_EXPOSED"])
        self.assertEqual([f["code"] for f in r.still_open], ["HTTP_ADMIN_CLEARTEXT"])
        self.assertEqual(r.new_findings, [])
        self.assertEqual(r.baseline_id, baseline["id"])

    def test_all_fixed(self):
        baseline = self._baseline()
        rescan = _analysis(host("192.168.1.40", ports=[port(443, "https", tunnel="ssl")],
                                vendor="Hikvision", hostname="cam"))
        r = recheck_against("192.168.1.40", rescan, baseline)
        self.assertEqual(len(r.resolved), 2)
        self.assertEqual(r.still_open, [])

    def test_no_baseline(self):
        rescan = _analysis(host("192.168.1.40", ports=[port(554, "rtsp")], vendor="Hik", hostname="cam"))
        r = recheck_against("192.168.1.40", rescan, None)
        self.assertIsNone(r.baseline_id)
        self.assertEqual(r.resolved, [])
        self.assertEqual([f["code"] for f in r.new_findings], ["CAMERA_STREAM_EXPOSED"])


class RecheckStorageTest(unittest.TestCase):
    def setUp(self):
        import tempfile, os
        from unittest import mock
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"NETCHECK_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_device_only_record_is_excluded_from_network_history(self):
        # store a full scan, then a recheck of one device
        full = _analysis(host("192.168.1.40", ports=[port(554, "rtsp")], vendor="Hik", hostname="cam"))
        add_record(snapshot(full, "f" * 64, network="192.168.1.0/24"))
        baseline = latest_full_scan("192.168.1.0/24")
        self.assertIsNotNone(baseline)

        rescan = _analysis(host("192.168.1.40", ports=[port(80, "http", title="x")], vendor="Hik", hostname="cam"))
        r = recheck_against("192.168.1.40", rescan, baseline)
        save_recheck(r, "192.168.1.0/24")

        # load_all (network view) must NOT include the device-only record
        network_records = load_all("192.168.1.0/24")
        self.assertEqual(len(network_records), 1)
        self.assertFalse(any(rec.get("device_only") for rec in network_records))
        # latest_full_scan still returns the full scan, not the recheck
        self.assertEqual(latest_full_scan("192.168.1.0/24")["id"], baseline["id"])
        # but the record is persisted and visible when explicitly requested
        all_records = load_all("192.168.1.0/24", include_device_only=True)
        self.assertEqual(len(all_records), 2)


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
