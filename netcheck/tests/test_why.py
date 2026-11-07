"""I4-b: "Why do we say this?" - every finding traced to the scan line and the rule. No network."""

import contextlib
import io
import json
import re
import unittest
from pathlib import Path

from netcheck import cli
from netcheck.analysis.rules import analyze
from netcheck.analysis.why import WhyError, why
from netcheck.core.models import Finding
from netcheck.parse.nmap_xml import load_scan

FIXTURES = Path(__file__).parent / "fixtures"
VALIDATION = FIXTURES / "validation"
SCANS = sorted(VALIDATION.glob("V[1-6]*.xml")) + sorted((FIXTURES / "lab").glob("*.xml"))
FULL_MAC = re.compile(r"\b[0-9A-F]{2}(:[0-9A-F]{2}){2}:(?!XX)[0-9A-F]{2}", re.I)


def explain(name, ip, code, lang="en"):
    scan = load_scan(VALIDATION / name)
    finding = next(f for f in analyze(scan).findings if f.ip == ip and f.code == code)
    return why(finding, scan, lang)


class WhyTest(unittest.TestCase):
    def test_every_finding_is_backed_by_the_scan(self):
        count = 0
        for path in SCANS:
            scan = load_scan(path)
            for f in analyze(scan).findings:
                for lang in ("en", "ro"):
                    w = why(f, scan, lang)
                    count += 1
                    msg = f"{path.name} {f.where} {f.code} {lang}"
                    self.assertTrue(w["rule"] and w["entries"] and w["checks"], msg=msg)
                    self.assertTrue(all(c["ok"] for c in w["checks"]), msg=msg)
                    if f.port is not None:
                        self.assertIn(f.port, [e["port"] for e in w["entries"]], msg=msg)
                    self.assertIsNone(FULL_MAC.search(json.dumps(w)), msg=msg)
        self.assertGreater(count, 60)

    def test_admin_page_shows_the_title_and_the_words(self):
        w = explain("V5_nonstandard_ports.xml", "192.168.1.6", "HTTP_ADMIN_CLEARTEXT", "ro")
        self.assertEqual(w["entries"][0]["title"], "Admin Panel")
        self.assertEqual(w["entries"][0]["port"], 8081)
        self.assertIn('Titlul paginii este "Admin Panel" și conține: admin', [c["text"] for c in w["checks"]])

    def test_smb_lists_both_ports_and_why_445(self):
        w = explain("V3_small_office.xml", "192.168.1.20", "SMB_EXPOSED")
        self.assertEqual([e["port"] for e in w["entries"]], [139, 445])
        self.assertIn("it goes on tcp/445", w["checks"][-1]["text"])

    def test_outdated_names_the_limit(self):
        w = explain("V4_legacy.xml", "192.168.1.60", "OUTDATED_SERVICE")
        self.assertEqual((w["entries"][0]["product"], w["entries"][0]["version"]), ("vsftpd", "2.3.4"))
        self.assertIn("vsftpd 2.3.4 exactly", w["checks"][-1]["text"])

    def test_unknown_device_shows_what_is_missing(self):
        w = explain("V4_legacy.xml", "192.168.1.99", "UNKNOWN_DEVICE", "ro")
        self.assertEqual([e["port"] for e in w["entries"]], [8888])
        self.assertEqual((w["device"]["vendor"], w["device"]["hostname"]), (None, None))
        self.assertEqual(w["checks"][-1]["text"], "1 port(uri) deschis(e)")

    def test_a_finding_from_another_scan_is_refused(self):
        scan = load_scan(VALIDATION / "V1_home_basic.xml")
        with self.assertRaises(WhyError):
            why(Finding("10.9.9.9", 23, "tcp", "TELNET_OPEN", "high", 20, ""), scan)
        with self.assertRaises(WhyError):
            why(Finding("192.168.1.1", 2323, "tcp", "TELNET_OPEN", "high", 20, ""), scan)


class WhyCliTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_json_filter_and_romanian(self):
        code, out, _ = self.run_cli(["why", str(VALIDATION / "V2_smart_home.xml"), "192.168.1.1",
                                     "--code", "upnp_exposed", "--json", "--lang", "ro"])
        self.assertEqual(code, cli.EXIT_OK)
        data = json.loads(out)
        self.assertEqual([(w["port"], w["code"]) for w in data], [(1900, "UPNP_EXPOSED")])
        self.assertIn("Protocolul este udp (regula cere udp)", [c["text"] for c in data[0]["checks"]])

    def test_text_nothing_and_broken_file(self):
        code, out, _ = self.run_cli(["why", str(VALIDATION / "V6b_after.xml")])
        self.assertEqual((code, out.strip()), (cli.EXIT_OK, "No matching finding in this scan."))
        code, _, err = self.run_cli(["why", str(VALIDATION / "V7_broken.xml"), "--lang", "ro"])
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("nu poate fi analizat", err)


if __name__ == "__main__":
    unittest.main()
