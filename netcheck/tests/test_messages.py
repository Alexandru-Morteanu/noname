"""NFR-09: refusals, warnings and errors the user sees exist in English and Romanian (A11).

No network: detection, the Wi-Fi name and nmap are mocked, and any real process fails the test.
"""

import contextlib
import io
import ipaddress
import os
import string
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netcheck import cli
from netcheck.discovery.netinfo import NetInfo
from netcheck.explain.i18n import STRINGS
from netcheck.parse.nmap_xml import ScanFileError, parse_scan_bytes
from netcheck.scan.scope import ScopeError, check_target, parse_network

FIXTURES = Path(__file__).parent / "fixtures" / "validation"
HOTSPOT = NetInfo("wlp62s0", ipaddress.ip_address("192.168.43.33"), ipaddress.ip_network("192.168.43.0/24"),
                  ipaddress.ip_address("192.168.43.1"), (), ())


def fields(text):
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


class CatalogTest(unittest.TestCase):
    def test_every_message_in_both_languages_with_the_same_placeholders(self):
        for key, entry in STRINGS.items():
            self.assertTrue(entry.get("en") and entry.get("ro"), msg=key)
            self.assertEqual(fields(entry["en"]), fields(entry["ro"]), msg=key)

    def test_errors_are_english_by_default_and_romanian_on_request(self):
        try:
            check_target("8.8.8.8", [parse_network("192.168.43.0/24")])
        except ScopeError as exc:
            self.assertIn("outside private address space", str(exc))
            self.assertIn("în afara adreselor private", exc.text("ro"))
        else:
            self.fail("8.8.8.8 was not refused")
        with self.assertRaises(ScanFileError) as ctx:
            parse_scan_bytes(b"<nmaprun><host>")
        self.assertIn("XML invalid", ctx.exception.text("ro"))


class CliInRomanianTest(unittest.TestCase):
    def run_cli(self, argv, ssid="RSH-NONAME"):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "detect_network", return_value=HOTSPOT), \
                mock.patch.object(cli, "wifi_ssid", return_value=ssid), \
                mock.patch.object(cli, "find_nmap", return_value="nmap"), \
                mock.patch.object(cli, "top_tcp_ports", return_value="22,80"), \
                mock.patch.object(cli, "run_scan", side_effect=AssertionError("nmap started")), \
                mock.patch("subprocess.run", side_effect=AssertionError("a process was started")), \
                mock.patch.dict(os.environ, {"NETCHECK_LLM_API_KEY": ""}, clear=True), \
                mock.patch.object(cli, "load_dotenv", return_value=[]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_guardrail_refusals_in_romanian(self):
        cases = (
            (["scan", "8.8.8.8", "--confirm"], "în afara adreselor private"),
            (["scan", "10.0.0.0/24", "--confirm"], "în afara listei permise"),
            (["scan", "10.0.0.0/24", "--allow", "10.0.0.0/24", "--confirm"], "nu este o rețea la care e conectat"),
            (["scan", "scanme.nmap.org", "--confirm"], "nu este o adresă IPv4"),
            (["recheck", "192.168.43.0/28", "--confirm"], "este un interval"),
            (["recheck", "192.168.43.33", "--confirm"], "este chiar acest calculator"),
        )
        for argv, phrase in cases:
            code, out, _ = self.run_cli(argv + ["--lang", "ro"])
            self.assertEqual(code, cli.EXIT_REFUSED, msg=argv)
            self.assertIn("REFUZAT: ", out, msg=argv)
            self.assertIn(phrase, out, msg=argv)

    def test_wrong_wifi_refused_in_romanian(self):
        code, out, _ = self.run_cli(["scan", "--confirm", "--lang", "ro"], ssid="Venue-Guest")
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("nu pe hotspot-ul echipei", out)

    def test_dry_run_and_warning_in_romanian(self):
        code, out, _ = self.run_cli(["scan", "--lang", "ro"], ssid=None)
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("ATENȚIE: ", out)
        self.assertIn("Simulare - nu s-a scanat nimic", out)
        self.assertIn("Adaugă --confirm", out)

    def test_english_stays_the_default(self):
        code, out, _ = self.run_cli(["scan", "8.8.8.8", "--confirm"])
        self.assertIn("REFUSED: ", out)
        self.assertIn("outside private address space", out)

    def test_broken_file_in_romanian(self):
        code, _, err = self.run_cli(["analyze", str(FIXTURES / "V7_broken.xml"), "--lang", "ro"])
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("nu poate fi analizat - XML invalid", err)

    def test_export_table_in_romanian_csv_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(["export", str(FIXTURES), "-o", tmp, "--lang", "ro"])
            self.assertEqual(code, cli.EXIT_OK)
            self.assertIn("fișier trunchiat sau deteriorat", out)
            self.assertEqual(Path(tmp, "findings.csv").read_bytes(), (FIXTURES / "expected_findings.csv").read_bytes())

    def test_delete_history_in_romanian(self):
        with tempfile.TemporaryDirectory() as home:
            with mock.patch.dict(os.environ, {"NETCHECK_HOME": home}):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = cli.main(["history", "clear", "--yes", "--lang", "ro"])
            self.assertEqual(code, cli.EXIT_OK)
            self.assertIn("Istoricul tău a fost șters", out.getvalue())


    def test_history_in_romanian(self):
        lab = Path(__file__).parent / "fixtures" / "lab"
        with tempfile.TemporaryDirectory() as home:
            with mock.patch.dict(os.environ, {"NETCHECK_HOME": home}):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    self.assertEqual(cli.main(["history", "diff", "--lang", "ro"]), cli.EXIT_ERROR)
                    cli.main(["history", "add", str(lab / "lab_before.xml"), "--lang", "ro"])
                    cli.main(["history", "list", "--lang", "ro"])
                    self.assertEqual(cli.main(["history", "diff", "1", "9", "--lang", "ro"]), cli.EXIT_ERROR)
        self.assertIn("eroare: e nevoie de cel puțin două scanări", err.getvalue())
        self.assertIn("nu există scanarea '9' în istoric", err.getvalue())
        self.assertIn("lab_before.xml: scor 5 - salvat în istoric", out.getvalue())
        self.assertIn("Scanat", out.getvalue())


    def test_ask_notes_in_romanian(self):
        _, out, _ = self.run_cli(["ask", "what is the weather?", str(FIXTURES / "V1_home_basic.xml"), "--lang", "ro"])
        self.assertIn("(scanarea nu conține dovezi ca să răspundem la asta)", out)
        _, out, _ = self.run_cli(["ask", "what about 192.168.1.1?", str(FIXTURES / "V1_home_basic.xml"), "--lang", "ro"])
        self.assertIn("pe baza: 192.168.1.1", out)
        self.assertNotIn("based on", out)

class UiContractTest(unittest.TestCase):
    """The Open Doors UI (open-doors/lib/server/scan.ts) parses these English lines of `scan`.
    Changing them breaks the UI's Scan screen silently, so they are pinned here (docs/process/ui-qa.md Q5)."""

    def test_english_lines_the_ui_reads(self):
        from netcheck.explain.i18n import t
        self.assertEqual(t("label_refused", "en"), "REFUSED: ")
        self.assertTrue(t("in_scope", "en", target="x", allowlist="y").startswith("In scope: "))
        self.assertTrue(t("dry_run", "en").startswith("Dry run"))
        self.assertTrue(t("saved_scan", "en", path="p").startswith("Saved scan: "))

class LongCommandLineTest(unittest.TestCase):
    def test_network_is_read_after_a_thousand_ports(self):
        """A live scan lists ~1000 ports before the target; the history must still find the subnet."""
        from netcheck.analysis.rules import analyze
        from netcheck.history import snapshot
        from netcheck.parse.nmap_xml import load_scan
        scan = load_scan(Path(__file__).parent / "fixtures" / "lab" / "lab_before.xml")
        self.assertGreater(len(scan.nmap_args), 3000)
        self.assertEqual(snapshot(analyze(scan), "a" * 64)["network"], "192.168.43.0/24")


if __name__ == "__main__":
    unittest.main()
