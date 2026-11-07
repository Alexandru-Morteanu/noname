"""netcheck recheck: one device again after a fix (innovation, A5). No real network: nmap is mocked."""

import contextlib
import io
import ipaddress
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netcheck import cli, history
from netcheck.analysis.rules import analyze
from netcheck.discovery.netinfo import NetInfo
from netcheck.parse.nmap_xml import load_scan
from tests.helpers import host, port, scan_xml

FIXTURES = Path(__file__).parent / "fixtures" / "validation"
LAPTOP = NetInfo("wlan0", ipaddress.ip_address("192.168.1.50"), ipaddress.ip_network("192.168.1.0/24"),
                 ipaddress.ip_address("192.168.1.1"), (), ())


class RecheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"NETCHECK_HOME": self.tmp.name})
        self.env.start()
        self.scan_file = None  # what the mocked nmap "finds"

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def add_full_scan(self, path: Path):
        a = analyze(load_scan(path))
        history.add_record(history.snapshot(a, history.file_sha256(path)))

    def fake_run_scan(self, cmd, out_dir, **kwargs):
        out_dir.mkdir(parents=True, exist_ok=True)
        dst = out_dir / "scan_recheck.xml"
        if isinstance(self.scan_file, bytes):
            dst.write_bytes(self.scan_file)
        else:
            shutil.copy(self.scan_file, dst)
        return dst

    def recheck(self, *argv):
        out = io.StringIO()
        with mock.patch.object(cli, "detect_network", return_value=LAPTOP), \
                mock.patch.object(cli, "wifi_ssid", return_value="RSH-NONAME"), \
                mock.patch.object(cli, "find_nmap", return_value="nmap"), \
                mock.patch.object(cli, "top_tcp_ports", return_value="22,23,80,443"), \
                mock.patch.object(cli, "run_scan", side_effect=self.fake_run_scan) as run, \
                mock.patch("subprocess.run", side_effect=AssertionError("a real process was started")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["recheck", *argv])
        return code, out.getvalue(), run

    def test_fixed_device_is_resolved_and_history_untouched(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        self.scan_file = FIXTURES / "V6b_after.xml"  # the telnet on .30 is gone
        code, out, run = self.recheck("192.168.1.30", "--confirm", "--json")
        self.assertEqual(code, cli.EXIT_OK)
        rec = json.loads(out[out.index("{"):])
        self.assertTrue(rec["reachable"])
        self.assertEqual([(f["port"], f["code"]) for f in rec["resolved"]], [(23, "TELNET_OPEN")])
        self.assertEqual(rec["still_open"], [])
        self.assertEqual(rec["new_findings"], [])
        # the network history is exactly as before: one scan, same network, nothing "removed"
        self.assertEqual(len(history.load_all()), 1)
        self.assertEqual(history.latest_network(), "192.168.1.0/24")
        self.assertEqual(len(history.load_rechecks("192.168.1.30")), 1)
        self.assertIn("192.168.1.30/32", run.call_args[0][0])  # only this device was scanned

    def test_router_two_findings_resolved_in_romanian(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        self.scan_file = FIXTURES / "V6b_after.xml"  # .1 moved its admin page to HTTPS, UPnP off
        code, out, _ = self.recheck("192.168.1.1", "--confirm", "--lang", "ro")
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Rezolvat (2)", out)
        self.assertIn("HTTP_ADMIN_CLEARTEXT", out)
        self.assertIn("UPNP_EXPOSED", out)

    def test_device_that_does_not_answer_is_never_marked_resolved(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        self.scan_file = scan_xml(host("192.168.1.1", [port(80, "http", title="Router Login")]))  # .30 is missing
        code, out, _ = self.recheck("192.168.1.30", "--confirm", "--json")
        rec = json.loads(out[out.index("{"):])
        self.assertFalse(rec["reachable"])
        self.assertEqual(rec["resolved"], [])
        self.assertEqual([f["code"] for f in rec["unconfirmed"]], ["TELNET_OPEN"])

    def test_still_open_and_new(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        self.scan_file = scan_xml(host("192.168.1.30", [port(23, "telnet"), port(6379, "redis")],
                                       vendor="Espressif", hostname="plug-kitchen"))
        code, out, _ = self.recheck("192.168.1.30", "--confirm", "--json")
        rec = json.loads(out[out.index("{"):])
        self.assertEqual([f["code"] for f in rec["still_open"]], ["TELNET_OPEN"])
        self.assertEqual([f["code"] for f in rec["new_findings"]], ["DB_EXPOSED"])

    def test_refused_before_any_scan(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        for argv in (["8.8.8.8", "--confirm"], ["192.168.1.0/24", "--confirm"], ["10.0.0.5", "--confirm"],
                     ["192.168.1.50", "--confirm"], ["router.lan", "--confirm"]):
            code, out, run = self.recheck(*argv)
            self.assertEqual(code, cli.EXIT_REFUSED, msg=argv)
            self.assertIn("REFUSED", out, msg=argv)
            run.assert_not_called()

    def test_no_earlier_scan_of_that_device(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        code, _, run = self.recheck("192.168.1.77", "--confirm")
        self.assertEqual(code, cli.EXIT_ERROR)
        run.assert_not_called()

    def test_dry_run_scans_nothing(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        code, out, run = self.recheck("192.168.1.30")
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Dry run", out)
        run.assert_not_called()

    def test_delete_my_history_also_deletes_rechecks(self):
        self.add_full_scan(FIXTURES / "V6a_before.xml")
        self.scan_file = FIXTURES / "V6b_after.xml"
        self.recheck("192.168.1.30", "--confirm")
        history.clear_history()
        self.assertEqual(history.load_rechecks(), [])
        self.assertEqual(history.load_all(), [])


if __name__ == "__main__":
    unittest.main()
