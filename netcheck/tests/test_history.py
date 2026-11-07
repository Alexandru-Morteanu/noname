"""FR-10 history, FR-13 alerts, NFR-02 delete-my-history."""

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netcheck import history
from netcheck.parse.nmap_xml import load_scan, parse_scan_bytes
from netcheck.analysis.rules import analyze
from tests.helpers import host, port, scan_xml

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


def snap(path):
    return history.snapshot(analyze(load_scan(path)), history.file_sha256(path))


def snap_xml(data: bytes, sha: str, start: int):
    a = analyze(parse_scan_bytes(data, f"{sha}.xml"))
    a.scan.start = start
    return history.snapshot(a, sha, network="lab")


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"NETCHECK_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_v6_before_after_shows_three_resolved(self):
        d = history.diff(snap(FIXTURES / "V6a_before.xml"), snap(FIXTURES / "V6b_after.xml"))
        resolved = {(f["ip"], f["port"], f["code"]) for f in d.resolved}
        self.assertEqual(resolved, {("192.168.1.1", 80, "HTTP_ADMIN_CLEARTEXT"),
                                    ("192.168.1.1", 1900, "UPNP_EXPOSED"),
                                    ("192.168.1.30", 23, "TELNET_OPEN")})
        self.assertEqual(d.new_findings, [])
        self.assertEqual(d.score_delta, 40)
        self.assertEqual(d.new_devices, [])
        self.assertEqual(d.removed_devices, [])

    def test_store_order_dedupe_and_previous(self):
        b = snap(FIXTURES / "V6b_after.xml")
        a = snap(FIXTURES / "V6a_before.xml")
        self.assertTrue(history.add_record(b)[1])  # stored out of order on purpose
        self.assertTrue(history.add_record(a)[1])
        self.assertFalse(history.add_record(snap(FIXTURES / "V6b_after.xml"))[1])  # same file again
        records = history.load_all()
        self.assertEqual([r["file"] for r in records], ["V6a_before.xml", "V6b_after.xml"])
        self.assertEqual([r["score"] for r in records], [60, 100])
        self.assertEqual(history.previous_of(records[1])["file"], "V6a_before.xml")
        self.assertIsNone(history.previous_of(records[0]))
        self.assertEqual(history.find_record("2")["file"], "V6b_after.xml")

    def test_files_are_private_and_macs_masked(self):
        rec, _ = history.add_record(snap(FIXTURES / "V1_home_basic.xml"))
        path = history.history_dir() / f"{rec['id']}.json"
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        text = path.read_text()
        self.assertNotIn("39:0C:8C", text)  # tail of the real MAC in V1
        self.assertIn("50:C7:BF:XX:XX:XX", text)

    def test_clear_deletes_only_netcheck_files(self):
        history.add_record(snap(FIXTURES / "V1_home_basic.xml"))
        history.scans_dir().mkdir(parents=True)
        (history.scans_dir() / "scan_20260101_000000.xml").write_text("x")
        keep = Path(self.tmp.name) / "my-notes.txt"
        keep.write_text("keep me")
        self.assertEqual(history.clear_history(), 2)
        self.assertEqual(history.load_all(), [])
        self.assertTrue(keep.exists())

    def test_alerts_for_new_device_and_new_port(self):
        old = snap_xml(scan_xml(host("192.168.1.2", [port(22, "ssh")])), "a" * 64, 1000)
        new = snap_xml(scan_xml(host("192.168.1.2", [port(22, "ssh"), port(23, "telnet")]),
                                host("192.168.1.66", [port(80, "http")], hostname="newcam")), "b" * 64, 2000)
        d = history.diff(old, new)
        kinds = [k for k, _ in d.alerts]
        self.assertEqual(kinds, ["device", "port"])
        self.assertIn("192.168.1.66", d.alerts[0][1])
        self.assertIn("tcp/23", d.alerts[1][1])
        self.assertEqual([(f["ip"], f["code"]) for f in d.new_findings], [("192.168.1.2", "TELNET_OPEN")])

    def test_damaged_history_file_is_skipped(self):
        history.add_record(snap(FIXTURES / "V1_home_basic.xml"))
        (history.history_dir() / "broken.json").write_text("{not json")
        self.assertEqual(len(history.load_all()), 1)


if __name__ == "__main__":
    unittest.main()
