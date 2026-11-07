"""netcheck.api: one call per UI screen. Checks that the UI's data agrees with the CLI and the CSV,
never raises on a bad file, and is JSON-safe. No network."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netcheck import api, history
from netcheck.analysis.rules import analyze
from netcheck.export.export import analyze_path, finding_rows
from netcheck.parse.nmap_xml import load_scan
from netcheck.report import first_fix, most_dangerous_host

FIXTURES = Path(__file__).parent / "fixtures"
VALIDATION = FIXTURES / "validation"
LAB = FIXTURES / "lab"
SCANS = sorted(VALIDATION.glob("V[1-6]*.xml")) + sorted(LAB.glob("*.xml"))


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"NETCHECK_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_home_agrees_with_the_cli_and_the_csv(self):
        for path in SCANS:
            analysis = analyze(load_scan(path))
            for lang in ("en", "ro"):
                h = api.home(path, lang)
                json.dumps(h)
                self.assertTrue(h["ok"])
                self.assertEqual(h["score"], analysis.score, msg=path.name)
                worst, first = most_dangerous_host(analysis), first_fix(analysis, lang)
                self.assertEqual(h["most_dangerous_ip"], worst.ip if worst else None, msg=path.name)
                self.assertEqual(h["devices"][0]["ip"] if worst else None, h["most_dangerous_ip"], msg=path.name)
                if first:
                    f = first[0]
                    self.assertEqual((h["fix_first"]["ip"], h["fix_first"]["port"], h["fix_first"]["code"]),
                                     (f.ip, f.port, f.code), msg=path.name)
                    self.assertEqual(h["fix_first"]["score_before"], analysis.score)
                    self.assertGreater(h["fix_first"]["score_after"], analysis.score)
                    self.assertEqual(h["fix_first"]["title"], first[1].title)
                else:
                    self.assertIsNone(h["fix_first"])
                rows = {(r[1], r[2], r[3]) for r in finding_rows(analyze_path(path))}
                self.assertEqual(sum(d["findings"] for d in h["devices"]), len(rows), msg=path.name)
                self.assertLessEqual(len(h["next_fixes"]), 3)

    def test_band_never_shows_good_with_a_high_finding(self):
        h = api.home(LAB / "lab_recheck_43.xml")  # score 80, but the old SSH is a high finding
        self.assertEqual(h["score"], 80)
        self.assertEqual(h["band"]["level"], "medium")
        self.assertEqual(api.home(VALIDATION / "V1_home_basic.xml")["band"]["label"]["ro"], "BINE")
        self.assertEqual(api.home(VALIDATION / "V2_smart_home.xml")["band"]["level"], "high")

    def test_broken_or_missing_file_is_an_error_not_an_exception(self):
        for name in ("V7_broken.xml", "does-not-exist.xml"):
            for call in (lambda p: api.home(p), lambda p: api.device(p, "192.168.1.1"),
                         lambda p: api.finding(p, "192.168.1.1", "TELNET_OPEN", 23)):
                r = call(VALIDATION / name)
                self.assertFalse(r["ok"])
                self.assertIn(name, r["error"]["en"])
                self.assertIn("nu poate fi analizat", r["error"]["ro"])

    def test_device_and_finding_screens(self):
        d = api.device(VALIDATION / "V4_legacy.xml", "192.168.1.60", "ro")
        self.assertEqual([f["code"] for f in d["finding_list"]], ["OUTDATED_SERVICE", "FTP_CLEARTEXT"])
        self.assertEqual(d["ports"][0]["version"], "2.3.4")
        f = api.finding(VALIDATION / "V4_legacy.xml", "192.168.1.99", "UNKNOWN_DEVICE", None, "ro")
        self.assertTrue(f["ok"] and f["steps"] and f["explanation"])
        self.assertTrue(all(c["ok"] for c in f["why"]["checks"]))
        self.assertNotIn("02:1A:7D:96:B9:62", json.dumps(f))  # MAC masked everywhere
        self.assertFalse(api.finding(VALIDATION / "V4_legacy.xml", "192.168.1.99", "UNKNOWN_DEVICE", 8888)["ok"])
        self.assertFalse(api.device(VALIDATION / "V4_legacy.xml", "10.0.0.1")["ok"])

    def test_user_names_show_on_home(self):
        history.set_name("192.168.1.40", "Camera din sufragerie")
        devices = api.home(VALIDATION / "V2_smart_home.xml", "ro")["devices"]
        cam = next(d for d in devices if d["ip"] == "192.168.1.40")
        self.assertEqual((cam["name"], cam["named_by_user"]), ("Camera din sufragerie", True))
        tv = next(d for d in devices if d["ip"] == "192.168.1.50")
        self.assertEqual((tv["name"], tv["named_by_user"]), ("living-room-tv", False))

    def test_history_alert_and_receipt(self):
        self.assertEqual(api.history()["scans"], [])
        self.assertFalse(api.receipt()["ok"])
        for name in ("V6a_before.xml", "V6b_after.xml"):
            a = analyze(load_scan(VALIDATION / name))
            history.add_record(history.snapshot(a, history.file_sha256(VALIDATION / name)))
        h = api.history(lang="ro")
        self.assertEqual(h["trend"], [60, 100])
        self.assertEqual(h["scans"][1]["change"], 40)
        self.assertEqual(len(h["last_change"]["resolved_findings"]), 3)
        json.dumps(h)
        alert = api.home(VALIDATION / "V6b_after.xml")["alert"]  # FR-13: the router moved to HTTPS on 443
        self.assertEqual([(p["ip"], p["port"]) for p in alert["new_ports"]], [("192.168.1.1", 443)])
        self.assertIsNone(api.home(VALIDATION / "V6a_before.xml")["alert"])  # the first scan: nothing to compare

        base, _ = history.add_record(history.snapshot(analyze(load_scan(LAB / "lab_after.xml")),
                                                      history.file_sha256(LAB / "lab_after.xml")))
        a = analyze(load_scan(LAB / "lab_recheck_43.xml"))
        history.add_recheck(history.recheck_record(a, history.file_sha256(LAB / "lab_recheck_43.xml"),
                                                   "192.168.43.43", base))
        history.scans_dir().mkdir(parents=True, exist_ok=True)
        shutil.copy(LAB / "lab_after.xml", history.scans_dir())
        r = api.receipt(lang="ro")
        self.assertTrue(r["ok"])
        self.assertEqual(r["receipt"]["verdict"], "partly_fixed")
        self.assertEqual(r["check"]["before"], "match")
        self.assertIn("Reparat parțial", r["verdict"]["ro"])


if __name__ == "__main__":
    unittest.main()
