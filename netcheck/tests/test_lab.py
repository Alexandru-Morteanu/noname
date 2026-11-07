"""Our own hotspot lab (PLAN.md A1/A3, brief "Minimum lab"): the real scans, pinned.

Captured on 2026-11-07 on the team hotspot RSH-NONAME (192.168.43.0/24) by `netcheck scan --confirm`
from the Linux scanner laptop; the target was a team laptop running simulated services (fake banners,
no real login). Committed only after `netcheck sanitize` (MACs masked, findings unchanged).
Full story and numbers: docs/process/lab-log.md.
"""

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from netcheck import history
from netcheck.analysis.rules import analyze
from netcheck.parse.nmap_xml import load_scan

LAB = Path(__file__).parent / "fixtures" / "lab"
TARGET = "192.168.43.43"


def rows(analysis):
    return [(f.ip, f.port, f.code) for f in analysis.findings]


class LabBeforeAfterTest(unittest.TestCase):
    def setUp(self):
        self.before = analyze(load_scan(LAB / "lab_before.xml"))
        self.after = analyze(load_scan(LAB / "lab_after.xml"))

    def test_before(self):
        self.assertEqual(rows(self.before), [
            ("192.168.43.1", None, "UNKNOWN_DEVICE"),
            (TARGET, 445, "SMB_EXPOSED"),
            (TARGET, 2121, "FTP_CLEARTEXT"),
            (TARGET, 2121, "OUTDATED_SERVICE"),
            (TARGET, 2222, "OUTDATED_SERVICE"),
            (TARGET, 2222, "SSH_OPEN"),
            (TARGET, 2323, "TELNET_OPEN"),
            (TARGET, 8080, "HTTP_ADMIN_CLEARTEXT"),
        ])
        self.assertEqual(self.before.score, 5)
        # brief: at least 5 different finding types from the catalog in our lab
        self.assertGreaterEqual(len({code for _, _, code in rows(self.before)}), 5)

    def test_after(self):
        self.assertEqual(rows(self.after), [
            ("192.168.43.1", None, "UNKNOWN_DEVICE"),
            (TARGET, 2222, "OUTDATED_SERVICE"),
            (TARGET, 2222, "SSH_OPEN"),
            (TARGET, 8080, "HTTP_ADMIN_CLEARTEXT"),
        ])
        self.assertEqual(self.after.score, 65)

    def test_history_shows_the_fix(self):
        d = history.diff(history.snapshot(self.before, "a" * 64), history.snapshot(self.after, "b" * 64))
        self.assertEqual(d.score_delta, 60)
        self.assertEqual([(f["port"], f["code"]) for f in d.resolved], [
            (445, "SMB_EXPOSED"), (2121, "FTP_CLEARTEXT"), (2121, "OUTDATED_SERVICE"), (2323, "TELNET_OPEN"),
        ])
        self.assertEqual((d.new_findings, d.new_devices, d.removed_devices, d.alerts), ([], [], [], []))

    def test_recheck_after_the_admin_page_was_closed(self):
        base = history.snapshot(self.after, "b" * 64)
        rec = history.recheck_record(analyze(load_scan(LAB / "lab_recheck_43.xml")), "c" * 64, TARGET, base)
        self.assertTrue(rec["reachable"])
        self.assertEqual([(f["port"], f["code"]) for f in rec["resolved"]], [(8080, "HTTP_ADMIN_CLEARTEXT")])
        self.assertEqual([(f["port"], f["code"]) for f in rec["still_open"]],
                         [(2222, "OUTDATED_SERVICE"), (2222, "SSH_OPEN")])
        self.assertEqual(rec["new_findings"], [])

    def test_scans_were_made_by_the_guarded_scan_command(self):
        for name in ("lab_before.xml", "lab_after.xml"):
            args = ET.parse(LAB / name).getroot().get("args")  # the parser shortens long text, so read it raw
            for flag in ("-sS -sU -sV --script http-title", "--max-rate 100", "-e wlp62s0",
                         "--exclude 192.168.43.33", "192.168.43.0/24"):
                self.assertIn(flag, args, msg=f"{name}: {flag}")

    def test_no_full_mac_address_is_committed(self):
        for f in LAB.glob("*.xml"):
            macs = re.findall(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", f.read_text(encoding="utf-8"))
            self.assertTrue(all(m.upper().endswith("00:00:00") for m in macs), msg=f"{f.name}: {macs}")


if __name__ == "__main__":
    unittest.main()
