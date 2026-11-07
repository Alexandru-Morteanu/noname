"""Live scan progress: nmap's <taskprogress> elements turned into a progress line. No network:
a small Python script stands in for nmap and streams a scan file slowly."""

import io
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from netcheck import cli
from netcheck.parse.nmap_xml import load_scan
from netcheck.report import progress_text
from netcheck.scan import scanner
from netcheck.scan.scanner import ScanError, ScanProgress, run_scan

FAKE_NMAP = textwrap.dedent('''
    import sys, time
    out = sys.stdout.buffer
    def say(b, pause=0.12):
        out.write(b); out.flush(); time.sleep(pause)
    say(b'<?xml version="1.0"?>\\n<nmaprun scanner="nmap" args="nmap -oX - 192.168.43.0/24" start="1794065373" version="7.98">\\n')
    say(b'<taskbegin task="ARP Ping Scan" time="1"/>\\n<taskend task="ARP Ping Scan" time="2"/>\\n')
    say(b'<taskbegin task="SYN Stealth Scan" time="3"/>\\n<taskprogress task="SYN Stealth Scan" time="4" percent="40.50" remaining="12" etc="9"/>\\n')
    say(b'<taskprogress task="Service sc', 0.05)          # one element split across two writes
    say(b'an" time="5" percent="75.00" remaining="65" etc="9"/>\\n')
    say(b'<host><status state="up"/><address addr="192.168.43.43" addrtype="ipv4"/><ports>'
        b'<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port></ports></host>\\n')
    say(b'<runstats><finished time="9" elapsed="5"/><hosts up="1" down="0" total="1"/></runstats>\\n</nmaprun>\\n', 0)
    sys.exit(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
''')


class RunScanProgressTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = Path(self.tmp.name, "fake_nmap.py")
        self.fake.write_text(FAKE_NMAP, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, *args):
        seen = []
        path = run_scan([sys.executable, str(self.fake), *args], Path(self.tmp.name, "scans"),
                        on_progress=seen.append, tick=0.03)
        return path, seen

    def test_phases_and_percentages_are_read_from_the_stream(self):
        path, seen = self.scan()
        tasks = [p.task for p in seen if p.task]
        self.assertIn("SYN Stealth Scan", tasks)
        self.assertIn("Service scan", tasks)  # the element split across two writes is still read
        syn = next(p for p in seen if p.task == "SYN Stealth Scan" and p.percent is not None)
        self.assertEqual((syn.percent, syn.remaining), (40.5, 12))
        svc = [p for p in seen if p.task == "Service scan"][-1]
        self.assertEqual((svc.percent, svc.remaining), (75.0, 65))
        self.assertTrue(all(b.elapsed >= a.elapsed for a, b in zip(seen, seen[1:])))
        self.assertFalse(seen[0].started and seen[0].task == "Service scan")

    def test_the_scan_file_is_complete_private_and_readable(self):
        path, _ = self.scan()
        self.assertEqual([h.ip for h in load_scan(path).hosts], ["192.168.43.43"])
        self.assertIn(b"<taskprogress", path.read_bytes())
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_nmap_failure_is_an_error(self):
        with self.assertRaises(ScanError):
            self.scan("1")

    def test_a_scan_that_runs_too_long_is_stopped(self):
        with mock.patch.object(scanner, "SCAN_TIMEOUT_S", 0.1):
            with self.assertRaises(ScanError):
                self.scan()

    def test_the_nmap_command_asks_for_progress(self):
        import ipaddress
        cmd = scanner.build_command("nmap", ipaddress.ip_network("192.168.43.0/24"), "22,80", 100)
        self.assertEqual(cmd[cmd.index("--stats-every") + 1], "5s")
        self.assertEqual(cmd[cmd.index("--max-rate") + 1], "100")


class ProgressTextTest(unittest.TestCase):
    def test_romanian_and_english(self):
        p = ScanProgress(elapsed=65, started=True, task="Service scan", percent=45.2, remaining=40)
        self.assertEqual(progress_text(p, "ro"),
                         "Scanez... 1:05 · identific serviciile 45% · ~0:40 până la finalul pasului")
        self.assertEqual(progress_text(p, "en"), "Scanning... 1:05 · identifying the services 45% · ~0:40 left in this step")
        self.assertEqual(progress_text(ScanProgress(elapsed=3), "ro"), "Scanez... 0:03 · pornesc nmap")
        self.assertIn("Some New Phase", progress_text(ScanProgress(started=True, task="Some New Phase"), "en"))

    def test_one_line_per_phase_on_a_pipe_and_nothing_before_nmap_starts(self):
        out = io.StringIO()
        line = cli._ProgressLine("ro", out)
        line.update(ScanProgress(elapsed=1))  # sudo may still be asking for the password
        self.assertEqual(out.getvalue(), "")
        for p in (ScanProgress(2, True, "ARP Ping Scan"), ScanProgress(3, True, "SYN Stealth Scan", 10.0, 30),
                  ScanProgress(4, True, "SYN Stealth Scan", 50.0, 20), ScanProgress(95, True, "Service scan", 5.0)):
            line.update(p)
        line.finish()
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn("caut dispozitivele", lines[0])
        self.assertIn("verific porturile TCP", lines[1])
        self.assertIn("identific serviciile", lines[2])
        self.assertEqual(lines[3], "Scanare terminată în 1:35.")


if __name__ == "__main__":
    unittest.main()
