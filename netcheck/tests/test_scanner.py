import base64
import ipaddress
import os
import tempfile
import unittest
from pathlib import Path

from netcheck.scan.scanner import (EXTRA_TCP_PORTS, ScanError, ScanProgress, _compact, _expand, _read_growing,
                                   build_command, uac_launcher, windows_needs_uac, with_extra_ports)


class ScannerPortsTest(unittest.TestCase):
    def test_extra_catalog_ports_are_added(self):
        tcp = _expand(with_extra_ports("1,3-4,22,80,443"))
        for p in (1, 3, 4, 22, 80, 443, 1883, 6379, 27017):
            self.assertIn(p, tcp)

    def test_invalid_port_list_refused(self):
        with self.assertRaises(Exception):
            with_extra_ports("80; rm -rf /")

    def test_rate_is_capped(self):
        cmd = build_command("/usr/bin/nmap", ipaddress.ip_network("192.168.43.0/28"), "80", 5000)
        self.assertEqual(cmd[cmd.index("--max-rate") + 1], "100")

    def test_compact_roundtrip(self):
        ports = {1, 2, 3, 5, 7, 8} | set(EXTRA_TCP_PORTS)
        self.assertEqual(_expand(_compact(ports)), ports)
        self.assertEqual(_compact({1, 2, 3, 5}), "1-3,5")



class WindowsUacTest(unittest.TestCase):
    """The UAC launcher is only built and decoded here; nothing is started."""

    CMD = [r"C:\Program Files (x86)\Nmap\nmap.exe", "-sS", "-sU", "-sV", "--script", "http-title",
           "-p", "T:80,443,U:53", "--max-rate", "100", "-oX", "-", "192.168.43.0/28"]

    @staticmethod
    def script(launcher):
        return base64.b64decode(launcher[launcher.index("-EncodedCommand") + 1]).decode("utf-16-le")

    def test_only_nmap_is_elevated_and_xml_goes_to_a_file(self):
        xml = Path(r"C:\Users\Ana Pop\.netcheck\scans\.nmap-pending-1.xml")
        launcher = uac_launcher(self.CMD, xml)
        self.assertEqual(launcher[0], "powershell.exe")
        script = self.script(launcher)
        self.assertIn("-Verb RunAs", script)
        self.assertIn(r"-FilePath 'C:\Program Files (x86)\Nmap\nmap.exe'", script)
        # -oX now names the file (quoted: the path has a space); the target stays last, rate untouched
        self.assertIn(r'-oX "C:\Users\Ana Pop\.netcheck\scans\.nmap-pending-1.xml" 192.168.43.0/28', script)
        self.assertIn("--max-rate 100", script)
        self.assertNotIn("-oX -", script)

    def test_quotes_cannot_break_out_of_the_powershell_string(self):
        script = self.script(uac_launcher(["C:\\it's\\nmap.exe"] + self.CMD[1:], Path("x.xml")))
        self.assertIn("-FilePath 'C:\\it''s\\nmap.exe'", script)

    def test_unexpected_command_is_refused(self):
        with self.assertRaises(ScanError):
            uac_launcher(["nmap", "-sS", "192.168.43.0/28"], Path("x.xml"))
        with self.assertRaises(ScanError):
            uac_launcher(["nmap", "-oX", "out.xml", "192.168.43.0/28"], Path("x.xml"))

    def test_progress_is_read_from_the_growing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pending.xml"
            progress = ScanProgress()
            self.assertEqual(_read_growing(path, 0, b"", progress), (0, b""))  # not there yet
            self.assertFalse(progress.started)
            path.write_bytes(b'<nmaprun><taskprogress task="SYN Stealth Scan" percent="42.5" remaining="30"/><tas')
            offset, tail = _read_growing(path, 0, b"", progress)
            self.assertTrue(progress.started)
            self.assertEqual((progress.task, progress.percent, progress.remaining), ("SYN Stealth Scan", 42.5, 30))
            self.assertEqual(tail, b"<tas")
            self.assertEqual(offset, path.stat().st_size)

    @unittest.skipIf(os.name == "nt", "posix only")
    def test_no_uac_outside_windows(self):
        self.assertFalse(windows_needs_uac())


if __name__ == "__main__":
    unittest.main()
