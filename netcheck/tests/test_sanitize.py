"""netcheck sanitize: lab scans can be committed without MACs or hostnames (NFR-02, NFR-10)."""

import tempfile
import unittest
from pathlib import Path

from netcheck.parse.nmap_xml import parse_scan_bytes
from netcheck.analysis.rules import analyze
from netcheck.parse.sanitize import SanitizeError, sanitize_bytes, sanitize_file

FIXTURES = Path(__file__).parent / "fixtures" / "validation"

LAB = b"""<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS -sU -sV --script http-title -oX - 192.168.43.0/24" start="1794050000" version="7.98">
<hosthint><status state="up"/><address addr="192.168.43.20" addrtype="ipv4"/><address addr="3C:22:FB:12:34:56" addrtype="mac" vendor="Apple"/></hosthint>
<host><status state="up"/>
<address addr="192.168.43.20" addrtype="ipv4"/><address addr="3C:22:FB:12:34:56" addrtype="mac" vendor="Apple"/>
<hostnames><hostname name="vlads-macbook.lan" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis key-value store" version="7.2.4" method="probed"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="nginx" method="probed"/>
<script id="http-title" output="Admin Login"><elem key="title">Admin Login</elem></script></port>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" hostname="vlads-macbook.lan" method="probed"/></port>
</ports></host>
<host><status state="up"/>
<address addr="192.168.43.30" addrtype="ipv4"/><address addr="DA:A1:19:AB:CD:EF" addrtype="mac"/>
<hostnames></hostnames>
<ports><port protocol="tcp" portid="2323"><state state="open"/><service name="telnet" product="BusyBox telnetd" extrainfo="seen from da:a1:19:ab:cd:ef" method="probed"/></port></ports>
</host>
</nmaprun>
"""


def summary(data):
    a = analyze(parse_scan_bytes(data, "t.xml"))
    return [(f.ip, f.port, f.code) for f in a.findings], a.score  # already sorted by the rules


class SanitizeTest(unittest.TestCase):
    def test_no_mac_or_hostname_left(self):
        out, macs, hosts = sanitize_bytes(LAB)
        text = out.decode()
        for secret in ("12:34:56", "AB:CD:EF", "ab:cd:ef", "A1:19", "vlads-macbook"):
            self.assertNotIn(secret, text, msg=secret)
        self.assertEqual((macs, hosts), (4, 1))
        self.assertIn('addr="3C:22:FB:00:00:00"', text)   # the manufacturer part is public
        self.assertIn('addr="DA:00:00:00:00:00"', text)   # random MAC: still reads as random
        self.assertIn('vendor="Apple"', text)
        self.assertIn('name="device-1"', text)

    def test_findings_and_score_unchanged(self):
        out, _, _ = sanitize_bytes(LAB)
        self.assertEqual(summary(out), summary(LAB))
        codes = {c for _, _, c in summary(out)[0]}
        self.assertIn("UNKNOWN_DEVICE", codes)  # .30 still has no vendor and no hostname

    def test_validation_set_unchanged(self):
        for f in sorted(FIXTURES.glob("V[1-6]*.xml")):
            data = f.read_bytes()
            self.assertEqual(summary(sanitize_bytes(data)[0]), summary(data), msg=f.name)

    def test_refuses_unsafe_or_broken_files_and_overwrites(self):
        with self.assertRaises(Exception):
            sanitize_bytes((FIXTURES / "V7_broken.xml").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp, "scan.xml")
            src.write_bytes(LAB)
            with self.assertRaises(SanitizeError):
                sanitize_file(src, src)
            dst = Path(tmp, "clean.xml")
            self.assertEqual(sanitize_file(src, dst), (4, 1))
            with self.assertRaises(SanitizeError):
                sanitize_file(src, dst)  # never overwrite


if __name__ == "__main__":
    unittest.main()
