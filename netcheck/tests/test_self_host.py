"""The computer that runs the scan is kept in the results, labelled "This computer",
and never raises UNKNOWN_DEVICE for itself (it has no MAC because it scans itself over
the local stack). The self IP travels from scan time to the offline analysis inside the
saved XML, as a plain netcheck_self="…" attribute on <nmaprun>.
"""

import ipaddress
import unittest

from netcheck.analysis.rules import analyze, classify_host
from netcheck.parse.devices import device_label, guess_device_type
from netcheck.parse.nmap_xml import parse_scan_bytes
from netcheck.scan.scanner import _tag_self, build_command
from tests.helpers import host, port, scan_xml


def _selfless_host(ip):
    """A host with open ports but no MAC and no hostname - the shape of a self-scanned host."""
    return host(ip, ports=[port(6379, "redis")], vendor="", hostname="", mac="")


class TagSelfWriterTest(unittest.TestCase):
    def test_tag_is_written_and_parsed_back(self):
        data = scan_xml(_selfless_host("192.168.1.50"))
        tagged = _tag_self(data, "192.168.1.50")
        self.assertIn(b'netcheck_self="192.168.1.50"', tagged)
        scan = parse_scan_bytes(tagged, "t.xml")
        self.assertEqual(scan.self_ip, "192.168.1.50")

    def test_tag_written_only_once(self):
        data = scan_xml(_selfless_host("192.168.1.50"))
        once = _tag_self(data, "192.168.1.50")
        twice = _tag_self(once, "192.168.1.50")
        self.assertEqual(twice.count(b"netcheck_self"), 1)

    def test_no_tag_without_self_ip(self):
        data = scan_xml(_selfless_host("192.168.1.50"))
        self.assertNotIn(b"netcheck_self", _tag_self(data, None))

    def test_a_bogus_self_ip_is_ignored(self):
        data = scan_xml(_selfless_host("192.168.1.50"))
        self.assertNotIn(b"netcheck_self", _tag_self(data, "not-an-ip"))

    def test_parser_ignores_a_bogus_attribute_value(self):
        raw = ('<?xml version="1.0"?><!DOCTYPE nmaprun>'
               '<nmaprun netcheck_self="nonsense" scanner="nmap" version="7.94">'
               + _selfless_host("192.168.1.50") + "</nmaprun>").encode()
        self.assertIsNone(parse_scan_bytes(raw, "t.xml").self_ip)


class SelfHostAnalysisTest(unittest.TestCase):
    def analysed(self, self_ip):
        data = _tag_self(scan_xml(_selfless_host("192.168.1.50")), self_ip)
        return analyze(parse_scan_bytes(data, "t.xml"))

    def test_unknown_device_suppressed_for_self(self):
        a = self.analysed("192.168.1.50")
        self.assertFalse(any(f.code == "UNKNOWN_DEVICE" for f in a.findings))

    def test_unknown_device_still_fires_for_a_different_maclessless_host(self):
        # No self tag -> the same MAC-less host is a genuine unidentified device.
        a = self.analysed(None)
        self.assertTrue(any(f.ip == "192.168.1.50" and f.code == "UNKNOWN_DEVICE" for f in a.findings))

    def test_self_suppression_is_scoped_to_the_self_ip_only(self):
        # Two MAC-less hosts, only one is self: the other must still raise UNKNOWN_DEVICE.
        data = _tag_self(scan_xml(_selfless_host("192.168.1.50"), _selfless_host("192.168.1.77")), "192.168.1.50")
        a = analyze(parse_scan_bytes(data, "t.xml"))
        codes = {(f.ip, f.code) for f in a.findings}
        self.assertNotIn(("192.168.1.50", "UNKNOWN_DEVICE"), codes)
        self.assertIn(("192.168.1.77", "UNKNOWN_DEVICE"), codes)

    def test_self_removes_only_the_unknown_device_penalty(self):
        # The DB_EXPOSED finding on redis still stands; only the 5-point UNKNOWN_DEVICE goes.
        with_self = self.analysed("192.168.1.50")
        without = self.analysed(None)
        self.assertEqual(with_self.score - without.score, 5)
        self.assertTrue(any(f.code == "DB_EXPOSED" for f in with_self.findings))


class SelfHostDeviceTypeTest(unittest.TestCase):
    def test_self_host_is_typed_this_computer(self):
        scan = parse_scan_bytes(_tag_self(scan_xml(_selfless_host("192.168.1.50")), "192.168.1.50"), "t.xml")
        h = scan.hosts[0]
        self.assertEqual(guess_device_type(h, None, scan.self_ip), "this_computer")

    def test_this_computer_has_labels_in_both_languages(self):
        self.assertEqual(device_label("this_computer", "en"), "This computer")
        self.assertEqual(device_label("this_computer", "ro"), "Acest calculator")

    def test_self_beats_service_guess(self):
        # Even a strong service signal (redis -> server) loses to the self identity.
        h = parse_scan_bytes(scan_xml(_selfless_host("192.168.1.50")), "t.xml").hosts[0]
        self.assertEqual(guess_device_type(h, None, "192.168.1.50"), "this_computer")
        self.assertEqual(guess_device_type(h, None, None), "server")

    def test_classify_host_accepts_self_ip(self):
        h = parse_scan_bytes(scan_xml(_selfless_host("192.168.1.50")), "t.xml").hosts[0]
        self.assertTrue(any(f.code == "UNKNOWN_DEVICE" for f in classify_host(h)))
        self.assertFalse(any(f.code == "UNKNOWN_DEVICE" for f in classify_host(h, "192.168.1.50")))


class ReportSerialisationTest(unittest.TestCase):
    def test_is_self_flag_in_analysis_to_dict(self):
        from netcheck.report import analysis_to_dict
        data = _tag_self(scan_xml(_selfless_host("192.168.1.50"), host("192.168.1.1", ports=[port(80, "http")])),
                         "192.168.1.50")
        d = analysis_to_dict(analyze(parse_scan_bytes(data, "t.xml")))
        by_ip = {h["ip"]: h for h in d["hosts"]}
        self.assertTrue(by_ip["192.168.1.50"]["is_self"])
        self.assertEqual(by_ip["192.168.1.50"]["device_type"], "this_computer")
        self.assertFalse(by_ip["192.168.1.1"]["is_self"])


class BuildCommandKeepsExcludeCapabilityTest(unittest.TestCase):
    def test_exclude_still_supported_when_asked(self):
        own = ipaddress.ip_address("172.20.10.3")
        cmd = build_command("nmap", ipaddress.ip_network("172.20.10.0/28"), "22", 100, None, own)
        self.assertEqual(cmd[cmd.index("--exclude") + 1], "172.20.10.3")


if __name__ == "__main__":
    unittest.main()
