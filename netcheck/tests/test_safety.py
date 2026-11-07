"""Hostile input (NFR-03), guardrail (FR-02) and privacy (NFR-02)."""

import os
import unittest
from unittest import mock

from netcheck.parse.devices import mask_mac
from netcheck.parse.nmap_xml import ScanFileError, parse_scan_bytes
from netcheck.scan.scope import ScopeError, build_allowlist, check_target, parse_network
from tests.helpers import host, port, scan_xml


class HostileXmlTest(unittest.TestCase):
    def assertRefused(self, data: bytes):
        with self.assertRaises(ScanFileError):
            parse_scan_bytes(data, "evil.xml")

    def test_xxe_refused(self):
        self.assertRefused(b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
                           b'<nmaprun>&x;</nmaprun>')

    def test_billion_laughs_refused(self):
        self.assertRefused(b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "lol"><!ENTITY b "&a;&a;&a;">]>'
                           b'<nmaprun>&b;</nmaprun>')

    def test_external_dtd_refused(self):
        self.assertRefused(b'<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://evil/x.dtd"><nmaprun/>')

    def test_empty_truncated_and_foreign_files(self):
        self.assertRefused(b"")
        self.assertRefused(b"   \n")
        self.assertRefused(b"<nmaprun><host>")
        self.assertRefused(b"<html><body>hi</body></html>")
        self.assertRefused(b"\x89PNG\r\n\x1a\n\x00\x00")

    def test_bad_port_number_refused(self):
        self.assertRefused(scan_xml(host("192.168.1.2", [port("abc", "telnet")])))
        self.assertRefused(scan_xml(host("192.168.1.2", [port(70000, "telnet")])))

    def test_control_characters_are_removed(self):
        # ESC itself is illegal in XML 1.0; 8-bit CSI, newlines and bidi overrides are legal
        evil = "Busy&#x9B;31mBox&#10;x&#x202E;txt"
        scan = parse_scan_bytes(scan_xml(host("192.168.1.2", [port(23, "telnet", product=evil)])))
        product = scan.hosts[0].ports[0].service.product
        for bad in ("\x9b", "\n", "‮"):
            self.assertNotIn(bad, product)
        self.assertTrue(product.startswith("Busy"))

    def test_no_findings_file_is_valid(self):
        scan = parse_scan_bytes(scan_xml())
        self.assertEqual(scan.hosts, [])


class GuardrailTest(unittest.TestCase):
    ALLOW = [parse_network("172.20.10.0/28")]

    def test_public_and_operator_ranges_always_refused(self):
        for t in ("8.8.8.8", "1.1.1.0/24", "100.64.0.1", "0.0.0.0/0", "224.0.0.1"):
            with self.assertRaises(ScopeError, msg=t):
                check_target(t, [parse_network("10.0.0.0/8")])

    def test_outside_allowlist_refused(self):
        with self.assertRaises(ScopeError):
            check_target("192.168.1.0/24", self.ALLOW)
        with self.assertRaises(ScopeError):
            check_target("172.20.10.0/24", self.ALLOW)  # bigger than the allowlisted /28

    def test_inside_allowlist_allowed(self):
        self.assertEqual(str(check_target("172.20.10.0/28", self.ALLOW)), "172.20.10.0/28")
        self.assertEqual(str(check_target("172.20.10.5", self.ALLOW)), "172.20.10.5/32")

    def test_hostnames_and_garbage_refused(self):
        for t in ("example.com", "localhost", "192.168.1.1; rm -rf /", "-oX /etc/x", "", "::1", "fe80::/64"):
            with self.assertRaises(ScopeError, msg=t):
                check_target(t, self.ALLOW)

    def test_huge_ranges_refused(self):
        with self.assertRaises(ScopeError):
            check_target("10.0.0.0/16", [parse_network("10.0.0.0/8")])

    def test_allowlist_cannot_contain_public_ranges(self):
        with self.assertRaises(ScopeError):
            build_allowlist(["8.8.8.0/24"])

    def test_allowlist_precedence(self):
        detected = parse_network("192.168.1.0/24")
        lab = [parse_network("172.18.0.0/16")]
        with mock.patch.dict(os.environ, {"NETCHECK_ALLOWLIST": "192.168.1.0/28"}):
            self.assertEqual([str(n) for n in build_allowlist([], detected, lab)], ["192.168.1.0/28"])
            self.assertEqual([str(n) for n in build_allowlist(["172.18.0.0/24"], detected, lab)], ["172.18.0.0/24"])
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(build_allowlist([], detected, lab), [detected])

    def test_allowlist_cannot_add_a_network_we_are_not_on(self):
        detected = parse_network("172.20.10.0/28")
        for entry in ("10.0.0.0/24", "192.168.1.0/24", "172.20.10.0/24"):  # venue-like, other team, wider
            with self.assertRaises(ScopeError, msg=entry):
                build_allowlist([entry], detected, [parse_network("172.17.0.0/16")])
        with mock.patch.dict(os.environ, {"NETCHECK_ALLOWLIST": "10.0.0.0/24"}):
            with self.assertRaises(ScopeError):
                build_allowlist([], detected)

    def test_loopback_refused(self):
        with self.assertRaises(ScopeError):
            check_target("127.0.0.1", [parse_network("10.0.0.0/8")])
        with self.assertRaises(ScopeError):
            build_allowlist(["127.0.0.0/8"], parse_network("172.20.10.0/28"))

    def test_largest_target_is_a_slash_24(self):
        allow = [parse_network("10.0.0.0/8")]
        self.assertEqual(str(check_target("10.0.5.0/24", allow)), "10.0.5.0/24")
        with self.assertRaises(ScopeError):
            check_target("10.0.4.0/23", allow)


class PrivacyTest(unittest.TestCase):
    def test_mac_masking(self):
        self.assertEqual(mask_mac("50:c7:bf:39:0c:8c"), "50:C7:BF:XX:XX:XX")
        self.assertEqual(mask_mac("02:1A:7D:96:B9:62"), "XX:XX:XX:XX:XX:XX (random)")
        self.assertEqual(mask_mac("garbage"), "XX:XX:XX:XX:XX:XX")
        self.assertEqual(mask_mac(None), "-")


if __name__ == "__main__":
    unittest.main()
