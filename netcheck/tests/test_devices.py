"""Device-type classification (parse/devices.guess_device_type).

This is a presentational LABEL only - it never affects findings or scores (rules.py
does not import it). Regression focus: Apple AirPlay (rtsp on 5000/7000) must not be
mislabelled "camera", while a real IP camera (rtsp on 554, or a camera vendor) still is.
"""

import unittest

from netcheck.parse.nmap_xml import parse_scan_bytes
from netcheck.parse.devices import guess_device_type
from .helpers import host, port, scan_xml


def _host(ip, ports, vendor="TestVendor", hostname=None):
    scan = parse_scan_bytes(scan_xml(host(ip, ports, vendor=vendor, hostname=hostname)), "t.xml")
    return scan.hosts[0]


class DeviceTypeTest(unittest.TestCase):
    def test_airplay_mac_is_apple_not_camera(self):
        # the real-world signature that caused the bug: AirPlay rtsp on 5000/7000 plus
        # Kerberos (88), SMB (445), mDNS (5353) - a macOS laptop, not an IP camera.
        h = _host("192.168.43.2", [
            port(88, "kerberos-sec", product="Heimdal Kerberos"),
            port(445, "microsoft-ds"),
            port(5000, "rtsp"),
            port(7000, "rtsp"),
            port(5353, "mdns", proto="udp", product="DNS-based service discovery"),
        ], vendor=None, hostname=None)
        self.assertEqual(guess_device_type(h), "apple")

    def test_real_camera_on_554_is_still_camera(self):
        h = _host("192.168.1.40", [port(554, "rtsp")], vendor=None, hostname=None)
        self.assertEqual(guess_device_type(h), "camera")

    def test_camera_vendor_with_airplay_ports_is_still_camera(self):
        # a Hikvision device that happens to answer rtsp on 5000 is a camera, not Apple
        h = _host("192.168.1.50", [port(5000, "rtsp"), port(5353, "mdns")],
                  vendor="Hikvision", hostname=None)
        self.assertEqual(guess_device_type(h), "camera")

    def test_rtsp_without_apple_signal_is_camera(self):
        # rtsp on an AirPlay port but no Bonjour/Kerberos signal -> treat as camera
        # (conservative: we only reclassify a clear macOS signature)
        h = _host("192.168.1.60", [port(5000, "rtsp")], vendor=None, hostname=None)
        self.assertEqual(guess_device_type(h), "camera")

    def test_airplay_signature_with_554_present_is_camera(self):
        # if a classic camera stream port (554) is also open, it is a camera
        h = _host("192.168.1.70", [port(554, "rtsp"), port(5000, "rtsp"), port(5353, "mdns")],
                  vendor=None, hostname=None)
        self.assertEqual(guess_device_type(h), "camera")


if __name__ == "__main__":
    unittest.main()
