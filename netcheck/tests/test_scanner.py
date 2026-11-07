import ipaddress
import unittest

from netcheck.scan.scanner import EXTRA_TCP_PORTS, _compact, _expand, build_command, with_extra_ports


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


if __name__ == "__main__":
    unittest.main()
