"""FR-01 network detection and the one-network-only rule for live scans (FR-02)."""

import contextlib
import io
import ipaddress
import os
import unittest
from unittest import mock

from netcheck import cli
from netcheck.discovery.netinfo import (NetDetectError, NetInfo, choose_network, is_virtual, parse_linux_addrs,
                              parse_linux_routes, parse_macos_ifconfig, parse_macos_route, parse_netsh_wlan,
                              parse_networksetup, parse_nmcli_wifi, parse_windows_lines)
from netcheck.scan.scanner import ScanError, build_command

LINUX_ADDRS = """\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
3: wlp62s0    inet 172.20.10.3/28 brd 172.20.10.15 scope global dynamic noprefixroute wlp62s0\\       valid_lft 2803sec
4: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever preferred_lft forever
5: br-1a2b3c    inet 172.18.0.1/16 brd 172.18.255.255 scope global br-1a2b3c\\       valid_lft forever
"""
LINUX_ROUTES = "default via 172.20.10.1 dev wlp62s0 proto dhcp src 172.20.10.3 metric 600\n"

LINUX_ADDRS_TWO_NETWORKS = LINUX_ADDRS + (
    "6: enp3s0    inet 10.0.0.42/24 brd 10.0.0.255 scope global dynamic enp3s0\\       valid_lft 86000sec\n"
)
LINUX_ROUTES_TWO_NETWORKS = ("default via 10.0.0.1 dev enp3s0 proto dhcp metric 100\n"
                             "default via 172.20.10.1 dev wlp62s0 proto dhcp metric 600\n")

MACOS_ROUTE = """\
   route to: default
destination: default
       mask: default
    gateway: 172.20.10.1
  interface: en0
"""
MACOS_IFCONFIG = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 3c:22:fb:00:00:00
\tinet 172.20.10.2 netmask 0xfffffff0 broadcast 172.20.10.15
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
"""


def net(text):
    return ipaddress.ip_network(text)


class ParserTest(unittest.TestCase):
    def test_linux(self):
        addrs = parse_linux_addrs(LINUX_ADDRS)
        self.assertEqual([a.interface for a in addrs], ["lo", "wlp62s0", "docker0", "br-1a2b3c"])
        info = choose_network(parse_linux_routes(LINUX_ROUTES), addrs)
        self.assertEqual((info.interface, str(info.network), str(info.gateway)),
                         ("wlp62s0", "172.20.10.0/28", "172.20.10.1"))
        self.assertEqual(info.other_networks, ())
        self.assertEqual(info.lab_networks, (net("172.17.0.0/16"), net("172.18.0.0/16")))

    def test_linux_veth_names_lose_their_peer_suffix(self):
        addrs = parse_linux_addrs("7: veth9f1@if6    inet 10.9.0.1/30 scope global veth9f1@if6\n")
        self.assertEqual(addrs[0].interface, "veth9f1")
        self.assertTrue(is_virtual(addrs[0].interface))

    def test_macos(self):
        info = choose_network(parse_macos_route(MACOS_ROUTE), parse_macos_ifconfig(MACOS_IFCONFIG))
        self.assertEqual((info.interface, str(info.network), str(info.gateway)), ("en0", "172.20.10.0/28", "172.20.10.1"))
        self.assertEqual(info.other_networks, ())
        self.assertEqual(info.lab_networks, (net("192.168.64.0/24"),))

    def test_windows_lines(self):
        rows = parse_windows_lines("Wi-Fi|172.20.10.4|28\r\nvEthernet (WSL)|172.29.0.1|20\r\ngarbage\r\n")
        self.assertEqual(rows, [("Wi-Fi", "172.20.10.4", "28"), ("vEthernet (WSL)", "172.29.0.1", "20")])
        self.assertTrue(is_virtual("vEthernet (WSL)"))
        self.assertFalse(is_virtual("Wi-Fi"))

    def test_second_real_network_is_reported(self):
        routes = parse_linux_routes(LINUX_ROUTES_TWO_NETWORKS)
        addrs = parse_linux_addrs(LINUX_ADDRS_TWO_NETWORKS)
        info = choose_network(routes, addrs)  # the first default route is the venue network
        self.assertEqual(info.interface, "enp3s0")
        self.assertEqual(info.other_networks, ("wlp62s0 172.20.10.0/28",))
        picked = choose_network(routes, addrs, interface="wlp62s0")
        self.assertEqual((str(picked.network), str(picked.gateway)), ("172.20.10.0/28", "172.20.10.1"))
        self.assertEqual(picked.other_networks, ("enp3s0 10.0.0.0/24",))

    def test_errors(self):
        with self.assertRaises(NetDetectError):
            choose_network([], parse_linux_addrs(LINUX_ADDRS))  # no default route
        with self.assertRaises(NetDetectError):
            choose_network(parse_linux_routes(LINUX_ROUTES), parse_linux_addrs(LINUX_ADDRS), interface="eth9")


class BuildCommandTest(unittest.TestCase):
    def test_interface_pins_nmap(self):
        cmd = build_command("nmap", net("172.20.10.0/28"), "22,80", 100, "wlp62s0")
        self.assertEqual(cmd[cmd.index("-e") + 1], "wlp62s0")
        self.assertEqual(cmd[-1], "172.20.10.0/28")

    def test_scanner_laptop_is_kept_not_excluded(self):
        # The scanning laptop is now INCLUDED in the scan (and later labelled "This computer"),
        # so _nmap_command must not add --exclude for it. build_command still *supports* the
        # flag (the Linux root helper validates it), but netcheck no longer uses it for self.
        info = NetInfo("wlp62s0", ipaddress.ip_address("172.20.10.3"), net("172.20.10.0/28"),
                       ipaddress.ip_address("172.20.10.1"), (), ())
        with mock.patch("netcheck.cli.find_nmap", return_value="nmap"), \
                mock.patch("netcheck.cli.top_tcp_ports", return_value="22"):
            cmd = cli._nmap_command(info, net("172.20.10.0/28"), 100)
        self.assertNotIn("--exclude", cmd)
        self.assertEqual(cmd[-1], "172.20.10.0/28")
        # the capability itself is intact for callers that still pass an explicit exclude
        own = ipaddress.ip_address("172.20.10.3")
        cap = build_command("nmap", net("172.20.10.0/28"), "22", 100, "wlp62s0", own)
        self.assertEqual(cap[cap.index("--exclude") + 1], "172.20.10.3")

    def test_bad_interface_name_refused(self):
        for bad in ("-oX", "wlan0 --script=vuln", "eth0;id"):
            with self.assertRaises(ScanError, msg=bad):
                build_command("nmap", net("172.20.10.0/28"), "22", 100, bad)


HOTSPOT = NetInfo("wlp62s0", ipaddress.ip_address("172.20.10.3"), net("172.20.10.0/28"),
                  ipaddress.ip_address("172.20.10.1"), (), (net("172.17.0.0/16"),))
TWO_NETWORKS = NetInfo("wlp62s0", ipaddress.ip_address("172.20.10.3"), net("172.20.10.0/28"),
                       ipaddress.ip_address("172.20.10.1"), ("enp3s0 10.0.0.0/24",), ())


class ScanRefusedBeforeNmapTest(unittest.TestCase):
    """Every refusal happens before any process is started (nmap, sudo or anything else)."""

    def run_scan(self, argv, info):
        out = io.StringIO()
        with mock.patch.object(cli, "detect_network", return_value=info), \
                mock.patch("subprocess.run", side_effect=AssertionError("a process was started")) as run, \
                mock.patch.dict(os.environ, {}, clear=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["scan"] + argv)
        run.assert_not_called()
        return code, out.getvalue()

    def test_out_of_scope_targets(self):
        for argv in (["8.8.8.8", "--confirm"], ["1.1.1.0/24", "--confirm"], ["100.64.0.1", "--confirm"],
                     ["10.0.0.0/24", "--confirm"], ["192.168.1.0/24", "--confirm"], ["127.0.0.1", "--confirm"],
                     ["scanme.nmap.org", "--confirm"], ["172.20.10.0/24", "--confirm"],
                     ["10.0.0.0/24", "--allow", "10.0.0.0/24", "--confirm"]):
            code, out = self.run_scan(argv, HOTSPOT)
            self.assertEqual(code, cli.EXIT_REFUSED, msg=argv)
            self.assertIn("REFUSED", out, msg=argv)

    def test_second_network_refused_even_in_scope(self):
        code, out = self.run_scan(["172.20.10.0/28", "--confirm"], TWO_NETWORKS)
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("enp3s0", out)


if __name__ == "__main__":
    unittest.main()


class HotspotNameTest(unittest.TestCase):
    """A10: a live scan of the connected network needs the Wi-Fi to be exactly our team hotspot RSH-NONAME."""

    def test_parsers(self):
        nmcli = "no:Venue\\:Guest:wlp62s0\nyes:RSH-NONAME:wlp62s0\nyes:Other:wlan1\n"
        self.assertEqual(parse_nmcli_wifi(nmcli, "wlp62s0"), "RSH-NONAME")
        self.assertEqual(parse_nmcli_wifi("yes:Cafe\\:Free:wlan0\n", "wlan0"), "Cafe:Free")
        self.assertIsNone(parse_nmcli_wifi(nmcli, "eth0"))
        self.assertEqual(parse_networksetup("Current Wi-Fi Network: RSH-7\n"), "RSH-7")
        self.assertIsNone(parse_networksetup("You are not associated with an AirPort network.\n"))
        netsh = ("\r\nThere is 1 interface on the system:\r\n\r\n    Name                   : Wi-Fi\r\n"
                 "    State                  : connected\r\n    SSID                   : RSH-7\r\n"
                 "    BSSID                  : aa:bb:cc:dd:ee:ff\r\n\r\n")
        self.assertEqual(parse_netsh_wlan(netsh, "Wi-Fi"), "RSH-7")
        self.assertIsNone(parse_netsh_wlan(netsh, "Ethernet"))
        # regression: a failed/empty netsh read must not crash on None.splitlines()
        self.assertIsNone(parse_netsh_wlan(None, "Wi-Fi"))
        self.assertIsNone(parse_netsh_wlan("", "Wi-Fi"))

    def scan(self, argv, info, ssid):
        out = io.StringIO()
        with mock.patch.object(cli, "detect_network", return_value=info), \
                mock.patch.object(cli, "wifi_ssid", return_value=ssid) as read_ssid, \
                mock.patch.object(cli, "find_nmap", return_value="nmap"), \
                mock.patch.object(cli, "top_tcp_ports", return_value="22,80"), \
                mock.patch.object(cli, "run_scan", side_effect=AssertionError("nmap started")) as run, \
                mock.patch("subprocess.run", side_effect=AssertionError("a process was started")), \
                mock.patch.dict(os.environ, {}, clear=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["scan"] + argv)
        run.assert_not_called()
        return code, out.getvalue(), read_ssid

    def test_other_wifi_is_refused_even_in_scope(self):
        code, out, _ = self.scan(["--confirm"], HOTSPOT, "Venue-Guest")
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("Venue-Guest", out)

    def test_another_teams_rsh_hotspot_is_refused(self):
        for ssid in ("RSH-7", "RSH-NONAME2", "rsh-noname", "RSH-NONAME ", "RSH-"):
            code, out, _ = self.scan(["--confirm"], HOTSPOT, ssid)
            self.assertEqual(code, cli.EXIT_REFUSED, msg=ssid)
            self.assertIn("'RSH-NONAME'", out, msg=ssid)

    def test_hotspot_name_can_be_set_but_only_to_an_rsh_name(self):
        from netcheck.discovery.netinfo import team_hotspot
        with mock.patch.dict(os.environ, {"NETCHECK_HOTSPOT": "RSH-12"}):
            self.assertEqual(team_hotspot(), "RSH-12")
        for bad in ("Venue-Guest", "RSH-", "", "  "):
            with mock.patch.dict(os.environ, {"NETCHECK_HOTSPOT": bad}):
                self.assertEqual(team_hotspot(), "RSH-NONAME", msg=bad)

    def test_team_hotspot_passes(self):
        code, out, _ = self.scan([], HOTSPOT, "RSH-NONAME")  # dry run
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Dry run", out)
        self.assertNotIn("WARNING", out)

    def test_unknown_name_warns_but_does_not_block(self):
        code, out, _ = self.scan([], HOTSPOT, None)  # e.g. USB tethering, or macOS hides the name
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("WARNING", out)

    def test_docker_lab_network_needs_no_wifi_name(self):
        code, out, read_ssid = self.scan(["172.17.0.0/24", "--allow", "172.17.0.0/24"], HOTSPOT, "Venue-Guest")
        self.assertEqual(code, cli.EXIT_OK)
        read_ssid.assert_not_called()
