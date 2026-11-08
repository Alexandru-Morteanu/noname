"""The Linux scan helper of Open Doors (open-doors/scripts/linux/open-doors-nmap).

The helper runs as root without a password, so it must accept exactly what netcheck's
build_command() produces and refuse everything else. Only check() is called here: no test ever
starts nmap or touches the network.
"""

import importlib.machinery
import importlib.util
import ipaddress
import unittest
from pathlib import Path

from netcheck.scan.scanner import build_command

HELPER = Path(__file__).resolve().parents[2] / "open-doors" / "scripts" / "linux" / "open-doors-nmap"
TCP = "1-1024,1883,2121,3306,3389,5432,5900,5901,6379,6380,8080,8443,8554,27017"


def load_helper():
    loader = importlib.machinery.SourceFileLoader("open_doors_nmap", str(HELPER))
    spec = importlib.util.spec_from_loader("open_doors_nmap", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def netcheck_args(target="172.20.10.0/28", rate=100, iface=None, exclude=None):
    """What netcheck would pass after `sudo -- /usr/bin/nmap` (sudo and the nmap path dropped)."""
    cmd = build_command("/usr/bin/nmap", ipaddress.IPv4Network(target), TCP, rate, iface,
                        ipaddress.IPv4Address(exclude) if exclude else None)
    if cmd[0] == "sudo":
        cmd = cmd[2:]
    return cmd[1:]


@unittest.skipUnless(HELPER.is_file(), "Open Doors helper not present")
class LinuxHelperTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h = load_helper()

    def refused(self, args):
        with self.assertRaises(self.h.Refused, msg=" ".join(args)):
            self.h.check(args)

    # ---- what netcheck really sends is accepted ----

    def test_accepts_netcheck_hotspot_scan(self):
        args = netcheck_args("172.20.10.0/28", iface="wlan0", exclude="172.20.10.3")
        self.assertEqual(self.h.check(args), args)

    def test_accepts_netcheck_lab_and_recheck(self):
        for target in ("172.18.0.0/24", "192.168.1.0/24", "10.0.0.5/32"):
            args = netcheck_args(target)
            self.assertEqual(self.h.check(args), args, target)

    def test_accepts_lower_rate(self):
        self.h.check(netcheck_args(rate=10))

    # ---- everything else is refused before nmap starts ----

    def test_refuses_public_and_special_targets(self):
        for target in ("8.8.8.0/24", "45.33.32.156/32", "127.0.0.1/32", "169.254.0.0/24", "100.64.0.0/24", "224.0.0.0/24"):
            args = netcheck_args()
            args[-1] = target
            self.refused(args)

    def test_refuses_big_or_malformed_targets(self):
        for target in ("10.0.0.0/16", "192.168.0.0/23", "172.20.10.1/28", "172.20.10.0/28 8.8.8.8", "-iL", "fe80::/64", ""):
            args = netcheck_args()
            args[-1] = target
            self.refused(args)

    def test_refuses_more_than_one_target(self):
        self.refused(netcheck_args() + ["192.168.1.0/24"])

    def test_refuses_other_scripts_and_scan_types(self):
        base = netcheck_args()
        for i, bad in ((4, "vuln"), (4, "http-title,brute"), (4, "default"), (0, "-sT"), (2, "-A"), (1, "-sO")):
            args = list(base)
            args[i] = bad
            self.refused(args)
        self.refused(["--script", "http-title"] + base)

    def test_refuses_extra_options(self):
        base = netcheck_args()
        for extra in (["-iL", "/etc/shadow"], ["--script-args", "x"], ["-oN", "/root/x"], ["--datadir", "/tmp"], ["-T5"], ["--resume", "/tmp/x"]):
            args = base[:-1] + extra + base[-1:]
            self.refused(args)

    def test_refuses_rate_above_100(self):
        for rate in ("101", "1000", "0", "-1", "1e3", "100 "):
            args = netcheck_args()
            args[args.index("--max-rate") + 1] = rate
            self.refused(args)

    def test_refuses_bad_ports(self):
        for ports in ("T:1-1024,U:53", "T:1-70000,U:53,123,161,1900,5353", "T:a,U:53,123,161,1900,5353",
                      "T:80;id,U:53,123,161,1900,5353", "1-1024", "T:1-1024,U:1-65535"):
            args = netcheck_args()
            args[args.index("-p") + 1] = ports
            self.refused(args)

    def test_refuses_bad_interface_and_exclude(self):
        args = netcheck_args(iface="wlan0", exclude="172.20.10.3")
        for flag, bad in (("-e", "wlan0;id"), ("-e", "-iL"), ("--exclude", "8.8.8.8"), ("--exclude", "172.20.10.0/28")):
            a = list(args)
            a[a.index(flag) + 1] = bad
            self.refused(a)

    def test_refuses_missing_xml_output(self):
        args = netcheck_args()
        i = args.index("-oX")
        self.refused(args[:i] + args[i + 2:])
        a = list(args)
        a[i + 1] = "/etc/cron.d/x"
        self.refused(a)

    def test_dry_run_and_version_never_start_nmap(self):
        self.assertEqual(self.h.main(["--version"]), 0)
        self.assertEqual(self.h.main(["--dry-run"] + netcheck_args()), 0)
        self.assertEqual(self.h.main(["--dry-run", "-sT", "8.8.8.8"]), 2)
        self.assertEqual(self.h.main(["-sT", "8.8.8.8"]), 2)  # refused before nmap is even looked up


if __name__ == "__main__":
    unittest.main()
