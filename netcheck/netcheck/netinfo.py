"""FR-01: detect the active interface, its subnet and the gateway - no manual input.

Uses only the operating system's own tools (read-only, no root needed):
  macOS   : route -n get default  +  ifconfig <iface>
  Linux   : ip -4 route show default  +  ip -4 -o addr show dev <iface>
  Windows : PowerShell Get-NetRoute / Get-NetIPAddress
"""

from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional


class NetDetectError(Exception):
    pass


@dataclass(frozen=True)
class NetInfo:
    interface: str
    address: ipaddress.IPv4Address
    network: ipaddress.IPv4Network
    gateway: Optional[ipaddress.IPv4Address]

    def as_dict(self) -> dict:
        return {
            "interface": self.interface,
            "address": str(self.address),
            "network": str(self.network),
            "gateway": str(self.gateway) if self.gateway else None,
            "hosts_in_subnet": max(self.network.num_addresses - 2, 1),
        }


def _run(cmd: List[str]) -> str:
    exe = shutil.which(cmd[0])
    if exe is None:
        raise NetDetectError(f"command not found: {cmd[0]}")
    try:
        res = subprocess.run([exe] + cmd[1:], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise NetDetectError(f"could not run {cmd[0]}: {exc}") from None
    if res.returncode != 0:
        raise NetDetectError(f"{' '.join(cmd)} failed: {res.stderr.strip() or res.returncode}")
    return res.stdout


def _choose(ifaces: List[ipaddress.IPv4Interface], gateway: Optional[ipaddress.IPv4Address]):
    ifaces = [i for i in ifaces if not i.ip.is_link_local and not i.ip.is_loopback]
    if not ifaces:
        return None
    if gateway is not None:
        for i in ifaces:
            if gateway in i.network:
                return i
    return ifaces[0]


def _detect_macos() -> NetInfo:
    out = _run(["route", "-n", "get", "default"])
    m_if = re.search(r"interface:\s*(\S+)", out)
    m_gw = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
    if not m_if:
        raise NetDetectError("no default route - are you connected to the hotspot?")
    iface = m_if.group(1)
    gateway = ipaddress.IPv4Address(m_gw.group(1)) if m_gw else None
    cfg = _run(["ifconfig", iface])
    found = []
    for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]{8})", cfg):
        mask = ipaddress.IPv4Address(int(m.group(2), 16))
        found.append(ipaddress.IPv4Interface(f"{m.group(1)}/{mask}"))
    chosen = _choose(found, gateway)
    if chosen is None:
        raise NetDetectError(f"interface {iface} has no IPv4 address")
    return NetInfo(iface, chosen.ip, chosen.network, gateway)


def _detect_linux() -> NetInfo:
    out = _run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"default via (\d+\.\d+\.\d+\.\d+) dev (\S+)", out)
    if not m:
        raise NetDetectError("no default route - are you connected to the hotspot?")
    gateway = ipaddress.IPv4Address(m.group(1))
    iface = m.group(2)
    addr = _run(["ip", "-4", "-o", "addr", "show", "dev", iface])
    found = [ipaddress.IPv4Interface(x) for x in re.findall(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", addr)]
    chosen = _choose(found, gateway)
    if chosen is None:
        raise NetDetectError(f"interface {iface} has no IPv4 address")
    return NetInfo(iface, chosen.ip, chosen.network, gateway)


_PS_SCRIPT = (
    "$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | "
    "Sort-Object RouteMetric | Select-Object -First 1; "
    "$a = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $r.InterfaceIndex | Select-Object -First 1; "
    "'{0}|{1}|{2}|{3}' -f $r.InterfaceAlias, $r.NextHop, $a.IPAddress, $a.PrefixLength"
)


def _detect_windows() -> NetInfo:  # not tested on real hardware yet
    out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_SCRIPT]).strip()
    parts = out.split("|")
    if len(parts) != 4:
        raise NetDetectError(f"unexpected PowerShell output: {out[:80]!r}")
    iface, gw, ip, prefix = parts
    chosen = ipaddress.IPv4Interface(f"{ip}/{prefix}")
    gateway = ipaddress.IPv4Address(gw) if gw and gw != "0.0.0.0" else None
    return NetInfo(iface, chosen.ip, chosen.network, gateway)


def detect_network() -> NetInfo:
    system = platform.system()
    try:
        if system == "Darwin":
            return _detect_macos()
        if system == "Linux":
            return _detect_linux()
        if system == "Windows":
            return _detect_windows()
    except ValueError as exc:  # malformed address from the OS tools
        raise NetDetectError(f"could not understand network settings: {exc}") from None
    raise NetDetectError(f"unsupported operating system: {system}")
