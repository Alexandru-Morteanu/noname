"""FR-01: detect the active interface, its subnet and the gateway - no manual input.

Uses only the operating system's own tools (read-only, no root needed):
  macOS   : route -n get default  +  ifconfig
  Linux   : ip -4 route show default  +  ip -4 -o addr show
  Windows : PowerShell Get-NetRoute / Get-NetIPAddress

It also lists every other network the laptop is on. The rules say the scanner laptop
must be on the team hotspot ONLY, so a live scan is refused while a second real
network (venue Wi-Fi, Ethernet, VPN) is up - otherwise the "detected subnet" could
be the venue network. Local virtual networks (Docker, VMs) do not count: they are
the lab networks of setup D.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Tuple

from ..core.errors import LocalizedError


class NetDetectError(LocalizedError):
    """Network detection failed (message in English and Romanian)."""


@dataclass(frozen=True)
class IfaceAddr:
    interface: str
    iface: ipaddress.IPv4Interface


@dataclass(frozen=True)
class NetInfo:
    interface: str
    address: ipaddress.IPv4Address
    network: ipaddress.IPv4Network
    gateway: Optional[ipaddress.IPv4Address]
    other_networks: Tuple[str, ...] = ()  # other real interfaces with an IPv4 address, e.g. "eth0 10.0.0.0/24"
    lab_networks: Tuple[ipaddress.IPv4Network, ...] = ()  # local virtual networks (Docker, VMs)

    def as_dict(self) -> dict:
        return {
            "interface": self.interface,
            "address": str(self.address),
            "network": str(self.network),
            "gateway": str(self.gateway) if self.gateway else None,
            "hosts_in_subnet": max(self.network.num_addresses - 2, 1),
            "other_networks": list(self.other_networks),
            "lab_networks": [str(n) for n in self.lab_networks],
        }


# Interface names of local virtual networks (containers, VMs, bridges), per OS.
_VIRTUAL_PREFIXES = (
    "docker", "br-", "veth", "virbr", "vnet", "lxc", "lxd", "cni", "podman", "vmnet", "vboxnet",  # Linux
    "bridge", "utun", "awdl", "llw", "anpi", "ap1", "gif", "stf",                                 # macOS
    "vethernet", "loopback", "virtualbox", "vmware",                                             # Windows
)


def is_virtual(name: str) -> bool:
    return name.lower().startswith(_VIRTUAL_PREFIXES)


def _usable(addr: IfaceAddr) -> bool:
    return not addr.iface.ip.is_loopback and not addr.iface.ip.is_link_local


def _run(cmd: List[str]) -> str:
    exe = shutil.which(cmd[0])
    if exe is None:
        raise NetDetectError("net_cmd_missing", cmd=cmd[0])
    try:
        # Capture raw bytes and decode ourselves with errors="replace": some OS tools
        # (e.g. Windows netsh) emit text in a non-UTF-8 console code page, and letting
        # subprocess decode with the locale codec can raise UnicodeDecodeError in its
        # reader thread. The fields we parse (SSIDs, IPs, interface names) are ASCII, so
        # replacing undecodable bytes is safe and never crashes.
        res = subprocess.run([exe] + cmd[1:], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise NetDetectError("net_cmd_error", cmd=cmd[0], detail=str(exc)) from None
    stdout = res.stdout.decode("utf-8", errors="replace") if res.stdout else ""
    stderr = res.stderr.decode("utf-8", errors="replace") if res.stderr else ""
    if res.returncode != 0:
        raise NetDetectError("net_cmd_failed", cmd=" ".join(cmd), detail=stderr.strip() or res.returncode)
    return stdout


# --------------------------------------------------------------------------
# parsers for the OS tools' output (pure, unit-tested with captured samples)
# --------------------------------------------------------------------------

def parse_linux_routes(out: str) -> List[Tuple[str, ipaddress.IPv4Address]]:
    return [(m.group(2), ipaddress.IPv4Address(m.group(1)))
            for m in re.finditer(r"default via (\d+\.\d+\.\d+\.\d+) dev (\S+)", out)]


def parse_linux_addrs(out: str) -> List[IfaceAddr]:
    found = []
    for m in re.finditer(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+/\d+)", out, re.M):
        found.append(IfaceAddr(m.group(1).split("@")[0], ipaddress.IPv4Interface(m.group(2))))
    return found


def parse_macos_route(out: str) -> List[Tuple[str, ipaddress.IPv4Address]]:
    m_if = re.search(r"interface:\s*(\S+)", out)
    m_gw = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
    if not (m_if and m_gw):
        return []
    return [(m_if.group(1), ipaddress.IPv4Address(m_gw.group(1)))]


def parse_macos_ifconfig(out: str) -> List[IfaceAddr]:
    found, current = [], None
    for line in out.splitlines():
        m_name = re.match(r"^([A-Za-z0-9_.\-]+): flags=", line)
        if m_name:
            current = m_name.group(1)
            continue
        m = re.match(r"^\s+inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]{8})", line)
        if m and current:
            mask = ipaddress.IPv4Address(int(m.group(2), 16))
            found.append(IfaceAddr(current, ipaddress.IPv4Interface(f"{m.group(1)}/{mask}")))
    return found


def parse_windows_lines(out: str) -> List[Tuple[str, str, str]]:
    """'alias|a|b' lines -> (alias, a, b)."""
    rows = []
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 3 and parts[0]:
            rows.append((parts[0], parts[1], parts[2]))
    return rows


# --------------------------------------------------------------------------
# per-OS collection: default routes and every IPv4 address
# --------------------------------------------------------------------------

_PS_ROUTES = ("Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
              "Sort-Object RouteMetric | ForEach-Object { '{0}|{1}|-' -f $_.InterfaceAlias, $_.NextHop }")
_PS_ADDRS = ("Get-NetIPAddress -AddressFamily IPv4 | "
             "ForEach-Object { '{0}|{1}|{2}' -f $_.InterfaceAlias, $_.IPAddress, $_.PrefixLength }")


def _powershell(script: str) -> str:
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])


def _collect() -> Tuple[List[Tuple[str, ipaddress.IPv4Address]], List[IfaceAddr]]:
    system = platform.system()
    if system == "Linux":
        return (parse_linux_routes(_run(["ip", "-4", "route", "show", "default"])),
                parse_linux_addrs(_run(["ip", "-4", "-o", "addr", "show"])))
    if system == "Darwin":
        try:
            routes = parse_macos_route(_run(["route", "-n", "get", "default"]))
        except NetDetectError:  # no default route at all
            routes = []
        return routes, parse_macos_ifconfig(_run(["ifconfig"]))
    if system == "Windows":  # not tested on real hardware yet
        routes = [(alias, ipaddress.IPv4Address(gw)) for alias, gw, _ in parse_windows_lines(_powershell(_PS_ROUTES))
                  if gw and gw != "0.0.0.0"]
        addrs = [IfaceAddr(alias, ipaddress.IPv4Interface(f"{ip}/{prefix}"))
                 for alias, ip, prefix in parse_windows_lines(_powershell(_PS_ADDRS))]
        return routes, addrs
    raise NetDetectError("net_unsupported_os", system=system)


def choose_network(routes: List[Tuple[str, ipaddress.IPv4Address]], addrs: List[IfaceAddr],
                   interface: Optional[str] = None) -> NetInfo:
    """Pick the scan network: the given interface, else the one with the default route."""
    addrs = [a for a in addrs if _usable(a)]
    if interface is None:
        if not routes:
            raise NetDetectError("net_no_route")
        interface = routes[0][0]
    own = [a for a in addrs if a.interface == interface]
    if not own:
        names = ", ".join(sorted({a.interface for a in addrs})) or "none"
        raise NetDetectError("net_no_ipv4", iface=interface, names=names)
    gateways = [gw for name, gw in routes if name == interface]
    chosen = next((a for a in own for gw in gateways if gw in a.iface.network), own[0])
    gateway = next((gw for gw in gateways if gw in chosen.iface.network), None)
    others = tuple(sorted(f"{a.interface} {a.iface.network}" for a in addrs
                          if a.interface != interface and not is_virtual(a.interface)))
    labs = tuple(sorted({a.iface.network for a in addrs if is_virtual(a.interface)}))
    return NetInfo(interface, chosen.iface.ip, chosen.iface.network, gateway, others, labs)


def detect_network(interface: Optional[str] = None) -> NetInfo:
    try:
        routes, addrs = _collect()
        return choose_network(routes, addrs, interface)
    except ValueError as exc:  # malformed address from the OS tools
        raise NetDetectError("net_bad_settings", detail=str(exc)) from None


def lab_networks() -> Tuple[ipaddress.IPv4Network, ...]:
    """Local virtual networks only - used when no real network is up (setup D on one laptop)."""
    try:
        _routes, addrs = _collect()
    except (NetDetectError, ValueError):
        return ()
    return tuple(sorted({a.iface.network for a in addrs if _usable(a) and is_virtual(a.interface)}))


# --------------------------------------------------------------------------
# Wi-Fi name (A10): the team hotspot, matched exactly
# --------------------------------------------------------------------------

HOTSPOT_PREFIX = "RSH-"  # the brief names every team hotspot RSH-<team-number>
TEAM_HOTSPOT = "RSH-NONAME"  # ours; other teams' RSH-… hotspots are not ours, so a prefix is not enough


def team_hotspot() -> str:
    """The exact Wi-Fi name a live scan of the connected network needs.

    NETCHECK_HOTSPOT may name another team hotspot, but only one called RSH-<something>.
    """
    name = os.environ.get("NETCHECK_HOTSPOT", "").strip()
    return name if name.startswith(HOTSPOT_PREFIX) and len(name) > len(HOTSPOT_PREFIX) else TEAM_HOTSPOT


def parse_nmcli_wifi(out: str, interface: str) -> Optional[str]:
    """`nmcli -t -f ACTIVE,SSID,DEVICE dev wifi` -> the active SSID on `interface` (':' is escaped as '\\:')."""
    for line in out.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) == 3 and parts[0] == "yes" and parts[2] == interface:
            return parts[1].replace("\\:", ":").replace("\\\\", "\\") or None
    return None


def parse_networksetup(out: str) -> Optional[str]:
    """macOS `networksetup -getairportnetwork <iface>`; newer macOS may hide the name (-> None)."""
    m = re.match(r"\s*Current Wi-Fi Network:\s*(.+?)\s*$", out)
    return m.group(1) if m else None


def parse_netsh_wlan(out: str, interface: str) -> Optional[str]:
    """Windows `netsh wlan show interfaces`: the SSID of the block whose Name is `interface`."""
    if not out:
        return None
    name = ssid = None
    for line in out.splitlines() + [""]:
        if not line.strip():
            if name == interface and ssid:
                return ssid
            name = ssid = None
            continue
        m = re.match(r"^\s*(Name|SSID)\s*:\s*(.*?)\s*$", line)
        if m:
            if m.group(1) == "Name":
                name = m.group(2)
            else:
                ssid = m.group(2)
    return None


def wifi_ssid(interface: str) -> Optional[str]:
    """Name of the Wi-Fi network on `interface`, or None if not Wi-Fi or it cannot be read."""
    system = platform.system()
    try:
        if system == "Linux":
            return parse_nmcli_wifi(_run(["nmcli", "-t", "-f", "ACTIVE,SSID,DEVICE", "dev", "wifi"]), interface)
        if system == "Darwin":
            return parse_networksetup(_run(["networksetup", "-getairportnetwork", interface]))
        if system == "Windows":
            return parse_netsh_wlan(_run(["netsh", "wlan", "show", "interfaces"]), interface)
    except NetDetectError:
        return None
    return None
