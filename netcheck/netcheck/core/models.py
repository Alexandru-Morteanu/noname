"""Plain data objects shared by the parser, the rules and the CLI."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class Service:
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    method: str = ""
    conf: str = ""

    def describe(self) -> str:
        """Human readable 'product version (extrainfo)'."""
        parts = [p for p in (self.product, self.version) if p]
        text = " ".join(parts)
        if self.extrainfo:
            text = f"{text} ({self.extrainfo})" if text else self.extrainfo
        return text


@dataclass(frozen=True)
class Script:
    id: str
    output: str
    elems: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Port:
    protocol: str
    portid: int
    state: str
    service: Service
    scripts: Dict[str, Script] = field(default_factory=dict)

    @property
    def is_open(self) -> bool:
        # Catalog rule: report only for ports in state "open" (not open|filtered).
        return self.state == "open"

    @property
    def label(self) -> str:
        return f"{self.protocol}/{self.portid}"


@dataclass
class Host:
    ip: str
    mac: Optional[str]
    vendor: Optional[str]
    hostnames: List[str]
    ports: List[Port]

    @property
    def hostname(self) -> Optional[str]:
        return self.hostnames[0] if self.hostnames else None

    @property
    def open_ports(self) -> List[Port]:
        return [p for p in self.ports if p.is_open]

    @property
    def sort_key(self):
        return ip_sort_key(self.ip)


@dataclass
class ScanResult:
    file: str
    hosts: List[Host]
    nmap_args: str = ""
    nmap_version: str = ""
    start: Optional[int] = None
    self_ip: Optional[str] = None  # the IP of the computer that ran the scan (it scans itself too)


@dataclass(frozen=True)
class Finding:
    ip: str
    port: Optional[int]
    protocol: Optional[str]
    code: str
    severity: str
    points: int
    evidence: str

    @property
    def sort_key(self):
        return (ip_sort_key(self.ip), self.port is None, self.port or 0, self.code)

    @property
    def where(self) -> str:
        return f"{self.ip}:{self.port}" if self.port is not None else self.ip


def ip_sort_key(ip: str):
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (99, 0)
