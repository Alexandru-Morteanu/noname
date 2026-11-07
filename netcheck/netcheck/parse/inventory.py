"""Developer aid: list every distinct service tuple and page title across scan files.

Not part of the scored contract. It helps us spot new service names, states, products,
versions and titles before writing a rule or a trap fixture, so we never widen a rule
by surprise. Reads through the safe parser; a broken file is skipped, never fatal.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import List

from ..analysis.rules import http_title, service_name
from .nmap_xml import ScanFileError, load_scan


@dataclass(frozen=True)
class ServiceRow:
    protocol: str
    state: str
    service: str
    product: str
    version: str
    tunnel: str
    title: str
    count: int


def collect(path: Path, pattern: str = "*.xml") -> List[ServiceRow]:
    files = [path] if path.is_file() else sorted(
        p for p in path.iterdir()
        if p.is_file() and not p.name.startswith(".") and p.suffix.lower() == ".xml"
    )
    counter: Counter = Counter()
    for p in files:
        try:
            scan = load_scan(p)
        except (ScanFileError, OSError):
            continue  # a damaged file is not interesting for an inventory
        for host in scan.hosts:
            for port in host.ports:
                counter[(
                    port.protocol,
                    port.state,
                    service_name(port),
                    port.service.product,
                    port.service.version,
                    port.service.tunnel,
                    http_title(port) or "",
                )] += 1
    rows = [ServiceRow(*key, count=n) for key, n in counter.items()]
    # Deterministic order: open ports first, then by service, product, version.
    rows.sort(key=lambda r: (r.state != "open", r.service, r.product, r.version, r.protocol))
    return rows
