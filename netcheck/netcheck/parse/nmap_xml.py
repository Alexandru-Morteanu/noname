"""Safe loader for nmap XML files (FR-05, NFR-03).

Every scan file is treated as hostile input:
  * size limit before anything is parsed,
  * a first expat pass that refuses entity declarations, external entities
    and external DTDs (no XXE, no "billion laughs"),
  * every text value is cleaned of control characters and length-limited.
Works fully offline.
"""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional, Union
from xml.parsers import expat

from ..core.models import Host, Port, ScanResult, Script, Service
from ..core.textutil import clean

MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB is far above any /24 scan


class ScanFileError(Exception):
    """The file cannot be used as a scan (unreadable, not XML, not nmap, unsafe)."""


def load_scan(path: Union[str, Path]) -> ScanResult:
    p = Path(path)
    if not p.is_file():
        raise ScanFileError("file not found or not a regular file")
    try:
        with p.open("rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ScanFileError(f"cannot read file ({exc.strerror})") from None
    return parse_scan_bytes(data, name=p.name)


def parse_scan_bytes(data: bytes, name: str = "<memory>") -> ScanResult:
    if not data.strip():
        raise ScanFileError("file is empty")
    if len(data) > MAX_FILE_BYTES:
        raise ScanFileError(f"file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    _guard(data)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:  # pragma: no cover - the guard already parsed it
        raise ScanFileError(f"not valid XML ({exc})") from None
    return _build(root, name)


def _guard(data: bytes) -> None:
    """Well-formedness check that forbids every DTD feature nmap never uses."""

    def no_entities(*_args):
        raise ScanFileError("file declares XML entities - refused for safety")

    def no_external(*_args):
        raise ScanFileError("file references external XML resources - refused for safety")

    def doctype(_name, system_id, public_id, _has_internal_subset):
        if system_id or public_id:
            no_external()

    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.EntityDeclHandler = no_entities
    parser.UnparsedEntityDeclHandler = no_entities
    parser.ExternalEntityRefHandler = no_external
    parser.StartDoctypeDeclHandler = doctype
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        reason = expat.ErrorString(exc.code)
        raise ScanFileError(
            f"not valid XML - {reason} at line {exc.lineno} (file truncated or damaged?)"
        ) from None


def _build(root: ET.Element, name: str) -> ScanResult:
    if root.tag != "nmaprun":
        raise ScanFileError(f"not an nmap XML file (root element is <{clean(root.tag, 40)}>)")

    start: Optional[int] = None
    try:
        start = int(root.get("start", ""))
    except ValueError:
        start = None

    hosts = []
    for h in root.findall("host"):
        host = _build_host(h)
        if host is not None:
            hosts.append(host)
    return ScanResult(
        file=name,
        hosts=hosts,
        nmap_args=clean(root.get("args")),
        nmap_version=clean(root.get("version"), 20),
        start=start,
    )


def _build_host(h: ET.Element) -> Optional[Host]:
    status = h.find("status")
    if status is not None and status.get("state", "up") != "up":
        return None

    ipv4 = ipv6 = mac = vendor = None
    for a in h.findall("address"):
        kind = a.get("addrtype")
        addr = (a.get("addr") or "").strip()
        if kind == "ipv4" and ipv4 is None:
            ipv4 = addr
        elif kind == "ipv6" and ipv6 is None:
            ipv6 = addr
        elif kind == "mac" and mac is None:
            mac = clean(addr, 40) or None
            vendor = clean(a.get("vendor")) or None
    ip = ipv4 or ipv6
    if not ip:
        return None  # nothing we could report a finding against
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise ScanFileError(f"invalid IP address in host entry: {clean(ip, 60)!r}") from None

    hostnames = []
    for hn in h.findall("hostnames/hostname"):
        value = clean(hn.get("name"), 120)
        if value and value not in hostnames:
            hostnames.append(value)

    ports = [_build_port(p) for p in h.findall("ports/port")]
    return Host(ip=ip, mac=mac, vendor=vendor, hostnames=hostnames, ports=ports)


def _build_port(p: ET.Element) -> Port:
    try:
        portid = int(p.get("portid", ""))
    except ValueError:
        raise ScanFileError(f"invalid port number {clean(p.get('portid'), 20)!r}") from None
    if not 0 <= portid <= 65535:
        raise ScanFileError(f"port number out of range: {portid}")

    st = p.find("state")
    state = clean(st.get("state") if st is not None else "", 30).lower()

    s = p.find("service")
    if s is not None:
        service = Service(
            name=clean(s.get("name"), 60).lower(),
            product=clean(s.get("product")),
            version=clean(s.get("version"), 80),
            extrainfo=clean(s.get("extrainfo")),
            tunnel=clean(s.get("tunnel"), 20).lower(),
            method=clean(s.get("method"), 20),
            conf=clean(s.get("conf"), 5),
        )
    else:
        service = Service()

    scripts = {}
    for sc in p.findall("script"):
        sid = clean(sc.get("id"), 60)
        if not sid or sid in scripts:
            continue
        elems = {}
        for e in sc.findall("elem"):  # top-level elems only
            key = clean(e.get("key"), 60)
            if key and key not in elems:
                elems[key] = clean(e.text or "")
        scripts[sid] = Script(id=sid, output=clean(sc.get("output")), elems=elems)

    return Port(
        protocol=clean(p.get("protocol"), 10).lower(),
        portid=portid,
        state=state,
        service=service,
        scripts=scripts,
    )
