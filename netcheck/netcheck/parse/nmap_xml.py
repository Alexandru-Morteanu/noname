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

from ..core.errors import LocalizedError
from ..core.models import Host, Port, ScanResult, Script, Service
from ..core.textutil import clean

MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB is far above any /24 scan
MAX_ARGS_CHARS = 16000  # nmap's command line: our live scans list ~1000 ports (about 4000 characters)


class ScanFileError(LocalizedError):
    """The file cannot be used as a scan (unreadable, not XML, not nmap, unsafe); message in EN and RO."""


def load_scan(path: Union[str, Path]) -> ScanResult:
    p = Path(path)
    if not p.is_file():
        raise ScanFileError("file_missing")
    try:
        with p.open("rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ScanFileError("file_unreadable", detail=exc.strerror) from None
    return parse_scan_bytes(data, name=p.name)


def parse_scan_bytes(data: bytes, name: str = "<memory>") -> ScanResult:
    if not data.strip():
        raise ScanFileError("file_empty")
    if len(data) > MAX_FILE_BYTES:
        raise ScanFileError("file_too_big", mb=MAX_FILE_BYTES // (1024 * 1024))
    _guard(data)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:  # pragma: no cover - the guard already parsed it
        raise ScanFileError("file_not_xml", detail=str(exc)) from None
    return _build(root, name)


def _guard(data: bytes) -> None:
    """Well-formedness check that forbids every DTD feature nmap never uses."""

    def no_entities(*_args):
        raise ScanFileError("file_entities")

    def no_external(*_args):
        raise ScanFileError("file_external")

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
        raise ScanFileError("file_broken_xml", reason=reason, line=exc.lineno) from None


def _build(root: ET.Element, name: str) -> ScanResult:
    if root.tag != "nmaprun":
        raise ScanFileError("file_not_nmap", tag=clean(root.tag, 40))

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
        nmap_args=clean(root.get("args"), MAX_ARGS_CHARS),  # the target comes last, after ~1000 ports
        nmap_version=clean(root.get("version"), 20),
        start=start,
        self_ip=_self_ip(root.get("netcheck_self")),
    )


def _self_ip(value: Optional[str]) -> Optional[str]:
    """netcheck writes its own IP onto <nmaprun netcheck_self="..."> at scan time, so the
    offline analysis can recognise the host that ran the scan (it scans itself too). Ignore
    anything that is not a valid IP address (a hand-edited or foreign file)."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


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
        raise ScanFileError("file_bad_ip", value=repr(clean(ip, 60))) from None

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
        raise ScanFileError("file_bad_port", value=repr(clean(p.get('portid'), 20))) from None
    if not 0 <= portid <= 65535:
        raise ScanFileError("file_port_range", port=portid)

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
