"""Make a copy of a scan file that is safe to commit (NFR-02, NFR-10).

Our own lab scans go into the repo as fixtures, but raw nmap XML holds real MAC
addresses and hostnames. The copy keeps everything the rules look at - IPs, ports,
services, versions, titles, MAC *vendors*, and whether a host has a hostname - so the
findings and the score stay exactly the same; sanitize() checks that before it returns.

  * MAC addresses keep only what is public: the manufacturer part (OUI) of a normal
    MAC, or just the first byte of a random one (so it still reads as "random");
    the rest becomes 00. This applies to every MAC anywhere in the file.
  * Hostnames become device-1, device-2, ... (the same name -> the same pseudonym),
    in <hostname>, in the service "hostname" attribute and anywhere else they appear.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Tuple, Union

from .nmap_xml import ScanFileError, parse_scan_bytes
from ..analysis.rules import analyze

_MAC_ANYWHERE = re.compile(r"\b([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})\2[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}\b")


class SanitizeError(Exception):
    pass


def _mask_mac(m: re.Match) -> str:
    first, sep, second, third = m.group(1), m.group(2), m.group(3), m.group(4)
    if int(first, 16) & 0x02:  # locally administered = random: no manufacturer to keep
        kept = [first.upper(), "00", "00"]
    else:
        kept = [first.upper(), second.upper(), third.upper()]
    return sep.join(kept + ["00", "00", "00"])


def _summary(data: bytes) -> Tuple[tuple, int]:
    a = analyze(parse_scan_bytes(data, "check.xml"))
    return tuple((f.ip, f.port, f.code) for f in a.findings), a.score


def sanitize_bytes(data: bytes) -> Tuple[bytes, int, int]:
    """(sanitized XML, number of MACs masked, number of hostnames replaced)."""
    before = _summary(data)  # also refuses unsafe or unreadable files (same guard as the analyzer)
    root = ET.fromstring(data)

    names: Dict[str, str] = {}

    def pseudonym(name: str) -> str:
        if name not in names:
            names[name] = f"device-{len(names) + 1}"
        return names[name]

    for hn in root.iter("hostname"):
        if hn.get("name"):
            hn.set("name", pseudonym(hn.get("name")))
    for svc in root.iter("service"):
        if svc.get("hostname"):
            svc.set("hostname", pseudonym(svc.get("hostname")))

    macs = 0
    # whole names only (not inside other words), longer names first
    known = [(re.compile(r"(?<![\w.-])" + re.escape(n) + r"(?![\w.-])"), names[n])
             for n in sorted(names, key=len, reverse=True)]

    def scrub(text: str) -> str:
        nonlocal macs
        text, n = _MAC_ANYWHERE.subn(_mask_mac, text)
        macs += n
        for pattern, replacement in known:
            text = pattern.sub(replacement, text)
        return text

    for el in root.iter():
        for key, value in el.attrib.items():
            if key == "name" and el.tag == "hostname":
                continue
            el.set(key, scrub(value))
        if el.text:
            el.text = scrub(el.text)
        if el.tail:
            el.tail = scrub(el.tail)

    out = b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8")
    if _summary(out) != before:
        raise SanitizeError("the sanitized copy would change the findings - nothing written")
    return out, macs, len(names)


def sanitize_file(src: Union[str, Path], dst: Union[str, Path]) -> Tuple[int, int]:
    src, dst = Path(src), Path(dst)
    if src.resolve() == dst.resolve():
        raise SanitizeError("the output must be a new file, not the original scan")
    if dst.exists():
        raise SanitizeError(f"{dst} already exists - choose another name")
    try:
        data = src.read_bytes()
    except OSError as exc:
        raise SanitizeError(f"cannot read {src.name} ({exc.strerror})") from None
    try:
        out, macs, hosts = sanitize_bytes(data)
    except ScanFileError as exc:
        raise SanitizeError(f"{src.name} cannot be used: {exc}") from None
    dst.write_bytes(out)
    return macs, hosts
