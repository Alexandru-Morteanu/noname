"""Official finding catalog, detection rules and standard score (FR-06, FR-09).

Pure, deterministic code - no LLM, no network, no randomness (NFR-05).
Decisions are made on the *service name nmap reports*, never on the port
number alone, and only for ports in state "open".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from ..core.models import Finding, Host, Port, ScanResult, Service

SEVERITY_POINTS = {"high": 20, "medium": 10, "low": 5, "info": 0}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass(frozen=True)
class CatalogEntry:
    code: str
    severity: str
    meaning: str

    @property
    def points(self) -> int:
        return SEVERITY_POINTS[self.severity]


CATALOG: Dict[str, CatalogEntry] = {
    e.code: e
    for e in (
        CatalogEntry("TELNET_OPEN", "high", "Remote login without encryption"),
        CatalogEntry("RDP_EXPOSED", "high", "Remote desktop reachable"),
        CatalogEntry("VNC_EXPOSED", "high", "Remote screen sharing reachable"),
        CatalogEntry("DB_EXPOSED", "high", "Database reachable from the network"),
        CatalogEntry("CAMERA_STREAM_EXPOSED", "high", "Video stream reachable"),
        CatalogEntry("OUTDATED_SERVICE", "high", "Software version with known security problems"),
        CatalogEntry("FTP_CLEARTEXT", "medium", "File transfer without encryption"),
        CatalogEntry("HTTP_ADMIN_CLEARTEXT", "medium", "Admin page over plain HTTP"),
        CatalogEntry("SMB_EXPOSED", "medium", "Windows file sharing open"),
        CatalogEntry("MQTT_EXPOSED", "medium", "IoT message broker reachable"),
        CatalogEntry("UPNP_EXPOSED", "medium", "Device can open router ports automatically"),
        CatalogEntry("SNMP_EXPOSED", "medium", "Device management protocol reachable"),
        CatalogEntry("PRINTER_RAW_EXPOSED", "low", "Anyone can send jobs to the printer"),
        CatalogEntry("UNKNOWN_DEVICE", "low", "Device that cannot be identified"),
        CatalogEntry("SSH_OPEN", "info", "Encrypted remote login, shown for awareness"),
    )
}

# code -> (service names, required protocol or None for any)
SERVICE_RULES: Tuple[Tuple[str, frozenset, Optional[str]], ...] = (
    ("TELNET_OPEN", frozenset({"telnet"}), None),
    ("RDP_EXPOSED", frozenset({"ms-wbt-server"}), None),
    ("VNC_EXPOSED", frozenset({"vnc"}), None),
    ("DB_EXPOSED", frozenset({"mysql", "postgresql", "redis", "mongodb"}), None),
    ("CAMERA_STREAM_EXPOSED", frozenset({"rtsp"}), None),
    ("FTP_CLEARTEXT", frozenset({"ftp"}), None),
    ("MQTT_EXPOSED", frozenset({"mqtt"}), None),
    ("UPNP_EXPOSED", frozenset({"upnp"}), "udp"),
    ("SNMP_EXPOSED", frozenset({"snmp"}), "udp"),
    ("PRINTER_RAW_EXPOSED", frozenset({"jetdirect"}), None),
    ("SSH_OPEN", frozenset({"ssh"}), None),
)

SMB_SERVICES = frozenset({"microsoft-ds", "netbios-ssn"})
HTTP_ADMIN_KEYWORDS = ("login", "admin", "config", "setup", "router", "settings")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def http_title(port: Port) -> Optional[str]:
    """Page title from the http-title script, or None when there is no real title.

    The structured <elem key="title"> is preferred: the free-text output can be
    e.g. "Did not follow redirect to https://x/login" which is NOT a title.
    """
    script = port.scripts.get("http-title")
    if script is None:
        return None
    if "title" in script.elems:
        return script.elems["title"] or None
    if script.elems:  # e.g. only redirect_url -> page has no title
        return None
    out = script.output
    if not out or out.startswith("Did not follow redirect") or out.startswith("Site doesn't have a title"):
        return None
    return out


def service_name(port: Port) -> str:
    """Service name as nmap reports it, with one known nmap quirk undone.

    nmap's mqtt-subscribe script (run by -sV) overwrites the service name with the
    broker banner, e.g. "mosquitto version 1.6.15". The script answering at all
    proves the port speaks MQTT, so the name is "mqtt".
    """
    name = port.service.name
    if "mqtt-subscribe" in port.scripts or name.startswith("mosquitto"):
        return "mqtt"
    return name


def _version_parts(text: str) -> Optional[List[Optional[int]]]:
    """'8.4p1 Debian' -> [8, 4]; '3.X' -> [3, None]; '' -> None."""
    m = re.match(r"\s*v?((?:\d+|[xX*])(?:\.(?:\d+|[xX*]))*)", text)
    if not m:
        return None
    return [None if c in ("x", "X", "*") else int(c) for c in m.group(1).split(".")]


def _compare(parts: List[Optional[int]], bound: Sequence[int]) -> Optional[int]:
    """-1/0/1 comparing parts with bound on len(bound) components; None if unknown."""
    for i, b in enumerate(bound):
        if i >= len(parts) or parts[i] is None:
            return None
        if parts[i] < b:
            return -1
        if parts[i] > b:
            return 1
    return 0


def _single_version_outdated(product: str, version: str) -> bool:
    parts = _version_parts(version)
    if parts is None:
        return False
    if product.startswith("vsftpd"):
        return parts == [2, 3, 4]
    if product.startswith("openssh"):
        return _compare(parts, (7, 4)) == -1  # below 7.4
    if product.startswith("apache httpd"):
        return _compare(parts, (2, 2)) in (-1, 0)  # 2.2.x or older
    if product.startswith("microsoft iis"):
        return _compare(parts, (7, 5)) in (-1, 0)  # 7.5 or older
    if product.startswith("samba"):
        return _compare(parts, (3,)) in (-1, 0)  # 3.x or older
    return False


def outdated_reason(service: Service) -> Optional[str]:
    """Evidence text if the service is on the official outdated list, else None.

    A version range such as nmap's "3.X - 4.X" is only reported when *every*
    version in the range is outdated - we never claim more than the scan shows.
    """
    product = service.product.lower()
    version = service.version.strip()
    if not product or not version:
        return None
    candidates = [v for v in re.split(r"\s+-\s+", version) if v]
    if candidates and all(_single_version_outdated(product, v) for v in candidates):
        return f"{service.product} {service.version} is on the outdated software list"
    return None


def _pick_smb_port(ports: List[Port]) -> Optional[Port]:
    """One SMB finding per device: port 445 if open, else 139 (else the lowest)."""
    if not ports:
        return None
    by_id = {p.portid: p for p in ports}
    for preferred in (445, 139):
        if preferred in by_id:
            return by_id[preferred]
    return min(ports, key=lambda p: p.portid)


def _service_evidence(port: Port) -> str:
    desc = port.service.describe()
    ev = f"{port.label} open, service '{port.service.name}'"
    if service_name(port) != port.service.name:
        ev += f" (MQTT broker confirmed by nmap's mqtt-subscribe script)"
    return f"{ev} ({desc})" if desc else ev


# --------------------------------------------------------------------------
# classification
# --------------------------------------------------------------------------

def classify_host(host: Host, self_ip: Optional[str] = None) -> List[Finding]:
    found: Dict[Tuple[str, Optional[int]], Finding] = {}

    def add(code: str, port: Optional[Port], evidence: str) -> None:
        key = (code, port.portid if port else None)
        if key in found:
            return
        entry = CATALOG[code]
        found[key] = Finding(
            ip=host.ip,
            port=port.portid if port else None,
            protocol=port.protocol if port else None,
            code=code,
            severity=entry.severity,
            points=entry.points,
            evidence=evidence,
        )

    open_ports = host.open_ports
    smb_anchor = _pick_smb_port([p for p in open_ports if p.service.name in SMB_SERVICES])

    for port in open_ports:
        name = service_name(port)

        for code, names, proto in SERVICE_RULES:
            if name in names and (proto is None or port.protocol == proto):
                add(code, port, _service_evidence(port))

        if name == "http" and port.service.tunnel != "ssl":
            title = http_title(port)
            if title:
                low = title.lower()
                hits = [k for k in HTTP_ADMIN_KEYWORDS if k in low]
                if hits:
                    add(
                        "HTTP_ADMIN_CLEARTEXT",
                        port,
                        f"{port.label} plain HTTP (no SSL), page title '{title}'",
                    )

        reason = outdated_reason(port.service)
        if reason:
            # Reported "in addition to the service's own finding" -> for SMB it
            # sits on the same single per-device port as SMB_EXPOSED.
            anchor = smb_anchor if name in SMB_SERVICES and smb_anchor else port
            add("OUTDATED_SERVICE", anchor, f"{anchor.label}: {reason}")

    if smb_anchor is not None:
        smb_list = ", ".join(
            p.label for p in sorted(open_ports, key=lambda p: p.portid) if p.service.name in SMB_SERVICES
        )
        add("SMB_EXPOSED", smb_anchor, f"Windows file sharing open on {smb_list}")

    # The computer that ran the scan scans itself too, so nmap reports no MAC and no
    # vendor for it (it is reached through the local stack, not over the wire). That is
    # not an "unidentified device" - it is this very laptop - so UNKNOWN_DEVICE is not
    # raised for it. Every *other* MAC-less host still gets the finding (e.g. a gateway
    # or a device behind a router that hides its MAC).
    if open_ports and not host.vendor and not host.hostnames and host.ip != self_ip:
        listed = ", ".join(p.label for p in sorted(open_ports, key=lambda p: (p.protocol, p.portid))[:8])
        add(
            "UNKNOWN_DEVICE",
            None,
            f"no MAC vendor and no hostname, but open ports: {listed}",
        )

    return sorted(found.values(), key=lambda f: f.sort_key)


def classify(scan: ScanResult) -> List[Finding]:
    """All findings of a scan, de-duplicated on (ip, port, code) and sorted."""
    unique: Dict[Tuple[str, Optional[int], str], Finding] = {}
    for host in scan.hosts:
        for f in classify_host(host, scan.self_ip):
            unique.setdefault((f.ip, f.port, f.code), f)
    return sorted(unique.values(), key=lambda f: f.sort_key)


def network_score(findings: List[Finding]) -> int:
    """Standard score: max(0, 100 - sum of points of all findings)."""
    return max(0, 100 - sum(f.points for f in findings))


@dataclass
class Analysis:
    scan: ScanResult
    findings: List[Finding]
    score: int

    def findings_for(self, ip: str) -> List[Finding]:
        return [f for f in self.findings if f.ip == ip]


def analyze(scan: ScanResult) -> Analysis:
    findings = classify(scan)
    return Analysis(scan=scan, findings=findings, score=network_score(findings))
