"""I4-b: "Why do we say this?" - every finding traced back to the scan, in plain words.

For one finding, `why()` returns the exact scan entries the rule looked at (port, state,
service, product, version, title) and each condition of the catalog rule with the value
the scan had, so a user or a juror can check the claim themselves. It reads the same
helpers the rules use (`service_name`, `http_title`, `outdated_reason`), so it can never
tell a different story than the rule that fired. Scan text is returned as data; the UI
escapes it like any other scan text.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from ..core.models import Finding, Host, Port, ScanResult
from ..explain.i18n import t
from ..parse.devices import mask_mac
from .rules import (CATALOG, HTTP_ADMIN_KEYWORDS, SERVICE_RULES, SMB_SERVICES, _pick_smb_port, http_title,
                    outdated_reason, service_name)

# product prefix (lower case) -> i18n key of the outdated limit, in the rule's order
OUTDATED_LIMITS = (("vsftpd", "why_limit_vsftpd"), ("openssh", "why_limit_openssh"),
                   ("apache httpd", "why_limit_apache"), ("microsoft iis", "why_limit_iis"),
                   ("samba", "why_limit_samba"))


class WhyError(LookupError):
    """The finding does not belong to this scan."""


def _entry(port: Port) -> Dict[str, object]:
    return {
        "protocol": port.protocol,
        "port": port.portid,
        "state": port.state,
        "service": port.service.name,
        "product": port.service.product,
        "version": port.service.version,
        "tunnel": port.service.tunnel,
        "title": http_title(port),
    }


def _check(lang: str, key: str, ok: bool = True, **values) -> Dict[str, object]:
    return {"ok": ok, "text": t(key, lang, **values)}


def _limit(product: str, lang: str) -> str:
    low = product.lower()
    return next((t(key, lang) for prefix, key in OUTDATED_LIMITS if low.startswith(prefix)), "")


def _port_checks(port: Port, code: str, lang: str) -> List[Dict[str, object]]:
    checks = [_check(lang, "why_state", port.is_open, label=port.label, state=port.state)]
    name = service_name(port)
    if code == "HTTP_ADMIN_CLEARTEXT":
        title = http_title(port) or ""
        hits = [k for k in HTTP_ADMIN_KEYWORDS if k in title.lower()]
        checks += [
            _check(lang, "why_name", name == "http", name=name, expected="http"),
            _check(lang, "why_no_ssl", port.service.tunnel != "ssl"),
            _check(lang, "why_title", bool(hits), title=title, words=", ".join(hits)),
        ]
    elif code == "OUTDATED_SERVICE":
        svc = port.service
        checks.append(_check(lang, "why_version", bool(outdated_reason(svc)), product=svc.product,
                             version=svc.version, limit=_limit(svc.product, lang)))
    elif code == "SMB_EXPOSED":
        checks.append(_check(lang, "why_name", name in SMB_SERVICES, name=name,
                             expected=" / ".join(sorted(SMB_SERVICES))))
    else:
        names, proto = next((n, p) for c, n, p in SERVICE_RULES if c == code)
        checks.append(_check(lang, "why_name", name in names, name=name, expected=" / ".join(sorted(names))))
        if proto:
            checks.append(_check(lang, "why_protocol", port.protocol == proto, protocol=port.protocol, expected=proto))
    return checks


def why(finding: Finding, scan: ScanResult, lang: str = "en") -> Dict[str, object]:
    """The evidence for one finding of `analyze(scan)`.

    Returns {code, ip, port, protocol, severity, points, rule, device, entries, checks}:
    `rule` is the catalog rule in plain words, `entries` the scan lines it looked at,
    `checks` each condition with the value the scan had ({"ok": bool, "text": str}).
    Every check of a reported finding is ok; a failing one would be a bug.
    """
    host: Optional[Host] = next((h for h in scan.hosts if h.ip == finding.ip), None)
    if host is None or finding.code not in CATALOG:
        raise WhyError(f"{finding.ip} / {finding.code} is not in scan {scan.file}")
    code = finding.code
    smb_ports = [p for p in host.open_ports if p.service.name in SMB_SERVICES]

    if code == "UNKNOWN_DEVICE":
        ports = sorted(host.open_ports, key=lambda p: (p.protocol, p.portid))
        checks = [
            _check(lang, "why_no_vendor", not host.vendor,
                   mac=mask_mac(host.mac) if host.mac else t("why_none", lang)),
            _check(lang, "why_no_hostname", not host.hostnames),
            _check(lang, "why_open_ports", bool(ports), count=len(ports)),
        ]
    else:
        port = next((p for p in host.ports if p.portid == finding.port and p.protocol == finding.protocol), None)
        if port is None:
            raise WhyError(f"{finding.where} / {code} is not in scan {scan.file}")
        ports = [port]
        if code == "SMB_EXPOSED" or (code == "OUTDATED_SERVICE" and service_name(port) in SMB_SERVICES):
            # one SMB row per device: show every SMB port and why this one carries the row
            ports = sorted(smb_ports, key=lambda p: p.portid)
            if code == "OUTDATED_SERVICE":
                ports = [p for p in ports if outdated_reason(p.service)] or ports
        checks = []
        for p in ports:
            checks += _port_checks(p, code, lang)
        if code == "SMB_EXPOSED" or len(smb_ports) > 1 and port in smb_ports:
            anchor = _pick_smb_port(smb_ports)
            checks.append(_check(lang, "why_smb_one", anchor is port, label=port.label))

    return {
        "code": code,
        "ip": finding.ip,
        "port": finding.port,
        "protocol": finding.protocol,
        "severity": finding.severity,
        "points": finding.points,
        "rule": t(f"why_rule_{code}", lang),
        "device": {"ip": host.ip, "vendor": host.vendor, "hostname": host.hostname,
                   "mac_masked": mask_mac(host.mac) if host.mac else None},
        "entries": [_entry(p) for p in ports],
        "checks": checks,
    }
