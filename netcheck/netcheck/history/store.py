"""FR-10 scan history and FR-13 change alerts.

Privacy (NFR-02): history lives only on this computer ($NETCHECK_HOME, default ~/.netcheck),
files are owner-only, MAC addresses are stored masked, and `clear_history()` deletes it all.
Devices are matched between scans by IP address (MACs may be randomised by phones).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

from ..parse.devices import guess_device_type, mask_mac
from ..core.models import ip_sort_key
from ..analysis.rules import Analysis

SCHEMA = 1


class HistoryError(Exception):
    pass


def netcheck_home() -> Path:
    return Path(os.environ.get("NETCHECK_HOME") or Path.home() / ".netcheck")


def history_dir() -> Path:
    return netcheck_home() / "history"


def scans_dir() -> Path:
    return netcheck_home() / "scans"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def network_of(analysis: Analysis) -> str:
    """The scanned range from the nmap command line, e.g. '192.168.1.0/24'."""
    for token in reversed(analysis.scan.nmap_args.split()):
        try:
            return str(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return "default"


def snapshot(analysis: Analysis, sha256: str, network: Optional[str] = None, gateway: Optional[str] = None) -> dict:
    """Compact, privacy-friendly record of one scan (no raw MACs)."""
    scan = analysis.scan
    hosts = []
    for h in sorted(scan.hosts, key=lambda h: h.sort_key):
        hosts.append({
            "ip": h.ip,
            "mac_masked": mask_mac(h.mac),
            "vendor": h.vendor,
            "hostname": h.hostname,
            "device_type": guess_device_type(h, gateway),
            "open_ports": [
                {"protocol": p.protocol, "port": p.portid, "service": p.service.name,
                 "product": p.service.product, "version": p.service.version}
                for p in sorted(h.open_ports, key=lambda p: (p.protocol, p.portid))
            ],
        })
    scanned_at = scan.start or int(time.time())
    return {
        "schema": SCHEMA,
        "id": f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(scanned_at))}-{sha256[:8]}",
        "network": network or network_of(analysis),
        "file": scan.file,
        "sha256": sha256,
        "scanned_at": scanned_at,
        "imported_at": int(time.time()),
        "score": analysis.score,
        "hosts": hosts,
        "findings": [
            {"ip": f.ip, "port": f.port, "code": f.code, "severity": f.severity, "points": f.points}
            for f in analysis.findings
        ],
    }


# --------------------------------------------------------------------------
# storage
# --------------------------------------------------------------------------

def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _order(rec: dict):
    return (rec.get("scanned_at", 0), rec.get("imported_at", 0), rec.get("id", ""))


def load_all(network: Optional[str] = None, include_device_only: bool = False) -> List[dict]:
    d = history_dir()
    if not d.is_dir():
        return []
    records = []
    for p in d.glob("*.json"):
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue  # skip damaged entries, never crash
        if isinstance(rec, dict) and rec.get("schema") == SCHEMA:
            if not include_device_only and rec.get("device_only"):
                continue  # device-only recheck records never join network diffs/trends/alerts
            if network is None or rec.get("network") == network:
                records.append(rec)
    return sorted(records, key=_order)


def add_record(record: dict) -> Tuple[dict, bool]:
    """Store a snapshot. Returns (stored record, added?) - the same file twice is stored once."""
    for rec in load_all():
        if rec.get("sha256") == record["sha256"] and rec.get("network") == record["network"]:
            return rec, False
    _private_dir(netcheck_home())
    _write_json(_private_dir(history_dir()) / f"{record['id']}.json", record)
    return record, True


def previous_of(record: dict) -> Optional[dict]:
    """The scan of the same network just before this one."""
    earlier = [r for r in load_all(record["network"]) if _order(r) < _order(record) and r["id"] != record["id"]]
    return earlier[-1] if earlier else None


def latest_network() -> Optional[str]:
    records = load_all()
    return records[-1]["network"] if records else None


def find_record(ref: str, network: Optional[str] = None) -> dict:
    """By number from `history list` (1 = oldest) or by id / id prefix."""
    records = load_all(network)
    if ref.isdigit() and 1 <= int(ref) <= len(records):
        return records[int(ref) - 1]
    matches = [r for r in records if r["id"].startswith(ref)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise HistoryError(f"no scan '{ref}' in the history")
    raise HistoryError(f"'{ref}' matches {len(matches)} scans - use a longer id")


def clear_history() -> int:
    """Delete every history record and every saved live scan. Returns the number of files deleted.

    Only files netcheck created are touched (never the whole NETCHECK_HOME folder).
    """
    removed = 0
    targets = list(history_dir().glob("*.json")) + list(history_dir().glob("*.tmp")) if history_dir().is_dir() else []
    if scans_dir().is_dir():
        targets += list(scans_dir().glob("scan_*.xml"))
    for p in targets:
        try:
            p.unlink()
            removed += 1
        except OSError:
            pass
    return removed


# --------------------------------------------------------------------------
# differences (FR-10) and alerts (FR-13)
# --------------------------------------------------------------------------

@dataclass
class Diff:
    old: dict
    new: dict
    resolved: List[dict] = field(default_factory=list)
    new_findings: List[dict] = field(default_factory=list)
    new_devices: List[dict] = field(default_factory=list)
    removed_devices: List[dict] = field(default_factory=list)
    opened_ports: List[dict] = field(default_factory=list)  # {ip, protocol, port, service}
    closed_ports: List[dict] = field(default_factory=list)

    @property
    def score_delta(self) -> int:
        return self.new["score"] - self.old["score"]

    @property
    def alerts(self) -> List[Tuple[str, str]]:
        """FR-13: ('device'|'port', description) for every new device or newly opened port."""
        out = [("device", describe_host(h)) for h in self.new_devices]
        out += [("port", describe_port(p)) for p in self.opened_ports]
        return out

    def as_dict(self) -> dict:
        return {
            "old": {k: self.old[k] for k in ("id", "file", "scanned_at", "score")},
            "new": {k: self.new[k] for k in ("id", "file", "scanned_at", "score")},
            "score_delta": self.score_delta,
            "resolved_findings": self.resolved,
            "new_findings": self.new_findings,
            "new_devices": self.new_devices,
            "removed_devices": self.removed_devices,
            "opened_ports": self.opened_ports,
            "closed_ports": self.closed_ports,
            "alerts": [{"type": k, "what": w} for k, w in self.alerts],
        }


def describe_host(h: dict) -> str:
    name = h.get("hostname") or h.get("vendor") or "?"
    ports = ", ".join(f"{p['protocol']}/{p['port']}" for p in h.get("open_ports", []))
    return f"{h['ip']} ({name})" + (f" - open: {ports}" if ports else "")


def describe_port(p: dict) -> str:
    return f"{p['ip']} {p['protocol']}/{p['port']}" + (f" ({p['service']})" if p.get("service") else "")


def _fkey(f: dict):
    return (f["ip"], f["port"], f["code"])


def _fsort(f: dict):
    return (ip_sort_key(f["ip"]), f["port"] is None, f["port"] or 0, f["code"])


@dataclass
class RecheckResult:
    """Innovation ('I fixed it, with proof'): one device rescanned and compared with the
    same device in an earlier full scan. It is advisory only - it never changes the
    network score, the trend or the alerts, and never makes other devices look removed."""
    ip: str
    before: Optional[dict]          # the device snapshot in the baseline, or None (new device)
    after: dict                     # the device snapshot now
    resolved: List[dict] = field(default_factory=list)   # findings gone on this device
    still_open: List[dict] = field(default_factory=list)  # findings still present
    new_findings: List[dict] = field(default_factory=list)
    baseline_id: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "ip": self.ip,
            "baseline_id": self.baseline_id,
            "resolved": self.resolved,
            "still_open": self.still_open,
            "new_findings": self.new_findings,
            "before": self.before,
            "after": self.after,
        }


def _host_of(record: dict, ip: str) -> Optional[dict]:
    return next((h for h in record.get("hosts", []) if h["ip"] == ip), None)


def _findings_of(record: dict, ip: str) -> List[dict]:
    return [f for f in record.get("findings", []) if f["ip"] == ip]


def recheck_against(ip: str, device_analysis: Analysis, baseline: Optional[dict]) -> RecheckResult:
    """Compare one freshly scanned device with the same IP in an earlier full scan.

    `device_analysis` is the analysis of a /32 rescan (one host). The network score of
    that tiny scan is meaningless here and deliberately ignored.
    """
    after_host = next((h for h in device_analysis.scan.hosts if h.ip == ip), None)
    after_snapshot = {
        "ip": ip,
        "open_ports": [] if after_host is None else [
            {"protocol": p.protocol, "port": p.portid, "service": p.service.name}
            for p in sorted(after_host.open_ports, key=lambda p: (p.protocol, p.portid))
        ],
    }
    now = {(f.ip, f.port, f.code): {"ip": f.ip, "port": f.port, "code": f.code,
                                    "severity": f.severity, "points": f.points}
           for f in device_analysis.findings_for(ip)}

    before_host = _host_of(baseline, ip) if baseline else None
    before = {_fkey(f): f for f in (_findings_of(baseline, ip) if baseline else [])}

    resolved = sorted((f for k, f in before.items() if k not in now), key=_fsort)
    still_open = sorted((f for k, f in now.items() if k in before), key=_fsort)
    new_findings = sorted((f for k, f in now.items() if k not in before), key=_fsort)
    return RecheckResult(
        ip=ip, before=before_host, after=after_snapshot,
        resolved=resolved, still_open=still_open, new_findings=new_findings,
        baseline_id=baseline["id"] if baseline else None,
    )


def latest_full_scan(network: Optional[str] = None) -> Optional[dict]:
    """The most recent full-network scan (device-only recheck records are excluded by load_all)."""
    full = load_all(network)
    return full[-1] if full else None


def save_recheck(result: RecheckResult, network: str) -> dict:
    """Store a device-only record. It is tagged so it never participates in network
    diffs, trends or alerts (load_all keeps it, callers filter on `device_only`)."""
    scanned_at = int(time.time())
    record = {
        "schema": SCHEMA,
        "id": f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(scanned_at))}-recheck-{result.ip.replace('.', '-')}",
        "network": network,
        "device_only": True,
        "ip": result.ip,
        "scanned_at": scanned_at,
        "imported_at": scanned_at,
        "baseline_id": result.baseline_id,
        "recheck": result.as_dict(),
    }
    _private_dir(netcheck_home())
    _write_json(_private_dir(history_dir()) / f"{record['id']}.json", record)
    return record


def diff(old: dict, new: dict) -> Diff:
    d = Diff(old=old, new=new)
    old_f = {_fkey(f): f for f in old["findings"]}
    new_f = {_fkey(f): f for f in new["findings"]}
    d.resolved = sorted((f for k, f in old_f.items() if k not in new_f), key=_fsort)
    d.new_findings = sorted((f for k, f in new_f.items() if k not in old_f), key=_fsort)

    old_h = {h["ip"]: h for h in old["hosts"]}
    new_h = {h["ip"]: h for h in new["hosts"]}
    d.new_devices = [new_h[ip] for ip in sorted(new_h.keys() - old_h.keys(), key=ip_sort_key)]
    d.removed_devices = [old_h[ip] for ip in sorted(old_h.keys() - new_h.keys(), key=ip_sort_key)]

    for ip in sorted(old_h.keys() & new_h.keys(), key=ip_sort_key):
        before = {(p["protocol"], p["port"]): p for p in old_h[ip]["open_ports"]}
        after = {(p["protocol"], p["port"]): p for p in new_h[ip]["open_ports"]}
        for key in sorted(after.keys() - before.keys()):
            d.opened_ports.append({"ip": ip, "protocol": key[0], "port": key[1], "service": after[key]["service"]})
        for key in sorted(before.keys() - after.keys()):
            d.closed_ports.append({"ip": ip, "protocol": key[0], "port": key[1], "service": before[key]["service"]})
    return d
