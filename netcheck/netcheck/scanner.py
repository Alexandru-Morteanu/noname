"""FR-04 live scan through nmap (top 1000 TCP ports + UDP 53,123,161,1900,5353).

Least privilege (NFR-04): only the nmap process itself gets root (via sudo);
netcheck, the analyser and the file it writes stay unprivileged.
The scope guardrail (scope.py) must be checked by the caller BEFORE run_scan.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Optional

UDP_PORTS = "53,123,161,1900,5353"
MAX_RATE = 100  # packets/second - rules-of-engagement guideline
SCAN_TIMEOUT_S = 30 * 60

_PORT_LIST = re.compile(r"^[0-9,\-]+$")
_IFACE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,63}$")
_SERVICES_FILES = (
    "/opt/homebrew/share/nmap/nmap-services",
    "/usr/local/share/nmap/nmap-services",
    "/usr/share/nmap/nmap-services",
    r"C:\Program Files (x86)\Nmap\nmap-services",
    r"C:\Program Files\Nmap\nmap-services",
)


class ScanError(Exception):
    pass


# Catalog services whose usual ports are NOT in nmap's top-1000 TCP list
# (FR-04 says "at least the top 1,000", so we add them):
# 1883 MQTT, 6379/6380 Redis, 27017 MongoDB, 8554 RTSP (alt), 5901 VNC :1, 2121 FTP (alt).
EXTRA_TCP_PORTS = (1883, 2121, 5901, 6379, 6380, 8554, 27017)


def find_nmap() -> str:
    exe = shutil.which("nmap")
    if exe is None:
        raise ScanError("nmap is not installed (macOS: brew install nmap | Linux: apt install nmap | Windows: nmap.org)")
    return exe


def _expand(ports: str) -> set:
    out = set()
    for part in ports.strip(",").split(","):
        if part:
            lo, _, hi = part.partition("-")
            out.update(range(int(lo), int(hi or lo) + 1))
    return out


def _compact(ports: set) -> str:
    """{1,2,3,5} -> '1-3,5'."""
    ranges, start, prev = [], None, None
    for p in sorted(ports):
        if start is not None and p == prev + 1:
            prev = p
            continue
        if start is not None:
            ranges.append(f"{start}-{prev}" if prev != start else str(start))
        start = prev = p
    if start is not None:
        ranges.append(f"{start}-{prev}" if prev != start else str(start))
    return ",".join(ranges)


def with_extra_ports(tcp_ports: str) -> str:
    """Top-1000 list plus the catalog ports nmap's top-1000 misses (EXTRA_TCP_PORTS)."""
    if not _PORT_LIST.match(tcp_ports):
        raise ScanError("invalid TCP port list")
    return _compact(_expand(tcp_ports) | set(EXTRA_TCP_PORTS))


def top_tcp_ports(nmap: str) -> str:
    """nmap's own top-1000 TCP list (same list as a default `nmap -sS`) + EXTRA_TCP_PORTS."""
    try:
        res = subprocess.run(
            [nmap, "-sT", "--top-ports", "1000", "-oX", "-"], capture_output=True, text=True, timeout=30
        )
        m = re.search(r'<scaninfo[^>]*protocol="tcp"[^>]*services="([0-9,\-]+)"', res.stdout)
        if m and _PORT_LIST.match(m.group(1)):
            return with_extra_ports(m.group(1))
    except (OSError, subprocess.SubprocessError):
        pass
    # fallback: read nmap-services and sort by open-frequency
    for path in _SERVICES_FILES:
        if os.path.isfile(path):
            entries = []
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 3 and parts[1].endswith("/tcp"):
                        try:
                            entries.append((float(parts[2]), int(parts[1].split("/")[0])))
                        except ValueError:
                            continue
            top = sorted(p for _f, p in sorted(entries, reverse=True)[:1000])
            if top:
                return with_extra_ports(",".join(str(p) for p in top))
    raise ScanError("could not determine nmap's top-1000 TCP port list")


def build_command(nmap: str, target: ipaddress.IPv4Network, tcp_ports: str, rate: int,
                  interface: Optional[str] = None,
                  exclude: Optional[ipaddress.IPv4Address] = None) -> List[str]:
    if not _PORT_LIST.match(tcp_ports):
        raise ScanError("invalid TCP port list")
    rate = max(1, min(int(rate), MAX_RATE))
    cmd = [
        nmap, "-sS", "-sU", "-sV",
        "--script", "http-title",
        "-p", f"T:{tcp_ports},U:{UDP_PORTS}",
        "--max-rate", str(rate),
    ]
    if interface:
        if not _IFACE_NAME.match(interface):
            raise ScanError("invalid interface name")
        cmd += ["-e", interface]  # send only through the hotspot interface
    if exclude is not None and exclude in target:
        # the scanner itself: nmap reports no MAC for it, so it would show up as UNKNOWN_DEVICE
        cmd += ["--exclude", str(ipaddress.IPv4Address(exclude))]
    cmd += ["-oX", "-", str(target)]
    if os.name == "posix" and os.geteuid() != 0:
        cmd = ["sudo", "--"] + cmd
    return cmd


def display_command(cmd: List[str]) -> str:
    shown = []
    for part in cmd:
        if part.startswith("T:") and len(part) > 40:
            part = "T:<top-1000>+" + ",".join(map(str, EXTRA_TCP_PORTS)) + ",U:" + UDP_PORTS
        shown.append(part)
    return " ".join(shown)


def run_scan(cmd: List[str], out_dir: Path) -> Path:
    """Run nmap, write its XML (owner-only permissions) and return the file path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=SCAN_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise ScanError(f"scan took longer than {SCAN_TIMEOUT_S // 60} minutes - stopped") from None
    except OSError as exc:
        raise ScanError(f"could not start nmap: {exc}") from None
    if res.returncode != 0 or not res.stdout:
        err = res.stderr.decode("utf-8", "replace").strip()[-500:]
        raise ScanError(f"nmap failed (exit {res.returncode}): {err or 'no output'}")

    name = time.strftime("scan_%Y%m%d_%H%M%S.xml")
    path = out_dir / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(res.stdout)
    return path
