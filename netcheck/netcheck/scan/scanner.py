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
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional

UDP_PORTS = "53,123,161,1900,5353"
MAX_RATE = 100  # packets/second - rules-of-engagement guideline
SCAN_TIMEOUT_S = 30 * 60
STATS_EVERY = "5s"  # nmap writes a <taskprogress> element into its XML this often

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
        "--stats-every", STATS_EVERY,  # progress for the user; changes nothing in what is scanned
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


@dataclass
class ScanProgress:
    """What a running scan is doing, for a progress line or a UI progress bar.

    `started` is False until nmap's first output arrives (sudo may still be asking for
    the password); `task` is nmap's phase name ("SYN Stealth Scan", "Service scan", ...).
    """
    elapsed: float = 0.0
    started: bool = False
    task: Optional[str] = None
    percent: Optional[float] = None
    remaining: Optional[int] = None  # seconds, nmap's own estimate for the current phase


_TASK_TAG = re.compile(rb"<task(?:begin|progress|end)\b[^>]*>")
_ATTR = re.compile(rb'(\w+)="([^"]*)"')


def _read_progress(tag: bytes, progress: ScanProgress) -> None:
    attrs = {k.decode(): v.decode("utf-8", "replace") for k, v in _ATTR.findall(tag)}
    task = attrs.get("task", "")[:60]
    if tag.startswith(b"<taskend"):
        if task == progress.task:
            progress.percent, progress.remaining = 100.0, 0
        return
    if task != progress.task:
        progress.task, progress.percent, progress.remaining = task, None, None
    try:
        if "percent" in attrs:
            progress.percent = max(0.0, min(100.0, float(attrs["percent"])))
        if "remaining" in attrs:
            progress.remaining = max(0, int(attrs["remaining"]))
    except ValueError:
        pass


def _stop(proc: subprocess.Popen) -> None:
    """Stop nmap: SIGTERM first, which sudo passes on to nmap (SIGKILL would leave nmap running)."""
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def run_scan(cmd: List[str], out_dir: Path,
             on_progress: Optional[Callable[[ScanProgress], None]] = None, tick: float = 1.0) -> Path:
    """Run nmap, write its XML (owner-only permissions) and return the file path.

    `on_progress` (optional) is called about every `tick` seconds while nmap runs, with a
    ScanProgress read from the <taskprogress> elements nmap streams into its XML.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        raise ScanError(f"could not start nmap: {exc}") from None

    progress, out, err = ScanProgress(), [], []
    lock = threading.Lock()

    def pump_stdout() -> None:
        pending = b""
        for chunk in iter(lambda: proc.stdout.read1(65536), b""):
            out.append(chunk)
            pending = (pending + chunk)[-4096:]  # a progress element is ~150 bytes
            end = pending.rfind(b">")
            with lock:
                progress.started = True
                for tag in _TASK_TAG.findall(pending[:end + 1]):
                    _read_progress(tag, progress)
            pending = pending[end + 1:]

    readers = [threading.Thread(target=pump_stdout, daemon=True),
               threading.Thread(target=lambda: err.append(proc.stderr.read()), daemon=True)]
    for r in readers:
        r.start()
    began = time.monotonic()
    try:
        while True:
            try:
                proc.wait(timeout=tick)
                break
            except subprocess.TimeoutExpired:
                pass
            elapsed = time.monotonic() - began
            if elapsed > SCAN_TIMEOUT_S:
                _stop(proc)
                raise ScanError(f"scan took longer than {SCAN_TIMEOUT_S // 60} minutes - stopped")
            if on_progress is not None:
                with lock:
                    progress.elapsed = elapsed
                    snapshot = ScanProgress(**vars(progress))
                on_progress(snapshot)
    except KeyboardInterrupt:
        _stop(proc)
        raise
    finally:
        for r in readers:
            r.join(timeout=5)
        proc.stdout.close()
        proc.stderr.close()
    data = b"".join(out)
    if proc.returncode != 0 or not data:
        text = b"".join(err).decode("utf-8", "replace").strip()[-500:]
        raise ScanError(f"nmap failed (exit {proc.returncode}): {text or 'no output'}")

    name = time.strftime("scan_%Y%m%d_%H%M%S.xml")
    path = out_dir / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path
