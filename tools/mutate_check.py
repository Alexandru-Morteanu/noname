#!/usr/bin/env python3
"""A12: mutation fuzzer. Hundreds of variants of the Validation files, each with a known answer.

  python3 -I tools/mutate_check.py [--code NETCHECK_PROJECT_DIR] [--keep DIR] [-v]

How it avoids being a tautology: the expected rows of every variant are the official
answer key's rows for the original file, changed by what the mutation is known to do
("port 23 is now filtered, so its rows go"). Our rules are never run to make an
expectation. The few facts the oracle needs (which names the catalog lists, the
outdated version limits, severity per code) are copied here by hand from the brief,
so a wrong rule in netcheck and a wrong line here would have to agree to slip through.

All variants are written to one folder and exported in one batch, the way the Test
Set will be, and the produced findings.csv / scores.csv are compared byte for byte
with the expected ones. Exit 0 = all as expected, 1 = surprises (each is listed).
No network, no randomness: the same commit always produces the same variants.
"""

import argparse
import csv
import io
import ipaddress
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
VALIDATION = ROOT / "netcheck" / "tests" / "fixtures" / "validation"

# --- the oracle's facts, copied from the brief's catalog (not imported from netcheck) ---
SEVERITY = {
    "TELNET_OPEN": "high", "RDP_EXPOSED": "high", "VNC_EXPOSED": "high", "DB_EXPOSED": "high",
    "CAMERA_STREAM_EXPOSED": "high", "OUTDATED_SERVICE": "high", "FTP_CLEARTEXT": "medium",
    "HTTP_ADMIN_CLEARTEXT": "medium", "SMB_EXPOSED": "medium", "MQTT_EXPOSED": "medium",
    "UPNP_EXPOSED": "medium", "SNMP_EXPOSED": "medium", "PRINTER_RAW_EXPOSED": "low",
    "UNKNOWN_DEVICE": "low", "SSH_OPEN": "info",
}
POINTS = {"high": 20, "medium": 10, "low": 5, "info": 0}
# service name -> (code, protocol it must be on, or None)
BY_NAME = {
    "telnet": ("TELNET_OPEN", None), "ms-wbt-server": ("RDP_EXPOSED", None), "vnc": ("VNC_EXPOSED", None),
    "mysql": ("DB_EXPOSED", None), "postgresql": ("DB_EXPOSED", None), "redis": ("DB_EXPOSED", None),
    "mongodb": ("DB_EXPOSED", None), "rtsp": ("CAMERA_STREAM_EXPOSED", None), "ftp": ("FTP_CLEARTEXT", None),
    "mqtt": ("MQTT_EXPOSED", None), "upnp": ("UPNP_EXPOSED", "udp"), "snmp": ("SNMP_EXPOSED", "udp"),
    "jetdirect": ("PRINTER_RAW_EXPOSED", None), "ssh": ("SSH_OPEN", None),
}
SMB_NAMES = {"microsoft-ds", "netbios-ssn"}
CATALOG_NAMES = set(BY_NAME) | SMB_NAMES | {"http"}

# (product, version, outdated?) - the limits of the brief's outdated list
VERSIONS = (
    ("vsftpd", "2.3.4", True), ("vsftpd", "2.3.5", False), ("vsftpd", "2.3.3", False), ("VSFTPD", "2.3.4", True),
    ("OpenSSH", "7.3p1", True), ("OpenSSH", "7.4", False), ("OpenSSH", "7.2p2 Ubuntu 4ubuntu2.8", True),
    ("OpenSSH", "6.6.1p1", True), ("OpenSSH", "7.10", False), ("openssh", "5.3", True), ("OpenSSH", "9.6p1", False),
    ("Apache httpd", "2.2.34", True), ("Apache httpd", "2.2", True), ("Apache httpd", "2.4.1", False),
    ("Apache httpd", "1.3.42", True), ("Apache httpd", "2.10.0", False),
    ("Microsoft IIS httpd", "7.5", True), ("Microsoft IIS httpd", "8.0", False),
    ("Microsoft IIS httpd", "6.0", True), ("Microsoft IIS httpd", "10.0", False),
    ("Samba smbd", "3.6.25", True), ("Samba smbd", "4.0.0", False), ("Samba smbd", "2.2.8", True),
    ("Samba smbd", "3.X - 4.X", False),  # A3 default: a range is outdated only if all of it is
    ("OpenSSH", "", False), ("Apache httpd", "unknown", False), ("nginx", "1.0.0", False),
)
# (title, admin page?) - keywords: login, admin, config, setup, router, settings
TITLES = (
    ("Router Login", True), ("ADMIN", True), ("myrouter home", True), ("Configuration", True),
    ("Setup Wizard", True), ("Network Settings", True), ("LoGiN", True), ("Welcome", False),
    ("Home", False), ("Adm in", False), ("Log in", False), ("Index of /", False),
    ("<script>alert(1)</script> admin", True), ("=HYPERLINK(\"x\") setup", True), ("", False),
)


class Row(NamedTuple):
    ip: str
    port: str  # "" for UNKNOWN_DEVICE
    code: str


class Case(NamedTuple):
    family: str
    what: str
    data: bytes
    rows: Optional[Set[Row]]  # None = the file must be ERROR


# --------------------------------------------------------------------------
# reading the originals
# --------------------------------------------------------------------------

def answer_key() -> Dict[str, Set[Row]]:
    key: Dict[str, Set[Row]] = {}
    with (VALIDATION / "expected_findings.csv").open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            key.setdefault(r["file"], set()).add(Row(r["ip"], r["port"], r["finding_code"]))
    return key


def ip_of(host: ET.Element) -> str:
    return next(a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4")


def is_open(port: ET.Element) -> bool:
    return port.find("state").get("state") == "open"


def name_of(port: ET.Element) -> str:
    s = port.find("service")
    return "" if s is None else (s.get("name") or "")


def service(port: ET.Element) -> ET.Element:
    s = port.find("service")
    if s is None:
        s = ET.SubElement(port, "service", name="unknown", method="table", conf="3")
    return s


def open_ports(host: ET.Element) -> List[ET.Element]:
    return [p for p in host.iter("port") if is_open(p)]


def serialize(root: ET.Element) -> bytes:
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def without_port(rows: Set[Row], ip: str, port: str, codes: Optional[Set[str]] = None) -> Set[Row]:
    return {r for r in rows if not (r.ip == ip and r.port == port and (codes is None or r.code in codes))}


def unknown_rule(rows: Set[Row], host: ET.Element) -> Set[Row]:
    """After a mutation: the UNKNOWN_DEVICE row stays only while the host has an open port."""
    ip = ip_of(host)
    if not open_ports(host):
        return {r for r in rows if not (r.ip == ip and r.code == "UNKNOWN_DEVICE")}
    return rows


def fresh(original: bytes) -> Tuple[ET.Element, List[Tuple[ET.Element, ET.Element]]]:
    """A new tree for each mutation, plus (host, port) pairs of its open ports. SMB ports are
    left to the hand-written SMB cases: moving one can move the per-host SMB row."""
    root = ET.fromstring(original)
    pairs = [(h, p) for h in root.iter("host") for p in open_ports(h) if name_of(p) not in SMB_NAMES]
    return root, pairs


def port_count(original: bytes) -> int:
    return len(fresh(original)[1])


# --------------------------------------------------------------------------
# mutation families: each yields (what, xml bytes, expected rows)
# --------------------------------------------------------------------------

def fam_state(orig: bytes, rows: Set[Row]):
    for i in range(port_count(orig)):
        for state in ("filtered", "open|filtered", "closed"):
            root, pairs = fresh(orig)
            host, port = pairs[i]
            port.find("state").set("state", state)
            ip, pid = ip_of(host), port.get("portid")
            yield f"{ip}:{pid} {state}", serialize(root), unknown_rule(without_port(rows, ip, pid), host)


def fam_move(orig: bytes, rows: Set[Row]):
    """The service moves to a port number no rule knows; its rows move with it."""
    for i in range(port_count(orig)):
        root, pairs = fresh(orig)
        host, port = pairs[i]
        ip, old, new = ip_of(host), port.get("portid"), str(40000 + i)
        port.set("portid", new)
        moved = {Row(r.ip, new, r.code) if (r.ip == ip and r.port == old) else r for r in rows}
        yield f"{ip}:{old} -> {new}", serialize(root), moved


def fam_rename(orig: bytes, rows: Set[Row]):
    """A name that is not in the catalog (near misses included): the port's own rows go,
    OUTDATED_SERVICE stays because it is decided on product + version, not the name."""
    for i in range(port_count(orig)):
        root, pairs = fresh(orig)
        name = name_of(pairs[i][1])
        for new in (name + "s", name + "-alt", "x" + name, name[:-1], "unknown", "tcpwrapped"):
            if not new or new in CATALOG_NAMES or new.startswith("mosquitto") or new == name:
                continue
            root, pairs = fresh(orig)
            host, port = pairs[i]
            service(port).set("name", new)
            ip, pid = ip_of(host), port.get("portid")
            keep = without_port(rows, ip, pid, set(SEVERITY) - {"OUTDATED_SERVICE"})
            yield f"{ip}:{pid} {name} -> {new}", serialize(root), keep


def fam_case(orig: bytes, rows: Set[Row]):
    """Upper case and spaces around the name change nothing."""
    for i in range(port_count(orig)):
        for how in ("upper", "spaces"):
            root, pairs = fresh(orig)
            host, port = pairs[i]
            name = name_of(port)
            service(port).set("name", name.upper() if how == "upper" else f"  {name} ")
            yield f"{ip_of(host)}:{port.get('portid')} {name} {how}", serialize(root), set(rows)


def fam_protocol(orig: bytes, rows: Set[Row]):
    """TCP <-> UDP: only upnp and snmp care (they count on UDP only)."""
    for i in range(port_count(orig)):
        root, pairs = fresh(orig)
        host, port = pairs[i]
        old = port.get("protocol")
        new = "udp" if old == "tcp" else "tcp"
        pid, ip, name = port.get("portid"), ip_of(host), name_of(port)
        if any(p.get("portid") == pid and p.get("protocol") == new for p in host.iter("port")):
            continue
        port.set("protocol", new)
        expected = set(rows)
        rule = BY_NAME.get(name)
        if rule and rule[1] is not None:
            expected = without_port(expected, ip, pid, {rule[0]})
            if rule[1] == new:
                expected.add(Row(ip, pid, rule[0]))
        yield f"{ip}:{pid} {name} {old} -> {new}", serialize(root), expected


def fam_tunnel(orig: bytes, rows: Set[Row]):
    """tunnel="ssl" removes HTTP_ADMIN_CLEARTEXT only (FTP over SSL stays, A1 default)."""
    for i in range(port_count(orig)):
        root, pairs = fresh(orig)
        host, port = pairs[i]
        service(port).set("tunnel", "ssl")
        ip, pid = ip_of(host), port.get("portid")
        yield f"{ip}:{pid} {name_of(port)} ssl", serialize(root), without_port(rows, ip, pid, {"HTTP_ADMIN_CLEARTEXT"})


def set_title(port: ET.Element, title: Optional[str], output: Optional[str] = None, redirect: bool = False):
    for s in port.findall("script"):
        port.remove(s)
    script = ET.SubElement(port, "script", id="http-title", output=output if output is not None else (title or ""))
    if title is not None:
        ET.SubElement(script, "elem", key="title").text = title
    if redirect:
        ET.SubElement(script, "elem", key="redirect_url").text = "http://192.168.1.1/login.html"


def fam_title(orig: bytes, rows: Set[Row]):
    for i in range(port_count(orig)):
        root, pairs = fresh(orig)
        host, port = pairs[i]
        name, ip, pid = name_of(port), ip_of(host), port.get("portid")
        if name != "http" or service(port).get("tunnel") == "ssl":
            # an admin title on a port that is not plain http changes nothing
            set_title(port, "Router Admin Login")
            yield f"{ip}:{pid} {name} admin title", serialize(root), set(rows)
            continue
        base = without_port(rows, ip, pid, {"HTTP_ADMIN_CLEARTEXT"})
        admin = base | {Row(ip, pid, "HTTP_ADMIN_CLEARTEXT")}
        for title, hit in TITLES:
            root, pairs = fresh(orig)
            set_title(pairs[i][1], title)
            yield f"{ip}:{pid} title {title!r}", serialize(root), admin if hit else base
        for out, redirect in (("Did not follow redirect to http://192.168.1.1/login.html", True),
                              ("Did not follow redirect to http://192.168.1.1/admin/", False),
                              ("Site doesn't have a title (text/html).", False)):
            root, pairs = fresh(orig)
            set_title(pairs[i][1], None, output=out, redirect=redirect)
            yield f"{ip}:{pid} {out!r}", serialize(root), base
        root, pairs = fresh(orig)
        set_title(pairs[i][1], None, output="Admin Console")  # an older nmap: output only, no elem
        yield f"{ip}:{pid} output-only admin title", serialize(root), admin
        root, pairs = fresh(orig)
        for s in pairs[i][1].findall("script"):
            pairs[i][1].remove(s)
        yield f"{ip}:{pid} no title", serialize(root), base


def fam_version(orig: bytes, rows: Set[Row]):
    """The first open port of each host gets each product/version at the list's limits."""
    firsts, seen = [], set()
    for i, (host, _) in enumerate(fresh(orig)[1]):
        if ip_of(host) not in seen:
            seen.add(ip_of(host))
            firsts.append(i)
    for i in firsts:
        for product, version, outdated in VERSIONS:
            root, pairs = fresh(orig)
            host, port = pairs[i]
            s = service(port)
            s.set("product", product)
            s.set("version", version)
            ip, pid = ip_of(host), port.get("portid")
            expected = without_port(rows, ip, pid, {"OUTDATED_SERVICE"})
            if outdated:
                expected.add(Row(ip, pid, "OUTDATED_SERVICE"))
            yield f"{ip}:{pid} {product} {version!r}", serialize(root), expected


def fam_identity(orig: bytes, rows: Set[Row]):
    """UNKNOWN_DEVICE = no vendor in the XML, no hostname, at least one open port."""
    n_hosts = len(ET.fromstring(orig).findall("host"))
    for i in range(n_hosts):
        for how in ("no vendor, no hostname", "no MAC, no hostname", "vendor only", "hostname only",
                    "script hostname"):
            root = ET.fromstring(orig)
            host = root.findall("host")[i]
            ip = ip_of(host)
            macs = [a for a in host.findall("address") if a.get("addrtype") == "mac"]
            names = host.find("hostnames")
            if names is None:
                names = ET.SubElement(host, "hostnames")
            for h in list(names):
                names.remove(h)
            if how == "no MAC, no hostname":
                for a in macs:
                    host.remove(a)
            elif how in ("no vendor, no hostname", "hostname only", "script hostname"):
                for a in macs:
                    a.attrib.pop("vendor", None)
                if how != "no vendor, no hostname":
                    label = "<script>alert(1)</script>" if how == "script hostname" else "device.lan"
                    ET.SubElement(names, "hostname", name=label, type="PTR")
            else:  # vendor only
                if not macs:
                    macs = [ET.SubElement(host, "address", addr="02:00:00:00:00:01", addrtype="mac")]
                for a in macs:
                    a.set("vendor", "Acme")
            unknown = how in ("no vendor, no hostname", "no MAC, no hostname") and open_ports(host)
            expected = {r for r in rows if not (r.ip == ip and r.code == "UNKNOWN_DEVICE")}
            if unknown:
                expected.add(Row(ip, "", "UNKNOWN_DEVICE"))
            yield f"{ip} {how}", serialize(root), expected


def fam_hosts(orig: bytes, rows: Set[Row]):
    """A down host is skipped; a host listed twice counts once; order changes nothing."""
    n_hosts = len(ET.fromstring(orig).findall("host"))
    for i in range(n_hosts):
        root = ET.fromstring(orig)
        host = root.findall("host")[i]
        host.find("status").set("state", "down")
        ip = ip_of(host)
        yield f"{ip} down", serialize(root), {r for r in rows if r.ip != ip}
        root = ET.fromstring(orig)
        host = root.findall("host")[i]
        root.insert(list(root).index(host) + 1, ET.fromstring(ET.tostring(host)))
        yield f"{ip} twice", serialize(root), set(rows)
    root = ET.fromstring(orig)
    hosts = root.findall("host")
    for h in hosts:
        root.remove(h)
        ports = h.find("ports")
        if ports is not None:
            items = ports.findall("port")
            for p in items:
                ports.remove(p)
            for p in reversed(items):
                ports.append(p)
    at = len(list(root)) - 1  # before runstats
    for h in hosts:
        root.insert(at, h)
    yield "hosts and ports in reverse order", serialize(root), set(rows)


def fam_bytes(orig: bytes, rows: Set[Row]):
    """The same document written differently reads the same; a damaged one is ERROR."""
    yield "CRLF line endings", orig.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"), set(rows)
    yield "UTF-8 BOM", b"\xef\xbb\xbf" + orig, set(rows)
    yield "no XML declaration", orig.split(b"?>", 1)[1].lstrip(), set(rows)
    for k in range(1, 11):
        cut = len(orig) * k // 11
        yield f"truncated at byte {cut}", orig[:cut], None
    yield "junk after </nmaprun>", orig + b"<nmaprun/>", None
    yield "external entity", orig.replace(b"<!DOCTYPE nmaprun>",
                                          b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>'), None


# hand-written SMB cases: one SMB_EXPOSED per host, on 445 if open, else 139, else the lowest
SMB_CASES = (
    ("445 only", [(445, "microsoft-ds", "open", "")], {(445, "SMB_EXPOSED")}),
    ("139 only", [(139, "netbios-ssn", "open", "")], {(139, "SMB_EXPOSED")}),
    ("139 and 445", [(139, "netbios-ssn", "open", ""), (445, "microsoft-ds", "open", "")], {(445, "SMB_EXPOSED")}),
    ("445 filtered", [(139, "netbios-ssn", "open", ""), (445, "microsoft-ds", "filtered", "")], {(139, "SMB_EXPOSED")}),
    ("none open", [(139, "netbios-ssn", "open|filtered", ""), (445, "microsoft-ds", "closed", "")], set()),
    ("odd ports", [(4445, "microsoft-ds", "open", ""), (1139, "netbios-ssn", "open", "")], {(1139, "SMB_EXPOSED")}),
    ("odd + 139", [(4445, "microsoft-ds", "open", ""), (139, "netbios-ssn", "open", "")], {(139, "SMB_EXPOSED")}),
    ("name smb", [(445, "smb", "open", "")], set()),
    ("upper case", [(445, "Microsoft-DS", "open", "")], {(445, "SMB_EXPOSED")}),
    ("old Samba", [(445, "microsoft-ds", "open", "3.6.25")], {(445, "SMB_EXPOSED"), (445, "OUTDATED_SERVICE")}),
    ("new Samba", [(445, "microsoft-ds", "open", "4.0.0")], {(445, "SMB_EXPOSED")}),
    # A4 default: an outdated Samba on 139 and 445 is one OUTDATED row, on the SMB port
    ("old Samba twice", [(139, "netbios-ssn", "open", "3.6.25"), (445, "microsoft-ds", "open", "3.6.25")],
     {(445, "SMB_EXPOSED"), (445, "OUTDATED_SERVICE")}),
    ("Samba range", [(139, "netbios-ssn", "open", "3.X - 4.X")], {(139, "SMB_EXPOSED")}),
)

# every catalog name on a port number no rule knows, on TCP and on UDP
SERVICE_CASES = tuple((name, proto) for name in sorted(BY_NAME) for proto in ("tcp", "udp"))


def synthetic_host(ip: str, ports) -> ET.Element:
    host = ET.Element("host")
    ET.SubElement(host, "status", state="up", reason="arp-response")
    ET.SubElement(host, "address", addr=ip, addrtype="ipv4")
    ET.SubElement(host, "address", addr="02:00:00:00:00:fe", addrtype="mac", vendor="Acme")
    ET.SubElement(ET.SubElement(host, "hostnames"), "hostname", name="lab-device", type="PTR")
    holder = ET.SubElement(host, "ports")
    for portid, proto, name, state, product, version in ports:
        p = ET.SubElement(holder, "port", protocol=proto, portid=str(portid))
        ET.SubElement(p, "state", state=state, reason="syn-ack")
        attrs = {"name": name, "method": "probed", "conf": "10"}
        if product:
            attrs.update(product=product, version=version)
        ET.SubElement(p, "service", attrs)
    return host


def fam_synthetic(orig: bytes, rows: Set[Row]):
    """A new device added to a clean file (V6b_after), with hand-written expected rows."""
    ip = "192.168.1.250"

    def with_host(ports):
        root = ET.fromstring(orig)
        root.insert(len(list(root)) - 1, synthetic_host(ip, ports))
        return serialize(root)

    for what, ports, expected in SMB_CASES:
        spec = [(pid, "tcp", name, state, "Samba smbd" if ver else "", ver) for pid, name, state, ver in ports]
        yield f"SMB {what}", with_host(spec), set(rows) | {Row(ip, str(p), c) for p, c in expected}
    for k, (name, proto) in enumerate(SERVICE_CASES):
        pid = 50000 + k
        code, needs = BY_NAME[name]
        expected = set(rows)
        if needs is None or needs == proto:
            expected.add(Row(ip, str(pid), code))
        yield f"{name}/{proto} on {pid}", with_host([(pid, proto, name, "open", "", "")]), expected


FAMILIES = OrderedDict([
    ("state", fam_state), ("move", fam_move), ("rename", fam_rename), ("case", fam_case),
    ("protocol", fam_protocol), ("tunnel", fam_tunnel), ("title", fam_title), ("version", fam_version),
    ("identity", fam_identity), ("hosts", fam_hosts), ("bytes", fam_bytes),
])


def build_cases() -> List[Tuple[str, Case]]:
    key = answer_key()
    cases = []
    sources = sorted(p for p in VALIDATION.glob("V*.xml") if p.name != "V7_broken.xml")
    for src in sources:
        orig, rows = src.read_bytes(), key.get(src.name, set())
        for family, make in FAMILIES.items():
            for what, data, expected in make(orig, rows):
                cases.append((src.stem, Case(family, what, data, expected)))
    clean = VALIDATION / "V6b_after.xml"
    for what, data, expected in fam_synthetic(clean.read_bytes(), key.get(clean.name, set())):
        cases.append((clean.stem, Case("synthetic", what, data, expected)))
    big = b"<!-- " + b"x" * (20 * 1024 * 1024) + b" -->\n"
    cases.append(("V1_home_basic", Case("bytes", "over 20 MB", (VALIDATION / "V1_home_basic.xml").read_bytes() + big,
                                        None)))
    return [(f"M{n:04d}_{stem}_{case.family}.xml", case) for n, (stem, case) in enumerate(cases, 1)]


# --------------------------------------------------------------------------
# expected CSVs, in the documented order, and the comparison
# --------------------------------------------------------------------------

def sort_key(name: str, r: Row):
    return (name, ipaddress.ip_address(r.ip), r.port == "", int(r.port or 0), r.code)


def expected_csvs(cases: List[Tuple[str, Case]]) -> Tuple[bytes, bytes]:
    findings, scores = io.StringIO(), io.StringIO()
    fw, sw = csv.writer(findings, lineterminator="\n"), csv.writer(scores, lineterminator="\n")
    fw.writerow(["file", "ip", "port", "finding_code", "severity"])
    sw.writerow(["file", "network_score"])
    for name, case in sorted(cases, key=lambda c: c[0]):
        if case.rows is None:
            sw.writerow([name, "ERROR"])
            continue
        for r in sorted(case.rows, key=lambda r: sort_key(name, r)):
            fw.writerow([name, r.ip, r.port, r.code, SEVERITY[r.code]])
        sw.writerow([name, max(0, 100 - sum(POINTS[SEVERITY[r.code]] for r in case.rows))])
    return findings.getvalue().encode("utf-8"), scores.getvalue().encode("utf-8")


def by_file(raw: bytes) -> Dict[str, List[List[str]]]:
    out: Dict[str, List[List[str]]] = {}
    for row in list(csv.reader(io.StringIO(raw.decode("utf-8"))))[1:]:
        out.setdefault(row[0], []).append(row[1:])
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--code", default=str(ROOT / "netcheck"), help="the netcheck project folder to test")
    ap.add_argument("--keep", help="write the variants and both CSV pairs here instead of a temp folder")
    ap.add_argument("-v", "--verbose", action="store_true", help="list every surprise, not just the first 30")
    args = ap.parse_args()

    sys.path.insert(0, str(Path(args.code).resolve()))
    from netcheck.export.export import analyze_folder, write_csvs

    cases = build_cases()
    want_findings, want_scores = expected_csvs(cases)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(args.keep) if args.keep else Path(tmp)
        scans, out = work / "scans", work / "out"
        scans.mkdir(parents=True, exist_ok=True)
        for name, case in cases:
            (scans / name).write_bytes(case.data)
        write_csvs(analyze_folder(scans), out)
        got_findings, got_scores = (out / "findings.csv").read_bytes(), (out / "scores.csv").read_bytes()
        if args.keep:
            (work / "expected_findings.csv").write_bytes(want_findings)
            (work / "expected_scores.csv").write_bytes(want_scores)

    got_f, want_f = by_file(got_findings), by_file(want_findings)
    got_s, want_s = by_file(got_scores), by_file(want_scores)
    surprises = []
    for name, case in cases:
        if got_f.get(name, []) != want_f.get(name, []) or got_s.get(name) != want_s.get(name):
            surprises.append((name, case, got_f.get(name, []), want_f.get(name, []), got_s.get(name), want_s.get(name)))

    per_family = Counter(case.family for _, case in cases)
    bad_family = Counter(case.family for _, case, *_ in surprises)
    print(f"{'family':<10} {'variants':>8} {'surprises':>9}")
    for family in list(FAMILIES) + ["synthetic"]:
        print(f"{family:<10} {per_family[family]:>8} {bad_family[family]:>9}")
    for name, case, got, want, gs, ws in surprises[: None if args.verbose else 30]:
        print(f"\n{name}  [{case.family}] {case.what}")
        print(f"  expected score {ws}, rows {want}")
        print(f"  got      score {gs}, rows {got}")
    same_bytes = got_findings == want_findings and got_scores == want_scores
    total = len(cases)
    if surprises or not same_bytes:
        print(f"\nFAIL - {len(surprises)} of {total} mutated files differ from the expected result"
              + ("" if surprises else " (only the byte layout differs)"))
        return 1
    print(f"\nPASS - {total} mutated files, all as expected (findings.csv and scores.csv byte-identical)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
