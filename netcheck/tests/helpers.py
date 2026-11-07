from netcheck.parse.nmap_xml import parse_scan_bytes
from netcheck.analysis.rules import analyze


def port(portid, name, proto="tcp", state="open", product="", version="", tunnel="", title=None, script=None):
    attrs = f'name="{name}"'
    if product:
        attrs += f' product="{product}"'
    if version:
        attrs += f' version="{version}"'
    if tunnel:
        attrs += f' tunnel="{tunnel}"'
    sc = ""
    if title is not None:
        sc = f'<script id="http-title" output="{title}"><elem key="title">{title}</elem></script>'
    if script is not None:
        sc = script
    return (f'<port protocol="{proto}" portid="{portid}"><state state="{state}"/>'
            f'<service {attrs} method="probed" conf="10"/>{sc}</port>')


def host(ip, ports=(), vendor="TestVendor", hostname="dev", mac="50:C7:BF:00:11:22"):
    mac_xml = ""
    if mac:
        v = f' vendor="{vendor}"' if vendor else ""
        mac_xml = f'<address addr="{mac}" addrtype="mac"{v}/>'
    hn = f'<hostname name="{hostname}" type="PTR"/>' if hostname else ""
    return (f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>{mac_xml}'
            f'<hostnames>{hn}</hostnames><ports>{"".join(ports)}</ports></host>')


def scan_xml(*hosts):
    return ('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" version="7.94">'
            + "".join(hosts) + "</nmaprun>").encode()


def findings(*hosts):
    a = analyze(parse_scan_bytes(scan_xml(*hosts), "t.xml"))
    return {(f.ip, f.port, f.code) for f in a.findings}, a.score
