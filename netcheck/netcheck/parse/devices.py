"""Device presentation: masked MAC (NFR-02) and device-type guess (FR-03)."""

from __future__ import annotations

import re
from typing import Optional

from ..core.models import Host

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})(?:[:-][0-9A-Fa-f]{2}){3}$")


def is_random_mac(mac: Optional[str]) -> bool:
    """Locally administered bit set -> randomised/private MAC (phones do this)."""
    m = _MAC_RE.match(mac or "")
    return bool(m) and bool(int(m.group(1), 16) & 0x02)


def mask_mac(mac: Optional[str]) -> str:
    """Keep only the manufacturer part (OUI); never output a full MAC.

    Randomised MACs carry no manufacturer, so they are masked completely.
    """
    if not mac:
        return "-"
    m = _MAC_RE.match(mac)
    if not m:
        return "XX:XX:XX:XX:XX:XX"
    if is_random_mac(mac):
        return "XX:XX:XX:XX:XX:XX (random)"
    return f"{m.group(1)}:{m.group(2)}:{m.group(3)}:XX:XX:XX".upper()


# --------------------------------------------------------------------------
# device type guess - best effort, shown as a guess, never used for findings
# --------------------------------------------------------------------------

DEVICE_TYPES = {
    "router": {"en": "Router / gateway", "ro": "Router"},
    "access_point": {"en": "Wi-Fi access point", "ro": "Punct de acces Wi-Fi"},
    "camera": {"en": "Camera / video recorder", "ro": "Cameră video / înregistrator"},
    "printer": {"en": "Printer", "ro": "Imprimantă"},
    "nas": {"en": "Network storage (NAS)", "ro": "Stocare în rețea (NAS)"},
    "windows_pc": {"en": "Windows computer", "ro": "Calculator cu Windows"},
    "computer": {"en": "Computer / laptop", "ro": "Calculator / laptop"},
    "server": {"en": "Server", "ro": "Server"},
    "phone": {"en": "Phone / tablet", "ro": "Telefon / tabletă"},
    "smart_hub": {"en": "Smart-home hub", "ro": "Hub casă inteligentă"},
    "smart_plug": {"en": "Smart plug / IoT gadget", "ro": "Priză inteligentă / gadget IoT"},
    "smart_tv": {"en": "Smart TV / media player", "ro": "Smart TV / media player"},
    "mini_pc": {"en": "Mini computer (Raspberry Pi)", "ro": "Mini-calculator (Raspberry Pi)"},
    "apple": {"en": "Apple device", "ro": "Dispozitiv Apple"},
    "this_computer": {"en": "This computer", "ro": "Acest calculator"},
    "unknown": {"en": "Unknown device", "ro": "Dispozitiv necunoscut"},
}

_HOSTNAME_HINTS = (
    ("router", ("router", "gateway", "gw", "modem", "fritz", "rt")),
    ("access_point", ("ap", "access", "unifi", "mesh", "repeater", "extender")),
    ("printer", ("printer", "print", "prn", "laserjet", "officejet", "epson", "canon", "brother")),
    ("camera", ("cam", "ipcam", "camera", "nvr", "dvr", "doorbell")),
    ("nas", ("nas", "diskstation", "synology", "qnap")),
    ("smart_tv", ("tv", "chromecast", "roku", "firetv", "appletv", "bravia")),
    ("phone", ("phone", "iphone", "ipad", "galaxy", "pixel", "android", "redmi", "tablet")),
    ("computer", ("laptop", "desktop", "desk", "pc", "macbook", "imac", "notebook", "workstation")),
    ("server", ("srv", "server", "db", "database", "backup", "cache")),
    ("smart_plug", ("plug", "bulb", "socket", "shelly", "tasmota", "esp")),
    ("smart_hub", ("hub", "homeassistant", "hass", "zigbee", "bridge")),
)

_VENDOR_HINTS = (
    ("camera", ("hikvision", "dahua", "axis", "reolink", "ezviz", "foscam", "hanwha", "uniview")),
    ("printer", ("canon", "epson", "brother", "lexmark", "xerox", "kyocera", "ricoh")),
    ("nas", ("synology", "qnap", "western digital", "buffalo")),
    ("router", ("tp-link", "netgear", "huawei", "zte", "mikrotik", "linksys", "d-link", "avm", "asus",
                "sagemcom", "technicolor", "arris", "zyxel", "tenda")),
    ("access_point", ("ubiquiti", "aruba", "ruckus", "cisco meraki")),
    ("smart_plug", ("espressif", "tuya", "shelly", "sonoff", "itead")),
    ("mini_pc", ("raspberry",)),
    ("smart_tv", ("google", "amazon", "roku", "lg electronics", "sony", "tcl", "hisense", "vizio")),
    ("phone", ("samsung", "xiaomi", "oneplus", "oppo", "motorola", "vivo", "realme", "honor")),
    ("apple", ("apple",)),
    ("computer", ("dell", "lenovo", "hewlett", "hp", "acer", "asustek", "intel", "microsoft",
                  "msi", "gigabyte", "framework")),
)


def _tokens(text: str):
    return [t for t in re.split(r"[^a-z]+", text.lower()) if t]


def guess_device_type(host: Host, gateway_ip: Optional[str] = None,
                      self_ip: Optional[str] = None) -> str:
    """Return a DEVICE_TYPES key. Order: this computer > gateway > strong services > hostname > vendor."""
    if self_ip and host.ip == self_ip:
        return "this_computer"
    if gateway_ip and host.ip == gateway_ip:
        return "router"

    names = {p.service.name for p in host.open_ports}
    products = " ".join(p.service.product.lower() for p in host.open_ports)
    vendor = (host.vendor or "").lower()
    open_ports = {p.portid for p in host.open_ports}

    # Apple AirPlay / AirTunes answers on tcp 5000 and 7000 and nmap labels it "rtsp",
    # which looks exactly like an IP camera's stream. Distinguish the macOS signature
    # (AirPlay ports + a Bonjour/Kerberos signal, no camera vendor, and no classic
    # camera port like 554) so a Mac is not mislabelled "camera". NOTE: this only
    # changes the DEVICE-TYPE label shown in the UI; the CAMERA_STREAM_EXPOSED *finding*
    # (catalog rule: any open rtsp) is unaffected - findings/scores live in rules.py.
    camera_vendor = any(re.search(rf"\b{re.escape(h)}\b", vendor)
                        for kind, hints in _VENDOR_HINTS if kind == "camera" for h in hints)
    apple_signal = bool(open_ports & {88, 3689, 5353}) or "mdns" in names
    airplay = (
        "rtsp" in names
        and bool(open_ports & {5000, 7000})   # the AirPlay rtsp ports
        and 554 not in open_ports             # a classic IP-camera stream port -> real camera
        and apple_signal
        and not camera_vendor
    )

    # strong service signals
    if ("rtsp" in names and not airplay) or "camera" in products:
        return "camera"
    if airplay:
        return "apple"
    if names & {"jetdirect", "ipp", "printer"}:
        return "printer"
    if "ms-wbt-server" in names or ("microsoft-ds" in names and "samba" not in products):
        return "windows_pc"
    if "mqtt" in names:
        return "smart_hub"
    if "chromecast" in products:
        return "smart_tv"

    # hostname tokens, left to right ("laptop-camille" -> laptop wins over "cam")
    for t in _tokens(" ".join(host.hostnames)):
        for kind, hints in _HOSTNAME_HINTS:
            if any(t == h or (len(h) >= 3 and (t.startswith(h) or t.endswith(h))) for h in hints):
                return kind

    # weaker service signals
    if names & {"mysql", "postgresql", "redis", "mongodb"}:
        return "server"
    if names & {"microsoft-ds", "netbios-ssn"} and "samba" in products:
        return "nas" if "synology" in vendor or "qnap" in vendor else "server"
    if "upnp" in names and "domain" in names:
        return "router"

    for kind, hints in _VENDOR_HINTS:
        if any(re.search(rf"\b{re.escape(h)}\b", vendor) for h in hints):
            return kind
    return "unknown"


def device_label(kind: str, lang: str = "en") -> str:
    labels = DEVICE_TYPES.get(kind, DEVICE_TYPES["unknown"])
    return labels.get(lang, labels["en"])
