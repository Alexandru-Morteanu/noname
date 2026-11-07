"""I7-b: names people give their devices ("Do you recognise it?" -> "Mum's tablet").

Keyed by IP address, like the rest of the history (phones randomise their MACs), and
optionally by network, so 192.168.1.20 at home and in the lab can have different names.
Stored only on this computer in $NETCHECK_HOME/names.json (owner-only) and deleted by
"delete my history". A name is user text: cleaned and length-limited here, escaped by the UI.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Dict, Iterable, Optional

from ..core.errors import LocalizedError
from ..core.textutil import clean
from .store import HistoryError, _private_dir, _write_json, netcheck_home

NAMES_SCHEMA = 1
MAX_NAME = 40
ANY_NETWORK = "*"  # a name that applies on every network


class DeviceNameError(HistoryError, LocalizedError):
    pass


def names_path():
    return netcheck_home() / "names.json"


def _load() -> Dict[str, Dict[str, str]]:
    try:
        data = json.loads(names_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("schema") != NAMES_SCHEMA or not isinstance(data.get("names"), dict):
        return {}
    return {net: {ip: n for ip, n in m.items() if isinstance(n, str)}
            for net, m in data["names"].items() if isinstance(m, dict)}


def _save(names: Dict[str, Dict[str, str]]) -> None:
    names = {net: dict(sorted(m.items())) for net, m in sorted(names.items()) if m}
    _private_dir(netcheck_home())
    _write_json(names_path(), {"schema": NAMES_SCHEMA, "names": names})


def _ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        raise DeviceNameError("name_bad_ip", ip=clean(ip, 60)) from None


def set_name(ip: str, name: str, network: Optional[str] = None) -> str:
    """Give the device at `ip` a name; returns the name as stored (cleaned, at most 40 characters)."""
    key, text = _ip(ip), clean(name, MAX_NAME)
    if not text:
        raise DeviceNameError("name_empty")
    names = _load()
    names.setdefault(network or ANY_NETWORK, {})[key] = text
    _save(names)
    return text


def get_name(ip: str, network: Optional[str] = None) -> Optional[str]:
    """The name for this device: the one for this network first, then the one for any network."""
    try:
        key = _ip(ip)
    except DeviceNameError:
        return None
    names = _load()
    return names.get(network or ANY_NETWORK, {}).get(key) or names.get(ANY_NETWORK, {}).get(key)


def forget_name(ip: str, network: Optional[str] = None) -> bool:
    """Remove the name; True if there was one."""
    key, names = _ip(ip), _load()
    scope = names.get(network or ANY_NETWORK, {})
    if key not in scope:
        return False
    del scope[key]
    _save(names)
    return True


def all_names(network: Optional[str] = None) -> Dict[str, str]:
    """{ip: name} that apply on `network` (its own names win over the any-network ones)."""
    names = _load()
    out = dict(names.get(ANY_NETWORK, {}))
    if network and network != ANY_NETWORK:
        out.update(names.get(network, {}))
    return out


def names_for(ips: Iterable[str], network: Optional[str] = None) -> Dict[str, str]:
    """{ip: name} for the given devices that have one - what a scan view needs in one call."""
    known = all_names(network)
    return {ip: known[ip] for ip in ips if ip in known}
