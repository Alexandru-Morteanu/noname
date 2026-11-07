"""FR-02 guardrail: decide whether a live scan target is allowed.

Rules (all must pass):
  1. the target is an IPv4 address or CIDR - no hostnames (DNS could point anywhere);
  2. it lies completely inside private space (RFC 1918) - public ranges, loopback and
     carrier-grade NAT (100.64.0.0/10, the mobile operator) are always refused,
     even if someone puts them on the allowlist;
  3. it lies completely inside one allowlisted network. The allowlist defaults
     to the subnet this laptop is connected to (FR-01); --allow or the NETCHECK_ALLOWLIST
     environment variable can only narrow it, or pick a local Docker/VM lab network -
     never add a network this laptop is not on (such as the venue Wi-Fi);
  4. it is not bigger than a /24 (MAX_TARGET_ADDRESSES).
A live scan additionally needs --confirm and the laptop must be on one network only
(both checked by the CLI).
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Iterable, List, Optional

from ..core.errors import LocalizedError

PRIVATE_SPACE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX_TARGET_ADDRESSES = 256  # a /24; a hotspot is /28../24
ENV_ALLOWLIST = "NETCHECK_ALLOWLIST"

_TARGET_CHARS = re.compile(r"^[0-9./]+$")


class ScopeError(LocalizedError):
    """The guardrail refused the target (message in English and Romanian)."""


def parse_network(text: str) -> ipaddress.IPv4Network:
    value = (text or "").strip()
    if not value:
        raise ScopeError("scope_empty")
    if not _TARGET_CHARS.match(value):
        raise ScopeError("scope_not_ip", value=value[:60])
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ScopeError("scope_invalid", value=value, detail=str(exc)) from None
    if not isinstance(net, ipaddress.IPv4Network):
        raise ScopeError("scope_ipv4_only")
    return net


def is_private(net: ipaddress.IPv4Network) -> bool:
    return any(net.subnet_of(space) for space in PRIVATE_SPACE)


def build_allowlist(explicit: Iterable[str] = (), detected: Optional[ipaddress.IPv4Network] = None,
                    lab: Iterable[ipaddress.IPv4Network] = ()) -> List[ipaddress.IPv4Network]:
    """--allow beats NETCHECK_ALLOWLIST beats the detected subnet.

    Explicit entries must lie inside a network this laptop is actually on: the detected
    subnet or a local virtual lab network (Docker, VMs). So `--allow 10.0.0.0/24` cannot
    turn the venue network into a target.
    """
    attached = ([detected] if detected is not None else []) + list(lab)
    entries = [e for e in explicit if e and e.strip()]
    if not entries:
        env = os.environ.get(ENV_ALLOWLIST, "")
        entries = [e for e in re.split(r"[,\s]+", env) if e]
    if entries:
        allow = []
        for e in entries:
            net = parse_network(e)
            if not is_private(net):
                raise ScopeError("scope_allow_public", net=net)
            if not any(net.subnet_of(a) for a in attached):
                on = ", ".join(str(a) for a in attached) or "-"
                raise ScopeError("scope_allow_not_attached", net=net, on=on)
            allow.append(net)
        return allow
    if detected is not None:
        return [detected]
    return []


def check_target(target: str, allowlist: List[ipaddress.IPv4Network]) -> ipaddress.IPv4Network:
    net = parse_network(target)
    if not is_private(net):
        raise ScopeError("scope_public", net=net)
    if not allowlist:
        raise ScopeError("scope_allow_empty")
    if not any(net.subnet_of(a) for a in allowlist):
        allowed = ", ".join(str(a) for a in allowlist)
        raise ScopeError("scope_outside", net=net, allowed=allowed)
    if net.num_addresses > MAX_TARGET_ADDRESSES:
        raise ScopeError("scope_too_big", net=net, count=net.num_addresses, limit=MAX_TARGET_ADDRESSES)
    return net
