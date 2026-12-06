"""Routed-LAN DHCP server settings (DNS, lease, range) for purpose=interface networks.

Write payload mirrors the installed editor's PATCH body captured on controller
5.15.20.39 (read shape and write shape differ: the write needs interfaceIds,
an explicit IPv6 config with proto, and pool-style DHCP ranges). Anything the
capture did not verify fails closed with ValueError.
"""

import ipaddress
from copy import deepcopy
from dataclasses import dataclass

from .networks import LanNetwork

# Top-level GET keys observed on 5.15.20.39 for a routed LAN.
_KNOWN_TOP_LEVEL = {
    "id",
    "site",
    "name",
    "purpose",
    "interfaceIds",
    "vlanType",
    "application",
    "vlan",
    "gatewaySubnet",
    "domain",
    "dhcpSettings",
    "igmpSnoopEnable",
    "fastLeaveEnable",
    "mldSnoopEnable",
    "dhcpv6Guard",
    "dhcpL2RelayEnable",
    "dhcpGuard",
    "portal",
    "accessControlRule",
    "rateLimit",
    "lanNetworkIpv6Config",
    "allLan",
    "resource",
    "origName",
    "arpDetectionEnable",
    "interface",
    "primary",
}

# dhcpSettings read keys observed on 5.15.20.39 (plus sndDns, same shape as priDns).
_DHCP_FIELDS = {
    "enable",
    "ipaddrStart",
    "ipaddrEnd",
    "ipRangePool",
    "ipRangeStart",
    "ipRangeEnd",
    "dhcpns",
    "priDns",
    "sndDns",
    "leasetime",
    "gateway",
    "dhcpNextServer",
    "options",
}

_LEASE_MIN = 2
_LEASE_MAX = 10080


def _ipv4(value: str, field: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except (AttributeError, ValueError) as error:
        raise ValueError(f"Invalid {field}: expected an IPv4 address") from error
    if address.version != 4:
        raise ValueError(f"Invalid {field}: expected an IPv4 address")
    return str(address)


def _dns_mode(value: str) -> str:
    mode = value.strip().lower()
    if mode not in {"auto", "manual"}:
        raise ValueError("DNS mode must be 'auto' or 'manual'")
    return mode


def _lease(value: int) -> int:
    if type(value) is not int or not _LEASE_MIN <= value <= _LEASE_MAX:
        raise ValueError(f"Lease time must be an integer from {_LEASE_MIN} to {_LEASE_MAX} minutes")
    return value


def resolve_lan_target(target: str, networks: list[LanNetwork], *, by_id: bool = False) -> LanNetwork:
    """Resolve an exact ID/name, or strictly an ID after an earlier selection."""
    matches = [n for n in networks if n.raw_data.get("id") == target or (not by_id and n.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("LAN target is missing or ambiguous; use an exact network ID")
    identity = matches[0].raw_data.get("id")
    if sum(n.raw_data.get("id") == identity for n in networks) != 1:
        raise ValueError("LAN target identity is ambiguous; inspect controller inventory")
    return matches[0]


def validate_lan_dhcp_target(network: LanNetwork) -> dict:
    """Reject non-routed targets, bound services and unverified shapes; return current dhcpSettings."""
    raw = network.raw_data
    if network.purpose != "interface":
        raise ValueError("Only routed (purpose=interface) networks have DHCP server settings")
    unknown = raw.keys() - _KNOWN_TOP_LEVEL
    if unknown:
        raise ValueError(f"Unsupported LAN fields: {', '.join(sorted(unknown))}")
    if raw.get("portal") or raw.get("accessControlRule") or raw.get("rateLimit"):
        raise ValueError("LANs with portal, access-control or rate-limit bindings are not supported")
    if type(raw.get("interfaceIds")) is not list or not raw["interfaceIds"]:
        raise ValueError("LAN network reports no interface bindings")
    if type(raw.get("vlan")) is not int or not isinstance(raw.get("gatewaySubnet"), str):
        raise ValueError("LAN network reports no VLAN or gateway subnet")
    if raw.get("lanNetworkIpv6Config") != {"enable": 0}:
        raise ValueError("LANs with IPv6 configured are not supported")
    dhcp = raw.get("dhcpSettings")
    if type(dhcp) is not dict:
        raise ValueError("LAN network reports no DHCP settings")
    extra = dhcp.keys() - _DHCP_FIELDS
    if extra:
        raise ValueError(f"Unsupported DHCP fields: {', '.join(sorted(extra))}")
    pools = dhcp.get("ipRangePool") or []
    if len(pools) > 1:
        raise ValueError("LANs with multiple DHCP pools are not supported")
    return dhcp


def _guard_block(raw: dict, field: str, servers: tuple[str, str]) -> dict:
    """Build an editor-shape guard block, preserving enable state and servers."""
    guard = raw.get(field)
    if type(guard) is not dict:
        guard = {}
    block: dict[str, object] = {"enable": bool(guard.get("enable", False))}
    for server in servers:
        value = guard.get(server)
        block[server] = value if isinstance(value, str) else None
    return block


def _ipv6_none_block() -> dict:
    """Editor-shape IPv6 config for IPv6-disabled LANs (proto is required on write)."""
    empty_server = {"gateway": None, "subnet": None, "ipaddrStart": None, "ipaddrEnd": None, "leasetime": None}
    return {
        "proto": "none",
        "enable": 0,
        "dhcpv6": {**empty_server, "dnsv6": None, "priDns": None, "sndDns": None},
        "slaac": {
            "preType": 0,
            "prefix": None,
            "portUuid": None,
            "preId": None,
            "dnsv6": None,
            "priDns": None,
            "sndDns": None,
        },
        "rdnss": {
            "preType": 0,
            "prefix": None,
            "portUuid": None,
            "preId": None,
            "dnsv6": None,
            "priDns": None,
            "sndDns": None,
        },
        "passthrough": {"portUuid": None},
    }


@dataclass(frozen=True)
class LanDhcpSettings:
    """Change DHCP server settings on a routed LAN; unspecified fields are preserved.

    DNS uses dhcpns=auto|manual with priDns/sndDns; lease is minutes (2-10080);
    range_start/range_end replace the single DHCP pool.
    """

    enabled: bool | None = None
    dns_mode: str | None = None
    primary_dns: str | None = None
    secondary_dns: str | None = None
    lease_minutes: int | None = None
    range_start: str | None = None
    range_end: str | None = None

    def __post_init__(self) -> None:
        if all(
            value is None
            for value in (
                self.enabled,
                self.dns_mode,
                self.primary_dns,
                self.secondary_dns,
                self.lease_minutes,
                self.range_start,
                self.range_end,
            )
        ):
            raise ValueError("At least one DHCP change is required")
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("DHCP enabled must be a boolean")
        self._validate_dns()
        if self.lease_minutes is not None:
            _lease(self.lease_minutes)
        self._validate_range()

    def _validate_dns(self) -> None:
        if self.dns_mode is not None:
            object.__setattr__(self, "dns_mode", _dns_mode(self.dns_mode))
        if self.primary_dns is not None:
            object.__setattr__(self, "primary_dns", _ipv4(self.primary_dns, "primary DNS"))
        if self.secondary_dns is not None:
            object.__setattr__(self, "secondary_dns", _ipv4(self.secondary_dns, "secondary DNS"))
        if self.dns_mode == "manual" and self.primary_dns is None:
            raise ValueError("Manual DNS mode requires a primary DNS server")

    def _validate_range(self) -> None:
        range_start = _ipv4(self.range_start, "range start") if self.range_start is not None else None
        range_end = _ipv4(self.range_end, "range end") if self.range_end is not None else None
        if range_start is not None:
            object.__setattr__(self, "range_start", range_start)
        if range_end is not None:
            object.__setattr__(self, "range_end", range_end)
        if (
            range_start is not None
            and range_end is not None
            and int(ipaddress.ip_address(range_start)) > int(ipaddress.ip_address(range_end))
        ):
            raise ValueError("DHCP range start must not exceed range end")

    def applied(self, network: LanNetwork) -> bool:
        """Whether every specified field already matches the network's live state."""
        dhcp = network.raw_data.get("dhcpSettings") or {}
        if self.enabled is not None and dhcp.get("enable") != self.enabled:
            return False
        if self.dns_mode is not None and dhcp.get("dhcpns") != self.dns_mode:
            return False
        if self.primary_dns is not None and dhcp.get("priDns") != self.primary_dns:
            return False
        if self.secondary_dns is not None and dhcp.get("sndDns") != self.secondary_dns:
            return False
        if self.lease_minutes is not None and dhcp.get("leasetime") != self.lease_minutes:
            return False
        if self.range_start is not None and dhcp.get("ipaddrStart") != self.range_start:
            return False
        return not (self.range_end is not None and dhcp.get("ipaddrEnd") != self.range_end)

    def payload(self, network: LanNetwork) -> dict:
        """Build the editor-shape write payload; routing and identity preserved."""
        current = validate_lan_dhcp_target(network)
        raw = network.raw_data
        dhcp: dict[str, object] = {
            "enable": self.enabled if self.enabled is not None else bool(current.get("enable", False)),
            "ipRangePool": deepcopy(current.get("ipRangePool") or []),
            "dhcpns": current.get("dhcpns", "auto"),
            "priDns": current.get("priDns"),
            "sndDns": current.get("sndDns"),
            "leasetime": current.get("leasetime"),
            "gateway": current.get("gateway"),
            "dhcpNextServer": current.get("dhcpNextServer"),
            "options": deepcopy(current.get("options") or []),
        }
        if self.dns_mode is not None:
            dhcp["dhcpns"] = self.dns_mode
            if self.dns_mode == "auto":
                dhcp["priDns"] = None
                dhcp["sndDns"] = None
        if self.primary_dns is not None:
            dhcp["priDns"] = self.primary_dns
        if self.secondary_dns is not None:
            dhcp["sndDns"] = self.secondary_dns
        if self.lease_minutes is not None:
            dhcp["leasetime"] = self.lease_minutes
        if self.range_start is not None or self.range_end is not None:
            start = self.range_start or current.get("ipaddrStart")
            end = self.range_end or current.get("ipaddrEnd")
            dhcp["ipRangePool"] = [{"ipaddrStart": start, "ipaddrEnd": end}]
        return {
            "name": raw["name"],
            "purpose": "interface",
            "allLan": bool(raw.get("allLan", False)),
            "interfaceIds": deepcopy(raw["interfaceIds"]),
            "vlan": raw["vlan"],
            "gatewaySubnet": raw["gatewaySubnet"],
            "domain": raw.get("domain"),
            "igmpSnoopEnable": bool(raw.get("igmpSnoopEnable", False)),
            "mldSnoopEnable": bool(raw.get("mldSnoopEnable", False)),
            "dhcpL2RelayEnable": bool(raw.get("dhcpL2RelayEnable", False)),
            "dhcpSettings": dhcp,
            "dhcpGuard": _guard_block(raw, "dhcpGuard", ("dhcpSvr1", "dhcpSvr2")),
            "dhcpv6Guard": _guard_block(raw, "dhcpv6Guard", ("dhcpv6Svr1", "dhcpv6Svr2")),
            "lanNetworkIpv6Config": _ipv6_none_block(),
        }
