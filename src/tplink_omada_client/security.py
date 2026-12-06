"""Definitions for Omada security data objects (URL filtering, attack defense, firewall)."""

import ipaddress
import re
from copy import deepcopy
from dataclasses import dataclass

from .definitions import OmadaApiData
from .networks import GatewayAcl, IpMacBinding


class OmadaUrlFilter(OmadaApiData):
    """A URL-filtering rule (gateway or EAP scope)."""

    @property
    def id(self) -> str | None:
        """Rule ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Rule name."""
        return self._data.get("name")

    @property
    def enabled(self) -> bool | None:
        """Whether the rule is enabled."""
        return self._data.get("status", self._data.get("enable"))

    @property
    def policy(self) -> int | None:
        """Filter policy (0: allow-list, 1: deny-list)."""
        return self._data.get("policy")

    @property
    def mode(self) -> int | None:
        """Matching mode, when reported."""
        return self._data.get("mode")

    @property
    def urls(self) -> list:
        """Filtered URL or keyword entries, when reported."""
        return self._data.get("urls", self._data.get("filteringUrls", []))


class OmadaAttackDefense(OmadaApiData):
    """Gateway flood-defense and packet-anomaly-defense configuration."""

    @property
    def tcp_syn_flood(self) -> bool | None:
        """Whether multi-connection TCP SYN flood defense is enabled."""
        return self._data.get("tcpConnEnable")

    @property
    def udp_flood(self) -> bool | None:
        """Whether multi-connection UDP flood defense is enabled."""
        return self._data.get("udpConnEnable")

    @property
    def icmp_flood(self) -> bool | None:
        """Whether multi-connection ICMP flood defense is enabled."""
        return self._data.get("icmpConnEnable")

    @property
    def tcp_scan_reject(self) -> bool | None:
        """Whether TCP scan (stealth FIN/Xmas/Null) blocking is enabled."""
        return self._data.get("tcpScanReject")

    @property
    def wan_ping_attack_defense(self) -> bool | None:
        """Whether WAN ping-attack defense is enabled."""
        return self._data.get("pingWanEnable")


class OmadaFirewall(OmadaApiData):
    """Gateway firewall state timeouts and options."""

    @property
    def tcp_established_timeout(self) -> int | None:
        """TCP established-state timeout in seconds."""
        return self._data.get("tcpEstablished")

    @property
    def udp_stream_timeout(self) -> int | None:
        """UDP stream-state timeout in seconds."""
        return self._data.get("udpStream")

    @property
    def broadcast_ping(self) -> bool | None:
        """Whether broadcast ping responses are enabled."""
        return self._data.get("broadcastPing")

    @property
    def receive_redirects(self) -> bool | None:
        """Whether ICMP redirect receiving is enabled."""
        return self._data.get("receiveRedirects")

    @property
    def send_redirects(self) -> bool | None:
        """Whether ICMP redirect sending is enabled."""
        return self._data.get("sendRedirects")

    @property
    def syn_cookies(self) -> bool | None:
        """Whether SYN cookies are enabled."""
        return self._data.get("synCookies")


class OmadaIpMacBindingConfig(OmadaApiData):
    """Site-wide IP-MAC binding enforcement configuration."""

    @property
    def enabled(self) -> bool | None:
        """Whether IP-MAC binding enforcement is enabled."""
        return self._data.get("enable")


# Writable attack-defense toggles observed on 5.15.20.39 (support/resource keys excluded).
ATTACK_DEFENSE_FIELDS = frozenset({
    "tcpConnEnable",
    "udpConnEnable",
    "icmpConnEnable",
    "tcpSrcEnable",
    "udpSrcEnable",
    "icmpSrcEnable",
    "tcpNoflagEnable",
    "tcpScanReject",
    "pingDeathEnable",
    "pingLargeEnable",
    "pingWanEnable",
    "tcpWinnukeEnable",
    "tcpFinSynEnable",
    "tcpFinNoackEnable",
    "ipOptionEnable",
    "ipoptSecureEnable",
    "ipoptLooseRouteEnable",
    "ipoptStrictRouteEnable",
    "ipoptRecordRouteEnable",
    "ipoptStreamEnable",
    "ipoptTimestampEnable",
    "ipoptNoopEnable",
})


def _acl_name(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > 64:
        raise ValueError("ACL rule name must contain 1-64 characters")
    return value.strip()


def _acl_ids(values: list[str], field: str) -> list[str]:
    if not values or not all(isinstance(v, str) and v for v in values):
        raise ValueError(f"At least one {field} ID is required")
    return list(values)


@dataclass(frozen=True)
class GatewayAclDirection:
    """Traffic direction selection for a gateway ACL rule."""

    lan_to_wan: bool = True
    lan_to_lan: bool = False
    wan_ids: list[str] | None = None
    vpn_ids: list[str] | None = None

    def __post_init__(self) -> None:
        if type(self.lan_to_wan) is not bool or type(self.lan_to_lan) is not bool:
            raise ValueError("Direction flags must be booleans")
        if self.lan_to_lan and (self.lan_to_wan or self.wan_ids or self.vpn_ids):
            raise ValueError("LAN-to-LAN direction conflicts with other directions")
        object.__setattr__(self, "wan_ids", list(self.wan_ids or []))
        object.__setattr__(self, "vpn_ids", list(self.vpn_ids or []))

    def payload(self) -> dict:
        """Return the direction block."""
        return {
            "lanToWan": self.lan_to_wan,
            "lanToLan": self.lan_to_lan,
            "wanInIds": list(self.wan_ids or []),
            "vpnInIds": list(self.vpn_ids or []),
        }


@dataclass(frozen=True)
class GatewayAclCreate:
    """Create one gateway ACL rule (disabled by default; enable explicitly)."""

    name: str
    policy: int
    protocols: list[int]
    source_type: int
    source_ids: list[str]
    destination_type: int
    destination_ids: list[str]
    direction: GatewayAclDirection | None = None
    syslog: bool = False
    enabled: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _acl_name(self.name))
        if self.policy not in (0, 1):
            raise ValueError("Policy must be 0 (deny) or 1 (permit)")
        if not self.protocols or any(type(p) is not int or not 0 <= p <= 255 for p in self.protocols):
            raise ValueError("At least one IP protocol number (0-255) is required")
        if self.source_type not in (0, 1, 2):
            raise ValueError("Source type must be 0 (network), 1 (IP group) or 2 (IP-port group)")
        object.__setattr__(self, "source_ids", _acl_ids(self.source_ids, "source"))
        if self.destination_type not in (1, 2):
            raise ValueError("Destination type must be 1 (IP group) or 2 (IP-port group)")
        object.__setattr__(self, "destination_ids", _acl_ids(self.destination_ids, "destination"))
        if type(self.syslog) is not bool or type(self.enabled) is not bool:
            raise ValueError("Syslog and enabled must be booleans")
        if self.direction is None:
            object.__setattr__(self, "direction", GatewayAclDirection())

    def payload(self) -> dict:
        """Return the verified create body."""
        assert self.direction is not None
        return {
            "name": self.name,
            "type": 0,
            "status": self.enabled,
            "policy": self.policy,
            "protocols": list(self.protocols),
            "sourceIds": list(self.source_ids),
            "destinationIds": list(self.destination_ids),
            "syslog": self.syslog,
            "sourceType": self.source_type,
            "destinationType": self.destination_type,
            "direction": self.direction.payload(),
            "stateMode": 0,
            "states": {"stateNew": True, "established": True, "related": True, "invalid": False},
        }


@dataclass(frozen=True)
class GatewayAclUpdate:
    """Change a gateway ACL rule; unspecified fields are preserved."""

    name: str | None = None
    policy: int | None = None
    protocols: list[int] | None = None
    enabled: bool | None = None
    syslog: bool | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.name, self.policy, self.protocols, self.enabled, self.syslog)):
            raise ValueError("At least one ACL change is required")
        if self.name is not None:
            object.__setattr__(self, "name", _acl_name(self.name))
        if self.policy is not None and self.policy not in (0, 1):
            raise ValueError("Policy must be 0 (deny) or 1 (permit)")
        if self.protocols is not None and (not self.protocols or any(type(p) is not int or not 0 <= p <= 255 for p in self.protocols)):
            raise ValueError("At least one IP protocol number (0-255) is required")
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")
        if self.syslog is not None and type(self.syslog) is not bool:
            raise ValueError("Syslog must be a boolean")

    def payload(self, rule: GatewayAcl) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(rule.raw_data)
        body.pop("id", None)
        body.pop("site", None)
        body.pop("resource", None)
        if self.name is not None:
            body["name"] = self.name
        if self.policy is not None:
            body["policy"] = self.policy
        if self.protocols is not None:
            body["protocols"] = list(self.protocols)
        if self.enabled is not None:
            body["status"] = self.enabled
        if self.syslog is not None:
            body["syslog"] = self.syslog
        return body


def resolve_acl_target(target: str, rules: list[GatewayAcl], *, by_id: bool = False) -> GatewayAcl:
    """Resolve an exact ID/name, or strictly an ID after an earlier selection."""
    matches = [r for r in rules if r.raw_data.get("id") == target or (not by_id and r.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("ACL target is missing or ambiguous; use an exact rule ID")
    identity = matches[0].raw_data.get("id")
    if sum(r.raw_data.get("id") == identity for r in rules) != 1:
        raise ValueError("ACL target identity is ambiguous; inspect controller inventory")
    return matches[0]


@dataclass(frozen=True)
class UrlFilterCreate:
    """Create one URL-filtering rule (URL or keyword mode; disabled by default)."""

    name: str
    policy: int
    source_type: int
    source_ids: list[str]
    mode: int = 0
    urls: list[str] | None = None
    keywords: list[str] | None = None
    scope: str = "gateway"
    enabled: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _acl_name(self.name))
        if self.policy not in (0, 1):
            raise ValueError("Policy must be 0 (deny) or 1 (permit)")
        if self.source_type not in (0, 1, 2):
            raise ValueError("Source type must be 0 (network), 1 (IP group) or 2 (IP-port group)")
        object.__setattr__(self, "source_ids", _acl_ids(self.source_ids, "source"))
        if self.mode not in (0, 1):
            raise ValueError("Mode must be 0 (URL) or 1 (keyword)")
        if self.mode == 0 and not self.urls:
            raise ValueError("URL mode requires at least one URL")
        if self.mode == 1 and not self.keywords:
            raise ValueError("Keyword mode requires at least one keyword")
        if self.scope not in ("gateway", "eap"):
            raise ValueError("Scope must be 'gateway' or 'eap'")
        if type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self) -> dict:
        """Return the verified create body."""
        return {
            "type": "ap" if self.scope == "eap" else "gateway",
            "name": self.name,
            "status": self.enabled,
            "policy": self.policy,
            "sourceType": self.source_type,
            "sourceIds": list(self.source_ids),
            "mode": self.mode,
            "urls": list(self.urls or []),
            "keywords": list(self.keywords or []),
            "filterMode": 0,
        }


@dataclass(frozen=True)
class UrlFilterUpdate:
    """Change a URL-filtering rule; unspecified fields are preserved."""

    name: str | None = None
    policy: int | None = None
    urls: list[str] | None = None
    keywords: list[str] | None = None
    enabled: bool | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.name, self.policy, self.urls, self.keywords, self.enabled)):
            raise ValueError("At least one URL-filter change is required")
        if self.name is not None:
            object.__setattr__(self, "name", _acl_name(self.name))
        if self.policy is not None and self.policy not in (0, 1):
            raise ValueError("Policy must be 0 (deny) or 1 (permit)")
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self, rule: OmadaUrlFilter) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(rule.raw_data)
        body.pop("id", None)
        body.pop("site", None)
        body.pop("resource", None)
        if self.name is not None:
            body["name"] = self.name
        if self.policy is not None:
            body["policy"] = self.policy
        if self.urls is not None:
            body["urls"] = list(self.urls)
        if self.keywords is not None:
            body["keywords"] = list(self.keywords)
        if self.enabled is not None:
            body["status"] = self.enabled
        return body


def resolve_urlfilter_target(target: str, rules: list[OmadaUrlFilter], *, by_id: bool = False) -> OmadaUrlFilter:
    """Resolve an exact ID/name, or strictly an ID after an earlier selection."""
    matches = [r for r in rules if r.raw_data.get("id") == target or (not by_id and r.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("URL-filter target is missing or ambiguous; use an exact rule ID")
    identity = matches[0].raw_data.get("id")
    if sum(r.raw_data.get("id") == identity for r in rules) != 1:
        raise ValueError("URL-filter target identity is ambiguous; inspect controller inventory")
    return matches[0]


# Writable firewall fields observed on 5.15.20.39.
FIREWALL_INT_FIELDS = frozenset({
    "icmp",
    "other",
    "tcpClose",
    "tcpCloseWait",
    "tcpEstablished",
    "tcpFinWait",
    "tcpLastAck",
    "tcpSynRecv",
    "tcpSynSent",
    "tcpTimeWait",
    "udpOther",
    "udpStream",
})
FIREWALL_BOOL_FIELDS = frozenset({"broadcastPing", "receiveRedirects", "sendRedirects", "synCookies"})
FIREWALL_TIMEOUT_MIN = 1
FIREWALL_TIMEOUT_MAX = 2097151


_MAC_RE = re.compile(r"^([0-9A-F]{2}-){5}[0-9A-F]{2}$")


def _binding_mac(value: str) -> str:
    mac = value.upper().replace(":", "-")
    if not _MAC_RE.match(mac):
        raise ValueError("Invalid MAC address (expected XX:XX:XX:XX:XX:XX or XX-XX-XX-XX-XX-XX)")
    return mac


def _binding_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except (AttributeError, ValueError) as error:
        raise ValueError("Invalid binding IP: expected an IPv4 address") from error
    if address.version != 4:
        raise ValueError("Invalid binding IP: expected an IPv4 address")
    return str(address)


def _binding_description(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or not value.isprintable() or len(value) > 50:
        raise ValueError("Binding description must be 0-50 printable ASCII characters")
    return value


def resolve_binding_target(target: str, bindings: list[IpMacBinding], *, by_id: bool = False) -> IpMacBinding:
    """Resolve an exact ID, MAC or IP (strict ID when by_id=True)."""
    if by_id:
        matches = [b for b in bindings if b.raw_data.get("id") == target]
    else:
        matches = [b for b in bindings if target in (b.raw_data.get("id"), b.mac, b.ip)]
    if len(matches) != 1:
        raise ValueError("IP-MAC binding target is missing or ambiguous; use an exact binding ID")
    identity = matches[0].raw_data.get("id")
    if sum(b.raw_data.get("id") == identity for b in bindings) != 1:
        raise ValueError("IP-MAC binding target identity is ambiguous; inspect controller inventory")
    return matches[0]


@dataclass(frozen=True)
class IpMacBindingCreate:
    """Create one IP-MAC binding entry."""

    ip: str
    mac: str
    interface_type: int
    interface_id: str
    description: str = ""
    enabled: bool = True
    export_to_dhcp: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "ip", _binding_ip(self.ip))
        object.__setattr__(self, "mac", _binding_mac(self.mac))
        if type(self.interface_type) is not int:
            raise ValueError("Interface type must be an integer")
        if not isinstance(self.interface_id, str) or not self.interface_id:
            raise ValueError("Interface ID is required")
        object.__setattr__(self, "description", _binding_description(self.description))
        if type(self.enabled) is not bool or type(self.export_to_dhcp) is not bool:
            raise ValueError("Enabled and export flags must be booleans")

    def payload(self) -> dict:
        """Return the verified create body."""
        return {
            "ip": self.ip,
            "mac": self.mac,
            "status": self.enabled,
            "exportToDhcpReservation": self.export_to_dhcp,
            "interfaceType": self.interface_type,
            "interfaceId": self.interface_id,
            "description": self.description,
        }


@dataclass(frozen=True)
class IpMacBindingUpdate:
    """Change an IP-MAC binding entry; unspecified fields are preserved."""

    ip: str | None = None
    mac: str | None = None
    description: str | None = None
    enabled: bool | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.ip, self.mac, self.description, self.enabled)):
            raise ValueError("At least one binding change is required")
        if self.ip is not None:
            object.__setattr__(self, "ip", _binding_ip(self.ip))
        if self.mac is not None:
            object.__setattr__(self, "mac", _binding_mac(self.mac))
        if self.description is not None:
            object.__setattr__(self, "description", _binding_description(self.description))
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self, binding: IpMacBinding) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(binding.raw_data)
        body.pop("id", None)
        body.pop("site", None)
        body.pop("resource", None)
        if self.ip is not None:
            body["ip"] = self.ip
        if self.mac is not None:
            body["mac"] = self.mac
        if self.description is not None:
            body["description"] = self.description
        if self.enabled is not None:
            body["status"] = self.enabled
        return body
