"""Definitions for Omada routing and NAT data objects."""

import ipaddress
from copy import deepcopy
from dataclasses import dataclass

from .definitions import OmadaApiData


class OmadaStaticRoute(OmadaApiData):
    """A configured static route."""

    @property
    def id(self) -> str:
        """Route ID."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """Route name."""
        return self._data["name"]

    @property
    def enabled(self) -> bool | None:
        """Whether the route is enabled."""
        return self._data.get("status")

    @property
    def destinations(self) -> list:
        """Destination subnets in CIDR notation."""
        return self._data.get("destinations", [])

    @property
    def route_type(self) -> int | None:
        """Route type (0: next-hop gateway, 1: local interface)."""
        return self._data.get("routeType")

    @property
    def next_hop(self) -> str | None:
        """Next-hop IP for gateway routes."""
        return self._data.get("nextHopIp")

    @property
    def interface_id(self) -> str | None:
        """Interface ID for interface routes."""
        return self._data.get("interfaceId")

    @property
    def metric(self) -> int | None:
        """Route metric."""
        return self._data.get("metric")


class OmadaRouteEntry(OmadaApiData):
    """One live entry of a routing table (gateway or switch shape)."""

    @property
    def id(self) -> int | None:
        """Entry number (gateway table only)."""
        return self._data.get("id")

    @property
    def interface(self) -> str | None:
        """Egress interface name (gateway table only)."""
        return self._data.get("interfaceName")

    @property
    def destinations(self) -> list:
        """Destination subnets in CIDR notation."""
        value = self._data.get("destinationIp", [])
        if isinstance(value, str):
            return [value]
        return list(value)

    @property
    def next_hop(self) -> str | None:
        """Next-hop IP."""
        return self._data.get("nextHop")

    @property
    def metric(self) -> int | None:
        """Route metric (gateway table only)."""
        return self._data.get("metric")

    @property
    def device_name(self) -> str | None:
        """Switch name (switch table only)."""
        return self._data.get("name")

    @property
    def device_mac(self) -> str | None:
        """Switch MAC (switch table only)."""
        return self._data.get("mac")

    @property
    def distance(self) -> int | None:
        """Administrative distance (switch table only)."""
        return self._data.get("distance")


class OmadaPortForwarding(OmadaApiData):
    """A configured NAT port-forwarding rule."""

    @property
    def id(self) -> str:
        """Rule ID."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """Rule name."""
        return self._data["name"]

    @property
    def enabled(self) -> bool | None:
        """Whether the rule is enabled."""
        return self._data.get("status")

    @property
    def external_port(self) -> str | None:
        """External (WAN-side) port or range."""
        return self._data.get("externalPort")

    @property
    def forward_ip(self) -> str | None:
        """Internal destination IP."""
        return self._data.get("forwardIp")

    @property
    def forward_port(self) -> str | None:
        """Internal destination port or range."""
        return self._data.get("forwardPort")

    @property
    def protocol(self) -> int | None:
        """Protocol (1: TCP, 2: UDP, 3: TCP/UDP)."""
        return self._data.get("protocol")

    @property
    def wan_port_ids(self) -> list:
        """WAN port IDs this rule applies to."""
        return self._data.get("interfaceWanPortId", [])


class OmadaPortForwardingStatus(OmadaApiData):
    """Live status counters for a port-forwarding rule."""

    @property
    def name(self) -> str | None:
        """Rule name."""
        return self._data.get("name")

    @property
    def external_port(self) -> str | None:
        """External (WAN-side) port or range."""
        return self._data.get("externalPort")

    @property
    def internal_ip(self) -> str | None:
        """Internal destination IP."""
        return self._data.get("internalIp")

    @property
    def internal_port(self) -> str | None:
        """Internal destination port or range."""
        return self._data.get("internalPort")

    @property
    def protocol(self) -> int | None:
        """Protocol (1: TCP, 2: UDP, 3: TCP/UDP)."""
        return self._data.get("protocol")

    @property
    def packets(self) -> int | None:
        """Forwarded packet count."""
        return self._data.get("packets")

    @property
    def bytes(self) -> int | None:
        """Forwarded byte count."""
        return self._data.get("bytes")


def _rule_name(value: str, kind: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > 64:
        raise ValueError(f"{kind} name must contain 1-64 characters")
    return value.strip()


def _port_spec(value: str, field: str) -> str:
    parts = value.split("-")
    if len(parts) not in (1, 2) or not all(p.isdigit() and 1 <= int(p) <= 65535 for p in parts):
        raise ValueError(f"Invalid {field}: expected a port or range like 443 or 8000-8010")
    if len(parts) == 2 and int(parts[0]) > int(parts[1]):
        raise ValueError(f"Invalid {field}: range start must not exceed range end")
    return value


def _ipv4(value: str, field: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except (AttributeError, ValueError) as error:
        raise ValueError(f"Invalid {field}: expected an IPv4 address") from error
    if address.version != 4:
        raise ValueError(f"Invalid {field}: expected an IPv4 address")
    return str(address)


def _cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except (AttributeError, ValueError) as error:
        raise ValueError(f"Invalid destination subnet: {value}") from error


def resolve_forwarding_target(target: str, rules: list[OmadaPortForwarding], *, by_id: bool = False) -> OmadaPortForwarding:
    """Resolve an exact ID/name, or strictly an ID after an earlier selection."""
    matches = [r for r in rules if r.raw_data.get("id") == target or (not by_id and r.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("Port-forwarding target is missing or ambiguous; use an exact rule ID")
    identity = matches[0].raw_data.get("id")
    if sum(r.raw_data.get("id") == identity for r in rules) != 1:
        raise ValueError("Port-forwarding target identity is ambiguous; inspect controller inventory")
    return matches[0]


def resolve_static_route_target(target: str, routes: list[OmadaStaticRoute], *, by_id: bool = False) -> OmadaStaticRoute:
    """Resolve an exact ID/name, or strictly an ID after an earlier selection."""
    matches = [r for r in routes if r.raw_data.get("id") == target or (not by_id and r.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("Static-route target is missing or ambiguous; use an exact route ID")
    identity = matches[0].raw_data.get("id")
    if sum(r.raw_data.get("id") == identity for r in routes) != 1:
        raise ValueError("Static-route target identity is ambiguous; inspect controller inventory")
    return matches[0]


@dataclass(frozen=True)
class PortForwardingCreate:
    """Create one NAT port-forwarding rule."""

    name: str
    external_port: str
    forward_ip: str
    forward_port: str
    wan_port_ids: list[str]
    protocol: int = 1
    enabled: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _rule_name(self.name, "Port-forwarding rule"))
        object.__setattr__(self, "external_port", _port_spec(self.external_port, "external port"))
        object.__setattr__(self, "forward_ip", _ipv4(self.forward_ip, "forward IP"))
        object.__setattr__(self, "forward_port", _port_spec(self.forward_port, "forward port"))
        if not self.wan_port_ids or not all(isinstance(w, str) and w for w in self.wan_port_ids):
            raise ValueError("At least one WAN port ID is required")
        if self.protocol not in (1, 2, 3):
            raise ValueError("Protocol must be 1 (TCP), 2 (UDP) or 3 (TCP/UDP)")
        if type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self) -> dict:
        """Return the verified create body."""
        return {
            "name": self.name,
            "status": self.enabled,
            "from": 0,
            "interfaceWanPortId": list(self.wan_port_ids),
            "externalPort": self.external_port,
            "forwardIp": self.forward_ip,
            "forwardPort": self.forward_port,
            "protocol": self.protocol,
            "dMZ": False,
        }


@dataclass(frozen=True)
class PortForwardingUpdate:
    """Change a port-forwarding rule; unspecified fields are preserved."""

    name: str | None = None
    external_port: str | None = None
    forward_ip: str | None = None
    forward_port: str | None = None
    protocol: int | None = None
    enabled: bool | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.name, self.external_port, self.forward_ip, self.forward_port, self.protocol, self.enabled)):
            raise ValueError("At least one port-forwarding change is required")
        if self.name is not None:
            object.__setattr__(self, "name", _rule_name(self.name, "Port-forwarding rule"))
        if self.external_port is not None:
            object.__setattr__(self, "external_port", _port_spec(self.external_port, "external port"))
        if self.forward_ip is not None:
            object.__setattr__(self, "forward_ip", _ipv4(self.forward_ip, "forward IP"))
        if self.forward_port is not None:
            object.__setattr__(self, "forward_port", _port_spec(self.forward_port, "forward port"))
        if self.protocol is not None and self.protocol not in (1, 2, 3):
            raise ValueError("Protocol must be 1 (TCP), 2 (UDP) or 3 (TCP/UDP)")
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self, rule: OmadaPortForwarding) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(rule.raw_data)
        body.pop("id", None)
        body.pop("site", None)
        body.pop("resource", None)
        if self.name is not None:
            body["name"] = self.name
        if self.external_port is not None:
            body["externalPort"] = self.external_port
        if self.forward_ip is not None:
            body["forwardIp"] = self.forward_ip
        if self.forward_port is not None:
            body["forwardPort"] = self.forward_port
        if self.protocol is not None:
            body["protocol"] = self.protocol
        if self.enabled is not None:
            body["status"] = self.enabled
        return body


@dataclass(frozen=True)
class StaticRouteCreate:
    """Create one static route (gateway next-hop or local interface target)."""

    name: str
    destinations: list[str]
    route_type: int = 0
    next_hop: str | None = None
    interface_id: str | None = None
    metric: int = 0
    enabled: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _rule_name(self.name, "Static route"))
        if not self.destinations:
            raise ValueError("At least one destination subnet is required")
        object.__setattr__(self, "destinations", [_cidr(d) for d in self.destinations])
        if self.route_type not in (0, 1):
            raise ValueError("Route type must be 0 (gateway) or 1 (interface)")
        if self.route_type == 0:
            if self.next_hop is None:
                raise ValueError("Gateway routes require a next-hop IP")
            object.__setattr__(self, "next_hop", _ipv4(self.next_hop, "next-hop IP"))
        else:
            if not self.interface_id:
                raise ValueError("Interface routes require an interface ID")
        if type(self.metric) is not int or self.metric < 0:
            raise ValueError("Metric must be a non-negative integer")
        if type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self) -> dict:
        """Return the verified create body."""
        body: dict[str, object] = {
            "name": self.name,
            "status": self.enabled,
            "destinations": list(self.destinations),
            "routeType": self.route_type,
            "metric": self.metric,
        }
        if self.route_type == 0:
            body["nextHopIp"] = self.next_hop
        else:
            body["interfaceType"] = 1
            body["interfaceId"] = self.interface_id
        return body


@dataclass(frozen=True)
class StaticRouteUpdate:
    """Change a static route; unspecified fields are preserved."""

    name: str | None = None
    destinations: list[str] | None = None
    next_hop: str | None = None
    metric: int | None = None
    enabled: bool | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.name, self.destinations, self.next_hop, self.metric, self.enabled)):
            raise ValueError("At least one static-route change is required")
        if self.name is not None:
            object.__setattr__(self, "name", _rule_name(self.name, "Static route"))
        if self.destinations is not None:
            if not self.destinations:
                raise ValueError("At least one destination subnet is required")
            object.__setattr__(self, "destinations", [_cidr(d) for d in self.destinations])
        if self.next_hop is not None:
            object.__setattr__(self, "next_hop", _ipv4(self.next_hop, "next-hop IP"))
        if self.metric is not None and (type(self.metric) is not int or self.metric < 0):
            raise ValueError("Metric must be a non-negative integer")
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self, route: OmadaStaticRoute) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(route.raw_data)
        body.pop("id", None)
        body.pop("site", None)
        body.pop("resource", None)
        if self.name is not None:
            body["name"] = self.name
        if self.destinations is not None:
            body["destinations"] = list(self.destinations)
        if self.next_hop is not None:
            body["nextHopIp"] = self.next_hop
        if self.metric is not None:
            body["metric"] = self.metric
        if self.enabled is not None:
            body["status"] = self.enabled
        return body
