"""Definitions for Omada network data objects."""

from .definitions import OmadaApiData


class DhcpReservation(OmadaApiData):
    """DHCP reservation on an Omada controller."""

    @property
    def id(self) -> str:
        """Reservation ID."""
        return self._data["id"]

    @property
    def mac(self) -> str:
        """Device MAC address."""
        return self._data["mac"]

    @property
    def ip(self) -> str:
        """Reserved IP address."""
        return self._data["ip"]

    @property
    def description(self) -> str | None:
        """Description / name for the reservation."""
        return self._data.get("description")

    @property
    def status(self) -> bool | None:
        """Whether the reservation is active."""
        return self._data.get("status")

    @property
    def net_id(self) -> str | None:
        """ID of the network this reservation belongs to."""
        return self._data.get("netId")

    @property
    def net_name(self) -> str | None:
        """Name of the network this reservation belongs to."""
        return self._data.get("netName")

    @property
    def client_name(self) -> str | None:
        """Name of the client associated with this reservation."""
        return self._data.get("clientName")

    @property
    def export_to_ip_mac_binding(self) -> bool | None:
        """Whether to export this reservation to IP-MAC binding."""
        return self._data.get("exportToIpMacBinding")


class LanNetwork(OmadaApiData):
    """LAN network configuration."""

    @property
    def id(self) -> str:
        """Controller ID for the LAN network."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """LAN network name."""
        return self._data["name"]

    @property
    def purpose(self) -> str:
        """Controller network purpose."""
        return self._data["purpose"]

    @property
    def vlan_id(self) -> int | None:
        """VLAN ID, when configured."""
        return self._data.get("vlan")

    @property
    def gateway_subnet(self) -> str | None:
        """Gateway IPv4 subnet in CIDR notation, when configured."""
        return self._data.get("gatewaySubnet")

    @property
    def dhcp_enabled(self) -> bool | None:
        """Whether DHCP is enabled for the network, when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("enable")

    @property
    def dhcp_range_start(self) -> str | None:
        """First address of the DHCP pool, when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("ipaddrStart")

    @property
    def dhcp_range_end(self) -> str | None:
        """Last address of the DHCP pool, when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("ipaddrEnd")

    @property
    def dhcp_dns_mode(self) -> str | None:
        """DNS mode of the DHCP server ('auto' or 'manual'), when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("dhcpns")

    @property
    def dhcp_primary_dns(self) -> str | None:
        """Primary DNS server handed out by DHCP, when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("priDns")

    @property
    def dhcp_secondary_dns(self) -> str | None:
        """Secondary DNS server handed out by DHCP, when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("sndDns")

    @property
    def dhcp_lease_minutes(self) -> int | None:
        """DHCP lease time in minutes, when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("leasetime")


class LanProfile(OmadaApiData):
    """LAN port profile (VLAN profile for switch ports)."""

    # Properties defined during vlan-listing implementation


class GatewayAcl(OmadaApiData):
    """Gateway ACL rule."""

    @property
    def id(self) -> str:
        """Rule ID."""
        return self._data["id"]

    @property
    def name(self) -> str | None:
        """Rule name (the label shown in the UI)."""
        return self._data.get("name")

    @property
    def index(self) -> int | None:
        """Rule priority index."""
        return self._data.get("index")

    @property
    def description(self) -> str | None:
        """Rule description (rarely populated by the controller)."""
        return self._data.get("description")

    @property
    def enabled(self) -> bool | None:
        """Whether the rule is enabled."""
        return self._data.get("status")

    @property
    def policy(self) -> int | None:
        """Rule policy (0: allow, 1: deny)."""
        return self._data.get("policy")

    @property
    def protocols(self) -> list:
        """Matched protocols."""
        return self._data.get("protocols", [])


class SwitchAcl(OmadaApiData):
    """Switch ACL rule."""

    @property
    def id(self) -> str:
        """Rule ID."""
        return self._data["id"]

    @property
    def index(self) -> int | None:
        """Rule priority index."""
        return self._data.get("index")

    @property
    def description(self) -> str | None:
        """Rule description."""
        return self._data.get("description")

    @property
    def enabled(self) -> bool | None:
        """Whether the rule is enabled."""
        return self._data.get("status")

    @property
    def policy(self) -> int | None:
        """Rule policy (0: allow, 1: deny)."""
        return self._data.get("policy")

    @property
    def protocols(self) -> list:
        """Matched protocols."""
        return self._data.get("protocols", [])


class EapAcl(OmadaApiData):
    """EAP (access point) ACL rule."""

    @property
    def id(self) -> str:
        """Rule ID."""
        return self._data["id"]

    @property
    def index(self) -> int | None:
        """Rule priority index."""
        return self._data.get("index")

    @property
    def description(self) -> str | None:
        """Rule description."""
        return self._data.get("description")

    @property
    def enabled(self) -> bool | None:
        """Whether the rule is enabled."""
        return self._data.get("status")

    @property
    def policy(self) -> int | None:
        """Rule policy (0: allow, 1: deny)."""
        return self._data.get("policy")

    @property
    def protocols(self) -> list:
        """Matched protocols."""
        return self._data.get("protocols", [])


class GroupProfile(OmadaApiData):
    """Group profile (IP group, MAC group, IP-Port group, etc.)."""

    @property
    def id(self) -> str:
        """Group ID."""
        return self._data.get("groupId", self._data.get("id"))

    @property
    def name(self) -> str | None:
        """Group name."""
        return self._data.get("name")

    @property
    def type(self) -> int | None:
        """Group type code."""
        return self._data.get("type")

    @property
    def count(self) -> int | None:
        """Number of entries in the group."""
        return self._data.get("count")


class IpMacBinding(OmadaApiData):
    """IP-MAC binding entry."""

    @property
    def id(self) -> str:
        """Binding ID."""
        return self._data["id"]

    @property
    def ip(self) -> str:
        """Bound IP address."""
        return self._data["ip"]

    @property
    def mac(self) -> str:
        """Bound MAC address."""
        return self._data["mac"]

    @property
    def enabled(self) -> bool | None:
        """Whether the binding is enabled."""
        return self._data.get("status")

    @property
    def description(self) -> str | None:
        """Binding description."""
        return self._data.get("description")

    @property
    def interface_type(self) -> int | None:
        """Interface type the binding applies to."""
        return self._data.get("interfaceType")

    @property
    def interface_id(self) -> str | None:
        """Interface ID the binding applies to."""
        return self._data.get("interfaceId")
