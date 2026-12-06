"""Client for Omada Site requests."""

import json
import time
from collections.abc import AsyncIterable
from dataclasses import dataclass

from awesomeversion import AwesomeVersion

from .auth import DOT1X_BOOL_FIELDS, DOT1X_INT_FIELDS, OmadaDot1xConfig, OmadaMacAuthConfig, OmadaPortal
from .clients import (
    OmadaClientDetails,
    OmadaConnectedClient,
    OmadaNetworkClient,
    OmadaWiredClient,
    OmadaWiredClientDetails,
    OmadaWirelessClient,
    OmadaWirelessClientDetails,
)
from .definitions import (
    BandwidthControl,
    ChannelWidth,
    Eth802Dot1X,
    LedSetting,
    LinkDuplex,
    LinkSpeed,
    NetworkTagsSetting,
    PoEMode,
    RadioId,
)
from .devices import (
    OmadaAccesPointLanPortSettings,
    OmadaAccessPoint,
    OmadaAccessPointRadioSettings,
    OmadaApChannel,
    OmadaApRadioChannels,
    OmadaDevice,
    OmadaFirmwareUpdate,
    OmadaGateway,
    OmadaGatewayPortConfig,
    OmadaGatewayPortStatus,
    OmadaListDevice,
    OmadaPortProfile,
    OmadaSwitch,
    OmadaSwitchPort,
    OmadaSwitchPortDetails,
)
from .exceptions import ConnectionFailed, InvalidDevice, OmadaClientException
from .hotspot import OmadaHotspotClient, OmadaHotspotDashboard
from .insights import OmadaRogueAp, OmadaSiteConfig, OmadaStatPoint, OmadaWanPort
from .landhcp import LanDhcpSettings, resolve_lan_target, validate_lan_dhcp_target
from .logs import OmadaAlert, OmadaAuditLog, OmadaEvent
from .networks import DhcpReservation, EapAcl, GatewayAcl, GroupProfile, IpMacBinding, LanNetwork, SwitchAcl
from .omadaapiconnection import OmadaApiConnection
from .profiles import (
    GroupCreate,
    GroupUpdate,
    OmadaApnProfile,
    OmadaBonjourService,
    OmadaCliConfig,
    OmadaLdapProfile,
    OmadaPpskProfile,
    OmadaRadiusProfile,
    OmadaRateLimitProfile,
    OmadaServiceType,
    OmadaTimeRange,
    TimeRangeCreate,
    TimeRangeUpdate,
    resolve_profile_target,
)
from .routing import (
    OmadaPortForwarding,
    OmadaPortForwardingStatus,
    OmadaRouteEntry,
    OmadaStaticRoute,
    PortForwardingCreate,
    PortForwardingUpdate,
    StaticRouteCreate,
    StaticRouteUpdate,
    resolve_forwarding_target,
    resolve_static_route_target,
)
from .security import (
    ATTACK_DEFENSE_FIELDS,
    FIREWALL_BOOL_FIELDS,
    FIREWALL_INT_FIELDS,
    FIREWALL_TIMEOUT_MAX,
    FIREWALL_TIMEOUT_MIN,
    GatewayAclCreate,
    GatewayAclUpdate,
    IpMacBindingCreate,
    IpMacBindingUpdate,
    OmadaAttackDefense,
    OmadaFirewall,
    OmadaIpMacBindingConfig,
    OmadaUrlFilter,
    UrlFilterCreate,
    UrlFilterUpdate,
    resolve_acl_target,
    resolve_binding_target,
    resolve_urlfilter_target,
)
from .services import (
    IptvUpdate,
    OmadaDdnsEntry,
    OmadaIptvConfig,
    OmadaMdnsRule,
    OmadaPortSchedule,
    OmadaRebootSchedule,
    OmadaSnmpConfig,
    OmadaSshConfig,
    OmadaUpnpConfig,
    RebootScheduleCreate,
    RebootScheduleUpdate,
    UpnpUpdate,
    resolve_reboot_target,
)
from .topology import OmadaTopology
from .traffic import OmadaBandwidthRule, OmadaBandwidthStatus, OmadaGatewayQosEntry
from .vlans import VlanCreate, VlanUpdate, resolve_vlan_target, validate_vlan_conflicts, validate_vlan_target
from .vpn import _VPN_LIST_ENDPOINTS, OmadaVpnCategory, OmadaVpnPolicy
from .wireless import OmadaSsid, OmadaWlanGroup, SsidCreate, SsidUpdate, resolve_ssid_target, validate_ssid_target


@dataclass
class PortProfileOverrides:
    """
    Overrides that can be applied to a switch port.
    Leaving these as None should leave the existing setting unchanged.

    Currently, we don't support bandwidth limits and mirroring modes, these WILL get reset regardless
    """

    enable_poe: bool | None = None
    dot1x_mode: Eth802Dot1X | None = None
    lldp_med_enable: bool | None = None
    loopback_detect: bool | None = None
    spanning_tree_enable: bool | None = None
    port_isolation: bool | None = None
    loopback_detect_vlan_based: bool | None = None
    flow_control: bool | None = None
    eee: bool | None = None


@dataclass
class SwitchPortSettings:
    """
    Settings that can be applied to a switch port

    Specify the values you want to modify. The remaining values will be unaffected
    """

    name: str | None = None
    # Port profile to apply
    profile_id: str | None = None
    native_network_id: str | None = None
    duplex: LinkDuplex | None = None
    link_speed: LinkSpeed | None = None
    # Port labels
    tag_ids: list[str] | None = None
    network_tags_setting: NetworkTagsSetting | None = None
    # Set if network_tags_setting is CUSTOM
    tagged_network_ids: list[str] | None = None
    untagged_network_ids: list[str] | None = None
    # Voice network
    voice_network: bool | None = None
    # Set if voice_network is True
    voice_network_id: str | None = None

    profile_override_enabled: bool | None = None
    # Set if profile_override_enabled is True to specify overrides, otherwise the profile's settings are used
    profile_overrides: PortProfileOverrides | None = None


@dataclass
class AccessPointPortSettings:
    """
    Settings that can be applied to network ports on access points

    Specify the values you want to modify. The remaining values will be unaffected
    """

    enable_poe: bool | None = None
    vlan_enable: bool | None = None
    vlan_id: int | None = None


@dataclass
class AccessPointRadioSettings:
    """
    Settings that can be applied to one radio of an access point

    Specify the values you want to modify. The remaining values will be unaffected
    """

    radio_enabled: bool | None = None
    channel_width: ChannelWidth | None = None
    # The 802.11 channel number, e.g. 36. Use 0 to let the access point choose.
    channel: int | None = None
    tx_power: int | None = None


@dataclass
class GatewayPortSettings:
    """
    Settings that can be applied to network ports on gateways

    Specify the values you want to modify. The remaining values will be unaffected
    """

    enable_poe: bool | None = None


@dataclass
class OmadaClientFixedAddress:
    """
    Describes a fixed IP address reservation for a client
    """

    network_id: str | None = None
    ip_address: str | None = None


@dataclass
class OmadaClientRateLimit:
    """
    Rate limit settings that can be applied to a client.

    Specify the values you want to modify. The remaining values will be unaffected.
    Limits are controller-native values (Kbps per the installed editor); unit flags
    are 0 (Kbps) or 1 (Mbps) display selectors.
    """

    enabled: bool | None = None
    down_enabled: bool | None = None
    down_limit: int | None = None
    down_unit: int | None = None
    up_enabled: bool | None = None
    up_limit: int | None = None
    up_unit: int | None = None


@dataclass
class OmadaClientSettings:
    """
    Settings that can be applied to a client
    """

    name: str | None = None
    lock_to_aps: list[str] | None = None
    fixed_address: OmadaClientFixedAddress | None = None
    rate_limit: OmadaClientRateLimit | None = None


class OmadaSiteClient:
    """Client for querying an Omada site's devices."""

    def __init__(self, site_id: str, api: OmadaApiConnection):
        self._api = api
        self._site_id = site_id

    async def block_client(self, mac_or_client: str | OmadaNetworkClient) -> None:
        """Block the specified client from the network."""
        if isinstance(mac_or_client, OmadaConnectedClient):
            mac = mac_or_client.mac
        else:
            mac = mac_or_client
        await self._api.request("post", self._api.format_url(f"cmd/clients/{mac}/block", self._site_id))

    async def unblock_client(self, mac_or_client: str | OmadaNetworkClient) -> None:
        """Unblock the specified client from the network."""
        if isinstance(mac_or_client, OmadaConnectedClient):
            mac = mac_or_client.mac
        else:
            mac = mac_or_client
        await self._api.request("post", self._api.format_url(f"cmd/clients/{mac}/unblock", self._site_id))

    async def reconnect_client(self, mac_or_client: str | OmadaNetworkClient) -> None:
        """Reconnect the specified client."""
        if isinstance(mac_or_client, OmadaConnectedClient):
            mac = mac_or_client.mac
        else:
            mac = mac_or_client
        await self._api.request("post", self._api.format_url(f"cmd/clients/{mac}/reconnect", self._site_id))

    async def get_client(self, mac_or_client: str | OmadaNetworkClient) -> OmadaClientDetails:
        """Get the details of a client"""
        if isinstance(mac_or_client, OmadaConnectedClient):
            mac = mac_or_client.mac
        else:
            mac = mac_or_client

        result = await self._api.request("get", self._api.format_url(f"clients/{mac}", self._site_id))

        if result.get("wireless"):
            return OmadaWirelessClientDetails(result)
        else:
            return OmadaWiredClientDetails(result)

    async def update_client(self, mac_or_client: str | OmadaNetworkClient, settings: OmadaClientSettings):
        """Update configuration of a client"""
        if isinstance(mac_or_client, OmadaConnectedClient):
            mac = mac_or_client.mac
        else:
            mac = mac_or_client

        payload = {}
        if settings.name:
            payload["name"] = settings.name
        if settings.lock_to_aps is not None:
            payload["clientLockToApSetting"] = {
                "enable": len(settings.lock_to_aps) > 0,
                "aps": settings.lock_to_aps,
            }
        if settings.fixed_address:
            if settings.fixed_address.ip_address:
                payload["ipSetting"] = {
                    "useFixedAddr": True,
                    "netId": settings.fixed_address.network_id,
                    "ip": settings.fixed_address.ip_address,
                }
            else:
                payload["ipSetting"] = {"useFixedAddr": False}
        if settings.rate_limit:
            payload["rateLimit"] = await self._merge_rate_limit(mac, settings.rate_limit)
        if not payload:
            return await self.get_client(mac_or_client)

        result = await self._api.request("patch", self._api.format_url(f"clients/{mac}", self._site_id), json=payload)
        if result.get("wireless"):
            return OmadaWirelessClientDetails(result)
        else:
            return OmadaWiredClientDetails(result)

    async def _merge_rate_limit(self, mac: str, settings: OmadaClientRateLimit) -> dict:
        """Merge requested rate-limit values over the client's current settings."""
        current = await self.get_client(mac)
        merged = dict(current.raw_data.get("rateLimit") or {})
        if settings.enabled is not None:
            merged["enable"] = settings.enabled
        if settings.down_enabled is not None:
            merged["downEnable"] = settings.down_enabled
        if settings.down_limit is not None:
            merged["downLimit"] = self._validate_rate_limit(settings.down_limit, "downstream")
        if settings.down_unit is not None:
            merged["downUnit"] = self._validate_rate_unit(settings.down_unit, "downstream")
        if settings.up_enabled is not None:
            merged["upEnable"] = settings.up_enabled
        if settings.up_limit is not None:
            merged["upLimit"] = self._validate_rate_limit(settings.up_limit, "upstream")
        if settings.up_unit is not None:
            merged["upUnit"] = self._validate_rate_unit(settings.up_unit, "upstream")
        return merged

    @staticmethod
    def _validate_rate_limit(value: int, direction: str) -> int:
        if type(value) is not int or value < 0:
            raise ValueError(f"Invalid {direction} rate limit: expected a non-negative integer")
        return value

    @staticmethod
    def _validate_rate_unit(value: int, direction: str) -> int:
        if value not in (0, 1):
            raise ValueError(f"Invalid {direction} rate unit: expected 0 (Kbps) or 1 (Mbps)")
        return value

    async def get_connected_clients(self) -> AsyncIterable[OmadaConnectedClient]:
        """Get the clients connected to the site network."""
        if (await self._api.get_controller_version()) >= AwesomeVersion("6.2.0.0"):
            request_url = self._api.format_openapi_url("clients", version="v2", site=self._site_id)
            async for client in self._api.iterate_pages_openapi(
                request_url,
                body={"filters": {"active": True}, "sorts": {}, "hideHealthUnsupported": True, "scope": 1},
            ):
                is_wireless = client.get("wireless")
                if is_wireless:
                    yield OmadaWirelessClient(client)
                elif is_wireless is False:
                    yield OmadaWiredClient(client)
        else:
            request_url = self._api.format_url("clients", self._site_id)
            async for client in self._api.iterate_pages(request_url, {"filters.active": "false"}):
                is_wireless = client.get("wireless")
                if is_wireless:
                    yield OmadaWirelessClient(client)
                elif is_wireless is False:
                    yield OmadaWiredClient(client)

    async def get_known_clients(self) -> AsyncIterable[OmadaNetworkClient]:
        """Get the clients connected to the site network."""
        async for client in self._api.iterate_pages(self._api.format_url("insight/clients", self._site_id)):
            is_wireless = client.get("wireless")
            if is_wireless:
                yield OmadaWirelessClient(client)
            elif is_wireless is False:
                yield OmadaWiredClient(client)

    async def get_devices(self) -> list[OmadaListDevice]:
        """Get the list of devices on the site."""

        result = await self._api.request("get", self._api.format_url("devices", self._site_id))

        return [OmadaListDevice(d) for d in result]

    async def get_device(self, mac: str) -> OmadaListDevice:
        """Get a single device by mac."""
        # So wasteful
        return next(d for d in await self.get_devices() if d.mac == mac)

    async def get_topology(self) -> OmadaTopology:
        """Get the site's physical network topology tree, rooted at its gateway(s)."""

        result = await self._api.request("get", self._api.format_url("topology", self._site_id))

        return OmadaTopology(result)

    async def get_switches(self) -> list[OmadaSwitch]:
        """Get the list of switches on the site."""

        return [await self.get_switch(d) for d in await self.get_devices() if d.type == "switch"]

    async def get_access_points(self) -> list[OmadaAccessPoint]:
        """Get the list of access points on the site."""

        return [await self.get_access_point(d) for d in await self.get_devices() if d.type == "ap"]

    async def get_access_point(self, mac_or_device: str | OmadaDevice) -> OmadaAccessPoint:
        """Get an access point by Mac address or Omada device."""

        if isinstance(mac_or_device, OmadaDevice):
            if mac_or_device.type != "ap":
                raise InvalidDevice()
            mac = mac_or_device.mac
        else:
            mac = mac_or_device

        result = await self._api.request("get", self._api.format_url(f"eaps/{mac}", self._site_id))

        return OmadaAccessPoint(result)

    async def get_access_point_port(self, mac_or_device: str | OmadaDevice, port_name: str) -> OmadaAccesPointLanPortSettings:
        """Get the config of a single network port on an access point."""
        ap = await self.get_access_point(mac_or_device)

        port = next(p for p in ap.lan_port_settings if p.port_name == port_name)
        if port is None:
            raise InvalidDevice(f"Port {port_name} not found")
        return port

    async def get_switch(self, mac_or_device: str | OmadaDevice) -> OmadaSwitch:
        """Get a switch by Mac address or Omada device."""

        if isinstance(mac_or_device, OmadaDevice):
            if mac_or_device.type != "switch":
                raise InvalidDevice()
            mac = mac_or_device.mac
        else:
            mac = mac_or_device

        result = await self._api.request("get", self._api.format_url(f"switches/{mac}", self._site_id))

        return OmadaSwitch(result)

    async def get_switch_ports(self, mac_or_device: str | OmadaDevice) -> list[OmadaSwitchPortDetails]:
        """Get ports of a switch by Mac address or Omada device."""

        if isinstance(mac_or_device, OmadaDevice):
            if mac_or_device.type != "switch":
                raise InvalidDevice()
            mac = mac_or_device.mac
        else:
            mac = mac_or_device

        result = await self._api.request("get", self._api.format_url(f"switches/{mac}/ports", self._site_id))

        return [OmadaSwitchPortDetails(p) for p in result]

    async def get_switch_port(
        self,
        mac_or_device: str | OmadaDevice,
        index_or_port: int | OmadaSwitchPort,
    ) -> OmadaSwitchPortDetails:
        """Get a single port of a switch by Mac address or Omada device,
        and port number or port object of OmadaSwitch device."""

        if isinstance(mac_or_device, OmadaDevice):
            if mac_or_device.type != "switch":
                raise InvalidDevice()
            mac = mac_or_device.mac
        else:
            mac = mac_or_device

        if isinstance(index_or_port, OmadaSwitchPort):
            port = index_or_port.port
        else:
            port = index_or_port

        result = await self._api.request("get", self._api.format_url(f"switches/{mac}/ports/{port}", self._site_id))

        return OmadaSwitchPortDetails(result)

    async def get_switch_port_overrides(
        self,
        mac_or_device: str | OmadaDevice,
        index_or_port: int | OmadaSwitchPort,
    ) -> PortProfileOverrides:
        """Return the current override settings for the port of a switch, or the current profile settings as default."""

        port = await self.get_switch_port(mac_or_device, index_or_port)

        result = PortProfileOverrides()

        # Return the current settings based on the overrides if they exist
        if port.has_profile_override:
            result.enable_poe = port.poe_mode == PoEMode.ENABLED
            result.dot1x_mode = port.eth_802_1x_control
            result.lldp_med_enable = port.lldp_med_enabled
            result.loopback_detect = port.loopback_detect_enabled
            result.spanning_tree_enable = port.spanning_tree_enabled
            result.port_isolation = port.port_isolation_enabled
            if port.has_eee:
                result.eee = port.eee_enabled
            if port.has_flow_control:
                result.flow_control = port.flow_control_enabled
            if port.has_loopback_detect_vlan_based:
                result.loopback_detect_vlan_based = port.loopback_detect_vlan_based_enabled

            return result

        # Otherwise the profile's config values are used to augment the port settings
        prof = await self.get_port_profile(port.profile_id)

        poe_mode = prof.poe_mode != PoEMode.DISABLED

        result.enable_poe = poe_mode
        result.dot1x_mode = prof.eth_802_1x_control
        result.lldp_med_enable = prof.lldp_med_enabled
        result.loopback_detect = prof.loopback_detect_enabled
        result.spanning_tree_enable = prof.spanning_tree_enabled
        result.port_isolation = prof.port_isolation_enabled
        if prof.has_eee:
            result.eee = prof.eee_enabled
        if prof.has_flow_control:
            result.flow_control = prof.flow_control_enabled
        if prof.has_loopback_detect_vlan_based:
            result.loopback_detect_vlan_based = prof.loopback_detect_vlan_based_enabled

        return result

    async def update_access_point_port(
        self,
        mac_or_device: str | OmadaDevice,
        port_name: str,
        setting: AccessPointPortSettings,
    ) -> OmadaAccesPointLanPortSettings:
        """Update the settings for a lan port on the access point."""

        # Get the latest representation of the acccess point
        access_point = await self.get_access_point(mac_or_device)

        port_settings = [
            {
                "id": port_name,
                "lanPort": port_name,
                "localVlanEnable": setting.vlan_enable if setting.vlan_enable is not None else ps.local_vlan_enable,
                "localVlanId": setting.vlan_id if setting.vlan_id is not None else ps.local_vlan_id,
                "poeOutEnable": setting.enable_poe if setting.enable_poe is not None and ps.supports_poe else ps.poe_enable,
            }
            for ps in access_point.lan_port_settings
            if ps.port_name == port_name
        ]

        payload = {"lanPortSettings": port_settings}

        result = await self._api.request(
            "patch",
            self._api.format_url(f"eaps/{access_point.mac}", self._site_id),
            json=payload,
        )

        updated_ap = OmadaAccessPoint(result)
        # The caller probably only cares about the updated port status
        return next(p for p in updated_ap.lan_port_settings if p.port_name == port_name)

    async def get_access_point_channels(self, mac_or_device: str | OmadaDevice) -> list[OmadaApRadioChannels]:
        """Get the channels available to each radio of an access point.

        The available channels depend on the hardware and on the regulatory
        region, so they have to be read from the device.
        """
        mac = mac_or_device.mac if isinstance(mac_or_device, OmadaDevice) else mac_or_device
        result = await self._api.request("get", self._api.format_url(f"eaps/{mac}/channelInfo", self._site_id))
        return [OmadaApRadioChannels(r) for r in result.get("data", [])]

    async def set_access_point_radio_settings(
        self,
        mac_or_device: str | OmadaDevice,
        band: RadioId,
        settings: AccessPointRadioSettings,
    ) -> OmadaAccessPointRadioSettings:
        """Update the settings of one radio on an access point.

        Note that the access point takes a little while to apply the change, and
        a DFS channel only comes into use once its radar check has completed, so
        the radio status will not reflect the new settings immediately.
        """
        access_point = await self.get_access_point(mac_or_device)
        existing = access_point.radio_settings(band)
        if existing is None:
            raise InvalidDevice(f"Access point {access_point.mac} has no {band.name} radio")

        # The controller replaces the whole radio settings object, so start from
        # the current values and apply only what the caller asked to change.
        radio_payload = dict(existing.raw_data)

        if settings.radio_enabled is not None:
            radio_payload["radioEnable"] = settings.radio_enabled
        if settings.channel_width is not None:
            # The controller expects the channel width as a string
            radio_payload["channelWidth"] = str(settings.channel_width.value)
        if settings.tx_power is not None:
            radio_payload["txPower"] = settings.tx_power
        if settings.channel is not None:
            if settings.channel == 0:
                # Automatic channel selection. The frequency has to be cleared too.
                radio_payload["channel"] = 0
                radio_payload["freq"] = 0
            else:
                channel = await self._find_access_point_channel(access_point, band, settings.channel)
                radio_payload["channel"] = channel.index
                radio_payload["freq"] = channel.frequency

        payload = {"channelLimitType": 0, band.settings_key: radio_payload}

        await self._api.request(
            "put",
            self._api.format_url(f"eaps/{access_point.mac}/config/radios", self._site_id),
            json=payload,
        )

        # The update response doesn't include the new settings, so read them back
        updated_ap = await self.get_access_point(access_point.mac)
        updated = updated_ap.radio_settings(band)
        if updated is None:
            raise InvalidDevice(f"Access point {access_point.mac} no longer reports a {band.name} radio")
        return updated

    async def _find_access_point_channel(self, access_point: OmadaAccessPoint, band: RadioId, channel: int) -> OmadaApChannel:
        """Map an 802.11 channel number to the channel the controller expects."""
        radios = await self.get_access_point_channels(access_point)
        if band.value >= len(radios):
            raise InvalidDevice(f"Access point {access_point.mac} has no channel list for its {band.name} radio")

        available = radios[band.value].channels
        for candidate in available:
            if candidate.channel == channel:
                return candidate

        supported = ", ".join(str(c.channel) for c in available)
        raise InvalidDevice(f"Channel {channel} is not available on the {band.name} radio of {access_point.mac}. Available: {supported}")

    def _build_base_port_payload(
        self,
        settings: SwitchPortSettings,
        port: OmadaSwitchPortDetails,
    ) -> dict:
        """Build the base payload for switch port update."""
        payload = {
            "name": settings.name or port.name,
            "profileId": settings.profile_id or port.profile_id,
            "linkSpeed": settings.link_speed if settings.link_speed is not None else port.link_speed,
            "duplex": settings.duplex if settings.duplex is not None else port.duplex,
            "profileOverrideEnable": False,
            "tagIds": settings.tag_ids if settings.tag_ids is not None else port.tag_ids,
        }

        if settings.native_network_id or port.native_network_id:
            payload["nativeNetworkId"] = settings.native_network_id or port.native_network_id

        # Add network tags settings to the payload.
        network_tags_setting = settings.network_tags_setting if settings.network_tags_setting is not None else port.network_tags_setting
        if network_tags_setting != NetworkTagsSetting.UNKNOWN:
            payload["networkTagsSetting"] = network_tags_setting
            if network_tags_setting == NetworkTagsSetting.CUSTOM:
                payload["tagNetworkIds"] = (
                    settings.tagged_network_ids if settings.tagged_network_ids is not None else port.tagged_network_ids
                )
                payload["untagNetworkIds"] = (
                    settings.untagged_network_ids if settings.untagged_network_ids is not None else port.untagged_network_ids
                )

        # Add voice network settings to the payload.
        if port.has_voice_network:
            voice_network_setting = settings.voice_network if settings.voice_network is not None else port.voice_network_enabled
            payload["voiceNetworkEnable"] = voice_network_setting
            if voice_network_setting:
                payload["voiceNetworkId"] = settings.voice_network_id if settings.voice_network_id is not None else port.voice_network_id

        return payload

    async def _add_override_settings_to_payload(
        self,
        payload: dict,
        settings: SwitchPortSettings,
        mac: str,
        port: OmadaSwitchPortDetails,
    ) -> None:
        """Add profile override settings to the payload."""
        existing_overrides = await self.get_switch_port_overrides(mac, port)
        new_overrides = settings.profile_overrides or PortProfileOverrides()

        payload["profileOverrideEnable"] = True

        # Hacks
        payload["operation"] = "switching"
        payload["bandWidthCtrlType"] = BandwidthControl.OFF

        enable_poe = new_overrides.enable_poe if new_overrides.enable_poe is not None else existing_overrides.enable_poe
        payload["poe"] = PoEMode.ENABLED if enable_poe else PoEMode.DISABLED
        dot1x = new_overrides.dot1x_mode if new_overrides.dot1x_mode is not None else existing_overrides.dot1x_mode
        if dot1x is not None and dot1x != Eth802Dot1X.UNKNOWN:
            payload["dot1x"] = dot1x
        payload["lldpMedEnable"] = (
            new_overrides.lldp_med_enable if new_overrides.lldp_med_enable is not None else existing_overrides.lldp_med_enable
        )
        payload["loopbackDetectEnable"] = (
            new_overrides.loopback_detect if new_overrides.loopback_detect is not None else existing_overrides.loopback_detect
        )
        payload["spanningTreeEnable"] = (
            new_overrides.spanning_tree_enable
            if new_overrides.spanning_tree_enable is not None
            else existing_overrides.spanning_tree_enable
        )
        payload["portIsolationEnable"] = (
            new_overrides.port_isolation if new_overrides.port_isolation is not None else existing_overrides.port_isolation
        )

        if (await self._api.get_controller_version()) < AwesomeVersion("6"):
            # Possibly no longer valid
            payload["topoNotifyEnable"] = False
        else:
            # Settings that might be non-optional in 6.0+ versions
            eee = new_overrides.eee if new_overrides.eee is not None else existing_overrides.eee
            if eee is not None:
                payload["eeeEnable"] = eee
            fce = new_overrides.flow_control if new_overrides.flow_control is not None else existing_overrides.flow_control
            if fce is not None:
                payload["flowControlEnable"] = fce
            ldvbe = (
                new_overrides.loopback_detect_vlan_based
                if new_overrides.loopback_detect_vlan_based is not None
                else existing_overrides.loopback_detect_vlan_based
            )
            if ldvbe is not None:
                payload["loopbackDetectVlanBasedEnable"] = ldvbe

            payload["dhcpL2RelaySettings"] = {"enable": False}

    async def update_switch_port(
        self,
        mac_or_device: str | OmadaDevice,
        index_or_port: int | OmadaSwitchPort,
        settings: SwitchPortSettings,
    ) -> OmadaSwitchPortDetails:
        """Applies an existing profile to a switch on the port"""

        if isinstance(mac_or_device, OmadaDevice):
            if mac_or_device.type != "switch":
                raise InvalidDevice()
            mac = mac_or_device.mac
        else:
            mac = mac_or_device

        if isinstance(index_or_port, OmadaSwitchPort):
            port = index_or_port
        else:
            port = await self.get_switch_port(mac_or_device, index_or_port)

        override_setting = settings.profile_override_enabled if settings.profile_override_enabled is not None else port.has_profile_override

        payload = self._build_base_port_payload(settings, port)
        if override_setting:
            await self._add_override_settings_to_payload(payload, settings, mac, port)

        if (await self._api.get_controller_version()) < AwesomeVersion("6"):
            request_url = self._api.format_url(f"switches/{mac}/ports/{port.port}", self._site_id)
        else:
            request_url = self._api.format_openapi_url(f"switches/{mac}/ports/{port.port}", site=self._site_id)

        await self._api.request(
            "patch",
            request_url,
            json=payload,
        )

        return await self.get_switch_port(mac, port)

    async def get_port_profile(self, profile_id: str) -> OmadaPortProfile:
        """Get the details of a port profile by ID."""
        profiles = await self.get_port_profiles()

        profile = next((p for p in profiles if p.profile_id == profile_id), None)

        if not profile:
            raise InvalidDevice(f"Port profile {profile_id} does not exist")
        return profile

    async def get_port_profiles(self) -> list[OmadaPortProfile]:
        """Lists the available switch port profiles that can be applied."""

        if (await self._api.get_controller_version()) >= AwesomeVersion("6.2.0.0"):
            request_url = self._api.format_openapi_url("lan-profiles", version="v2", site=self._site_id)
            return [OmadaPortProfile(p) async for p in self._api.iterate_pages_openapi_get(request_url)]

        result = await self._api.request("get", self._api.format_url("setting/lan/profileSummary", self._site_id))

        return [OmadaPortProfile(p) for p in result["data"]]

    async def get_firmware_details(self, mac_or_device: str | OmadaDevice) -> OmadaFirmwareUpdate:
        """Get details of the device firware and available upgrades."""

        if isinstance(mac_or_device, OmadaDevice):
            mac = mac_or_device.mac
        else:
            mac = mac_or_device

        result = await self._api.request("get", self._api.format_url(f"devices/{mac}/firmware", self._site_id))

        return OmadaFirmwareUpdate(result)

    async def start_firmware_upgrade(self, mac_or_device: str | OmadaDevice) -> bool:
        """Begin an automatic firmware upgrade of the specified device"""

        if isinstance(mac_or_device, OmadaDevice):
            mac = mac_or_device.mac
        else:
            mac = mac_or_device

        payload = {"mac": mac}
        await self._api.request(
            "post",
            self._api.format_url(f"cmd/devices/{mac}/onlineUpgrade", self._site_id),
            json=payload,
        )

        return True

    async def get_gateways(self) -> list[OmadaGateway]:
        """Get the list of gateways (routers) on the site. (Zero or one!)"""

        return [await self.get_gateway(d) for d in await self.get_devices() if d.type == "gateway"]

    async def _get_gateway_mac(self, mac_or_device: str | OmadaDevice | None) -> str:
        if mac_or_device is None:
            mac_or_device = next((d for d in await self.get_devices() if d.type == "gateway"), None)
            if mac_or_device is None:
                raise InvalidDevice("No gateways found in site")

        if isinstance(mac_or_device, OmadaDevice):
            if mac_or_device.type != "gateway":
                raise InvalidDevice()
            return mac_or_device.mac
        return mac_or_device

    async def get_gateway(self, mac_or_device: str | OmadaDevice | None = None) -> OmadaGateway:
        """Get the gatway (router) for the site by Mac address or Omada device. (There can be only one!)"""

        mac = await self._get_gateway_mac(mac_or_device)
        result = await self._api.request("get", self._api.format_url(f"gateways/{mac}", self._site_id))

        return OmadaGateway(result)

    async def get_gateway_port(self, port_id: int, mac_or_deviec: str | OmadaDevice | None = None) -> OmadaGatewayPortConfig:
        """Get the port config for a specified port on the gateway"""
        gw = await self.get_gateway(mac_or_deviec)
        port_config = next(p for p in gw.port_configs if p.port_number == port_id)
        if port_config is None:
            raise InvalidDevice(f"Port {port_id} not found")
        return port_config

    async def set_gateway_wan_port_connect_state(
        self,
        port_id: int,
        connect: bool,
        mac_or_device: str | OmadaDevice | None = None,
        ipv6: bool = False,
    ) -> OmadaGatewayPortStatus:
        """Connects or disconnects the specified WAN port of the gateway to the internet."""
        mac = await self._get_gateway_mac(mac_or_device)
        payload = {"portId": port_id, "operation": 1 if connect else 0}

        result = await self._api.request(
            "post",
            self._api.format_url(
                f"cmd/gateways/{mac}/{'ipv6State' if ipv6 else 'internetState'}",
                self._site_id,
            ),
            json=payload,
        )
        return OmadaGatewayPortStatus(result)

    async def set_gateway_port_settings(
        self,
        port_id: int,
        settings: GatewayPortSettings,
        mac_or_device: str | OmadaDevice | None = None,
    ) -> OmadaGatewayPortConfig:
        """Sets the settings for the specified port of the gateway."""
        mac = await self._get_gateway_mac(mac_or_device)

        # Currently, we (and the Omada API) only supports PoE, so if the caller isn't asking for a PoE change,
        # it's a no-op, but we should still return the current settings
        if settings.enable_poe is not None:
            # Reject requests that ask to set PoE on gateways that don't support it
            gw = await self.get_gateway(mac)
            if not gw.supports_poe and settings.enable_poe is not None:
                raise InvalidDevice("This gateway does not support PoE")

            # Thanks to dkriegner, we know the request format is:
            # {
            #     "lldpEnable": false,
            #     "echoServer": "0.0.0.0",
            #     "poeSettings": [
            #         {"enable": true, "portId": 5},
            #         {"enable": true, "portId": 6},
            #         {"enable": true, "portId": 7},
            #         {"enable": true, "portId": 8},
            #         {"enable": true, "portId": 9},
            #         {"enable": true, "portId": 10},
            #         {"enable": true, "portId": 11},
            #         {"enable": true, "portId": 12},
            #     ],
            # }
            # We probably don't need to specify all of these for PATCH, but it's what the UI does,
            # and I have no way of testing
            payload = {
                "lldpEnable": gw.lldp_enabled,
                "echoServer": gw.echo_server,
                "poeSettings": [
                    # Output an entry for every port that supports PoE, setting the appropriate port as requested
                    {
                        "enable": settings.enable_poe
                        if settings.enable_poe is not None and port_id == p.port_number
                        else p.poe_mode == PoEMode.ENABLED,
                        "portId": p.port_number,
                    }
                    for p in gw.port_configs
                    if p.poe_mode != PoEMode.NONE
                ],
            }

            await self._api.request(
                "patch",
                self._api.format_url(gw.resource_path, self._site_id),
                json=payload,
            )

        # The result data includes an incomplete representation of the gateway port state,
        # so we just request a new update
        return await self.get_gateway_port(port_id, mac)

    async def set_led_setting(self, mac_or_device: str | OmadaDevice, setting: LedSetting) -> bool:
        """Sets the onboard LED setting for the device"""
        if isinstance(mac_or_device, OmadaDevice):
            device = mac_or_device
        else:
            device = await self.get_device(mac_or_device)

        payload = {"mac": device.mac, "ledSetting": setting.value}
        await self._api.request(
            "patch",
            self._api.format_url(device.resource_path, self._site_id),
            json=payload,
        )

        return True

    async def get_vpn_policies(self) -> list[OmadaVpnPolicy]:
        """Get all VPN policies (server / client / site-to-site) for the site."""
        policies: list[OmadaVpnPolicy] = []
        for category in OmadaVpnCategory:
            slug = _VPN_LIST_ENDPOINTS[category]
            url = self._api.format_openapi_url(f"vpn/{slug}", version="v2", site=self._site_id)
            try:
                result = await self._api.request("get", url, params={"page": 1, "pageSize": 100})
            except OmadaClientException:
                continue
            for item in result.get("data", []):
                policies.append(OmadaVpnPolicy(category, item))
        return policies

    async def set_vpn_policy_enabled(self, policy_id: str, enabled: bool) -> None:
        """Enable or disable a VPN policy by id. Works for every VPN type."""
        url = self._api.format_openapi_url(f"vpn/{policy_id}/status", version="v1", site=self._site_id)
        await self._api.request("patch", url, json={"status": enabled})

    async def _dhcp_url(self) -> str:
        """Return the DHCP API URL for the current controller version.

        Pre-6.2 controllers reject the OpenAPI path with 401 and serve the
        same resource under the legacy path instead.
        """
        if (await self._api.get_controller_version()) >= AwesomeVersion("6.2.0.0"):
            return self._api.format_openapi_url("setting/service/dhcp", site=self._site_id)
        return self._api.format_url("setting/service/dhcp", self._site_id)

    async def get_lan_networks(self) -> list[LanNetwork]:
        """Get all LAN networks for this site."""
        url = self._api.format_url("setting/lan/networks", self._site_id)
        return [LanNetwork(data) async for data in self._api.iterate_pages(url)]

    async def preview_vlan_create(self, settings: VlanCreate) -> dict:
        """Validate a VLAN-only create and return its payload without writing."""
        payload = settings.payload()
        validate_vlan_conflicts(payload, await self.get_lan_networks())
        return payload

    async def preview_vlan_update(self, target: str, settings: VlanUpdate, *, by_id: bool = False) -> tuple[LanNetwork, dict]:
        """Resolve a unique target (strict ID when by_id=True) without writing."""
        networks = await self.get_lan_networks()
        network = resolve_vlan_target(target, networks, by_id=by_id)
        payload = settings.payload(network)
        validate_vlan_conflicts(payload, networks, exclude_id=network.id)
        return network, payload

    async def preview_vlan_delete(self, target: str, *, by_id: bool = False) -> LanNetwork:
        """Validate a VLAN-only deletion; by_id=True never falls back to names."""
        network = resolve_vlan_target(target, await self.get_lan_networks(), by_id=by_id)
        validate_vlan_target(network)
        return network

    @staticmethod
    def _vlan_payload_matches(actual: object, expected: dict) -> bool:
        """Compare writable fields, allowing absent null-valued guard fields."""
        if not isinstance(actual, dict):
            return False
        for key, value in expected.items():
            if key == "vlans":
                try:
                    key, value = "vlan", int(value)
                except (TypeError, ValueError):
                    return False
            current = actual.get(key)
            if isinstance(value, dict):
                if (
                    not isinstance(current, dict)
                    or any(current[k] is not None for k in current.keys() - value.keys())
                    or not OmadaSiteClient._vlan_payload_matches(current, value)
                ):
                    return False
            elif current != value:
                return False
        return True

    async def _write_vlan(self, operation: str, method: str, url: str, payload: dict | None = None) -> None:
        """Send one write, retaining recovery guidance if its outcome is unknown."""
        try:
            if payload is None:
                await self._api.request(method, url)
            else:
                await self._api.request(method, url, json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                f"VLAN {operation} response lost; write may have succeeded; inspect controller state before retrying"
            ) from error

    async def _get_vlan_readback(self, operation: str) -> list[LanNetwork]:
        """Read after acknowledgement, retaining ambiguous-success recovery guidance."""
        try:
            return await self.get_lan_networks()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                f"VLAN {operation} read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error

    def _verify_vlan_readback(self, matches: list[LanNetwork], payload: dict, operation: str, networks: list[LanNetwork]) -> LanNetwork:
        if len(matches) != 1 or not self._vlan_payload_matches(matches[0].raw_data, payload):
            raise OmadaClientException(f"VLAN {operation} read-back failed; inspect controller state before retrying")
        try:
            validate_vlan_target(matches[0])
            resolve_vlan_target(matches[0].id, networks, by_id=True)
        except ValueError as error:
            raise OmadaClientException(f"VLAN {operation} read-back metadata failed validation; inspect controller state") from error
        return matches[0]

    async def create_vlan(self, settings: VlanCreate) -> LanNetwork:
        """Create one VLAN-only network and verify it; no routing/DHCP changes."""
        payload = await self.preview_vlan_create(settings)
        await self._write_vlan("create", "post", self._api.format_url("setting/lan/vlans", self._site_id), payload)
        networks = await self._get_vlan_readback("create")
        matches = [n for n in networks if n.raw_data.get("name") == settings.name and n.vlan_id == settings.vlan_id]
        return self._verify_vlan_readback(matches, payload, "create", networks)

    async def update_vlan(self, target: str, settings: VlanUpdate, *, by_id: bool = False) -> LanNetwork:
        """Update a VLAN-only network; use by_id=True for an already-resolved ID."""
        network, payload = await self.preview_vlan_update(target, settings, by_id=by_id)
        if payload["name"] == network.name and payload["vlan"] == network.vlan_id:
            return network
        await self._write_vlan("update", "patch", self._api.format_url(f"setting/lan/networks/{network.id}", self._site_id), payload)
        networks = await self._get_vlan_readback("update")
        matches = [n for n in networks if n.raw_data.get("id") == network.id]
        return self._verify_vlan_readback(matches, payload, "update", networks)

    async def delete_vlan(self, target: str, *, by_id: bool = False) -> None:
        """Delete and verify absence; use by_id=True for an already-resolved ID."""
        network = await self.preview_vlan_delete(target, by_id=by_id)
        await self._write_vlan("delete", "delete", self._api.format_url(f"setting/lan/networks/{network.id}", self._site_id))
        if any(
            not isinstance(n.raw_data.get("id"), str) or not n.id or n.id == network.id for n in await self._get_vlan_readback("delete")
        ):
            raise OmadaClientException("VLAN delete read-back failed; inspect controller state before retrying")

    async def get_dhcp_reservations(self) -> list[DhcpReservation]:
        """Get all DHCP reservations for this site."""
        url = await self._dhcp_url()
        if (await self._api.get_controller_version()) >= AwesomeVersion("6.2.0.0"):
            return [DhcpReservation(d) async for d in self._api.iterate_pages_openapi_get(url)]
        return [DhcpReservation(d) async for d in self._api.iterate_pages(url)]

    async def create_dhcp_reservation(
        self,
        mac: str,
        ip: str,
        net_id: str,
        description: str | None = None,
    ) -> DhcpReservation:
        """Create a new DHCP reservation. net_id is the LAN Network ID."""
        body: dict[str, object] = {
            "mac": mac,
            "ip": ip,
            "netId": net_id,
            "status": True,
        }
        if description:
            body["description"] = description
        result = await self._api.request(
            "post",
            await self._dhcp_url(),
            json=body,
        )
        if isinstance(result, dict):
            return DhcpReservation(result)
        # Pre-6.2 controllers acknowledge creates with the new reservation ID; read it back.
        want = mac.upper().replace(":", "-")
        for reservation in await self.get_dhcp_reservations():
            if reservation.mac.upper().replace(":", "-") == want:
                return reservation
        raise OmadaClientException("DHCP reservation create succeeded but the entry was not found on read-back")

    async def update_dhcp_reservation(
        self,
        mac: str,
        ip: str | None = None,
        description: str | None = None,
        enabled: bool | None = None,
    ) -> DhcpReservation:
        """Update an existing DHCP reservation identified by MAC."""
        body: dict[str, object] = {}
        if ip is not None:
            body["ip"] = ip
        if description is not None:
            body["description"] = description
        if enabled is not None:
            body["status"] = enabled
        if (await self._api.get_controller_version()) >= AwesomeVersion("6.2.0.0"):
            result = await self._api.request(
                "patch",
                (await self._dhcp_url()) + "/" + mac.lower(),
                json=body,
            )
            return DhcpReservation(result)
        # Pre-6.2: PUT with a full body (partial PATCH is rejected), then read
        # back, since the ACK carries no object.
        want = mac.upper().replace(":", "-")
        current = next(
            (r for r in await self.get_dhcp_reservations() if r.mac.upper().replace(":", "-") == want),
            None,
        )
        if current is None:
            raise OmadaClientException(f"DHCP reservation for MAC {mac} not found")
        full: dict[str, object] = {"mac": current.mac, "ip": current.ip, "status": current.status}
        if current.net_id is not None:
            full["netId"] = current.net_id
        if current.description is not None:
            full["description"] = current.description
        full.update(body)
        await self._api.request(
            "put",
            (await self._dhcp_url()) + "/" + mac.lower(),
            json=full,
        )
        for reservation in await self.get_dhcp_reservations():
            if reservation.mac.upper().replace(":", "-") == want:
                return reservation
        raise OmadaClientException("DHCP reservation update succeeded but the entry was not found on read-back")

    async def delete_dhcp_reservation(self, mac: str) -> None:
        """Delete an existing DHCP reservation identified by MAC."""
        await self._api.request(
            "delete",
            (await self._dhcp_url()) + "/" + mac.lower(),
        )

    async def preview_lan_dhcp(self, target: str, settings: LanDhcpSettings, *, by_id: bool = False) -> tuple[LanNetwork, dict]:
        """Resolve a unique routed LAN (strict ID when by_id=True) and build its DHCP payload without writing."""
        networks = await self.get_lan_networks()
        network = resolve_lan_target(target, networks, by_id=by_id)
        return network, settings.payload(network)

    async def update_lan_dhcp(self, target: str, settings: LanDhcpSettings, *, by_id: bool = False) -> LanNetwork:
        """Update DHCP server settings on a routed LAN; use by_id=True for an already-resolved ID."""
        network, payload = await self.preview_lan_dhcp(target, settings, by_id=by_id)
        if settings.applied(network):
            return network
        try:
            await self._api.request(
                "patch",
                self._api.format_url(f"setting/lan/networks/{network.id}", self._site_id),
                json=payload,
            )
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "LAN DHCP update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            networks = await self.get_lan_networks()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "LAN DHCP update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [n for n in networks if n.raw_data.get("id") == network.id]
        if len(matches) != 1 or not settings.applied(matches[0]):
            raise OmadaClientException("LAN DHCP update read-back failed; inspect controller state before retrying")
        try:
            validate_lan_dhcp_target(matches[0])
        except ValueError as error:
            raise OmadaClientException("LAN DHCP update read-back metadata failed validation; inspect controller state") from error
        return matches[0]

    async def _get_bandwidth_controls(self) -> dict:
        """Fetch the raw bandwidth-control document (global switch plus rule table)."""
        return await self._api.request("get", self._api.format_url("setting/transmission/bandwidthControls", self._site_id))

    async def get_bandwidth_status(self) -> OmadaBandwidthStatus:
        """Get the site-wide bandwidth-control switch and threshold state."""
        return OmadaBandwidthStatus((await self._get_bandwidth_controls()).get("bandwidthControl", {}))

    async def get_bandwidth_rules(self) -> list[OmadaBandwidthRule]:
        """Get all bandwidth-control rules for this site."""
        table = (await self._get_bandwidth_controls()).get("table", {})
        return [OmadaBandwidthRule(d) for d in table.get("data", [])]

    async def get_gateway_qos_entries(self) -> list[OmadaGatewayQosEntry]:
        """Get all gateway QoS WAN entries for this site."""
        url = self._api.format_url("setting/qos/gateway/bwc", self._site_id)
        return [OmadaGatewayQosEntry(d) async for d in self._api.iterate_pages(url)]

    async def get_wlan_groups(self) -> list[OmadaWlanGroup]:
        """Get all WLAN groups for this site."""
        result = await self._api.request("get", self._api.format_url("setting/wlans", self._site_id))
        return [OmadaWlanGroup(d) for d in result.get("data", [])]

    async def get_ssids(self, wlan_id: str) -> list[OmadaSsid]:
        """Get all SSIDs in one WLAN group."""
        url = self._api.format_url(f"setting/wlans/{wlan_id}/ssids", self._site_id)
        return [OmadaSsid(d) async for d in self._api.iterate_pages(url)]

    async def get_all_ssids(self) -> list[OmadaSsid]:
        """Get every SSID across all WLAN groups in this site."""
        ssids: list[OmadaSsid] = []
        for group in await self.get_wlan_groups():
            ssids.extend(await self.get_ssids(group.id))
        return ssids

    async def get_rate_limit_profiles(self) -> list[OmadaRateLimitProfile]:
        """Get all rate-limit profiles for this site."""
        result = await self._api.request("get", self._api.format_url("setting/profiles/rateLimits", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaRateLimitProfile(d) for d in result]

    async def get_portals(self) -> list[OmadaPortal]:
        """Get all captive portals for this site."""
        result = await self._api.request("get", self._api.format_url("setting/portals", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaPortal(d) for d in result]

    async def get_dot1x_config(self) -> OmadaDot1xConfig:
        """Get site 802.1X authentication configuration."""
        result = await self._api.request("get", self._api.format_url("setting/dot1x", self._site_id))
        return OmadaDot1xConfig(result)

    async def get_mac_auth_config(self) -> OmadaMacAuthConfig:
        """Get site MAC-based authentication configuration."""
        result = await self._api.request("get", self._api.format_url("setting/macAuth", self._site_id))
        return OmadaMacAuthConfig(result)

    async def preview_dot1x_update(self, changes: dict[str, object]) -> tuple[OmadaDot1xConfig, dict]:
        """Validate 802.1X changes and build the merged body without writing."""
        unknown = changes.keys() - DOT1X_BOOL_FIELDS - DOT1X_INT_FIELDS
        if unknown:
            raise ValueError(f"Unsupported 802.1X fields: {', '.join(sorted(unknown))}")
        for key, value in changes.items():
            if key in DOT1X_BOOL_FIELDS:
                if type(value) is not bool:
                    raise ValueError(f"Invalid {key}: expected a boolean")
            elif type(value) is not int:
                raise ValueError(f"Invalid {key}: expected an integer")
        current = await self.get_dot1x_config()
        body = dict(current.raw_data)
        body.update(changes)
        return current, body

    async def update_dot1x(self, changes: dict[str, object]) -> OmadaDot1xConfig:
        """Apply 802.1X changes and verify them by re-reading."""
        if not changes:
            raise ValueError("At least one 802.1X change is required")
        _, payload = await self.preview_dot1x_update(changes)
        try:
            await self._api.request("patch", self._api.format_url("setting/dot1x", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "802.1X update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            updated = await self.get_dot1x_config()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "802.1X update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(updated.raw_data.get(k) != v for k, v in changes.items()):
            raise OmadaClientException("802.1X update read-back failed; inspect controller state before retrying")
        return updated

    async def set_mac_auth_enabled(self, enabled: bool) -> OmadaMacAuthConfig:
        """Enable or disable MAC authentication and verify by re-reading."""
        if type(enabled) is not bool:
            raise ValueError("MAC authentication enabled must be a boolean")
        body = dict((await self.get_mac_auth_config()).raw_data)
        body["enable"] = enabled
        try:
            await self._api.request("patch", self._api.format_url("setting/macAuth", self._site_id), json=body)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "MAC-auth update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            updated = await self.get_mac_auth_config()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "MAC-auth update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if updated.enabled != enabled:
            raise OmadaClientException("MAC-auth update read-back failed; inspect controller state before retrying")
        return updated

    async def preview_portal_update(self, portal_id: str, changes: dict[str, object]) -> tuple[OmadaPortal, dict]:
        """Validate portal enable/name changes and build the merged body without writing."""
        unknown = set(changes) - {"enable", "name"}
        if unknown:
            raise ValueError(f"Unsupported portal fields: {', '.join(sorted(unknown))} (only enable and name)")
        if "enable" in changes and type(changes["enable"]) is not bool:
            raise ValueError("Portal enable must be a boolean")
        portals = await self.get_portals()
        matches = [p for p in portals if p.id == portal_id]
        if len(matches) != 1:
            raise ValueError("Portal ID is missing or ambiguous")
        body = dict(matches[0].raw_data)
        body.update(changes)
        return matches[0], body

    async def update_portal(self, portal_id: str, changes: dict[str, object]) -> OmadaPortal:
        """Apply portal enable/name changes and verify them by re-reading."""
        if not changes:
            raise ValueError("At least one portal change is required")
        _, payload = await self.preview_portal_update(portal_id, changes)
        try:
            await self._api.request("patch", self._api.format_url(f"setting/portals/{portal_id}", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Portal update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            portals = await self.get_portals()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Portal update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [p for p in portals if p.id == portal_id]
        if len(matches) != 1:
            raise OmadaClientException("Portal update read-back failed; inspect controller state before retrying")
        if any(matches[0].raw_data.get(k) != v for k, v in changes.items()):
            raise OmadaClientException("Portal update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def get_groups(self, group_type: int | None = None) -> list[GroupProfile]:
        """Get group profiles, optionally filtered by numeric group type."""
        path = "setting/profiles/groups" if group_type is None else f"setting/profiles/groups/{group_type}"
        result = await self._api.request("get", self._api.format_url(path, self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [GroupProfile(d) for d in result]

    async def get_time_ranges(self) -> list[OmadaTimeRange]:
        """Get all time-range profiles for this site."""
        result = await self._api.request("get", self._api.format_url("setting/profiles/timeranges", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaTimeRange(d) for d in result]

    async def get_ppsk_profiles(self) -> list[OmadaPpskProfile]:
        """Get all PPSK profiles for this site."""
        result = await self._api.request("get", self._api.format_url("setting/profiles/ppsk", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaPpskProfile(d) for d in result]

    async def get_radius_profiles(self) -> list[OmadaRadiusProfile]:
        """Get all RADIUS profiles for this site."""
        result = await self._api.request("get", self._api.format_url("setting/radiusProfiles", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaRadiusProfile(d) for d in result]

    async def get_ldap_profiles(self) -> list[OmadaLdapProfile]:
        """Get all LDAP profiles for this site."""
        result = await self._api.request("get", self._api.format_url("setting/profiles/ldap", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaLdapProfile(d) for d in result]

    async def get_apn_profiles(self) -> list[OmadaApnProfile]:
        """Get all APN profiles for this site."""
        result = await self._api.request("get", self._api.format_url("setting/profiles/apns", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaApnProfile(d) for d in result]

    async def get_bonjour_services(self) -> list[OmadaBonjourService]:
        """Get all Bonjour service definitions for this site."""
        result = await self._api.request("get", self._api.format_url("setting/profiles/mdns", self._site_id))
        if isinstance(result, dict):
            result = result.get("data", [])
        return [OmadaBonjourService(d) for d in result]

    async def get_service_types(self) -> list[OmadaServiceType]:
        """Get all gateway QoS service-type definitions for this site."""
        url = self._api.format_url("setting/profiles/service-type", self._site_id)
        return [OmadaServiceType(d) async for d in self._api.iterate_pages(url)]

    async def get_cli_configs(self, cli_type: int = 0, device_type: str = "switch") -> list[OmadaCliConfig]:
        """Get CLI configuration snippets (cli_type 0: site, 1: device)."""
        if cli_type not in (0, 1):
            raise ValueError("CLI type must be 0 (site) or 1 (device)")
        if device_type not in ("switch", "gateway", "ap"):
            raise ValueError("Device type must be 'switch', 'gateway' or 'ap'")
        url = self._api.format_url(f"setting/cli/configs/cli-type/{cli_type}/device-type/{device_type}", self._site_id)
        return [OmadaCliConfig(d) async for d in self._api.iterate_pages(url)]

    async def preview_group_create(self, settings: GroupCreate) -> dict:
        """Validate an IP-group create and return its payload without writing."""
        names = {g.name for g in await self.get_groups()}
        if settings.name in names:
            raise ValueError("Group name already exists")
        return settings.payload()

    async def create_group(self, settings: GroupCreate) -> GroupProfile:
        """Create one IP group and verify it by re-listing."""
        payload = await self.preview_group_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/profiles/groups", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Group create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            groups = await self.get_groups()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Group create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [g for g in groups if g.name == settings.name]
        if len(matches) != 1:
            raise OmadaClientException("Group create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_group_update(self, target: str, settings: GroupUpdate, *, by_id: bool = False) -> tuple[GroupProfile, dict]:
        """Resolve a unique group (strict ID when by_id=True) and build its payload without writing."""
        groups = await self.get_groups()
        group = resolve_profile_target(target, groups, by_id=by_id)
        if settings.name is not None and any(g.name == settings.name and g.id != group.id for g in groups):
            raise ValueError("Group name already exists")
        return group, settings.payload(group)

    async def update_group(self, target: str, settings: GroupUpdate, *, by_id: bool = False) -> GroupProfile:
        """Update one IP group and verify it by re-listing."""
        group, payload = await self.preview_group_update(target, settings, by_id=by_id)
        try:
            await self._api.request(
                "patch", self._api.format_url(f"setting/profiles/groups/{group.type}/{group.id}", self._site_id), json=payload
            )
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Group update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            groups = await self.get_groups()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Group update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [g for g in groups if g.id == group.id]
        if len(matches) != 1:
            raise OmadaClientException("Group update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_group(self, target: str, *, by_id: bool = False) -> None:
        """Delete one group and verify absence."""
        group = resolve_profile_target(target, await self.get_groups(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/profiles/groups/{group.type}/{group.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Group delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            groups = await self.get_groups()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Group delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(g.id == group.id for g in groups):
            raise OmadaClientException("Group delete read-back failed; inspect controller state before retrying")

    async def preview_time_range_create(self, settings: TimeRangeCreate) -> dict:
        """Validate a time-range create and return its payload without writing."""
        names = {t.name for t in await self.get_time_ranges()}
        if settings.name in names:
            raise ValueError("Time-range name already exists")
        return settings.payload()

    async def create_time_range(self, settings: TimeRangeCreate) -> OmadaTimeRange:
        """Create one time range and verify it by re-listing."""
        payload = await self.preview_time_range_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/profiles/timeranges", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Time-range create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            ranges = await self.get_time_ranges()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Time-range create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [t for t in ranges if t.name == settings.name]
        if len(matches) != 1:
            raise OmadaClientException("Time-range create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_time_range_update(
        self, target: str, settings: TimeRangeUpdate, *, by_id: bool = False
    ) -> tuple[OmadaTimeRange, dict]:
        """Resolve a unique time range (strict ID when by_id=True) and build its payload without writing."""
        ranges = await self.get_time_ranges()
        time_range = resolve_profile_target(target, ranges, by_id=by_id)
        if settings.name is not None and any(t.name == settings.name and t.id != time_range.id for t in ranges):
            raise ValueError("Time-range name already exists")
        return time_range, settings.payload(time_range)

    async def update_time_range(self, target: str, settings: TimeRangeUpdate, *, by_id: bool = False) -> OmadaTimeRange:
        """Update one time range and verify it by re-listing."""
        time_range, payload = await self.preview_time_range_update(target, settings, by_id=by_id)
        try:
            await self._api.request(
                "patch", self._api.format_url(f"setting/profiles/timeranges/{time_range.id}", self._site_id), json=payload
            )
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Time-range update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            ranges = await self.get_time_ranges()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Time-range update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [t for t in ranges if t.id == time_range.id]
        if len(matches) != 1:
            raise OmadaClientException("Time-range update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_time_range(self, target: str, *, by_id: bool = False) -> None:
        """Delete one time range and verify absence."""
        time_range = resolve_profile_target(target, await self.get_time_ranges(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/profiles/timeranges/{time_range.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Time-range delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            ranges = await self.get_time_ranges()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Time-range delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(t.id == time_range.id for t in ranges):
            raise OmadaClientException("Time-range delete read-back failed; inspect controller state before retrying")

    async def get_device_stats(
        self,
        mac: str,
        device_type: str,
        granularity: str = "hourly",
        start: int | None = None,
        end: int | None = None,
        attrs: list[str] | None = None,
        ports: list[int] | None = None,
    ) -> list[OmadaStatPoint]:
        """Get device statistics samples (times are epoch seconds; default: trailing 24 hours)."""
        if device_type not in ("gateway", "switch", "ap"):
            raise ValueError("Device type must be 'gateway', 'switch' or 'ap'")
        if granularity not in ("5min", "hourly", "daily"):
            raise ValueError("Granularity must be '5min', 'hourly' or 'daily'")
        if end is None:
            end = int(time.time())
        if start is None:
            start = end - 24 * 60 * 60
        if start >= end:
            raise ValueError("Statistics start must precede end")
        body: dict[str, object] = {"start": start, "end": end}
        if attrs:
            body["attrs"] = list(attrs)
        if ports:
            body["ports"] = list(ports)
        url = self._api.format_url(f"stat/{mac}/{granularity}?type={device_type}", self._site_id)
        result = await self._api.request("post", url, json=body)
        return [OmadaStatPoint(d) for d in result]

    async def get_site_config(self) -> OmadaSiteConfig:
        """Get site identity and feature configuration."""
        result = await self._api.request("get", self._api.format_url("setting", self._site_id))
        return OmadaSiteConfig(result)

    async def get_wan_ports(self) -> list[OmadaWanPort]:
        """Get gateway WAN/LAN port role assignments."""
        result = await self._api.request("get", self._api.format_url("setting/wan/networks", self._site_id))
        ports = result.get("osgPortInfo", {}).get("wanLanPortSettings", [])
        return [OmadaWanPort(d) for d in ports]

    async def get_rogue_aps(self) -> list[OmadaRogueAp]:
        """Get detected rogue access points."""
        url = self._api.format_url("insight/rogueaps", self._site_id)
        return [OmadaRogueAp(d) async for d in self._api.iterate_pages(url)]

    async def get_hotspot_clients(self) -> list[OmadaHotspotClient]:
        """Get authorized hotspot clients for this site."""
        url = self._api.format_url(f"hotspot/sites/{self._site_id}/clients")
        return [OmadaHotspotClient(d) async for d in self._api.iterate_pages(url)]

    async def get_hotspot_dashboard(self, start: int | None = None, end: int | None = None) -> OmadaHotspotDashboard:
        """Get hotspot usage summary over an epoch-seconds range (default: trailing 7 days)."""
        if end is None:
            end = int(time.time())
        if start is None:
            start = end - 7 * 24 * 60 * 60
        if start >= end:
            raise ValueError("Dashboard start must precede end")
        url = self._api.format_url(f"hotspot/sites/{self._site_id}/dashboard/statistic")
        result = await self._api.request("get", url, {"start": start, "end": end})
        return OmadaHotspotDashboard(result)

    async def get_static_routes(self) -> list[OmadaStaticRoute]:
        """Get all static routes for this site."""
        url = self._api.format_url("setting/transmission/staticRoutings", self._site_id)
        return [OmadaStaticRoute(d) async for d in self._api.iterate_pages(url)]

    async def get_routing_table(self, source: str = "gateway") -> list[OmadaRouteEntry]:
        """Get the live routing table of the gateway (or a switch)."""
        if source not in ("gateway", "switch"):
            raise ValueError("Routing table source must be 'gateway' or 'switch'")
        url = self._api.format_url(f"insight/routing/{source}", self._site_id)
        return [OmadaRouteEntry(d) async for d in self._api.iterate_pages(url)]

    async def get_port_forwardings(self) -> list[OmadaPortForwarding]:
        """Get all NAT port-forwarding rules for this site."""
        url = self._api.format_url("setting/transmission/portForwardings", self._site_id)
        return [OmadaPortForwarding(d) async for d in self._api.iterate_pages(url)]

    async def get_port_forwarding_status(self, source: str = "user") -> list[OmadaPortForwardingStatus]:
        """Get live port-forwarding counters (user-defined or UPnP rules)."""
        if source not in ("user", "upnp"):
            raise ValueError("Port-forwarding status source must be 'user' or 'upnp'")
        url = self._api.format_url(f"insight/portForwarding/{source}", self._site_id)
        return [OmadaPortForwardingStatus(d) async for d in self._api.iterate_pages(url)]

    async def preview_forwarding_create(self, settings: PortForwardingCreate) -> dict:
        """Validate a port-forwarding create and return its payload without writing."""
        names = {r.name for r in await self.get_port_forwardings()}
        if settings.name in names:
            raise ValueError("Port-forwarding name already exists")
        return settings.payload()

    async def create_port_forwarding(self, settings: PortForwardingCreate) -> OmadaPortForwarding:
        """Create one port-forwarding rule and verify it by re-listing."""
        payload = await self.preview_forwarding_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/transmission/portForwardings", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Port-forwarding create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_port_forwardings()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Port-forwarding create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in rules if r.name == settings.name]
        if len(matches) != 1:
            raise OmadaClientException("Port-forwarding create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_forwarding_update(
        self, target: str, settings: PortForwardingUpdate, *, by_id: bool = False
    ) -> tuple[OmadaPortForwarding, dict]:
        """Resolve a unique rule (strict ID when by_id=True) and build its payload without writing."""
        rules = await self.get_port_forwardings()
        rule = resolve_forwarding_target(target, rules, by_id=by_id)
        if settings.name is not None and any(r.name == settings.name and r.id != rule.id for r in rules):
            raise ValueError("Port-forwarding name already exists")
        return rule, settings.payload(rule)

    async def update_port_forwarding(self, target: str, settings: PortForwardingUpdate, *, by_id: bool = False) -> OmadaPortForwarding:
        """Update one port-forwarding rule and verify it by re-listing."""
        rule, payload = await self.preview_forwarding_update(target, settings, by_id=by_id)
        try:
            await self._api.request(
                "put", self._api.format_url(f"setting/transmission/portForwardings/{rule.id}", self._site_id), json=payload
            )
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Port-forwarding update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_port_forwardings()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Port-forwarding update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in rules if r.id == rule.id]
        if len(matches) != 1:
            raise OmadaClientException("Port-forwarding update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_port_forwarding(self, target: str, *, by_id: bool = False) -> None:
        """Delete one port-forwarding rule and verify absence."""
        rule = resolve_forwarding_target(target, await self.get_port_forwardings(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/transmission/portForwardings/{rule.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Port-forwarding delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_port_forwardings()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Port-forwarding delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(r.id == rule.id for r in rules):
            raise OmadaClientException("Port-forwarding delete read-back failed; inspect controller state before retrying")

    async def preview_static_route_create(self, settings: StaticRouteCreate) -> dict:
        """Validate a static-route create and return its payload without writing."""
        names = {r.name for r in await self.get_static_routes()}
        if settings.name in names:
            raise ValueError("Static-route name already exists")
        return settings.payload()

    async def create_static_route(self, settings: StaticRouteCreate) -> OmadaStaticRoute:
        """Create one static route and verify it by re-listing."""
        payload = await self.preview_static_route_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/transmission/staticRoutings", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Static-route create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            routes = await self.get_static_routes()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Static-route create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in routes if r.name == settings.name]
        if len(matches) != 1:
            raise OmadaClientException("Static-route create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_static_route_update(
        self, target: str, settings: StaticRouteUpdate, *, by_id: bool = False
    ) -> tuple[OmadaStaticRoute, dict]:
        """Resolve a unique route (strict ID when by_id=True) and build its payload without writing."""
        routes = await self.get_static_routes()
        route = resolve_static_route_target(target, routes, by_id=by_id)
        if settings.name is not None and any(r.name == settings.name and r.id != route.id for r in routes):
            raise ValueError("Static-route name already exists")
        return route, settings.payload(route)

    async def update_static_route(self, target: str, settings: StaticRouteUpdate, *, by_id: bool = False) -> OmadaStaticRoute:
        """Update one static route and verify it by re-listing."""
        route, payload = await self.preview_static_route_update(target, settings, by_id=by_id)
        try:
            await self._api.request(
                "put", self._api.format_url(f"setting/transmission/staticRoutings/{route.id}", self._site_id), json=payload
            )
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Static-route update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            routes = await self.get_static_routes()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Static-route update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in routes if r.id == route.id]
        if len(matches) != 1:
            raise OmadaClientException("Static-route update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_static_route(self, target: str, *, by_id: bool = False) -> None:
        """Delete one static route and verify absence."""
        route = resolve_static_route_target(target, await self.get_static_routes(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/transmission/staticRoutings/{route.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Static-route delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            routes = await self.get_static_routes()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Static-route delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(r.id == route.id for r in routes):
            raise OmadaClientException("Static-route delete read-back failed; inspect controller state before retrying")

    async def get_gateway_acls(self) -> list[GatewayAcl]:
        """Get all gateway ACL rules for this site."""
        url = self._api.format_url("setting/firewall/acls", self._site_id)
        return [GatewayAcl(d) async for d in self._api.iterate_pages(url, {"type": 0})]

    async def get_switch_acls(self) -> list[SwitchAcl]:
        """Get all switch ACL rules for this site."""
        url = self._api.format_url("setting/firewall/acls", self._site_id)
        return [SwitchAcl(d) async for d in self._api.iterate_pages(url, {"type": 1})]

    async def get_eap_acls(self) -> list[EapAcl]:
        """Get all EAP ACL rules for this site."""
        url = self._api.format_url("setting/firewall/acls", self._site_id)
        return [EapAcl(d) async for d in self._api.iterate_pages(url, {"type": 2})]

    async def preview_gateway_acl_create(self, settings: GatewayAclCreate) -> dict:
        """Validate a gateway ACL create and return its payload without writing."""
        names = {r.name for r in await self.get_gateway_acls()}
        if settings.name in names:
            raise ValueError("ACL rule name already exists")
        return settings.payload()

    async def create_gateway_acl(self, settings: GatewayAclCreate) -> GatewayAcl:
        """Create one gateway ACL rule and verify it by re-listing."""
        payload = await self.preview_gateway_acl_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/firewall/acls", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "ACL create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_gateway_acls()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "ACL create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in rules if r.name == settings.name]
        if len(matches) != 1:
            raise OmadaClientException("ACL create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_gateway_acl_update(self, target: str, settings: GatewayAclUpdate, *, by_id: bool = False) -> tuple[GatewayAcl, dict]:
        """Resolve a unique rule (strict ID when by_id=True) and build its payload without writing."""
        rules = await self.get_gateway_acls()
        rule = resolve_acl_target(target, rules, by_id=by_id)
        if settings.name is not None and any(r.name == settings.name and r.id != rule.id for r in rules):
            raise ValueError("ACL rule name already exists")
        return rule, settings.payload(rule)

    async def update_gateway_acl(self, target: str, settings: GatewayAclUpdate, *, by_id: bool = False) -> GatewayAcl:
        """Update one gateway ACL rule and verify it by re-listing."""
        rule, payload = await self.preview_gateway_acl_update(target, settings, by_id=by_id)
        try:
            await self._api.request("put", self._api.format_url(f"setting/firewall/acls/{rule.id}", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "ACL update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_gateway_acls()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "ACL update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in rules if r.id == rule.id]
        if len(matches) != 1:
            raise OmadaClientException("ACL update read-back failed; inspect controller state before retrying")
        if settings.name is not None and matches[0].name != settings.name:
            raise OmadaClientException("ACL update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_gateway_acl(self, target: str, *, by_id: bool = False) -> None:
        """Delete one gateway ACL rule and verify absence."""
        rule = resolve_acl_target(target, await self.get_gateway_acls(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/firewall/acls/{rule.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "ACL delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_gateway_acls()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "ACL delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(r.id == rule.id for r in rules):
            raise OmadaClientException("ACL delete read-back failed; inspect controller state before retrying")

    async def get_url_filters(self, scope: str = "gateway") -> list[OmadaUrlFilter]:
        """Get URL-filtering rules for gateway or EAP scope."""
        if scope not in ("gateway", "eap"):
            raise ValueError("URL filter scope must be 'gateway' or 'eap'")
        url = self._api.format_url("setting/firewall/urlfilterings", self._site_id)
        params = {"type": "ap" if scope == "eap" else "gateway"}
        return [OmadaUrlFilter(d) async for d in self._api.iterate_pages(url, params)]

    async def preview_urlfilter_create(self, settings: UrlFilterCreate) -> dict:
        """Validate a URL-filter create and return its payload without writing."""
        names = {r.name for r in await self.get_url_filters()}
        if settings.name in names:
            raise ValueError("URL-filter name already exists")
        return settings.payload()

    async def create_url_filter(self, settings: UrlFilterCreate) -> OmadaUrlFilter:
        """Create one URL-filtering rule and verify it by re-listing."""
        payload = await self.preview_urlfilter_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/firewall/urlfilterings", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "URL-filter create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_url_filters()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "URL-filter create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in rules if r.name == settings.name]
        if len(matches) != 1:
            raise OmadaClientException("URL-filter create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_urlfilter_update(self, target: str, settings: UrlFilterUpdate, *, by_id: bool = False) -> tuple[OmadaUrlFilter, dict]:
        """Resolve a unique rule (strict ID when by_id=True) and build its payload without writing."""
        rules = await self.get_url_filters()
        rule = resolve_urlfilter_target(target, rules, by_id=by_id)
        if settings.name is not None and any(r.name == settings.name and r.id != rule.id for r in rules):
            raise ValueError("URL-filter name already exists")
        return rule, settings.payload(rule)

    async def update_url_filter(self, target: str, settings: UrlFilterUpdate, *, by_id: bool = False) -> OmadaUrlFilter:
        """Update one URL-filtering rule and verify it by re-listing."""
        rule, payload = await self.preview_urlfilter_update(target, settings, by_id=by_id)
        try:
            await self._api.request("put", self._api.format_url(f"setting/firewall/urlfilterings/{rule.id}", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "URL-filter update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_url_filters()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "URL-filter update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [r for r in rules if r.id == rule.id]
        if len(matches) != 1:
            raise OmadaClientException("URL-filter update read-back failed; inspect controller state before retrying")
        if settings.name is not None and matches[0].name != settings.name:
            raise OmadaClientException("URL-filter update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_url_filter(self, target: str, *, by_id: bool = False) -> None:
        """Delete one URL-filtering rule and verify absence."""
        rule = resolve_urlfilter_target(target, await self.get_url_filters(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/firewall/urlfilterings/{rule.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "URL-filter delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            rules = await self.get_url_filters()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "URL-filter delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(r.id == rule.id for r in rules):
            raise OmadaClientException("URL-filter delete read-back failed; inspect controller state before retrying")

    async def get_attack_defense(self) -> OmadaAttackDefense:
        """Get gateway flood-defense and packet-anomaly-defense configuration."""
        result = await self._api.request("get", self._api.format_url("setting/firewall/attackdefense", self._site_id))
        return OmadaAttackDefense(result)

    async def get_firewall(self) -> OmadaFirewall:
        """Get gateway firewall state timeouts and options."""
        result = await self._api.request("get", self._api.format_url("setting/firewall/timeout", self._site_id))
        return OmadaFirewall(result)

    async def preview_attack_defense_update(self, changes: dict[str, bool]) -> tuple[OmadaAttackDefense, dict]:
        """Validate attack-defense changes and build the merged body without writing."""
        unknown = changes.keys() - ATTACK_DEFENSE_FIELDS
        if unknown:
            raise ValueError(f"Unsupported attack-defense fields: {', '.join(sorted(unknown))}")
        if not all(type(v) is bool for v in changes.values()):
            raise ValueError("Attack-defense values must be booleans")
        current = await self.get_attack_defense()
        body = dict(current.raw_data)
        body.update(changes)
        return current, body

    async def update_attack_defense(self, changes: dict[str, bool]) -> OmadaAttackDefense:
        """Apply attack-defense toggles and verify them by re-reading."""
        if not changes:
            raise ValueError("At least one attack-defense change is required")
        _, payload = await self.preview_attack_defense_update(changes)
        try:
            await self._api.request("put", self._api.format_url("setting/firewall/attackdefense", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Attack-defense update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            updated = await self.get_attack_defense()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Attack-defense update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(updated.raw_data.get(k) != v for k, v in changes.items()):
            raise OmadaClientException("Attack-defense update read-back failed; inspect controller state before retrying")
        return updated

    async def preview_firewall_update(self, changes: dict[str, int | bool]) -> tuple[OmadaFirewall, dict]:
        """Validate firewall changes and build the merged body without writing."""
        unknown = changes.keys() - FIREWALL_INT_FIELDS - FIREWALL_BOOL_FIELDS
        if unknown:
            raise ValueError(f"Unsupported firewall fields: {', '.join(sorted(unknown))}")
        for key, value in changes.items():
            if key in FIREWALL_INT_FIELDS:
                if type(value) is not int or not FIREWALL_TIMEOUT_MIN <= value <= FIREWALL_TIMEOUT_MAX:
                    raise ValueError(f"Invalid {key}: expected an integer {FIREWALL_TIMEOUT_MIN}-{FIREWALL_TIMEOUT_MAX}")
            elif type(value) is not bool:
                raise ValueError(f"Invalid {key}: expected a boolean")
        current = await self.get_firewall()
        body = dict(current.raw_data)
        body.update(changes)
        return current, body

    async def update_firewall(self, changes: dict[str, int | bool]) -> OmadaFirewall:
        """Apply firewall timeouts/options and verify them by re-reading."""
        if not changes:
            raise ValueError("At least one firewall change is required")
        _, payload = await self.preview_firewall_update(changes)
        try:
            await self._api.request("put", self._api.format_url("setting/firewall/timeout", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Firewall update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            updated = await self.get_firewall()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Firewall update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(updated.raw_data.get(k) != v for k, v in changes.items()):
            raise OmadaClientException("Firewall update read-back failed; inspect controller state before retrying")
        return updated

    async def get_ip_mac_bindings(self) -> list[IpMacBinding]:
        """Get all IP-MAC binding entries for this site."""
        url = self._api.format_url("setting/firewall/imbs", self._site_id)
        return [IpMacBinding(d) async for d in self._api.iterate_pages(url)]

    async def get_ip_mac_binding_config(self) -> OmadaIpMacBindingConfig:
        """Get site-wide IP-MAC binding enforcement configuration."""
        result = await self._api.request("get", self._api.format_url("setting/firewall/imb", self._site_id))
        return OmadaIpMacBindingConfig(result)

    async def preview_binding_create(self, settings: IpMacBindingCreate) -> dict:
        """Validate an IP-MAC binding create and return its payload without writing."""
        for binding in await self.get_ip_mac_bindings():
            if binding.mac == settings.mac or binding.ip == settings.ip:
                raise ValueError("IP-MAC binding for this MAC or IP already exists")
        return settings.payload()

    async def create_ip_mac_binding(self, settings: IpMacBindingCreate) -> IpMacBinding:
        """Create one IP-MAC binding and verify it by re-listing."""
        payload = await self.preview_binding_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/firewall/imbs", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "IP-MAC binding create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            bindings = await self.get_ip_mac_bindings()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "IP-MAC binding create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [b for b in bindings if b.mac == settings.mac]
        if len(matches) != 1:
            raise OmadaClientException("IP-MAC binding create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_binding_update(self, target: str, settings: IpMacBindingUpdate, *, by_id: bool = False) -> tuple[IpMacBinding, dict]:
        """Resolve a unique binding (strict ID when by_id=True) and build its payload without writing."""
        bindings = await self.get_ip_mac_bindings()
        binding = resolve_binding_target(target, bindings, by_id=by_id)
        if settings.mac is not None and any(b.mac == settings.mac and b.id != binding.id for b in bindings):
            raise ValueError("IP-MAC binding for this MAC already exists")
        if settings.ip is not None and any(b.ip == settings.ip and b.id != binding.id for b in bindings):
            raise ValueError("IP-MAC binding for this IP already exists")
        return binding, settings.payload(binding)

    async def update_ip_mac_binding(self, target: str, settings: IpMacBindingUpdate, *, by_id: bool = False) -> IpMacBinding:
        """Update one IP-MAC binding and verify it by re-listing."""
        binding, payload = await self.preview_binding_update(target, settings, by_id=by_id)
        try:
            await self._api.request("put", self._api.format_url(f"setting/firewall/imbs/{binding.id}", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "IP-MAC binding update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            bindings = await self.get_ip_mac_bindings()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "IP-MAC binding update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [b for b in bindings if b.id == binding.id]
        if len(matches) != 1:
            raise OmadaClientException("IP-MAC binding update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_ip_mac_binding(self, target: str, *, by_id: bool = False) -> None:
        """Delete one IP-MAC binding and verify absence."""
        binding = resolve_binding_target(target, await self.get_ip_mac_bindings(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/firewall/imbs/{binding.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "IP-MAC binding delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            bindings = await self.get_ip_mac_bindings()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "IP-MAC binding delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(b.id == binding.id for b in bindings):
            raise OmadaClientException("IP-MAC binding delete read-back failed; inspect controller state before retrying")

    async def get_ddns_entries(self) -> list[OmadaDdnsEntry]:
        """Get all dynamic-DNS entries for this site."""
        url = self._api.format_url("setting/service/ddns", self._site_id)
        return [OmadaDdnsEntry(d) async for d in self._api.iterate_pages(url)]

    async def get_mdns_rules(self) -> list[OmadaMdnsRule]:
        """Get all mDNS rules for this site."""
        url = self._api.format_url("setting/service/mdns", self._site_id)
        return [OmadaMdnsRule(d) async for d in self._api.iterate_pages(url)]

    async def get_snmp_config(self) -> OmadaSnmpConfig:
        """Get site SNMP service configuration."""
        result = await self._api.request("get", self._api.format_url("setting/snmp", self._site_id))
        return OmadaSnmpConfig(result)

    async def get_upnp_config(self) -> OmadaUpnpConfig:
        """Get site UPnP service configuration."""
        result = await self._api.request("get", self._api.format_url("setting/upnp", self._site_id))
        return OmadaUpnpConfig(result)

    async def get_ssh_config(self) -> OmadaSshConfig:
        """Get site SSH service configuration."""
        result = await self._api.request("get", self._api.format_url("setting/ssh", self._site_id))
        return OmadaSshConfig(result)

    async def get_reboot_schedules(self) -> list[OmadaRebootSchedule]:
        """Get all reboot schedules for this site."""
        url = self._api.format_url("setting/service/rebootSchedules", self._site_id)
        return [OmadaRebootSchedule(d) async for d in self._api.iterate_pages(url)]

    async def get_port_schedules(self) -> list[OmadaPortSchedule]:
        """Get all port schedules for this site."""
        result = await self._api.request("get", self._api.format_url("setting/port-schedules", self._site_id))
        data = result.get("data", []) if isinstance(result, dict) else []
        return [OmadaPortSchedule(d) for d in data]

    async def get_iptv_config(self) -> OmadaIptvConfig:
        """Get site IPTV/IGMP service configuration."""
        result = await self._api.request("get", self._api.format_url("setting/iptv", self._site_id))
        return OmadaIptvConfig(result)

    async def preview_reboot_create(self, settings: RebootScheduleCreate) -> dict:
        """Validate a reboot-schedule create and return its payload without writing."""
        names = {s.name for s in await self.get_reboot_schedules()}
        if settings.name in names:
            raise ValueError("Reboot-schedule name already exists")
        return settings.payload()

    async def create_reboot_schedule(self, settings: RebootScheduleCreate) -> OmadaRebootSchedule:
        """Create one reboot schedule and verify it by re-listing."""
        payload = await self.preview_reboot_create(settings)
        try:
            await self._api.request("post", self._api.format_url("setting/service/rebootSchedules", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Reboot-schedule create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            schedules = await self.get_reboot_schedules()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Reboot-schedule create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [s for s in schedules if s.name == settings.name]
        if len(matches) != 1:
            raise OmadaClientException("Reboot-schedule create read-back failed; inspect controller state before retrying")
        return matches[0]

    async def preview_reboot_update(
        self, target: str, settings: RebootScheduleUpdate, *, by_id: bool = False
    ) -> tuple[OmadaRebootSchedule, dict]:
        """Resolve a unique schedule (strict ID when by_id=True) and build its payload without writing."""
        schedules = await self.get_reboot_schedules()
        schedule = resolve_reboot_target(target, schedules, by_id=by_id)
        if settings.name is not None and any(s.name == settings.name and s.id != schedule.id for s in schedules):
            raise ValueError("Reboot-schedule name already exists")
        return schedule, settings.payload(schedule)

    async def update_reboot_schedule(self, target: str, settings: RebootScheduleUpdate, *, by_id: bool = False) -> OmadaRebootSchedule:
        """Update one reboot schedule and verify it by re-listing."""
        schedule, payload = await self.preview_reboot_update(target, settings, by_id=by_id)
        try:
            await self._api.request(
                "put", self._api.format_url(f"setting/service/rebootSchedules/{schedule.id}", self._site_id), json=payload
            )
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Reboot-schedule update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            schedules = await self.get_reboot_schedules()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Reboot-schedule update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [s for s in schedules if s.id == schedule.id]
        if len(matches) != 1:
            raise OmadaClientException("Reboot-schedule update read-back failed; inspect controller state before retrying")
        return matches[0]

    async def delete_reboot_schedule(self, target: str, *, by_id: bool = False) -> None:
        """Delete one reboot schedule and verify absence."""
        schedule = resolve_reboot_target(target, await self.get_reboot_schedules(), by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/service/rebootSchedules/{schedule.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "Reboot-schedule delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            schedules = await self.get_reboot_schedules()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "Reboot-schedule delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(s.id == schedule.id for s in schedules):
            raise OmadaClientException("Reboot-schedule delete read-back failed; inspect controller state before retrying")

    async def update_upnp(self, settings: UpnpUpdate) -> OmadaUpnpConfig:
        """Apply UPnP changes and verify them by re-reading."""
        payload = settings.payload(await self.get_upnp_config())
        try:
            await self._api.request("put", self._api.format_url("setting/upnp", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "UPnP update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            return await self.get_upnp_config()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "UPnP update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error

    async def set_ssh_enabled(self, enabled: bool) -> OmadaSshConfig:
        """Enable or disable device SSH access and verify by re-reading."""
        if type(enabled) is not bool:
            raise ValueError("SSH enabled must be a boolean")
        body = dict((await self.get_ssh_config()).raw_data)
        body["sshEnable"] = enabled
        try:
            await self._api.request("put", self._api.format_url("setting/ssh", self._site_id), json=body)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "SSH update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            updated = await self.get_ssh_config()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "SSH update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if updated.enabled != enabled:
            raise OmadaClientException("SSH update read-back failed; inspect controller state before retrying")
        return updated

    async def update_iptv(self, settings: IptvUpdate) -> OmadaIptvConfig:
        """Apply IPTV/IGMP toggles and verify them by re-reading."""
        current = await self.get_iptv_config()
        try:
            await self._api.request("put", self._api.format_url("setting/iptv", self._site_id), json=settings.payload(current))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "IPTV update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            updated = await self.get_iptv_config()
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "IPTV update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if settings.iptv_enabled is not None and updated.iptv_enabled != settings.iptv_enabled:
            raise OmadaClientException("IPTV update read-back failed; inspect controller state before retrying")
        if settings.igmp_proxy_enabled is not None and updated.igmp_proxy_enabled != settings.igmp_proxy_enabled:
            raise OmadaClientException("IPTV update read-back failed; inspect controller state before retrying")
        return updated

    async def preview_ssid_create(self, wlan_id: str, settings: SsidCreate) -> dict:
        """Validate an SSID create and return its payload without writing."""
        names = {s.name for s in await self.get_ssids(wlan_id)}
        if settings.name in names:
            raise ValueError("SSID name already exists in this WLAN group")
        return settings.payload()

    async def preview_ssid_update(self, wlan_id: str, target: str, settings: SsidUpdate, *, by_id: bool = False) -> tuple[OmadaSsid, dict]:
        """Resolve a unique SSID (strict ID when by_id=True) and build its payload without writing."""
        ssids = await self.get_ssids(wlan_id)
        ssid = resolve_ssid_target(target, ssids, by_id=by_id)
        if settings.name is not None and any(s.name == settings.name and s.id != ssid.id for s in ssids):
            raise ValueError("SSID name already exists in this WLAN group")
        return ssid, settings.payload(ssid)

    async def preview_ssid_delete(self, wlan_id: str, target: str, *, by_id: bool = False) -> OmadaSsid:
        """Validate an SSID deletion; by_id=True never falls back to names."""
        return resolve_ssid_target(target, await self.get_ssids(wlan_id), by_id=by_id)

    async def create_ssid(self, wlan_id: str, settings: SsidCreate) -> OmadaSsid:
        """Create one SSID and verify it by re-listing."""
        payload = await self.preview_ssid_create(wlan_id, settings)
        try:
            result = await self._api.request("post", self._api.format_url(f"setting/wlans/{wlan_id}/ssids", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "SSID create response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        ssid_id = result.get("ssidId") if isinstance(result, dict) else None
        try:
            ssids = await self.get_ssids(wlan_id)
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "SSID create read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [s for s in ssids if (ssid_id is not None and s.id == ssid_id) or (s.name == settings.name)]
        if len(matches) != 1:
            raise OmadaClientException("SSID create read-back failed; inspect controller state before retrying")
        if settings.vlan_id is not None and matches[0].vlan_id != settings.vlan_id:
            raise OmadaClientException("SSID create read-back failed; inspect controller state before retrying")
        try:
            validate_ssid_target(matches[0])
        except ValueError as error:
            raise OmadaClientException("SSID create read-back metadata failed validation; inspect controller state") from error
        return matches[0]

    async def update_ssid(self, wlan_id: str, target: str, settings: SsidUpdate, *, by_id: bool = False) -> OmadaSsid:
        """Update one SSID and verify it by re-listing; use by_id=True for an already-resolved ID."""
        ssid, payload = await self.preview_ssid_update(wlan_id, target, settings, by_id=by_id)
        try:
            await self._api.request("patch", self._api.format_url(f"setting/wlans/{wlan_id}/ssids/{ssid.id}", self._site_id), json=payload)
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "SSID update response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            ssids = await self.get_ssids(wlan_id)
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "SSID update read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        matches = [s for s in ssids if s.id == ssid.id]
        if len(matches) != 1:
            raise OmadaClientException("SSID update read-back failed; inspect controller state before retrying")
        if settings.name is not None and matches[0].name != settings.name:
            raise OmadaClientException("SSID update read-back failed; inspect controller state before retrying")
        if settings.vlan_id is not None and matches[0].vlan_id != settings.vlan_id:
            raise OmadaClientException("SSID update read-back failed; inspect controller state before retrying")
        if settings.no_vlan and matches[0].vlan_enabled:
            raise OmadaClientException("SSID update read-back failed; inspect controller state before retrying")
        try:
            validate_ssid_target(matches[0])
        except ValueError as error:
            raise OmadaClientException("SSID update read-back metadata failed validation; inspect controller state") from error
        return matches[0]

    async def delete_ssid(self, wlan_id: str, target: str, *, by_id: bool = False) -> None:
        """Delete one SSID and verify absence; use by_id=True for an already-resolved ID."""
        ssid = await self.preview_ssid_delete(wlan_id, target, by_id=by_id)
        try:
            await self._api.request("delete", self._api.format_url(f"setting/wlans/{wlan_id}/ssids/{ssid.id}", self._site_id))
        except (ConnectionFailed, TimeoutError) as error:
            raise OmadaClientException(
                "SSID delete response lost; write may have succeeded; inspect controller state before retrying"
            ) from error
        try:
            ssids = await self.get_ssids(wlan_id)
        except (OmadaClientException, TimeoutError) as error:
            raise OmadaClientException(
                "SSID delete read-back failed; write may have succeeded; inspect controller state before retrying"
            ) from error
        if any(s.id == ssid.id for s in ssids):
            raise OmadaClientException("SSID delete read-back failed; inspect controller state before retrying")

    @staticmethod
    def _log_time_range(time_start: int | None, time_end: int | None, days: int = 7) -> tuple[int, int]:
        """Resolve an epoch-millis log range, defaulting to the trailing `days` (the controller rejects unbounded log queries)."""
        end = time_end if time_end is not None else int(time.time() * 1000)
        start = time_start if time_start is not None else end - days * 24 * 60 * 60 * 1000
        return start, end

    async def get_alerts(
        self,
        time_start: int | None = None,
        time_end: int | None = None,
        resolved: bool | None = None,
    ) -> list[OmadaAlert]:
        """Get site alerts over an epoch-millis range (default: trailing 7 days), optionally filtered by resolved state."""
        start, end = self._log_time_range(time_start, time_end)
        params: dict[str, object] = {"filters.timeStart": start, "filters.timeEnd": end}
        if resolved is not None:
            params["filters.resolved"] = "true" if resolved else "false"
        url = self._api.format_url("logs/alerts", self._site_id)
        return [OmadaAlert(d) async for d in self._api.iterate_pages(url, params)]

    async def get_events(
        self,
        time_start: int | None = None,
        time_end: int | None = None,
    ) -> list[OmadaEvent]:
        """Get site events over an epoch-millis range (default: trailing 7 days)."""
        start, end = self._log_time_range(time_start, time_end)
        params: dict[str, object] = {"filters.timeStart": start, "filters.timeEnd": end}
        url = self._api.format_url("logs/events", self._site_id)
        return [OmadaEvent(d) async for d in self._api.iterate_pages(url, params)]

    async def get_audit_logs(
        self,
        time_start: int | None = None,
        time_end: int | None = None,
    ) -> list[OmadaAuditLog]:
        """Get site audit logs over an epoch-millis range (default: trailing 7 days)."""
        start, end = self._log_time_range(time_start, time_end)
        params: dict[str, object] = {"filters.times": json.dumps([{"timeStart": start, "timeEnd": end}])}
        url = self._api.format_url("audit/logs", self._site_id)
        return [OmadaAuditLog(d) async for d in self._api.iterate_pages(url, params)]
