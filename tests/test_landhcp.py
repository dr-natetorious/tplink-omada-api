"""Tests for routed-LAN DHCP settings (LanDhcpSettings and site methods)."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.landhcp import (
    LanDhcpSettings,
    resolve_lan_target,
    validate_lan_dhcp_target,
)
from tplink_omada_client.networks import LanNetwork
from tplink_omada_client.omadasiteclient import OmadaSiteClient


def _routed_network(**overrides) -> LanNetwork:
    data = {
        "id": "net-1",
        "site": "Default",
        "name": "Default",
        "purpose": "interface",
        "interfaceIds": ["2_abc", "5_def"],
        "application": 0,
        "vlan": 1,
        "gatewaySubnet": "192.168.0.1/24",
        "dhcpSettings": {
            "enable": True,
            "ipaddrStart": "192.168.0.1",
            "ipaddrEnd": "192.168.0.254",
            "ipRangePool": [{"ipaddrStart": "192.168.0.1", "ipaddrEnd": "192.168.0.254"}],
            "dhcpns": "manual",
            "priDns": "8.8.8.8",
            "leasetime": 15,
        },
        "igmpSnoopEnable": False,
        "mldSnoopEnable": False,
        "dhcpL2RelayEnable": False,
        "dhcpGuard": {"enable": False},
        "dhcpv6Guard": {"enable": False},
        "portal": False,
        "accessControlRule": False,
        "rateLimit": False,
        "lanNetworkIpv6Config": {"enable": 0},
        "allLan": False,
        "primary": True,
    }
    data.update(overrides)
    return LanNetwork(data)


@pytest.fixture
def site_client():
    api = MagicMock()
    api.format_openapi_url = MagicMock(side_effect=lambda path, site=None, version="v1": f"/openapi/v1/ctrl/sites/{site}/{path}")
    api.format_url = MagicMock(side_effect=lambda path, site=None: f"/api/v2/ctrl/sites/{site}/{path}")
    api.get_controller_version = AsyncMock(return_value=__import__("awesomeversion").AwesomeVersion("5.15.20.39"))
    return OmadaSiteClient("site-id", api)


def test_lan_network_dhcp_accessors():
    """LanNetwork exposes DHCP/DNS fields from dhcpSettings."""
    network = _routed_network()
    assert network.dhcp_enabled is True
    assert network.dhcp_range_start == "192.168.0.1"
    assert network.dhcp_range_end == "192.168.0.254"
    assert network.dhcp_dns_mode == "manual"
    assert network.dhcp_primary_dns == "8.8.8.8"
    assert network.dhcp_secondary_dns is None
    assert network.dhcp_lease_minutes == 15


def test_lan_network_no_dhcp_settings():
    """Accessors return None when the network reports no dhcpSettings."""
    network = LanNetwork({"id": "v1", "name": "vlan", "purpose": "vlan"})
    assert network.dhcp_enabled is None
    assert network.dhcp_primary_dns is None
    assert network.dhcp_lease_minutes is None


def test_settings_require_a_change():
    """LanDhcpSettings with no fields raises."""
    with pytest.raises(ValueError, match="At least one DHCP change"):
        LanDhcpSettings()


def test_settings_validate_dns_and_lease():
    """DNS mode, addresses and lease bounds are validated."""
    with pytest.raises(ValueError, match="DNS mode"):
        LanDhcpSettings(dns_mode="sometimes")
    with pytest.raises(ValueError, match="Manual DNS mode requires"):
        LanDhcpSettings(dns_mode="manual")
    with pytest.raises(ValueError, match="primary DNS"):
        LanDhcpSettings(primary_dns="not-an-ip")
    with pytest.raises(ValueError, match="Lease time"):
        LanDhcpSettings(lease_minutes=1)
    with pytest.raises(ValueError, match="Lease time"):
        LanDhcpSettings(lease_minutes=20000)
    with pytest.raises(ValueError, match="range start must not exceed"):
        LanDhcpSettings(range_start="192.168.0.200", range_end="192.168.0.100")


def test_payload_editor_shape():
    """payload() builds the editor-shape write body with routing preserved."""
    settings = LanDhcpSettings(primary_dns="1.1.1.1", lease_minutes=60)
    payload = settings.payload(_routed_network())
    assert payload["name"] == "Default"
    assert payload["purpose"] == "interface"
    assert payload["interfaceIds"] == ["2_abc", "5_def"]
    assert payload["vlan"] == 1
    assert payload["gatewaySubnet"] == "192.168.0.1/24"
    assert payload["lanNetworkIpv6Config"]["proto"] == "none"
    assert payload["dhcpSettings"]["priDns"] == "1.1.1.1"
    assert payload["dhcpSettings"]["leasetime"] == 60
    assert payload["dhcpSettings"]["enable"] is True
    assert payload["dhcpSettings"]["ipRangePool"] == [{"ipaddrStart": "192.168.0.1", "ipaddrEnd": "192.168.0.254"}]
    assert "ipaddrStart" not in payload["dhcpSettings"]
    assert "id" not in payload
    assert "application" not in payload


def test_payload_auto_dns_nulls_servers():
    """Switching to auto DNS nulls manual servers."""
    settings = LanDhcpSettings(dns_mode="auto")
    payload = settings.payload(_routed_network())
    assert payload["dhcpSettings"]["dhcpns"] == "auto"
    assert payload["dhcpSettings"]["priDns"] is None
    assert payload["dhcpSettings"]["sndDns"] is None


def test_payload_range_replaces_pool():
    """Range changes replace the single DHCP pool."""
    settings = LanDhcpSettings(range_start="192.168.0.100", range_end="192.168.0.200")
    payload = settings.payload(_routed_network())
    assert payload["dhcpSettings"]["ipRangePool"] == [{"ipaddrStart": "192.168.0.100", "ipaddrEnd": "192.168.0.200"}]


def test_applied_matches_live_state():
    """applied() compares specified fields against live read-shape state."""
    assert LanDhcpSettings(primary_dns="8.8.8.8").applied(_routed_network()) is True
    assert LanDhcpSettings(primary_dns="1.1.1.1").applied(_routed_network()) is False
    assert LanDhcpSettings(lease_minutes=15).applied(_routed_network()) is True
    assert LanDhcpSettings(dns_mode="manual", primary_dns="8.8.8.8").applied(_routed_network()) is True
    assert LanDhcpSettings(dns_mode="auto").applied(_routed_network()) is False


def test_reject_vlan_only_target():
    """DHCP updates reject VLAN-only networks."""
    network = LanNetwork({"id": "v1", "name": "vlan", "purpose": "vlan"})
    with pytest.raises(ValueError, match="purpose=interface"):
        validate_lan_dhcp_target(network)


def test_reject_unknown_dhcp_fields():
    """Unknown dhcpSettings keys fail closed."""
    network = _routed_network()
    network.raw_data["dhcpSettings"]["somethingNew"] = True
    with pytest.raises(ValueError, match="Unsupported DHCP fields"):
        validate_lan_dhcp_target(network)


def test_reject_bound_services_ipv6_and_pools():
    """Portal bindings, IPv6 configs and multi-pool DHCP fail closed."""
    with pytest.raises(ValueError, match="portal"):
        validate_lan_dhcp_target(_routed_network(portal=True))
    with pytest.raises(ValueError, match="IPv6"):
        validate_lan_dhcp_target(_routed_network(lanNetworkIpv6Config={"enable": 1, "proto": "dhcpv6"}))
    multi = _routed_network()
    multi.raw_data["dhcpSettings"]["ipRangePool"] = [
        {"ipaddrStart": "192.168.0.1", "ipaddrEnd": "192.168.0.100"},
        {"ipaddrStart": "192.168.0.101", "ipaddrEnd": "192.168.0.254"},
    ]
    with pytest.raises(ValueError, match="multiple DHCP pools"):
        validate_lan_dhcp_target(multi)


def test_resolve_by_id_strict():
    """by_id=True never falls back to name matching."""
    networks = [_routed_network(), _routed_network(id="net-2", name="Other")]
    assert resolve_lan_target("net-2", networks, by_id=True).id == "net-2"
    with pytest.raises(ValueError, match="missing or ambiguous"):
        resolve_lan_target("Other", networks, by_id=True)


@pytest.mark.asyncio
async def test_preview_builds_payload_without_writing(site_client):
    """preview_lan_dhcp resolves and builds the payload with no write call."""
    site_client.get_lan_networks = AsyncMock(return_value=[_routed_network()])
    network, payload = await site_client.preview_lan_dhcp("Default", LanDhcpSettings(primary_dns="9.9.9.9"))
    assert network.id == "net-1"
    assert payload["dhcpSettings"]["priDns"] == "9.9.9.9"
    site_client._api.request.assert_not_called()


@pytest.mark.asyncio
async def test_update_noop_when_unchanged(site_client):
    """update_lan_dhcp skips the write when settings already match."""
    site_client.get_lan_networks = AsyncMock(return_value=[_routed_network()])
    result = await site_client.update_lan_dhcp("net-1", LanDhcpSettings(primary_dns="8.8.8.8"), by_id=True)
    assert result.id == "net-1"
    site_client._api.request.assert_not_called()


@pytest.mark.asyncio
async def test_update_writes_and_verifies(site_client):
    """update_lan_dhcp PATCHes the network URL and verifies by re-listing."""
    before = _routed_network()
    after = _routed_network()
    after.raw_data["dhcpSettings"]["priDns"] = "1.1.1.1"
    site_client.get_lan_networks = AsyncMock(side_effect=[[before], [after]])
    site_client._api.request = AsyncMock(return_value={})
    result = await site_client.update_lan_dhcp("net-1", LanDhcpSettings(primary_dns="1.1.1.1"), by_id=True)
    assert result.dhcp_primary_dns == "1.1.1.1"
    site_client._api.request.assert_called_once()
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "patch"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/lan/networks/net-1"
    assert kwargs["json"]["dhcpSettings"]["priDns"] == "1.1.1.1"


@pytest.mark.asyncio
async def test_update_readback_mismatch_raises(site_client):
    """update_lan_dhcp raises when the read-back does not reflect the write."""
    before = _routed_network()
    site_client.get_lan_networks = AsyncMock(side_effect=[[before], [before]])
    site_client._api.request = AsyncMock(return_value={})
    with pytest.raises(Exception, match="read-back failed"):
        await site_client.update_lan_dhcp("net-1", LanDhcpSettings(primary_dns="1.1.1.1"), by_id=True)
