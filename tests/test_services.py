"""Tests for site-service reads on OmadaSiteClient."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.omadasiteclient import OmadaSiteClient
from tplink_omada_client.services import IptvUpdate, RebootScheduleCreate, UpnpUpdate


async def _async_gen(items):
    """Helper: turn an iterable into an async generator."""
    for item in items:
        yield item


@pytest.fixture
def site_client():
    api = MagicMock()
    api.format_openapi_url = MagicMock(side_effect=lambda path, site=None, version="v1": f"/openapi/v1/ctrl/sites/{site}/{path}")
    api.format_url = MagicMock(side_effect=lambda path, site=None: f"/api/v2/ctrl/sites/{site}/{path}")
    api.get_controller_version = AsyncMock(return_value=__import__("awesomeversion").AwesomeVersion("5.15.20.39"))
    return OmadaSiteClient("site-id", api)


def _capture(site_client):
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        for item in captured.pop("rows", []):
            yield item

    site_client._api.iterate_pages = fake_iterate
    return captured


@pytest.mark.asyncio
async def test_get_ddns_entries(site_client):
    """get_ddns_entries returns OmadaDdnsEntry objects."""
    captured = _capture(site_client)
    captured["rows"] = [{"id": "d1", "service": "noip", "status": True, "username": "u", "domainName": "h.example"}]
    entries = await site_client.get_ddns_entries()
    assert entries[0].service == "noip"
    assert entries[0].domain == "h.example"
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/service/ddns"


@pytest.mark.asyncio
async def test_get_mdns_rules(site_client):
    """get_mdns_rules returns OmadaMdnsRule objects."""
    captured = _capture(site_client)
    captured["rows"] = [{"id": "m1", "name": "r", "status": True}]
    rules = await site_client.get_mdns_rules()
    assert rules[0].name == "r"
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/service/mdns"


@pytest.mark.asyncio
async def test_get_snmp_config(site_client):
    """get_snmp_config returns version switches."""
    site_client._api.request = AsyncMock(return_value={"snmpV1V2CEnable": True, "snmpV3Enable": True})
    config = await site_client.get_snmp_config()
    assert config.v1_v2c_enabled is True
    assert config.v3_enabled is True
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/snmp"


@pytest.mark.asyncio
async def test_get_upnp_config(site_client):
    """get_upnp_config returns enablement and scopes."""
    site_client._api.request = AsyncMock(return_value={"enable": True, "wanPortIds": ["1_a"], "networkIds": ["n1"]})
    config = await site_client.get_upnp_config()
    assert config.enabled is True
    assert config.network_ids == ["n1"]
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/upnp"


@pytest.mark.asyncio
async def test_get_ssh_config(site_client):
    """get_ssh_config returns the SSH switch."""
    site_client._api.request = AsyncMock(return_value={"sshEnable": False})
    config = await site_client.get_ssh_config()
    assert config.enabled is False
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/ssh"


@pytest.mark.asyncio
async def test_get_reboot_schedules(site_client):
    """get_reboot_schedules returns OmadaRebootSchedule objects."""
    captured = _capture(site_client)
    captured["rows"] = [{"id": "s1", "name": "weekly", "status": True, "deviceMacs": ["AA"], "nextExecute": 5}]
    schedules = await site_client.get_reboot_schedules()
    assert schedules[0].name == "weekly"
    assert schedules[0].device_macs == ["AA"]
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/service/rebootSchedules"


@pytest.mark.asyncio
async def test_get_port_schedules(site_client):
    """get_port_schedules reads the bare data envelope."""
    site_client._api.request = AsyncMock(return_value={"data": [{"id": "p1", "name": "night", "status": False}]})
    schedules = await site_client.get_port_schedules()
    assert schedules[0].name == "night"
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/port-schedules"


def test_reboot_create_validation():
    """RebootScheduleCreate validates name, MACs and time bounds."""
    with pytest.raises(ValueError, match="device MAC"):
        RebootScheduleCreate(name="x", device_macs=["nope"])
    with pytest.raises(ValueError, match="Invalid hour"):
        RebootScheduleCreate(name="x", device_macs=["AA-BB-CC-11-22-33"], hour=25)
    payload = RebootScheduleCreate(name="w", device_macs=["aa:bb:cc:11:22:33"]).payload()
    assert payload["deviceMacs"] == ["AA-BB-CC-11-22-33"]
    assert payload["status"] is False
    assert payload["occurrence"]["hour"] == 4


def test_upnp_iptv_validation():
    """UpnpUpdate and IptvUpdate require at least one change."""
    with pytest.raises(ValueError, match="At least one UPnP change"):
        UpnpUpdate()
    with pytest.raises(ValueError, match="At least one IPTV change"):
        IptvUpdate()


@pytest.mark.asyncio
async def test_create_reboot_schedule(site_client):
    """create_reboot_schedule POSTs and verifies by re-listing."""
    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [] if calls["n"] == 1 else [{"id": "s9", "name": "w"}]
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={})
    result = await site_client.create_reboot_schedule(RebootScheduleCreate(name="w", device_macs=["AA-BB-CC-11-22-33"]))
    assert result.id == "s9"
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/service/rebootSchedules"
    assert kwargs["json"]["name"] == "w"


@pytest.mark.asyncio
async def test_update_upnp(site_client):
    """update_upnp PUTs the merge."""
    site_client._api.request = AsyncMock(side_effect=[{"enable": True, "wanPortIds": ["1_a"], "networkIds": ["n1"]}, {}, {"enable": False}])
    result = await site_client.update_upnp(UpnpUpdate(enabled=False))
    assert result.enabled is False
    put_args, put_kwargs = site_client._api.request.call_args_list[1]
    assert put_args[0] == "put"
    assert put_args[1] == "/api/v2/ctrl/sites/site-id/setting/upnp"
    assert put_kwargs["json"]["enable"] is False
    assert put_kwargs["json"]["wanPortIds"] == ["1_a"]


@pytest.mark.asyncio
async def test_get_iptv_config(site_client):
    """get_iptv_config reads nested IPTV/IGMP switches."""
    site_client._api.request = AsyncMock(return_value={"iptvSetting": {"iptvEnable": False}, "igmpSetting": {"igmpProxyEnable": True}})
    config = await site_client.get_iptv_config()
    assert config.iptv_enabled is False
    assert config.igmp_proxy_enabled is True
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/iptv"
