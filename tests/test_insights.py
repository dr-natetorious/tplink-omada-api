"""Tests for insight reads (statistics, site, WAN, rogues) on OmadaSiteClient."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.omadasiteclient import OmadaSiteClient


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


@pytest.mark.asyncio
async def test_get_device_stats(site_client):
    """get_device_stats POSTs the range body and returns OmadaStatPoint objects."""
    site_client._api.request = AsyncMock(return_value=[{"time": 1796500800, "cpu": 0, "mem": 52, "ports": [{"port": 1, "tx": 5, "rx": 6}]}])
    points = await site_client.get_device_stats(
        "AA-BB-CC-00-00-01", "gateway", granularity="hourly", start=1, end=2, attrs=["cpu"], ports=[1]
    )
    assert len(points) == 1
    assert points[0].time == 1796500800
    assert points[0].ports[0]["tx"] == 5
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/stat/AA-BB-CC-00-00-01/hourly?type=gateway"
    assert kwargs["json"] == {"start": 1, "end": 2, "attrs": ["cpu"], "ports": [1]}


@pytest.mark.asyncio
async def test_get_device_stats_validation(site_client):
    """get_device_stats validates enums and range order."""
    with pytest.raises(ValueError, match="Device type"):
        await site_client.get_device_stats("AA", "toaster", start=1, end=2)
    with pytest.raises(ValueError, match="Granularity"):
        await site_client.get_device_stats("AA", "gateway", granularity="weekly", start=1, end=2)
    with pytest.raises(ValueError, match="precede end"):
        await site_client.get_device_stats("AA", "gateway", start=2, end=1)


@pytest.mark.asyncio
async def test_get_site_config(site_client):
    """get_site_config returns identity and feature flags."""
    site_client._api.request = AsyncMock(
        return_value={
            "site": {"name": "Chatham", "scenario": "Home", "region": "US", "timeZone": "UTC"},
            "led": {"enable": True},
            "remoteLog": {"enable": False, "port": 514},
            "mesh": {"meshEnable": True, "autoFailoverEnable": True},
        }
    )
    config = await site_client.get_site_config()
    assert config.name == "Chatham"
    assert config.remote_log_port == 514
    assert config.mesh_enabled is True
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting"


@pytest.mark.asyncio
async def test_get_wan_ports(site_client):
    """get_wan_ports reads nested port settings."""
    site_client._api.request = AsyncMock(
        return_value={"osgPortInfo": {"wanLanPortSettings": [{"portUuid": "1_x", "portName": "WAN", "type": 0}]}}
    )
    ports = await site_client.get_wan_ports()
    assert ports[0].name == "WAN"
    assert ports[0].type == 0
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/wan/networks"


@pytest.mark.asyncio
async def test_get_rogue_aps(site_client):
    """get_rogue_aps iterates the endpoint."""
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        for item in [{"ssid": "x", "bssid": "AA-BB-CC-00-00-09"}]:
            yield item

    site_client._api.iterate_pages = fake_iterate
    rogues = await site_client.get_rogue_aps()
    assert rogues[0].bssid == "AA-BB-CC-00-00-09"
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/insight/rogueaps"
