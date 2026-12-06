"""Tests for traffic reads (bandwidth, gateway QoS) on OmadaSiteClient."""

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
async def test_get_bandwidth_status(site_client):
    """get_bandwidth_status returns the global switch state."""
    site_client._api.request = AsyncMock(
        return_value={
            "table": {"totalRows": 0, "data": []},
            "bandwidthControl": {"bandwidthControlEnable": False, "thresholdControlEnable": False, "thresholdValue": 80},
        }
    )
    status = await site_client.get_bandwidth_status()
    assert status.control_enabled is False
    assert status.threshold_enabled is False
    assert status.threshold_percent == 80
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/transmission/bandwidthControls"


@pytest.mark.asyncio
async def test_get_bandwidth_rules(site_client):
    """get_bandwidth_rules returns rule models from the embedded table."""
    site_client._api.request = AsyncMock(
        return_value={
            "table": {"totalRows": 1, "data": [{"id": "r1", "name": "bulk", "enabled": True}]},
            "bandwidthControl": {},
        }
    )
    rules = await site_client.get_bandwidth_rules()
    assert len(rules) == 1
    assert rules[0].name == "bulk"
    assert rules[0].enabled is True


@pytest.mark.asyncio
async def test_get_gateway_qos_entries(site_client):
    """get_gateway_qos_entries iterates the paged endpoint."""
    site_client._api.iterate_pages = lambda url, params=None: _async_gen([{"id": "q1"}, {"id": "q2"}])
    captured = {}
    orig = site_client._api.iterate_pages

    async def fake_iterate(url, params=None):
        captured["url"] = url
        async for item in orig(url, params):
            yield item

    site_client._api.iterate_pages = fake_iterate
    entries = await site_client.get_gateway_qos_entries()
    assert [e.id for e in entries] == ["q1", "q2"]
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/qos/gateway/bwc"
