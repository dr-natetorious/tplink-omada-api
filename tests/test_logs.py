"""Tests for site log reads (alerts, events, audit) on OmadaSiteClient."""

import json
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
async def test_get_alerts(site_client):
    """get_alerts iterates the API and returns OmadaAlert objects."""
    mock_data = [
        {
            "id": "a1",
            "key": "OSG_ATK",
            "module": "Device",
            "level": "Warning",
            "content": "gateway attack dropped 1 packets.",
            "time": 1796251881000,
            "resolved": False,
            "device": {"type": "gateway", "name": "gw", "mac": "AA-BB-CC-00-00-01"},
        },
        {
            "id": "a2",
            "key": "DEV_CONN",
            "module": "Device",
            "level": "Information",
            "content": "ap connected.",
            "time": 1796251900000,
            "resolved": True,
        },
    ]
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        captured["params"] = params
        for item in mock_data:
            yield item

    site_client._api.iterate_pages = fake_iterate
    result = await site_client.get_alerts(time_start=1796000000000, time_end=1796252000000, resolved=False)
    assert len(result) == 2
    assert result[0].id == "a1"
    assert result[0].key == "OSG_ATK"
    assert result[0].module == "Device"
    assert result[0].level == "Warning"
    assert result[0].resolved is False
    assert result[0].device_mac == "AA-BB-CC-00-00-01"
    assert result[0].device_name == "gw"
    assert result[1].resolved is True
    assert result[1].device_mac is None
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/logs/alerts"
    assert captured["params"]["filters.timeStart"] == 1796000000000
    assert captured["params"]["filters.timeEnd"] == 1796252000000
    assert captured["params"]["filters.resolved"] == "false"


@pytest.mark.asyncio
async def test_get_alerts_default_range(site_client):
    """get_alerts defaults to the trailing 7 days (the controller rejects unbounded queries)."""
    captured = {}

    async def fake_iterate(url, params=None):
        captured["params"] = params
        for item in []:
            yield item

    site_client._api.iterate_pages = fake_iterate
    result = await site_client.get_alerts()
    assert result == []
    params = captured["params"]
    assert params["filters.timeEnd"] - params["filters.timeStart"] == 7 * 24 * 60 * 60 * 1000
    assert "filters.resolved" not in params


@pytest.mark.asyncio
async def test_get_events(site_client):
    """get_events iterates the API and returns OmadaEvent objects."""
    mock_data = [
        {
            "id": "e1",
            "key": "REBOOT_SC_OK",
            "module": "System",
            "content": "Reboot schedule executed.",
            "time": 1796544000474,
        },
    ]
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        captured["params"] = params
        for item in mock_data:
            yield item

    site_client._api.iterate_pages = fake_iterate
    result = await site_client.get_events(time_start=1796500000000, time_end=1796550000000)
    assert len(result) == 1
    assert result[0].id == "e1"
    assert result[0].key == "REBOOT_SC_OK"
    assert result[0].time == 1796544000474
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/logs/events"
    assert captured["params"] == {"filters.timeStart": 1796500000000, "filters.timeEnd": 1796550000000}


@pytest.mark.asyncio
async def test_get_audit_logs(site_client):
    """get_audit_logs iterates the API and returns OmadaAuditLog objects."""
    mock_data = [
        {
            "id": "u1",
            "time": 1796576421248,
            "operator": "nateb",
            "ip": "192.168.0.157",
            "auditType": "VPN",
            "level": "Information",
            "result": 0,
            "content": "VPN Policy edited successfully.",
        },
    ]
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        captured["params"] = params
        for item in mock_data:
            yield item

    site_client._api.iterate_pages = fake_iterate
    result = await site_client.get_audit_logs(time_start=1796014800000, time_end=1796619599999)
    assert len(result) == 1
    assert result[0].id == "u1"
    assert result[0].operator == "nateb"
    assert result[0].ip == "192.168.0.157"
    assert result[0].category == "VPN"
    assert result[0].result == 0
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/audit/logs"
    ranges = json.loads(captured["params"]["filters.times"])
    assert ranges == [{"timeStart": 1796014800000, "timeEnd": 1796619599999}]


@pytest.mark.asyncio
async def test_get_audit_logs_default_range(site_client):
    """get_audit_logs defaults to the trailing 7 days."""
    captured = {}

    async def fake_iterate(url, params=None):
        captured["params"] = params
        for item in []:
            yield item

    site_client._api.iterate_pages = fake_iterate
    assert await site_client.get_audit_logs() == []
    ranges = json.loads(captured["params"]["filters.times"])
    assert len(ranges) == 1
    assert ranges[0]["timeEnd"] - ranges[0]["timeStart"] == 7 * 24 * 60 * 60 * 1000
