"""Tests for hotspot reads on OmadaSiteClient."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.omadasiteclient import OmadaSiteClient


async def _async_gen(items):
    """Helper: turn an iterable into an async generator."""
    for item in items:
        yield item


def _format_url(path, site=None):
    if site:
        path = f"sites/{site}/{path}"
    return f"/api/v2/ctrl/{path}"


@pytest.fixture
def site_client():
    api = MagicMock()
    api.format_openapi_url = MagicMock(side_effect=lambda path, site=None, version="v1": f"/openapi/v1/ctrl/sites/{site}/{path}")
    api.format_url = MagicMock(side_effect=_format_url)
    api.get_controller_version = AsyncMock(return_value=__import__("awesomeversion").AwesomeVersion("5.15.20.39"))
    return OmadaSiteClient("site-id", api)


@pytest.mark.asyncio
async def test_get_hotspot_clients(site_client):
    """get_hotspot_clients iterates the hotspot endpoint."""
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        for item in [{"mac": "AA-BB-CC-00-00-01", "name": "guest"}]:
            yield item

    site_client._api.iterate_pages = fake_iterate
    clients = await site_client.get_hotspot_clients()
    assert clients[0].mac == "AA-BB-CC-00-00-01"
    assert captured["url"] == "/api/v2/ctrl/hotspot/sites/site-id/clients"


@pytest.mark.asyncio
async def test_get_hotspot_dashboard(site_client):
    """get_hotspot_dashboard passes an epoch-seconds range and summarizes."""
    site_client._api.request = AsyncMock(return_value={"hotspotDistribution": {"total": 3, "voucher": 2, "localUser": 1}})
    dashboard = await site_client.get_hotspot_dashboard(start=100, end=200)
    assert dashboard.total == 3
    assert dashboard.voucher == 2
    args, _ = site_client._api.request.call_args
    assert args[0] == "get"
    assert args[1] == "/api/v2/ctrl/hotspot/sites/site-id/dashboard/statistic"
    with pytest.raises(ValueError, match="precede end"):
        await site_client.get_hotspot_dashboard(start=200, end=100)
