"""Tests for client rate-limit updates on OmadaSiteClient."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.omadasiteclient import OmadaClientRateLimit, OmadaClientSettings, OmadaSiteClient


@pytest.fixture
def site_client():
    api = MagicMock()
    api.format_openapi_url = MagicMock(side_effect=lambda path, site=None, version="v1": f"/openapi/v1/ctrl/sites/{site}/{path}")
    api.format_url = MagicMock(side_effect=lambda path, site=None: f"/api/v2/ctrl/sites/{site}/{path}")
    api.get_controller_version = AsyncMock(return_value=__import__("awesomeversion").AwesomeVersion("5.15.20.39"))
    return OmadaSiteClient("site-id", api)


def _details(rate_limit):
    return {
        "mac": "AA-BB-CC-11-22-33",
        "wireless": True,
        "name": "phone",
        "rateLimit": rate_limit,
        "ipSetting": {"useFixedAddr": False},
    }


@pytest.mark.asyncio
async def test_update_client_rate_limit_merges_current(site_client):
    """update_client merges requested rate values over the live settings."""
    current = {"enable": False, "downEnable": False, "downLimit": 0, "downUnit": 1, "upEnable": False, "upLimit": 0, "upUnit": 1}
    updated = dict(current, enable=True, downEnable=True, downLimit=10240)
    site_client._api.request = AsyncMock(side_effect=[_details(current), _details(updated)])
    result = await site_client.update_client(
        "AA-BB-CC-11-22-33",
        OmadaClientSettings(rate_limit=OmadaClientRateLimit(enabled=True, down_enabled=True, down_limit=10240)),
    )
    assert result.rate_limit.enabled is True
    assert site_client._api.request.call_count == 2
    _, kwargs = site_client._api.request.call_args
    assert kwargs["json"]["rateLimit"] == updated


@pytest.mark.asyncio
async def test_update_client_rate_limit_preserves_unspecified(site_client):
    """Unspecified rate fields keep their live values."""
    current = {"enable": True, "downEnable": True, "downLimit": 10240, "downUnit": 0, "upEnable": True, "upLimit": 5120, "upUnit": 0}
    site_client._api.request = AsyncMock(side_effect=[_details(current), _details(current)])
    await site_client.update_client("AA-BB-CC-11-22-33", OmadaClientSettings(rate_limit=OmadaClientRateLimit(up_limit=2048)))
    _, kwargs = site_client._api.request.call_args
    assert kwargs["json"]["rateLimit"]["upLimit"] == 2048
    assert kwargs["json"]["rateLimit"]["downLimit"] == 10240
    assert kwargs["json"]["rateLimit"]["enable"] is True


@pytest.mark.asyncio
async def test_update_client_without_rate_limit_unchanged(site_client):
    """update_client omits rateLimit when no rate settings are given."""
    site_client._api.request = AsyncMock(return_value=_details({}))
    await site_client.update_client("AA-BB-CC-11-22-33", OmadaClientSettings(name="phone"))
    _, kwargs = site_client._api.request.call_args
    assert "rateLimit" not in kwargs["json"]


@pytest.mark.asyncio
async def test_update_client_rate_limit_validation(site_client):
    """Negative limits and bad units raise before any write."""
    site_client._api.request = AsyncMock(return_value=_details({}))
    with pytest.raises(ValueError, match="non-negative integer"):
        await site_client.update_client("AA-BB-CC-11-22-33", OmadaClientSettings(rate_limit=OmadaClientRateLimit(down_limit=-1)))
    with pytest.raises(ValueError, match="rate unit"):
        await site_client.update_client("AA-BB-CC-11-22-33", OmadaClientSettings(rate_limit=OmadaClientRateLimit(up_unit=7)))
