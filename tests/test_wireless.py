"""Tests for WLAN reads (groups, SSIDs, rate-limit profiles) on OmadaSiteClient."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.omadasiteclient import OmadaSiteClient
from tplink_omada_client.wireless import OmadaSsid, SsidCreate, SsidUpdate, resolve_ssid_target, validate_ssid_target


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
async def test_get_wlan_groups(site_client):
    """get_wlan_groups returns OmadaWlanGroup objects."""
    site_client._api.request = AsyncMock(return_value={"data": [{"id": "g1", "name": "Default", "primary": True, "clone": False}]})
    groups = await site_client.get_wlan_groups()
    assert len(groups) == 1
    assert groups[0].id == "g1"
    assert groups[0].primary is True
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/wlans"


@pytest.mark.asyncio
async def test_get_ssids(site_client):
    """get_ssids iterates the group endpoint and returns OmadaSsid objects."""
    row = {
        "id": "s1",
        "name": "HomeNet",
        "wlanId": "g1",
        "band": 3,
        "guestNetEnable": False,
        "security": 3,
        "broadcast": True,
        "vlanEnable": False,
        "portalEnable": False,
        "wlanScheduleEnable": False,
        "macFilterEnable": False,
    }
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        for item in [row]:
            yield item

    site_client._api.iterate_pages = fake_iterate
    ssids = await site_client.get_ssids("g1")
    assert len(ssids) == 1
    assert ssids[0].name == "HomeNet"
    assert ssids[0].band == 3
    assert ssids[0].broadcast is True
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/wlans/g1/ssids"


@pytest.mark.asyncio
async def test_get_all_ssids(site_client):
    """get_all_ssids fans out across groups."""
    site_client._api.request = AsyncMock(return_value={"data": [{"id": "g1", "name": "Default"}, {"id": "g2", "name": "Mesh"}]})
    seen = []

    async def fake_iterate(url, params=None):
        seen.append(url)
        gid = "g1" if url.endswith("g1/ssids") else "g2"
        for item in [{"id": f"s-{gid}", "name": f"net-{gid}"}]:
            yield item

    site_client._api.iterate_pages = fake_iterate
    ssids = await site_client.get_all_ssids()
    assert [s.name for s in ssids] == ["net-g1", "net-g2"]
    assert len(seen) == 2


def _ssid_row(**overrides):
    data = {
        "id": "s1",
        "name": "HomeNet",
        "wlanId": "g1",
        "band": 3,
        "guestNetEnable": False,
        "security": 3,
        "broadcast": True,
        "vlanEnable": False,
        "portalEnable": False,
        "accessEnable": False,
        "rateLimit": {"downLimitEnable": False, "upLimitEnable": False},
        "ssidRateLimit": {"downLimitEnable": False, "upLimitEnable": False},
        "pskSetting": {"securityKey": "secret123", "versionPsk": 2, "encryptionPsk": 3, "gikRekeyPskEnable": False},
        "wlanScheduleEnable": False,
        "macFilterEnable": False,
        "rateAndBeaconCtrl": {"rate2gCtrlEnable": False, "rate5gCtrlEnable": False},
        "enable11r": False,
        "deviceType": 3,
        "vlanSetting": {"mode": 0},
    }
    data.update(overrides)
    return data


def test_ssid_create_validation():
    """SsidCreate validates name, security and password pairing."""
    with pytest.raises(ValueError, match="1-32"):
        SsidCreate(name="", password="secret123")
    with pytest.raises(ValueError, match="password"):
        SsidCreate(name="x", password="short")
    with pytest.raises(ValueError, match="require a password"):
        SsidCreate(name="x")
    with pytest.raises(ValueError, match="take no password"):
        SsidCreate(name="x", security=0, password="secret123")
    with pytest.raises(ValueError, match="security must be"):
        SsidCreate(name="x", security=2, password="secret123")
    with pytest.raises(ValueError, match="VLAN ID"):
        SsidCreate(name="x", password="secret123", vlan_id=0)
    with pytest.raises(ValueError, match="VLAN ID"):
        SsidCreate(name="x", password="secret123", vlan_id=4095)
    with pytest.raises(ValueError, match="VLAN ID"):
        SsidCreate(name="x", password="secret123", vlan_id=True)


def test_ssid_create_payload():
    """SsidCreate builds the verified body."""
    payload = SsidCreate(name=" iot ", password="secret123", broadcast=False).payload()
    assert payload["name"] == "iot"
    assert payload["broadcast"] is False
    assert payload["pskSetting"]["securityKey"] == "secret123"
    assert payload["security"] == 3
    assert payload["vlanEnable"] is False
    assert payload["vlanSetting"] == {"mode": 0}


def test_ssid_create_payload_with_vlan():
    """SsidCreate with vlan_id builds the UI-verified custom-VLAN body."""
    payload = SsidCreate(name="iot", password="secret123", vlan_id=20).payload()
    assert payload["vlanEnable"] is True
    assert payload["vlanSetting"] == {"mode": 1, "customConfig": {"customMode": 1, "vlanId": "20"}}
    assert "vlanId" not in payload


def _ssid_vlan_row(**overrides):
    """Live shape of a VLAN-enabled SSID, as stored by 5.15.20.39."""
    data = _ssid_row(
        vlanEnable=True,
        vlanId=20,
        currentVlanId=20,
        vlanSetting={"mode": 1, "customConfig": {"customMode": 1, "vlanId": 20}, "currentVlanId": 20},
    )
    data.update(overrides)
    return data


def test_ssid_validator_accepts_vlan_shape():
    """VLAN-enabled SSIDs pass validation; derived keys never reach the wire."""
    validate_ssid_target(OmadaSsid(_ssid_vlan_row()))
    assert OmadaSsid(_ssid_vlan_row()).vlan_id == 20
    assert OmadaSsid(_ssid_vlan_row()).vlan_enabled is True
    assert OmadaSsid(_ssid_row()).vlan_id is None
    payload = SsidUpdate(name="renamed").payload(OmadaSsid(_ssid_vlan_row()))
    assert "vlanId" not in payload
    assert "currentVlanId" not in payload
    assert payload["vlanSetting"]["customConfig"]["vlanId"] == 20


def test_ssid_update_vlan_merge_and_clear():
    """SsidUpdate sets or clears the VLAN assignment over the live shape."""
    payload = SsidUpdate(vlan_id=30).payload(OmadaSsid(_ssid_row()))
    assert payload["vlanEnable"] is True
    assert payload["vlanSetting"] == {"mode": 1, "customConfig": {"customMode": 1, "vlanId": "30"}}
    cleared = SsidUpdate(no_vlan=True).payload(OmadaSsid(_ssid_vlan_row()))
    assert cleared["vlanEnable"] is False
    assert cleared["vlanSetting"] == {"mode": 0}
    assert "vlanId" not in cleared
    with pytest.raises(ValueError, match="mutually exclusive"):
        SsidUpdate(vlan_id=30, no_vlan=True)
    with pytest.raises(ValueError, match="VLAN ID"):
        SsidUpdate(vlan_id=5000)


def test_ssid_update_validation_and_merge():
    """SsidUpdate validates and merges over the live shape."""
    with pytest.raises(ValueError, match="At least one SSID change"):
        SsidUpdate()
    payload = SsidUpdate(name="New", password="newsecret1").payload(OmadaSsid(_ssid_row()))
    assert payload["name"] == "New"
    assert payload["pskSetting"]["securityKey"] == "newsecret1"
    assert payload["band"] == 3
    assert "id" not in payload
    with pytest.raises(ValueError, match="WPA2-PSK SSID"):
        SsidUpdate(password="newsecret1").payload(OmadaSsid(_ssid_row(security=0)))
    with pytest.raises(ValueError, match="missing or ambiguous"):
        resolve_ssid_target("nope", [OmadaSsid(_ssid_row())])


@pytest.mark.asyncio
async def test_create_ssid(site_client):
    """create_ssid POSTs and verifies by re-listing."""
    created = _ssid_row(id="s9", name="iot")
    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [_ssid_row()] if calls["n"] == 1 else [_ssid_row(), created]
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={"ssidId": "s9"})
    result = await site_client.create_ssid("g1", SsidCreate(name="iot", password="secret123"))
    assert result.id == "s9"
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/wlans/g1/ssids"
    assert kwargs["json"]["name"] == "iot"


@pytest.mark.asyncio
async def test_update_ssid_vlan_verifies_readback(site_client):
    """update_ssid PATCHes the VLAN body and verifies the stored VLAN ID."""
    updated = _ssid_vlan_row(vlanId=30, currentVlanId=30)
    updated["vlanSetting"] = {"mode": 1, "customConfig": {"customMode": 1, "vlanId": 30}, "currentVlanId": 30}
    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [_ssid_row()] if calls["n"] == 1 else [updated]
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={})
    result = await site_client.update_ssid("g1", "s1", SsidUpdate(vlan_id=30), by_id=True)
    assert result.vlan_id == 30
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "patch"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/wlans/g1/ssids/s1"
    assert kwargs["json"]["vlanSetting"]["customConfig"] == {"customMode": 1, "vlanId": "30"}


@pytest.mark.asyncio
async def test_delete_ssid_verifies_absence(site_client):
    """delete_ssid DELETEs and verifies the SSID is gone."""
    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [_ssid_row()] if calls["n"] == 1 else []
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={})
    await site_client.delete_ssid("g1", "s1", by_id=True)
    args, _ = site_client._api.request.call_args
    assert args[0] == "delete"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/wlans/g1/ssids/s1"


@pytest.mark.asyncio
async def test_get_rate_limit_profiles(site_client):
    """get_rate_limit_profiles handles the bare-list response shape."""
    site_client._api.request = AsyncMock(
        return_value=[{"id": "p1", "name": "Default", "downLimitEnable": False, "upLimitEnable": False, "isDefault": True}]
    )
    profiles = await site_client.get_rate_limit_profiles()
    assert len(profiles) == 1
    assert profiles[0].name == "Default"
    assert profiles[0].default is True
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/profiles/rateLimits"
