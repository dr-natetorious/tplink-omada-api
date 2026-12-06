"""Tests for auth and profile reads on OmadaSiteClient."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.omadasiteclient import OmadaSiteClient


@pytest.fixture
def site_client():
    api = MagicMock()
    api.format_openapi_url = MagicMock(side_effect=lambda path, site=None, version="v1": f"/openapi/v1/ctrl/sites/{site}/{path}")
    api.format_url = MagicMock(side_effect=lambda path, site=None: f"/api/v2/ctrl/sites/{site}/{path}")
    api.get_controller_version = AsyncMock(return_value=__import__("awesomeversion").AwesomeVersion("5.15.20.39"))
    return OmadaSiteClient("site-id", api)


@pytest.mark.asyncio
async def test_get_portals(site_client):
    """get_portals returns OmadaPortal objects."""
    site_client._api.request = AsyncMock(return_value=[{"id": "p1", "name": "Portal_Default", "enable": False}])
    portals = await site_client.get_portals()
    assert portals[0].name == "Portal_Default"
    assert portals[0].enabled is False
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/portals"


@pytest.mark.asyncio
async def test_update_dot1x(site_client):
    """update_dot1x validates, PATCHes the merge and verifies."""
    live = {"enable": False, "vlanAssign": False, "mab": False, "authMode": 1}
    site_client._api.request = AsyncMock(side_effect=[live, {}, dict(live, mab=True)])
    result = await site_client.update_dot1x({"mab": True})
    assert result.mab is True
    put_args, put_kwargs = site_client._api.request.call_args_list[1]
    assert put_args[0] == "patch"
    assert put_args[1] == "/api/v2/ctrl/sites/site-id/setting/dot1x"
    assert put_kwargs["json"]["mab"] is True
    assert put_kwargs["json"]["authMode"] == 1
    with pytest.raises(ValueError, match="Unsupported 802.1X fields"):
        await site_client.update_dot1x({"nope": True})


@pytest.mark.asyncio
async def test_set_mac_auth_and_portal(site_client):
    """set_mac_auth_enabled and update_portal PATCH merges and verify."""
    site_client._api.request = AsyncMock(side_effect=[{"enable": False}, {}, {"enable": False}])
    result = await site_client.set_mac_auth_enabled(False)
    assert result.enabled is False
    put_args, _ = site_client._api.request.call_args_list[1]
    assert put_args[0] == "patch"
    assert put_args[1] == "/api/v2/ctrl/sites/site-id/setting/macAuth"
    site_client._api.request = AsyncMock(
        side_effect=[[{"id": "p1", "name": "P", "enable": False}], {}, [{"id": "p1", "name": "P", "enable": False}]]
    )
    portal = await site_client.update_portal("p1", {"enable": False})
    assert portal.id == "p1"
    with pytest.raises(ValueError, match="only enable and name"):
        await site_client.update_portal("p1", {"authType": 3})


@pytest.mark.asyncio
async def test_get_dot1x_and_macauth(site_client):
    """get_dot1x_config and get_mac_auth_config return config objects."""
    site_client._api.request = AsyncMock(return_value={"enable": False, "vlanAssign": False, "mab": False})
    dot1x = await site_client.get_dot1x_config()
    assert dot1x.enabled is False
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/dot1x"
    site_client._api.request = AsyncMock(return_value={"enable": False})
    macauth = await site_client.get_mac_auth_config()
    assert macauth.enabled is False
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/macAuth"


@pytest.mark.asyncio
async def test_get_groups(site_client):
    """get_groups lists all or type-filtered group profiles."""
    site_client._api.request = AsyncMock(return_value={"data": [{"groupId": "g1", "name": "IPGroup_Any", "type": 0, "count": 1}]})
    groups = await site_client.get_groups()
    assert groups[0].id == "g1"
    assert groups[0].count == 1
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/profiles/groups"
    await site_client.get_groups(1)
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/profiles/groups/1"


@pytest.mark.asyncio
async def test_get_profile_lists(site_client):
    """Profile list endpoints return typed objects."""
    cases = [
        ("get_time_ranges", "setting/profiles/timeranges", [{"id": "t1", "name": "Evening"}], "Evening"),
        ("get_ppsk_profiles", "setting/profiles/ppsk", [{"id": "p1", "name": "P"}], "P"),
        ("get_ldap_profiles", "setting/profiles/ldap", [{"id": "l1", "name": "L"}], "L"),
        ("get_apn_profiles", "setting/profiles/apns", [{"id": "a1", "name": "A"}], "A"),
        ("get_bonjour_services", "setting/profiles/mdns", [{"id": "b1", "name": "Print"}], "Print"),
    ]
    for method, path, rows, name in cases:
        site_client._api.request = AsyncMock(return_value=rows)
        result = await getattr(site_client, method)()
        assert result[0].name == name
        args, _ = site_client._api.request.call_args
        assert args[1] == f"/api/v2/ctrl/sites/site-id/{path}"


@pytest.mark.asyncio
async def test_get_radius_profiles(site_client):
    """get_radius_profiles handles the radiusProfileId key."""
    site_client._api.request = AsyncMock(return_value=[{"radiusProfileId": "r1", "name": "Built-in"}])
    profiles = await site_client.get_radius_profiles()
    assert profiles[0].id == "r1"
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/radiusProfiles"


def test_group_validation():
    """GroupCreate validates names and entries."""
    from tplink_omada_client.profiles import GroupCreate, GroupUpdate

    with pytest.raises(ValueError, match="IP/mask entry"):
        GroupCreate(name="x", entries=[])
    with pytest.raises(ValueError, match="Invalid group IP"):
        GroupCreate(name="x", entries=[("300.0.0.1", 32)])
    with pytest.raises(ValueError, match="At least one group change"):
        GroupUpdate()
    payload = GroupCreate(name="g", entries=[("192.0.2.1", 32)]).payload()
    assert payload["type"] == 0
    assert payload["ipList"] == [{"ip": "192.0.2.1", "mask": 32}]


def test_time_range_validation():
    """TimeRangeCreate validates days and bounds."""
    from tplink_omada_client.profiles import TimeRangeCreate, TimeRangeUpdate

    with pytest.raises(ValueError, match="mon..sun"):
        TimeRangeCreate(name="x", days=["funday"], start_hour=2, start_minute=0, end_hour=3, end_minute=0)
    with pytest.raises(ValueError, match="Invalid end hour"):
        TimeRangeCreate(name="x", days=["mon"], start_hour=2, start_minute=0, end_hour=25, end_minute=0)
    payload = TimeRangeCreate(name="t", days=["mon"], start_hour=2, start_minute=0, end_hour=3, end_minute=0).payload()
    assert payload["dayMon"] is True
    assert payload["dayTue"] is False
    with pytest.raises(ValueError, match="together"):
        TimeRangeUpdate(name=None, days=["mon"], start_hour=2, start_minute=None, end_hour=3, end_minute=0)


@pytest.mark.asyncio
async def test_create_group(site_client):
    """create_group POSTs and verifies by re-listing."""
    from tplink_omada_client.profiles import GroupCreate

    site_client._api.request = AsyncMock(side_effect=[[], {}, [{"groupId": "g9", "name": "g", "type": 0, "count": 1}]])
    result = await site_client.create_group(GroupCreate(name="g", entries=[("192.0.2.1", 32)]))
    assert result.id == "g9"
    args, kwargs = site_client._api.request.call_args_list[1]
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/profiles/groups"
    assert kwargs["json"]["type"] == 0


@pytest.mark.asyncio
async def test_delete_time_range(site_client):
    """delete_time_range DELETEs and verifies absence."""
    site_client._api.request = AsyncMock(side_effect=[[{"id": "t1", "name": "old"}], {}, []])
    await site_client.delete_time_range("t1", by_id=True)
    args, _ = site_client._api.request.call_args_list[1]
    assert args[0] == "delete"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/profiles/timeranges/t1"


@pytest.mark.asyncio
async def test_get_cli_configs(site_client):
    """get_cli_configs validates enums and pages the endpoint."""
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        for item in [{"id": "c1", "name": "banner"}]:
            yield item

    site_client._api.iterate_pages = fake_iterate
    result = await site_client.get_cli_configs(1, "gateway")
    assert result[0].name == "banner"
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/cli/configs/cli-type/1/device-type/gateway"
    with pytest.raises(ValueError, match="CLI type"):
        await site_client.get_cli_configs(7, "gateway")
    with pytest.raises(ValueError, match="Device type"):
        await site_client.get_cli_configs(0, "toaster")
