"""Tests for security reads (ACLs, URL filters, firewall, bindings)."""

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


def _capture(site_client):
    captured = {}

    async def fake_iterate(url, params=None):
        captured["url"] = url
        captured["params"] = params
        for item in captured.pop("rows", []):
            yield item

    site_client._api.iterate_pages = fake_iterate
    return captured


@pytest.mark.asyncio
async def test_get_gateway_acls(site_client):
    """get_gateway_acls passes type=0 and returns GatewayAcl objects."""
    captured = _capture(site_client)
    captured["rows"] = [{"id": "a1", "index": 0, "description": "block", "status": True, "policy": 1, "protocols": []}]
    rules = await site_client.get_gateway_acls()
    assert len(rules) == 1
    assert rules[0].description == "block"
    assert rules[0].policy == 1
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/firewall/acls"
    assert captured["params"] == {"type": 0}


@pytest.mark.asyncio
async def test_get_switch_and_eap_acls(site_client):
    """Switch and EAP variants pass type=1 and type=2."""
    captured = _capture(site_client)
    captured["rows"] = []
    await site_client.get_switch_acls()
    assert captured["params"] == {"type": 1}
    captured["rows"] = []
    await site_client.get_eap_acls()
    assert captured["params"] == {"type": 2}


@pytest.mark.asyncio
async def test_get_url_filters(site_client):
    """get_url_filters builds scope URLs and rejects unknown scopes."""
    captured = _capture(site_client)
    captured["rows"] = [{"id": "u1", "name": "ads", "status": True, "policy": 1}]
    rules = await site_client.get_url_filters()
    assert rules[0].name == "ads"
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/firewall/urlfilterings"
    assert captured["params"] == {"type": "gateway"}
    captured["rows"] = []
    await site_client.get_url_filters(scope="eap")
    assert captured["params"] == {"type": "ap"}
    with pytest.raises(ValueError, match="gateway.*eap"):
        await site_client.get_url_filters(scope="nope")


@pytest.mark.asyncio
async def test_get_attack_defense(site_client):
    """get_attack_defense returns the defense configuration."""
    site_client._api.request = AsyncMock(return_value={"tcpConnEnable": False, "tcpScanReject": True, "pingWanEnable": True})
    defense = await site_client.get_attack_defense()
    assert defense.tcp_syn_flood is False
    assert defense.tcp_scan_reject is True
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/firewall/attackdefense"


@pytest.mark.asyncio
async def test_get_firewall(site_client):
    """get_firewall returns timeouts and options."""
    site_client._api.request = AsyncMock(return_value={"tcpEstablished": 7440, "synCookies": True, "sendRedirects": True})
    firewall = await site_client.get_firewall()
    assert firewall.tcp_established_timeout == 7440
    assert firewall.syn_cookies is True
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/firewall/timeout"


@pytest.mark.asyncio
async def test_get_ip_mac_bindings(site_client):
    """get_ip_mac_bindings returns IpMacBinding objects."""
    captured = _capture(site_client)
    captured["rows"] = [{"id": "b1", "ip": "192.168.0.150", "mac": "AA-BB-CC-00-00-01", "status": True}]
    bindings = await site_client.get_ip_mac_bindings()
    assert len(bindings) == 1
    assert bindings[0].ip == "192.168.0.150"
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/firewall/imbs"


def test_binding_create_validation():
    """IpMacBindingCreate validates MAC, IP and description."""
    from tplink_omada_client.security import IpMacBindingCreate, IpMacBindingUpdate

    with pytest.raises(ValueError, match="MAC address"):
        IpMacBindingCreate(ip="10.0.0.1", mac="nope", interface_type=1, interface_id="net-1")
    with pytest.raises(ValueError, match="binding IP"):
        IpMacBindingCreate(ip="999.1.1.1", mac="AA-BB-CC-11-22-33", interface_type=1, interface_id="net-1")
    with pytest.raises(ValueError, match="At least one binding change"):
        IpMacBindingUpdate()
    payload = IpMacBindingCreate(ip="10.0.0.5", mac="aa:bb:cc:11:22:33", interface_type=1, interface_id="net-1", description="x").payload()
    assert payload["mac"] == "AA-BB-CC-11-22-33"
    assert payload["exportToDhcpReservation"] is False


@pytest.mark.asyncio
async def test_create_ip_mac_binding(site_client):
    """create_ip_mac_binding POSTs and verifies by re-listing."""
    from tplink_omada_client.security import IpMacBindingCreate

    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [] if calls["n"] == 1 else [{"id": "b9", "mac": "AA-BB-CC-11-22-33", "ip": "10.0.0.5"}]
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={})
    result = await site_client.create_ip_mac_binding(
        IpMacBindingCreate(ip="10.0.0.5", mac="AA-BB-CC-11-22-33", interface_type=1, interface_id="net-1")
    )
    assert result.id == "b9"
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/firewall/imbs"
    assert kwargs["json"]["interfaceId"] == "net-1"


@pytest.mark.asyncio
async def test_update_attack_defense(site_client):
    """update_attack_defense validates, PUTs the merge and verifies."""
    live = {"tcpScanReject": True, "pingWanEnable": True}
    site_client._api.request = AsyncMock(side_effect=[live, {}, dict(live, tcpScanReject=False)])
    result = await site_client.update_attack_defense({"tcpScanReject": False})
    assert result.tcp_scan_reject is False
    put_args, put_kwargs = site_client._api.request.call_args_list[1]
    assert put_args[0] == "put"
    assert put_args[1] == "/api/v2/ctrl/sites/site-id/setting/firewall/attackdefense"
    assert put_kwargs["json"]["tcpScanReject"] is False
    assert put_kwargs["json"]["pingWanEnable"] is True
    with pytest.raises(ValueError, match="Unsupported attack-defense fields"):
        await site_client.update_attack_defense({"nope": True})
    with pytest.raises(ValueError, match="At least one"):
        await site_client.update_attack_defense({})


@pytest.mark.asyncio
async def test_update_firewall(site_client):
    """update_firewall validates ranges and verifies by re-reading."""
    live = {"tcpEstablished": 7440, "synCookies": True}
    site_client._api.request = AsyncMock(side_effect=[live, {}, dict(live, tcpEstablished=3600)])
    result = await site_client.update_firewall({"tcpEstablished": 3600})
    assert result.tcp_established_timeout == 3600
    with pytest.raises(ValueError, match="expected an integer"):
        await site_client.update_firewall({"tcpEstablished": 0})
    with pytest.raises(ValueError, match="expected a boolean"):
        await site_client.update_firewall({"synCookies": "yes"})


def test_gateway_acl_validation():
    """GatewayAclCreate/Update validate enums and direction exclusivity."""
    from tplink_omada_client.security import GatewayAclCreate, GatewayAclDirection, GatewayAclUpdate

    with pytest.raises(ValueError, match="Destination type"):
        GatewayAclCreate(
            name="x",
            policy=1,
            protocols=[6],
            source_type=0,
            source_ids=["n1"],
            destination_type=0,
            destination_ids=["n1"],
        )
    with pytest.raises(ValueError, match="conflicts"):
        GatewayAclDirection(lan_to_wan=True, lan_to_lan=True)
    with pytest.raises(ValueError, match="At least one ACL change"):
        GatewayAclUpdate()
    payload = GatewayAclCreate(
        name="x",
        policy=0,
        protocols=[6],
        source_type=0,
        source_ids=["n1"],
        destination_type=1,
        destination_ids=["g1"],
    ).payload()
    assert payload["status"] is False
    assert payload["direction"]["lanToWan"] is True


def test_url_filter_validation():
    """UrlFilterCreate/Update validate mode pairing and enums."""
    from tplink_omada_client.security import UrlFilterCreate, UrlFilterUpdate

    with pytest.raises(ValueError, match="URL mode requires"):
        UrlFilterCreate(name="x", policy=0, source_type=0, source_ids=["n1"])
    with pytest.raises(ValueError, match="Keyword mode requires"):
        UrlFilterCreate(name="x", policy=0, source_type=0, source_ids=["n1"], mode=1)
    with pytest.raises(ValueError, match="At least one URL-filter change"):
        UrlFilterUpdate()
    payload = UrlFilterCreate(name="x", policy=0, source_type=0, source_ids=["n1"], urls=["example.invalid"]).payload()
    assert payload["status"] is False
    assert payload["filterMode"] == 0


@pytest.mark.asyncio
async def test_create_url_filter(site_client):
    """create_url_filter POSTs and verifies by re-listing."""
    from tplink_omada_client.security import UrlFilterCreate

    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [] if calls["n"] == 1 else [{"id": "u9", "name": "x"}]
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value="u9")
    result = await site_client.create_url_filter(
        UrlFilterCreate(name="x", policy=0, source_type=0, source_ids=["n1"], urls=["example.invalid"])
    )
    assert result.id == "u9"
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/firewall/urlfilterings"
    assert kwargs["json"]["urls"] == ["example.invalid"]


@pytest.mark.asyncio
async def test_create_gateway_acl(site_client):
    """create_gateway_acl POSTs and verifies by re-listing."""
    from tplink_omada_client.security import GatewayAclCreate

    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [] if calls["n"] == 1 else [{"id": "a9", "name": "x"}]
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={})
    result = await site_client.create_gateway_acl(
        GatewayAclCreate(name="x", policy=1, protocols=[6], source_type=0, source_ids=["n1"], destination_type=1, destination_ids=["g1"])
    )
    assert result.id == "a9"
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/firewall/acls"
    assert kwargs["json"]["type"] == 0


@pytest.mark.asyncio
async def test_get_ip_mac_binding_config(site_client):
    """get_ip_mac_binding_config returns the enforcement switch."""
    site_client._api.request = AsyncMock(return_value={"enable": False})
    config = await site_client.get_ip_mac_binding_config()
    assert config.enabled is False
    args, _ = site_client._api.request.call_args
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/firewall/imb"
