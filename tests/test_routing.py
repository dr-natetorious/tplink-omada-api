"""Tests for routing reads (static routes, live table, port forwarding)."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tplink_omada_client.omadasiteclient import OmadaSiteClient
from tplink_omada_client.routing import (
    PortForwardingCreate,
    PortForwardingUpdate,
    StaticRouteCreate,
    StaticRouteUpdate,
)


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
async def test_get_static_routes(site_client):
    """get_static_routes returns OmadaStaticRoute objects."""
    captured = _capture(site_client)
    captured["rows"] = [
        {
            "id": "r1",
            "name": "tun",
            "status": False,
            "destinations": ["10.20.0.0/16"],
            "routeType": 0,
            "nextHopIp": "169.254.52.92",
            "metric": 0,
        }
    ]
    routes = await site_client.get_static_routes()
    assert len(routes) == 1
    assert routes[0].name == "tun"
    assert routes[0].destinations == ["10.20.0.0/16"]
    assert routes[0].next_hop == "169.254.52.92"
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/transmission/staticRoutings"


@pytest.mark.asyncio
async def test_get_routing_table_sources(site_client):
    """get_routing_table builds gateway/switch URLs and rejects others."""
    captured = _capture(site_client)
    captured["rows"] = [{"id": 1, "interfaceName": "WAN", "destinationIp": ["0.0.0.0/0"], "nextHop": "10.0.0.1", "metric": 0}]
    entries = await site_client.get_routing_table()
    assert entries[0].interface == "WAN"
    assert entries[0].destinations == ["0.0.0.0/0"]
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/insight/routing/gateway"
    captured["rows"] = [
        {"mac": "AA-BB-CC-00-00-01", "name": "sw", "distance": 0, "destinationIp": "192.168.0.0/24", "nextHop": "192.168.0.3"}
    ]
    switch_entries = await site_client.get_routing_table(source="switch")
    assert switch_entries[0].destinations == ["192.168.0.0/24"]
    assert switch_entries[0].device_name == "sw"
    assert switch_entries[0].interface is None
    captured["rows"] = []
    await site_client.get_routing_table(source="switch")
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/insight/routing/switch"
    with pytest.raises(ValueError, match="gateway.*switch"):
        await site_client.get_routing_table(source="nope")


@pytest.mark.asyncio
async def test_get_port_forwardings(site_client):
    """get_port_forwardings returns OmadaPortForwarding objects."""
    captured = _capture(site_client)
    captured["rows"] = [
        {
            "id": "f1",
            "name": "ssh",
            "status": True,
            "externalPort": "2233",
            "forwardIp": "192.168.0.150",
            "forwardPort": "22",
            "protocol": 1,
            "interfaceWanPortId": ["1_x"],
        }
    ]
    rules = await site_client.get_port_forwardings()
    assert len(rules) == 1
    assert rules[0].forward_ip == "192.168.0.150"
    assert rules[0].wan_port_ids == ["1_x"]
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/setting/transmission/portForwardings"


def test_forwarding_create_validation():
    """PortForwardingCreate validates ports, IP and protocol."""
    with pytest.raises(ValueError, match="external port"):
        PortForwardingCreate(name="x", external_port="0", forward_ip="10.0.0.1", forward_port="22", wan_port_ids=["1_a"])
    with pytest.raises(ValueError, match="range start"):
        PortForwardingCreate(name="x", external_port="9000-8000", forward_ip="10.0.0.1", forward_port="22", wan_port_ids=["1_a"])
    with pytest.raises(ValueError, match="forward IP"):
        PortForwardingCreate(name="x", external_port="443", forward_ip="nope", forward_port="22", wan_port_ids=["1_a"])
    with pytest.raises(ValueError, match="WAN port ID"):
        PortForwardingCreate(name="x", external_port="443", forward_ip="10.0.0.1", forward_port="22", wan_port_ids=[])
    with pytest.raises(ValueError, match="At least one port-forwarding change"):
        PortForwardingUpdate()
    payload = PortForwardingCreate(
        name="ssh", external_port="2233", forward_ip="192.168.0.150", forward_port="22", wan_port_ids=["1_a"]
    ).payload()
    assert payload["protocol"] == 1
    assert payload["status"] is True


def test_static_route_validation():
    """StaticRouteCreate validates CIDRs and target pairing."""
    with pytest.raises(ValueError, match="destination subnet"):
        StaticRouteCreate(name="x", destinations=["300.0.0.0/16"], next_hop="10.0.0.1")
    with pytest.raises(ValueError, match="next-hop"):
        StaticRouteCreate(name="x", destinations=["10.99.0.0/16"])
    with pytest.raises(ValueError, match="interface ID"):
        StaticRouteCreate(name="x", destinations=["10.99.0.0/16"], route_type=1)
    with pytest.raises(ValueError, match="At least one static-route change"):
        StaticRouteUpdate()
    payload = StaticRouteCreate(name="r", destinations=["10.99.0.0/16"], next_hop="192.168.0.254").payload()
    assert payload["destinations"] == ["10.99.0.0/16"]
    assert payload["status"] is False


@pytest.mark.asyncio
async def test_create_port_forwarding(site_client):
    """create_port_forwarding POSTs and verifies by re-listing."""
    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [] if calls["n"] == 1 else [{"id": "f9", "name": "ssh"}]
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={})
    result = await site_client.create_port_forwarding(
        PortForwardingCreate(name="ssh", external_port="2233", forward_ip="192.168.0.150", forward_port="22", wan_port_ids=["1_a"])
    )
    assert result.id == "f9"
    args, kwargs = site_client._api.request.call_args
    assert args[0] == "post"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/transmission/portForwardings"
    assert kwargs["json"]["externalPort"] == "2233"


@pytest.mark.asyncio
async def test_delete_static_route_verifies_absence(site_client):
    """delete_static_route DELETEs and verifies the route is gone."""
    calls = {"n": 0}

    async def fake_iterate(url, params=None):
        calls["n"] += 1
        rows = [{"id": "r1", "name": "old"}] if calls["n"] == 1 else []
        for item in rows:
            yield item

    site_client._api.iterate_pages = fake_iterate
    site_client._api.request = AsyncMock(return_value={})
    await site_client.delete_static_route("r1", by_id=True)
    args, _ = site_client._api.request.call_args
    assert args[0] == "delete"
    assert args[1] == "/api/v2/ctrl/sites/site-id/setting/transmission/staticRoutings/r1"


@pytest.mark.asyncio
async def test_get_port_forwarding_status_sources(site_client):
    """get_port_forwarding_status builds user/upnp URLs and rejects others."""
    captured = _capture(site_client)
    captured["rows"] = [{"name": "ssh", "externalPort": "2233", "packets": 7, "bytes": 800}]
    entries = await site_client.get_port_forwarding_status()
    assert entries[0].packets == 7
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/insight/portForwarding/user"
    captured["rows"] = []
    await site_client.get_port_forwarding_status(source="upnp")
    assert captured["url"] == "/api/v2/ctrl/sites/site-id/insight/portForwarding/upnp"
    with pytest.raises(ValueError, match="user.*upnp"):
        await site_client.get_port_forwarding_status(source="nope")
