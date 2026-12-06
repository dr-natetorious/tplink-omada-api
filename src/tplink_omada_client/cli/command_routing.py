"""Implementation for 'routing' command group (routes, live table, port forwarding)."""

import json
import sys
from argparse import _SubParsersAction
from typing import Any

from ..exceptions import OmadaClientException
from ..routing import (
    PortForwardingCreate,
    PortForwardingUpdate,
    StaticRouteCreate,
    StaticRouteUpdate,
    resolve_forwarding_target,
    resolve_static_route_target,
)
from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def command_routing_static(args) -> int:
    """Handles the routing static command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        routes = await site_client.get_static_routes()
    if args.get("json"):
        print(json.dumps([r.raw_data for r in routes], indent=2))
    else:
        print(f"{'NAME':<26} {'ENABLED':<8} {'DESTINATIONS':<28} {'NEXT HOP / IFACE':<20} {'METRIC':<7}")
        print("-" * 95)
        for route in routes:
            target = route.next_hop or route.interface_id or "-"
            print(
                f"{route.name:<26} {route.enabled!s:<8} {','.join(route.destinations):<28} {target:<20} "
                f"{route.metric if route.metric is not None else '-':<7}"
            )
            dump_raw_data(args, route)
    return 0


async def command_routing_table(args) -> int:
    """Handles the routing table command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        entries = await site_client.get_routing_table(source=args.get("source") or "gateway")
    if args.get("json"):
        print(json.dumps([e.raw_data for e in entries], indent=2))
    else:
        print(f"{'ID':<4} {'INTERFACE':<10} {'DESTINATIONS':<30} {'NEXT HOP':<16} {'METRIC':<7}")
        print("-" * 72)
        for entry in entries:
            print(
                f"{entry.id if entry.id is not None else '-':<4} {(entry.interface or '-'):<10} "
                f"{','.join(entry.destinations):<30} {(entry.next_hop or '-'):<16} "
                f"{entry.metric if entry.metric is not None else '-':<7}"
            )
            dump_raw_data(args, entry)
    return 0


async def command_routing_forwards(args) -> int:
    """Handles the routing forwards command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        rules = await site_client.get_port_forwardings()
    if args.get("json"):
        print(json.dumps([r.raw_data for r in rules], indent=2))
    else:
        print(f"{'NAME':<20} {'ENABLED':<8} {'EXT PORT':<9} {'DESTINATION':<22} {'PROTO':<6}")
        print("-" * 72)
        for rule in rules:
            dest = f"{rule.forward_ip or '-'}:{rule.forward_port or '-'}"
            print(
                f"{(rule.name or '-'):<20} {rule.enabled!s:<8} {(rule.external_port or '-'):<9} {dest:<22} "
                f"{rule.protocol if rule.protocol is not None else '-':<6}"
            )
            dump_raw_data(args, rule)
    return 0


async def command_routing_forward_status(args) -> int:
    """Handles the routing forward-status command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        entries = await site_client.get_port_forwarding_status(source=args.get("source") or "user")
    if args.get("json"):
        print(json.dumps([e.raw_data for e in entries], indent=2))
    else:
        print(f"{'NAME':<20} {'EXT PORT':<9} {'DESTINATION':<22} {'PACKETS':<10} {'BYTES':<12}")
        print("-" * 80)
        for entry in entries:
            dest = f"{entry.internal_ip or '-'}:{entry.internal_port or '-'}"
            print(
                f"{(entry.name or '-'):<20} {(entry.external_port or '-'):<9} {dest:<22} "
                f"{entry.packets if entry.packets is not None else '-':<10} "
                f"{entry.bytes if entry.bytes is not None else '-':<12}"
            )
            dump_raw_data(args, entry)
    return 0


async def command_forward_create(args: dict[str, Any]) -> int:
    """Preview a port-forwarding create; write only with explicit operator approval."""
    try:
        settings = PortForwardingCreate(
            name=args["name"],
            external_port=args["external_port"],
            forward_ip=args["forward_ip"],
            forward_port=args["forward_port"],
            wan_port_ids=args["wan_port_ids"].split(","),
            protocol=args.get("protocol") or 1,
            enabled=not args.get("disabled", False),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_forwarding_create(settings)
            print(f"Create port-forwarding rule: {settings.name}")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_port_forwarding(settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_forward_update(args: dict[str, Any]) -> int:
    """Preview a port-forwarding update; write only with explicit operator approval."""
    try:
        enabled = None
        if args.get("enabled") is not None:
            enabled = args["enabled"]
        settings = PortForwardingUpdate(
            name=args.get("name"),
            external_port=args.get("external_port"),
            forward_ip=args.get("forward_ip"),
            forward_port=args.get("forward_port"),
            protocol=args.get("protocol"),
            enabled=enabled,
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            rule, payload = await site.preview_forwarding_update(args["rule"], settings)
            print(f"Modify port-forwarding rule: {rule.name} ({rule.id})")
            print("Before: " + json.dumps({k: rule.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_port_forwarding(rule.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_forward_delete(args: dict[str, Any]) -> int:
    """Preview a port-forwarding deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            rule = resolve_forwarding_target(args["rule"], await site.get_port_forwardings())
            print(f"Delete port-forwarding rule: {rule.name} ({rule.id})")
            if apply:
                await site.delete_port_forwarding(rule.id, by_id=True)
                print(f"Verified delete: {rule.name} ({rule.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_route_create(args: dict[str, Any]) -> int:
    """Preview a static-route create; write only with explicit operator approval."""
    try:
        settings = StaticRouteCreate(
            name=args["name"],
            destinations=args["destinations"].split(","),
            route_type=args.get("route_type") or 0,
            next_hop=args.get("next_hop"),
            interface_id=args.get("interface_id"),
            metric=args.get("metric") or 0,
            enabled=args.get("enabled", False),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_static_route_create(settings)
            print(f"Create static route: {settings.name}")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_static_route(settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_route_update(args: dict[str, Any]) -> int:
    """Preview a static-route update; write only with explicit operator approval."""
    try:
        settings = StaticRouteUpdate(
            name=args.get("name"),
            destinations=args["destinations"].split(",") if args.get("destinations") else None,
            next_hop=args.get("next_hop"),
            metric=args.get("metric"),
            enabled=args.get("enabled"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            route, payload = await site.preview_static_route_update(args["route"], settings)
            print(f"Modify static route: {route.name} ({route.id})")
            print("Before: " + json.dumps({k: route.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_static_route(route.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_route_delete(args: dict[str, Any]) -> int:
    """Preview a static-route deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            route = resolve_static_route_target(args["route"], await site.get_static_routes())
            print(f"Delete static route: {route.name} ({route.id})")
            if apply:
                await site.delete_static_route(route.id, by_id=True)
                print(f"Verified delete: {route.name} ({route.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the routing command and subcommands."""
    routing_parser = subparsers.add_parser("routing", help="Static routes, live routing table, port forwarding")
    routing_sub = routing_parser.add_subparsers(title="commands", metavar="command")

    static_p = routing_sub.add_parser("static", help="List static routes")
    static_p.add_argument("--json", action="store_true", help="JSON output")
    static_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    static_p.set_defaults(func=command_routing_static)

    table_p = routing_sub.add_parser("table", help="Show the live routing table")
    table_p.add_argument("--source", choices=["gateway", "switch"], default="gateway")
    table_p.add_argument("--json", action="store_true", help="JSON output")
    table_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    table_p.set_defaults(func=command_routing_table)

    forwards_p = routing_sub.add_parser("forwards", help="List NAT port-forwarding rules")
    forwards_p.add_argument("--json", action="store_true", help="JSON output")
    forwards_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    forwards_p.set_defaults(func=command_routing_forwards)

    status_p = routing_sub.add_parser("forward-status", help="Show live port-forwarding counters")
    status_p.add_argument("--source", choices=["user", "upnp"], default="user")
    status_p.add_argument("--json", action="store_true", help="JSON output")
    status_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    status_p.set_defaults(func=command_routing_forward_status)

    fc_p = routing_sub.add_parser("forward-create", help="Preview a port-forwarding create")
    fc_p.add_argument("--name", required=True)
    fc_p.add_argument("--external-port", required=True, help="Port or range, e.g. 443 or 8000-8010")
    fc_p.add_argument("--forward-ip", required=True)
    fc_p.add_argument("--forward-port", required=True, help="Port or range")
    fc_p.add_argument("--wan-port-ids", required=True, help="Comma-separated WAN port IDs (see forwards -d)")
    fc_p.add_argument("--protocol", type=int, choices=[1, 2, 3], default=1, help="1=TCP, 2=UDP, 3=TCP/UDP")
    fc_p.add_argument("--disabled", action="store_true", help="Create disabled")
    fc_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    fc_p.set_defaults(func=command_forward_create)

    fu_p = routing_sub.add_parser("forward-update", help="Preview a port-forwarding change")
    fu_p.add_argument("rule", help="Exact rule ID or exact name")
    fu_p.add_argument("--name")
    fu_p.add_argument("--external-port")
    fu_p.add_argument("--forward-ip")
    fu_p.add_argument("--forward-port")
    fu_p.add_argument("--protocol", type=int, choices=[1, 2, 3])
    fu_grp = fu_p.add_mutually_exclusive_group()
    fu_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    fu_grp.add_argument("--disable", dest="enabled", action="store_false")
    fu_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    fu_p.set_defaults(func=command_forward_update)

    fd_p = routing_sub.add_parser("forward-delete", help="Preview a port-forwarding deletion")
    fd_p.add_argument("rule", help="Exact rule ID or exact name")
    fd_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    fd_p.set_defaults(func=command_forward_delete)

    rc_p = routing_sub.add_parser("route-create", help="Preview a static-route create")
    rc_p.add_argument("--name", required=True)
    rc_p.add_argument("--destinations", required=True, help="Comma-separated CIDRs")
    rc_p.add_argument("--route-type", type=int, choices=[0, 1], default=0, help="0=gateway, 1=interface")
    rc_p.add_argument("--next-hop", help="Next-hop IP (gateway routes)")
    rc_p.add_argument("--interface-id", help="Interface ID (interface routes)")
    rc_p.add_argument("--metric", type=int, default=0)
    rc_p.add_argument("--enable", action="store_true", help="Create enabled (default disabled)")
    rc_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    rc_p.set_defaults(func=command_route_create)

    ru_p = routing_sub.add_parser("route-update", help="Preview a static-route change")
    ru_p.add_argument("route", help="Exact route ID or exact name")
    ru_p.add_argument("--name")
    ru_p.add_argument("--destinations", help="Comma-separated CIDRs")
    ru_p.add_argument("--next-hop")
    ru_p.add_argument("--metric", type=int)
    ru_grp = ru_p.add_mutually_exclusive_group()
    ru_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    ru_grp.add_argument("--disable", dest="enabled", action="store_false")
    ru_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    ru_p.set_defaults(func=command_route_update)

    rd_p = routing_sub.add_parser("route-delete", help="Preview a static-route deletion")
    rd_p.add_argument("route", help="Exact route ID or exact name")
    rd_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    rd_p.set_defaults(func=command_route_delete)
