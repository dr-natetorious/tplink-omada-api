"""Implementation for 'hotspot' command group (portal usage reads)."""

import json
from argparse import _SubParsersAction

from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def command_hotspot_clients(args) -> int:
    """Handles the hotspot clients command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        clients = await site_client.get_hotspot_clients()
    if args.get("json"):
        print(json.dumps([c.raw_data for c in clients], indent=2))
    else:
        print(f"{'NAME':<20} {'MAC':<20} {'SSID':<20} {'STATUS':<10}")
        print("-" * 75)
        for hotspot_client in clients:
            print(
                f"{(hotspot_client.name or '-'):<20} {(hotspot_client.mac or '-'):<20} "
                f"{(hotspot_client.ssid or '-'):<20} {hotspot_client.status if hotspot_client.status is not None else '-':<10}"
            )
            dump_raw_data(args, hotspot_client)
        if not clients:
            print("(none)")
    return 0


async def command_hotspot_dashboard(args) -> int:
    """Handles the hotspot dashboard command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        dashboard = await site_client.get_hotspot_dashboard(start=args.get("start"), end=args.get("end"))
    if args.get("json"):
        print(json.dumps(dashboard.raw_data, indent=2))
    else:
        print(f"Total authorizations: {dashboard.total}")
        print(f"Voucher:              {dashboard.voucher}")
        print(f"Local user:           {dashboard.local_user}")
        dump_raw_data(args, dashboard)
    return 0


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the hotspot command and subcommands."""
    hotspot_parser = subparsers.add_parser("hotspot", help="Hotspot portal usage reads")
    hotspot_sub = hotspot_parser.add_subparsers(title="commands", metavar="command")

    clients_p = hotspot_sub.add_parser("clients", help="List authorized hotspot clients")
    clients_p.add_argument("--json", action="store_true", help="JSON output")
    clients_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    clients_p.set_defaults(func=command_hotspot_clients)

    dash_p = hotspot_sub.add_parser("dashboard", help="Hotspot usage summary (default trailing 7 days)")
    dash_p.add_argument("--start", type=int, help="Range start in epoch seconds")
    dash_p.add_argument("--end", type=int, help="Range end in epoch seconds")
    dash_p.add_argument("--json", action="store_true", help="JSON output")
    dash_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    dash_p.set_defaults(func=command_hotspot_dashboard)
