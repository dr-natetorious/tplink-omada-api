"""Implementation for 'traffic' command group"""

import json
from argparse import _SubParsersAction

from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def command_traffic_bandwidth(args) -> int:
    """Handles the traffic bandwidth command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        status = await site_client.get_bandwidth_status()
        rules = await site_client.get_bandwidth_rules()
    if args.get("json"):
        print(json.dumps({"status": status.raw_data, "rules": [r.raw_data for r in rules]}, indent=2))
    else:
        print(f"Bandwidth control: {'enabled' if status.control_enabled else 'disabled'}")
        print(f"Threshold control: {'enabled' if status.threshold_enabled else 'disabled'} ({status.threshold_percent}%)")
        print(f"{'NAME':<28} {'ENABLED':<8}")
        print("-" * 40)
        for rule in rules:
            print(f"{(rule.name or '-'):<28} {rule.enabled!s:<8}")
            dump_raw_data(args, rule)
        if not rules:
            print("(no rules)")
    return 0


async def command_traffic_qos(args) -> int:
    """Handles the traffic qos command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        entries = await site_client.get_gateway_qos_entries()
    if args.get("json"):
        print(json.dumps([e.raw_data for e in entries], indent=2))
    else:
        print(f"{'ID':<28}")
        print("-" * 28)
        for entry in entries:
            print(f"{(entry.id or '-'):<28}")
            dump_raw_data(args, entry)
        if not entries:
            print("(no entries)")
    return 0


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the traffic command and subcommands."""
    traffic_parser = subparsers.add_parser("traffic", help="Traffic management reads (bandwidth, QoS)")
    traffic_sub = traffic_parser.add_subparsers(title="commands", metavar="command")

    bw_p = traffic_sub.add_parser("bandwidth", help="Show bandwidth-control status and rules")
    bw_p.add_argument("--json", action="store_true", help="JSON output")
    bw_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    bw_p.set_defaults(func=command_traffic_bandwidth)

    qos_p = traffic_sub.add_parser("qos", help="List gateway QoS WAN entries")
    qos_p.add_argument("--json", action="store_true", help="JSON output")
    qos_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    qos_p.set_defaults(func=command_traffic_qos)
