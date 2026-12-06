"""Implementation for 'insights' command group (statistics, site, WAN, rogues)."""

import json
from argparse import _SubParsersAction
from datetime import UTC, datetime

from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


def _stamp(ts: int | None) -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M")


async def command_insights_stats(args) -> int:
    """Handles the insights stats command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        points = await site_client.get_device_stats(
            args["mac"],
            args["device_type"],
            granularity=args.get("granularity") or "hourly",
            start=args.get("start"),
            end=args.get("end"),
            attrs=args["attrs"].split(",") if args.get("attrs") else None,
            ports=[int(p) for p in args["ports"].split(",")] if args.get("ports") else None,
        )
    if args.get("json"):
        print(json.dumps([p.raw_data for p in points], indent=2))
    else:
        print(f"{'TIME (UTC)':<18} {'CPU':<5} {'MEM':<5} PORTS")
        print("-" * 60)
        for point in points:
            ports = ",".join(f"{p.get('port')}:tx={p.get('tx', '-')}/rx={p.get('rx', '-')}" for p in point.ports)
            print(
                f"{_stamp(point.time):<18} "
                f"{point.cpu if point.cpu is not None else '-':<5} "
                f"{point.mem if point.mem is not None else '-':<5} {ports or '-'}"
            )
            dump_raw_data(args, point)
        if not points:
            print("(no samples)")
    return 0


async def command_insights_site(args) -> int:
    """Handles the insights site command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        site_config = await site_client.get_site_config()
    if args.get("json"):
        print(json.dumps(site_config.raw_data, indent=2))
    else:
        print(f"Name:          {site_config.name or '-'}")
        print(f"Scenario:      {site_config.scenario or '-'}")
        print(f"Region:        {site_config.region or '-'}")
        print(f"Time zone:     {site_config.time_zone or '-'}")
        print(f"LED:           {site_config.led_enabled!s}")
        print(f"Remote log:    {site_config.remote_log_enabled!s} (port {site_config.remote_log_port})")
        print(f"Mesh:          {site_config.mesh_enabled!s}")
        print(f"Auto failover: {site_config.auto_failover_enabled!s}")
        dump_raw_data(args, site_config)
    return 0


async def command_insights_wan_ports(args) -> int:
    """Handles the insights wan-ports command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        ports = await site_client.get_wan_ports()
    if args.get("json"):
        print(json.dumps([p.raw_data for p in ports], indent=2))
    else:
        print(f"{'NAME':<12} {'TYPE':<6} {'MODE':<6} {'STATUS':<7}")
        print("-" * 38)
        for port in ports:
            print(
                f"{(port.name or '-'):<12} "
                f"{port.type if port.type is not None else '-':<6} "
                f"{port.mode if port.mode is not None else '-':<6} "
                f"{port.status if port.status is not None else '-':<7}"
            )
            dump_raw_data(args, port)
    return 0


async def command_insights_rogues(args) -> int:
    """Handles the insights rogue-aps command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        rogues = await site_client.get_rogue_aps()
    if args.get("json"):
        print(json.dumps([r.raw_data for r in rogues], indent=2))
    else:
        print(f"{'SSID':<24} {'BSSID':<20} {'CHANNEL':<8} {'SIGNAL':<7}")
        print("-" * 65)
        for rogue in rogues:
            print(
                f"{(rogue.ssid or '-'):<24} {(rogue.bssid or '-'):<20} "
                f"{rogue.channel if rogue.channel is not None else '-':<8} "
                f"{rogue.signal if rogue.signal is not None else '-':<7}"
            )
            dump_raw_data(args, rogue)
        if not rogues:
            print("(none)")
    return 0


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the insights command and subcommands."""
    insights_parser = subparsers.add_parser("insights", help="Statistics, site config, WAN ports, rogue APs")
    insights_sub = insights_parser.add_subparsers(title="commands", metavar="command")

    stats_p = insights_sub.add_parser("stats", help="Device statistics samples (default trailing 24h)")
    stats_p.add_argument("mac", help="Device MAC address")
    stats_p.add_argument("--device-type", choices=["gateway", "switch", "ap"], required=True)
    stats_p.add_argument("--granularity", choices=["5min", "hourly", "daily"], default="hourly")
    stats_p.add_argument("--start", type=int, help="Range start in epoch seconds")
    stats_p.add_argument("--end", type=int, help="Range end in epoch seconds")
    stats_p.add_argument("--attrs", help="Comma-separated attributes, e.g. cpu,mem,tx,rx")
    stats_p.add_argument("--ports", help="Comma-separated port numbers")
    stats_p.add_argument("--json", action="store_true", help="JSON output")
    stats_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    stats_p.set_defaults(func=command_insights_stats)

    site_p = insights_sub.add_parser("site", help="Show site identity and feature configuration")
    site_p.add_argument("--json", action="store_true", help="JSON output")
    site_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    site_p.set_defaults(func=command_insights_site)

    wan_p = insights_sub.add_parser("wan-ports", help="List gateway WAN/LAN port roles")
    wan_p.add_argument("--json", action="store_true", help="JSON output")
    wan_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    wan_p.set_defaults(func=command_insights_wan_ports)

    rogue_p = insights_sub.add_parser("rogue-aps", help="List detected rogue access points")
    rogue_p.add_argument("--json", action="store_true", help="JSON output")
    rogue_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    rogue_p.set_defaults(func=command_insights_rogues)
