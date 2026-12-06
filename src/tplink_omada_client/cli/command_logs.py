"""Implementation for 'logs' command group"""

import json
from argparse import _SubParsersAction
from datetime import UTC, datetime

from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


def _format_time(time_ms: int | None) -> str:
    """Format epoch millis as UTC, or '-' when absent."""
    if time_ms is None:
        return "-"
    return datetime.fromtimestamp(time_ms / 1000, tz=UTC).strftime("%Y-%m-%d %H:%M")


async def command_logs_alerts(args) -> int:
    """Handles the logs alerts command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        alerts = await site_client.get_alerts(
            time_start=args.get("start_ms"),
            time_end=args.get("end_ms"),
            resolved=args.get("resolved"),
        )
    if args.get("json"):
        print(json.dumps([a.raw_data for a in alerts], indent=2))
    else:
        print(f"{'TIME (UTC)':<18} {'LEVEL':<12} {'MODULE':<10} {'RESOLVED':<9} CONTENT")
        print("-" * 100)
        for alert in alerts:
            resolved = "yes" if alert.resolved else "no" if alert.resolved is False else "-"
            stamp = _format_time(alert.time)
            level = alert.level or "-"
            module = alert.module or "-"
            print(f"{stamp:<18} {level:<12} {module:<10} {resolved:<9} {alert.content or '-'}")
            dump_raw_data(args, alert)
    return 0


async def command_logs_events(args) -> int:
    """Handles the logs events command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        events = await site_client.get_events(
            time_start=args.get("start_ms"),
            time_end=args.get("end_ms"),
        )
    if args.get("json"):
        print(json.dumps([e.raw_data for e in events], indent=2))
    else:
        print(f"{'TIME (UTC)':<18} {'KEY':<16} {'MODULE':<10} CONTENT")
        print("-" * 100)
        for event in events:
            print(f"{_format_time(event.time):<18} {(event.key or '-'):<16} {(event.module or '-'):<10} {event.content or '-'}")
            dump_raw_data(args, event)
    return 0


async def command_logs_audit(args) -> int:
    """Handles the logs audit command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        entries = await site_client.get_audit_logs(
            time_start=args.get("start_ms"),
            time_end=args.get("end_ms"),
        )
    if args.get("json"):
        print(json.dumps([e.raw_data for e in entries], indent=2))
    else:
        print(f"{'TIME (UTC)':<18} {'OPERATOR':<12} {'CATEGORY':<18} {'RESULT':<7} CONTENT")
        print("-" * 100)
        for entry in entries:
            result = "ok" if entry.result == 0 else str(entry.result) if entry.result is not None else "-"
            stamp = _format_time(entry.time)
            operator = entry.operator or "-"
            category = entry.category or "-"
            print(f"{stamp:<18} {operator:<12} {category:<18} {result:<7} {entry.content or '-'}")
            dump_raw_data(args, entry)
    return 0


def _add_time_args(parser) -> None:
    """Adds shared time-range, json and dump arguments."""
    parser.add_argument("--start-ms", type=int, help="Range start in milliseconds since the Unix epoch")
    parser.add_argument("--end-ms", type=int, help="Range end in milliseconds since the Unix epoch")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-d", "--dump", help="Output raw log information", action="store_true")


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the logs command and subcommands."""
    logs_parser = subparsers.add_parser("logs", help="Site logs: alerts, events and audit entries")
    logs_sub = logs_parser.add_subparsers(title="commands", metavar="command")

    alerts_p = logs_sub.add_parser("alerts", help="List site alerts")
    resolved_group = alerts_p.add_mutually_exclusive_group()
    resolved_group.add_argument("--resolved", action="store_true", default=None, help="Only resolved alerts")
    resolved_group.add_argument("--unresolved", dest="resolved", action="store_false", help="Only unresolved alerts")
    _add_time_args(alerts_p)
    alerts_p.set_defaults(func=command_logs_alerts)

    events_p = logs_sub.add_parser("events", help="List site events")
    _add_time_args(events_p)
    events_p.set_defaults(func=command_logs_events)

    audit_p = logs_sub.add_parser("audit", help="List site audit log entries")
    _add_time_args(audit_p)
    audit_p.set_defaults(func=command_logs_audit)
