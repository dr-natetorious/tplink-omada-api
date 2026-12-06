"""Implementation for 'profiles' command group"""

import json
import sys
from argparse import _SubParsersAction
from typing import Any

from ..exceptions import OmadaClientException
from ..profiles import GroupCreate, GroupUpdate, TimeRangeCreate, TimeRangeUpdate, resolve_profile_target
from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def _list_profiles(args, fetch, columns):
    """Shared list renderer: columns of (header, width, accessor)."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        profiles = await fetch(site_client)
    if args.get("json"):
        print(json.dumps([p.raw_data for p in profiles], indent=2))
    else:
        print(" ".join(f"{header:<{width}}" for header, width, _ in columns).rstrip())
        print("-" * sum(width + 1 for _, width, _ in columns))
        for profile in profiles:
            print(" ".join(f"{accessor(profile):<{width}}" for _, width, accessor in columns).rstrip())
            dump_raw_data(args, profile)
        if not profiles:
            print("(none)")
    return 0


async def command_profiles_rate_limits(args) -> int:
    """Handles the profiles rate-limits command."""
    return await _list_profiles(
        args,
        lambda site: site.get_rate_limit_profiles(),
        [
            ("ID", 26, lambda p: p.id or "-"),
            ("NAME", 20, lambda p: p.name or "-"),
            ("DOWN", 6, lambda p: f"{p.down_limit_enabled!s}"),
            ("UP", 6, lambda p: f"{p.up_limit_enabled!s}"),
            ("DEFAULT", 8, lambda p: f"{p.default!s}"),
        ],
    )


async def command_profiles_groups(args) -> int:
    """Handles the profiles groups command."""
    group_type = args.get("type")
    return await _list_profiles(
        args,
        lambda site: site.get_groups(group_type),
        [
            ("ID", 26, lambda p: p.id or "-"),
            ("NAME", 20, lambda p: p.name or "-"),
            ("TYPE", 6, lambda p: f"{p.type if p.type is not None else '-'}"),
            ("COUNT", 6, lambda p: f"{p.count if p.count is not None else '-'}"),
        ],
    )


async def command_profiles_time_ranges(args) -> int:
    """Handles the profiles time-ranges command."""
    return await _list_profiles(
        args,
        lambda site: site.get_time_ranges(),
        [("ID", 26, lambda p: p.id or "-"), ("NAME", 24, lambda p: p.name or "-")],
    )


async def command_profiles_ppsk(args) -> int:
    """Handles the profiles ppsk command."""
    return await _list_profiles(
        args,
        lambda site: site.get_ppsk_profiles(),
        [("ID", 26, lambda p: p.id or "-"), ("NAME", 24, lambda p: p.name or "-")],
    )


async def command_profiles_radius(args) -> int:
    """Handles the profiles radius command."""
    return await _list_profiles(
        args,
        lambda site: site.get_radius_profiles(),
        [("ID", 26, lambda p: p.id or "-"), ("NAME", 24, lambda p: p.name or "-")],
    )


async def command_profiles_ldap(args) -> int:
    """Handles the profiles ldap command."""
    return await _list_profiles(
        args,
        lambda site: site.get_ldap_profiles(),
        [("ID", 26, lambda p: p.id or "-"), ("NAME", 24, lambda p: p.name or "-")],
    )


async def command_profiles_apn(args) -> int:
    """Handles the profiles apn command."""
    return await _list_profiles(
        args,
        lambda site: site.get_apn_profiles(),
        [("ID", 26, lambda p: p.id or "-"), ("NAME", 24, lambda p: p.name or "-")],
    )


async def command_profiles_bonjour(args) -> int:
    """Handles the profiles bonjour command."""
    return await _list_profiles(
        args,
        lambda site: site.get_bonjour_services(),
        [
            ("ID", 14, lambda p: p.id or "-"),
            ("NAME", 12, lambda p: p.name or "-"),
            ("SERVICES", 40, lambda p: ",".join(p.service_ids)),
        ],
    )


async def command_profiles_service_types(args) -> int:
    """Handles the profiles service-types command."""
    return await _list_profiles(
        args,
        lambda site: site.get_service_types(),
        [("ID", 14, lambda p: p.id or "-"), ("NAME", 24, lambda p: p.name or "-")],
    )


async def command_profiles_cli_configs(args) -> int:
    """Handles the profiles cli-configs command."""
    return await _list_profiles(
        args,
        lambda site: site.get_cli_configs(args.get("cli_type") or 0, args.get("device_type") or "switch"),
        [("ID", 26, lambda p: p.id or "-"), ("NAME", 24, lambda p: p.name or "-")],
    )


def _parse_entries(value: str) -> list[tuple[str, int]]:
    """Parse comma-separated ip/mask entries."""
    entries = []
    for item in value.split(","):
        if "/" not in item:
            raise ValueError(f"Invalid entry: {item} (expected ip/mask)")
        ip, _, mask = item.partition("/")
        try:
            entries.append((ip.strip(), int(mask.strip())))
        except ValueError:
            raise ValueError(f"Invalid mask in entry: {item}") from None
    return entries


async def command_group_create(args: dict[str, Any]) -> int:
    """Preview an IP-group create; write only with explicit operator approval."""
    try:
        settings = GroupCreate(name=args["name"], entries=_parse_entries(args["entries"]))
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_group_create(settings)
            print(f"Create IP group: {settings.name}")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_group(settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_group_update(args: dict[str, Any]) -> int:
    """Preview an IP-group update; write only with explicit operator approval."""
    try:
        settings = GroupUpdate(
            name=args.get("name"),
            entries=_parse_entries(args["entries"]) if args.get("entries") else None,
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            group, payload = await site.preview_group_update(args["group"], settings)
            print(f"Modify group: {group.name} ({group.id})")
            print("Before: " + json.dumps({k: group.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_group(group.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_group_delete(args: dict[str, Any]) -> int:
    """Preview a group deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            group = resolve_profile_target(args["group"], await site.get_groups())
            print(f"Delete group: {group.name} ({group.id})")
            if apply:
                await site.delete_group(group.id, by_id=True)
                print(f"Verified delete: {group.name} ({group.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_time_create(args: dict[str, Any]) -> int:
    """Preview a time-range create; write only with explicit operator approval."""
    try:
        settings = TimeRangeCreate(
            name=args["name"],
            days=args["days"].split(","),
            start_hour=args["start_hour"],
            start_minute=args["start_minute"],
            end_hour=args["end_hour"],
            end_minute=args["end_minute"],
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_time_range_create(settings)
            print(f"Create time range: {settings.name}")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_time_range(settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_time_update(args: dict[str, Any]) -> int:
    """Preview a time-range update; write only with explicit operator approval."""
    try:
        settings = TimeRangeUpdate(
            name=args.get("name"),
            days=args["days"].split(",") if args.get("days") else None,
            start_hour=args.get("start_hour"),
            start_minute=args.get("start_minute"),
            end_hour=args.get("end_hour"),
            end_minute=args.get("end_minute"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            time_range, payload = await site.preview_time_range_update(args["range"], settings)
            print(f"Modify time range: {time_range.name} ({time_range.id})")
            print("Before: " + json.dumps({k: time_range.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_time_range(time_range.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_time_delete(args: dict[str, Any]) -> int:
    """Preview a time-range deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            time_range = resolve_profile_target(args["range"], await site.get_time_ranges())
            print(f"Delete time range: {time_range.name} ({time_range.id})")
            if apply:
                await site.delete_time_range(time_range.id, by_id=True)
                print(f"Verified delete: {time_range.name} ({time_range.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the profiles command and subcommands."""

    def _add_common(parser) -> None:
        parser.add_argument("--json", action="store_true", help="JSON output")
        parser.add_argument("-d", "--dump", help="Output raw information", action="store_true")

    profiles_parser = subparsers.add_parser("profiles", help="Site profiles (rate limits, groups, ...)")
    profiles_sub = profiles_parser.add_subparsers(title="commands", metavar="command")

    for name, help_text, func in [
        ("rate-limits", "List rate-limit profiles", command_profiles_rate_limits),
        ("time-ranges", "List time-range profiles", command_profiles_time_ranges),
        ("ppsk", "List PPSK profiles", command_profiles_ppsk),
        ("radius", "List RADIUS profiles", command_profiles_radius),
        ("ldap", "List LDAP profiles", command_profiles_ldap),
        ("apn", "List APN profiles", command_profiles_apn),
        ("bonjour", "List Bonjour service definitions", command_profiles_bonjour),
        ("service-types", "List QoS service-type definitions", command_profiles_service_types),
    ]:
        sub = profiles_sub.add_parser(name, help=help_text)
        _add_common(sub)
        sub.set_defaults(func=func)

    groups_p = profiles_sub.add_parser("groups", help="List group profiles")
    groups_p.add_argument("--type", type=int, help="Numeric group type filter")
    _add_common(groups_p)
    groups_p.set_defaults(func=command_profiles_groups)

    cli_p = profiles_sub.add_parser("cli-configs", help="List CLI configuration snippets")
    cli_p.add_argument("--cli-type", type=int, choices=[0, 1], default=0, help="0=site, 1=device")
    cli_p.add_argument("--device-type", choices=["switch", "gateway", "ap"], default="switch")
    _add_common(cli_p)
    cli_p.set_defaults(func=command_profiles_cli_configs)

    gc_p = profiles_sub.add_parser("group-create", help="Preview an IP-group create")
    gc_p.add_argument("--name", required=True)
    gc_p.add_argument("--entries", required=True, help="Comma-separated ip/mask entries")
    gc_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    gc_p.set_defaults(func=command_group_create)

    gu_p = profiles_sub.add_parser("group-update", help="Preview an IP-group change")
    gu_p.add_argument("group", help="Exact group ID or exact name")
    gu_p.add_argument("--name")
    gu_p.add_argument("--entries", help="Comma-separated ip/mask entries (replaces)")
    gu_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    gu_p.set_defaults(func=command_group_update)

    gd_p = profiles_sub.add_parser("group-delete", help="Preview a group deletion")
    gd_p.add_argument("group", help="Exact group ID or exact name")
    gd_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    gd_p.set_defaults(func=command_group_delete)

    tc_p = profiles_sub.add_parser("time-create", help="Preview a time-range create")
    tc_p.add_argument("--name", required=True)
    tc_p.add_argument("--days", required=True, help="Comma-separated mon..sun")
    tc_p.add_argument("--start-hour", type=int, required=True)
    tc_p.add_argument("--start-minute", type=int, required=True)
    tc_p.add_argument("--end-hour", type=int, required=True)
    tc_p.add_argument("--end-minute", type=int, required=True)
    tc_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    tc_p.set_defaults(func=command_time_create)

    tu_p = profiles_sub.add_parser("time-update", help="Preview a time-range change")
    tu_p.add_argument("range", help="Exact range ID or exact name")
    tu_p.add_argument("--name")
    tu_p.add_argument("--days", help="Comma-separated mon..sun (with full window)")
    tu_p.add_argument("--start-hour", type=int)
    tu_p.add_argument("--start-minute", type=int)
    tu_p.add_argument("--end-hour", type=int)
    tu_p.add_argument("--end-minute", type=int)
    tu_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    tu_p.set_defaults(func=command_time_update)

    td_p = profiles_sub.add_parser("time-delete", help="Preview a time-range deletion")
    td_p.add_argument("range", help="Exact range ID or exact name")
    td_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    td_p.set_defaults(func=command_time_delete)
