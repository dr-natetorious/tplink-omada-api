"""Implementation for 'services' command group (site service reads and updates)."""

import json
import sys
from argparse import _SubParsersAction
from typing import Any

from ..exceptions import OmadaClientException
from ..services import IptvUpdate, RebootScheduleCreate, RebootScheduleUpdate, UpnpUpdate, resolve_reboot_target
from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def command_services_ddns(args) -> int:
    """Handles the services ddns command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        entries = await site_client.get_ddns_entries()
    if args.get("json"):
        print(json.dumps([e.raw_data for e in entries], indent=2))
    else:
        print(f"{'SERVICE':<16} {'ENABLED':<8} {'DOMAIN':<30} {'USER':<16}")
        print("-" * 75)
        for entry in entries:
            print(f"{(entry.service or '-'):<16} {entry.enabled!s:<8} {(entry.domain or '-'):<30} {(entry.username or '-'):<16}")
            dump_raw_data(args, entry)
        if not entries:
            print("(no entries)")
    return 0


async def command_services_mdns(args) -> int:
    """Handles the services mdns command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        rules = await site_client.get_mdns_rules()
    if args.get("json"):
        print(json.dumps([r.raw_data for r in rules], indent=2))
    else:
        print(f"{'NAME':<24} {'ENABLED':<8}")
        print("-" * 35)
        for rule in rules:
            print(f"{(rule.name or '-'):<24} {rule.enabled!s:<8}")
            dump_raw_data(args, rule)
        if not rules:
            print("(no rules)")
    return 0


async def command_services_snmp(args) -> int:
    """Handles the services snmp command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        service_config = await site_client.get_snmp_config()
    if args.get("json"):
        print(json.dumps(service_config.raw_data, indent=2))
    else:
        print(f"SNMPv1/v2c: {service_config.v1_v2c_enabled!s}")
        print(f"SNMPv3:     {service_config.v3_enabled!s}")
        dump_raw_data(args, service_config)
    return 0


async def command_services_upnp(args) -> int:
    """Handles the services upnp command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        service_config = await site_client.get_upnp_config()
    if args.get("json"):
        print(json.dumps(service_config.raw_data, indent=2))
    else:
        print(f"Enabled:  {service_config.enabled!s}")
        print(f"WANs:     {','.join(service_config.wan_port_ids) or '-'}")
        print(f"Networks: {','.join(service_config.network_ids) or '-'}")
        dump_raw_data(args, service_config)
    return 0


async def command_services_ssh(args) -> int:
    """Handles the services ssh command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        service_config = await site_client.get_ssh_config()
    if args.get("json"):
        print(json.dumps(service_config.raw_data, indent=2))
    else:
        print(f"SSH enabled: {service_config.enabled!s}")
        dump_raw_data(args, service_config)
    return 0


async def command_services_reboot_schedules(args) -> int:
    """Handles the services reboot-schedules command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        schedules = await site_client.get_reboot_schedules()
    if args.get("json"):
        print(json.dumps([s.raw_data for s in schedules], indent=2))
    else:
        print(f"{'NAME':<24} {'ENABLED':<8} {'DEVICES':<8} {'NEXT EXECUTE (MS)':<18}")
        print("-" * 65)
        for schedule in schedules:
            print(
                f"{schedule.name:<24} {schedule.enabled!s:<8} {len(schedule.device_macs):<8} "
                f"{schedule.next_execute if schedule.next_execute is not None else '-':<18}"
            )
            dump_raw_data(args, schedule)
        if not schedules:
            print("(no schedules)")
    return 0


async def command_services_port_schedules(args) -> int:
    """Handles the services port-schedules command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        schedules = await site_client.get_port_schedules()
    if args.get("json"):
        print(json.dumps([s.raw_data for s in schedules], indent=2))
    else:
        print(f"{'NAME':<24} {'ENABLED':<8}")
        print("-" * 35)
        for schedule in schedules:
            print(f"{(schedule.name or '-'):<24} {schedule.enabled!s:<8}")
            dump_raw_data(args, schedule)
        if not schedules:
            print("(no schedules)")
    return 0


async def command_services_iptv(args) -> int:
    """Handles the services iptv command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        service_config = await site_client.get_iptv_config()
    if args.get("json"):
        print(json.dumps(service_config.raw_data, indent=2))
    else:
        print(f"IPTV:        {service_config.iptv_enabled!s}")
        print(f"IGMP proxy:  {service_config.igmp_proxy_enabled!s}")
        dump_raw_data(args, service_config)
    return 0


async def command_reboot_create(args: dict[str, Any]) -> int:
    """Preview a reboot-schedule create; write only with explicit operator approval."""
    try:
        settings = RebootScheduleCreate(
            name=args["name"],
            device_macs=args["device_macs"].split(","),
            timing_type=args.get("timing_type") or 2,
            hour=args.get("hour") if args.get("hour") is not None else 4,
            minute=args.get("minute") or 0,
            day_of_week=args.get("day_of_week") or 0,
            day_of_month=args.get("day_of_month") or 1,
            month_of_year=args.get("month_of_year") or 1,
            enabled=args.get("enable", False),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_reboot_create(settings)
            print(f"Create reboot schedule: {settings.name}")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_reboot_schedule(settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_reboot_update(args: dict[str, Any]) -> int:
    """Preview a reboot-schedule update; write only with explicit operator approval."""
    try:
        settings = RebootScheduleUpdate(
            name=args.get("name"),
            device_macs=args["device_macs"].split(",") if args.get("device_macs") else None,
            enabled=args.get("enabled"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            schedule, payload = await site.preview_reboot_update(args["schedule"], settings)
            print(f"Modify reboot schedule: {schedule.name} ({schedule.id})")
            print("Before: " + json.dumps({k: schedule.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_reboot_schedule(schedule.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_reboot_delete(args: dict[str, Any]) -> int:
    """Preview a reboot-schedule deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            schedule = resolve_reboot_target(args["schedule"], await site.get_reboot_schedules())
            print(f"Delete reboot schedule: {schedule.name} ({schedule.id})")
            if apply:
                await site.delete_reboot_schedule(schedule.id, by_id=True)
                print(f"Verified delete: {schedule.name} ({schedule.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_upnp_update(args: dict[str, Any]) -> int:
    """Preview a UPnP update; write only with explicit operator approval."""
    try:
        settings = UpnpUpdate(
            enabled=args.get("enabled"),
            wan_port_ids=args["wan_port_ids"].split(",") if args.get("wan_port_ids") else None,
            network_ids=args["network_ids"].split(",") if args.get("network_ids") else None,
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current = await site.get_upnp_config()
            payload = settings.payload(current)
            print("UPnP changes:")
            for key in ("enable", "wanPortIds", "networkIds"):
                if payload.get(key) != current.raw_data.get(key):
                    print(f"  {key}: {current.raw_data.get(key)} -> {payload.get(key)}")
            if apply:
                await site.update_upnp(settings)
                print("Verified: changes applied")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_ssh_set(args: dict[str, Any]) -> int:
    """Preview an SSH toggle; write only with explicit operator approval."""
    try:
        enabled = args["enabled"]
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current = await site.get_ssh_config()
            print(f"SSH enabled: {current.enabled} -> {enabled}")
            if apply:
                await site.set_ssh_enabled(enabled)
                print("Verified: changes applied")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_iptv_update(args: dict[str, Any]) -> int:
    """Preview an IPTV update; write only with explicit operator approval."""
    try:
        settings = IptvUpdate(
            iptv_enabled=args.get("iptv_enabled"),
            igmp_proxy_enabled=args.get("igmp_proxy_enabled"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current = await site.get_iptv_config()
            print(f"IPTV: {current.iptv_enabled} -> {settings.iptv_enabled if settings.iptv_enabled is not None else current.iptv_enabled}")
            print(
                f"IGMP proxy: {current.igmp_proxy_enabled} -> "
                f"{settings.igmp_proxy_enabled if settings.igmp_proxy_enabled is not None else current.igmp_proxy_enabled}"
            )
            if apply:
                await site.update_iptv(settings)
                print("Verified: changes applied")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


def _add_common(parser) -> None:
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-d", "--dump", help="Output raw information", action="store_true")


def _add_apply(parser) -> None:
    parser.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the services command and subcommands."""
    services_parser = subparsers.add_parser("services", help="Site service reads (DDNS, SNMP, schedules, ...)")
    services_sub = services_parser.add_subparsers(title="commands", metavar="command")

    for name, help_text, func in [
        ("ddns", "List dynamic-DNS entries", command_services_ddns),
        ("mdns", "List mDNS rules", command_services_mdns),
        ("snmp", "Show SNMP configuration", command_services_snmp),
        ("upnp", "Show UPnP configuration", command_services_upnp),
        ("ssh", "Show SSH configuration", command_services_ssh),
        ("reboot-schedules", "List reboot schedules", command_services_reboot_schedules),
        ("port-schedules", "List port schedules", command_services_port_schedules),
        ("iptv", "Show IPTV/IGMP configuration", command_services_iptv),
    ]:
        sub = services_sub.add_parser(name, help=help_text)
        _add_common(sub)
        sub.set_defaults(func=func)

    rc_p = services_sub.add_parser("reboot-create", help="Preview a reboot-schedule create")
    rc_p.add_argument("--name", required=True)
    rc_p.add_argument("--device-macs", required=True, help="Comma-separated device MACs")
    rc_p.add_argument("--timing-type", type=int, default=2)
    rc_p.add_argument("--hour", type=int, default=4)
    rc_p.add_argument("--minute", type=int, default=0)
    rc_p.add_argument("--day-of-week", type=int, default=0)
    rc_p.add_argument("--day-of-month", type=int, default=1)
    rc_p.add_argument("--month-of-year", type=int, default=1)
    rc_p.add_argument("--enable", action="store_true", help="Create enabled (default disabled)")
    _add_apply(rc_p)
    rc_p.set_defaults(func=command_reboot_create)

    ru_p = services_sub.add_parser("reboot-update", help="Preview a reboot-schedule change")
    ru_p.add_argument("schedule", help="Exact schedule ID or exact name")
    ru_p.add_argument("--name")
    ru_p.add_argument("--device-macs", help="Comma-separated device MACs")
    ru_grp = ru_p.add_mutually_exclusive_group()
    ru_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    ru_grp.add_argument("--disable", dest="enabled", action="store_false")
    _add_apply(ru_p)
    ru_p.set_defaults(func=command_reboot_update)

    rd_p = services_sub.add_parser("reboot-delete", help="Preview a reboot-schedule deletion")
    rd_p.add_argument("schedule", help="Exact schedule ID or exact name")
    _add_apply(rd_p)
    rd_p.set_defaults(func=command_reboot_delete)

    upnp_p = services_sub.add_parser("upnp-update", help="Preview a UPnP change")
    upnp_grp = upnp_p.add_mutually_exclusive_group()
    upnp_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    upnp_grp.add_argument("--disable", dest="enabled", action="store_false")
    upnp_p.add_argument("--wan-port-ids", help="Comma-separated WAN port IDs")
    upnp_p.add_argument("--network-ids", help="Comma-separated LAN network IDs")
    _add_apply(upnp_p)
    upnp_p.set_defaults(func=command_upnp_update)

    ssh_p = services_sub.add_parser("ssh-set", help="Preview an SSH toggle")
    ssh_grp = ssh_p.add_mutually_exclusive_group(required=True)
    ssh_grp.add_argument("--enable", dest="enabled", action="store_true")
    ssh_grp.add_argument("--disable", dest="enabled", action="store_false")
    _add_apply(ssh_p)
    ssh_p.set_defaults(func=command_ssh_set)

    iptv_p = services_sub.add_parser("iptv-update", help="Preview an IPTV/IGMP toggle change")
    iptv_grp = iptv_p.add_mutually_exclusive_group()
    iptv_grp.add_argument("--iptv-on", dest="iptv_enabled", action="store_true", default=None)
    iptv_grp.add_argument("--iptv-off", dest="iptv_enabled", action="store_false")
    igmp_grp = iptv_p.add_mutually_exclusive_group()
    igmp_grp.add_argument("--igmp-on", dest="igmp_proxy_enabled", action="store_true", default=None)
    igmp_grp.add_argument("--igmp-off", dest="igmp_proxy_enabled", action="store_false")
    _add_apply(iptv_p)
    iptv_p.set_defaults(func=command_iptv_update)
