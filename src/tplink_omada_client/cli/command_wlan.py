"""Implementation for 'wlan' command group"""

import json
import sys
from argparse import ArgumentParser, _SubParsersAction
from typing import Any

from ..exceptions import OmadaClientException
from ..wireless import SsidCreate, SsidUpdate
from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument

_BAND_NAMES = {1: "2.4G", 2: "5G", 3: "2.4G+5G", 4: "6G", 7: "2.4G+5G+6G"}


def _band_name(band: int | None) -> str:
    if band is None:
        return "-"
    return _BAND_NAMES.get(band, str(band))


async def command_wlan_groups(args) -> int:
    """Handles the wlan groups command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        groups = await site_client.get_wlan_groups()
    if args.get("json"):
        print(json.dumps([g.raw_data for g in groups], indent=2))
    else:
        print(f"{'ID':<12} {'NAME':<20} {'PRIMARY':<8} {'CLONE':<6}")
        print("-" * 50)
        for group in groups:
            print(f"{group.id:<12} {group.name:<20} {group.primary!s:<8} {group.clone!s:<6}")
            dump_raw_data(args, group)
    return 0


async def command_wlan_ssids(args) -> int:
    """Handles the wlan ssids command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        if args.get("group"):
            groups = [g for g in await site_client.get_wlan_groups() if g.id == args["group"] or g.name == args["group"]]
            if len(groups) != 1:
                print("WLAN group is missing or ambiguous; use an exact group ID")
                return 1
            ssids = await site_client.get_ssids(groups[0].id)
        else:
            ssids = await site_client.get_all_ssids()
    if args.get("json"):
        print(json.dumps([s.raw_data for s in ssids], indent=2))
    else:
        print(f"{'NAME':<24} {'BAND':<14} {'GUEST':<6} {'SECURITY':<9} {'VLAN':<5}")
        print("-" * 70)
        for ssid in ssids:
            vlan = ssid.vlan_id if ssid.vlan_enabled else "-"
            print(
                f"{ssid.name:<24} {_band_name(ssid.band):<14} {ssid.guest!s:<6} "
                f"{ssid.security if ssid.security is not None else '-':<9} {vlan!s:<5}"
            )
            dump_raw_data(args, ssid)
    return 0


async def _resolve_wlan_group(site, group_ref: str):
    """Resolve a WLAN group by exact ID or name."""
    groups = [g for g in await site.get_wlan_groups() if g.id == group_ref or g.name == group_ref]
    if len(groups) != 1:
        raise ValueError("WLAN group is missing or ambiguous; use an exact group ID")
    return groups[0]


async def command_ssid_create(args: dict[str, Any]) -> int:
    """Preview an SSID create; write only with explicit operator approval."""
    try:
        settings = SsidCreate(
            name=args["name"],
            band=args.get("band") or 3,
            security=args.get("security") if args.get("security") is not None else 3,
            password=args.get("password"),
            broadcast=not args.get("hidden", False),
            guest=args.get("guest", False),
            vlan_id=args.get("vlan_id"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            group = await _resolve_wlan_group(site, args["group"])
            payload = await site.preview_ssid_create(group.id, settings)
            print(f"Create SSID: {settings.name} in WLAN group {group.name} ({group.id})")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_ssid(group.id, settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_ssid_update(args: dict[str, Any]) -> int:
    """Preview an SSID update; write only with explicit operator approval."""
    try:
        broadcast = None
        if args.get("hidden") is not None:
            broadcast = not args["hidden"]
        settings = SsidUpdate(
            name=args.get("name"),
            band=args.get("band"),
            password=args.get("password"),
            broadcast=broadcast,
            guest=args.get("guest"),
            vlan_id=args.get("vlan_id"),
            no_vlan=args.get("no_vlan", False),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            group = await _resolve_wlan_group(site, args["group"])
            ssid, payload = await site.preview_ssid_update(group.id, args["ssid"], settings)
            print(f"Modify SSID: {ssid.name} ({ssid.id}) in WLAN group {group.name}")
            print("Before: " + json.dumps({k: ssid.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_ssid(group.id, ssid.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_ssid_delete(args: dict[str, Any]) -> int:
    """Preview an SSID deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            group = await _resolve_wlan_group(site, args["group"])
            ssid = await site.preview_ssid_delete(group.id, args["ssid"])
            print(f"Delete SSID: {ssid.name} ({ssid.id}) from WLAN group {group.name}")
            print("WARNING: connected clients will be disconnected.")
            if apply:
                await site.delete_ssid(group.id, ssid.id, by_id=True)
                print(f"Verified delete: {ssid.name} ({ssid.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the wlan command and subcommands."""
    wlan_parser = subparsers.add_parser("wlan", help="Wireless networks: WLAN groups and SSIDs")
    wlan_sub = wlan_parser.add_subparsers(title="commands", metavar="command")

    groups_p = wlan_sub.add_parser("groups", help="List WLAN groups")
    groups_p.add_argument("--json", action="store_true", help="JSON output")
    groups_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    groups_p.set_defaults(func=command_wlan_groups)

    ssids_p = wlan_sub.add_parser("ssids", help="List SSIDs (all groups unless --group is given)")
    ssids_p.add_argument("--group", help="Exact WLAN group ID or name")
    ssids_p.add_argument("--json", action="store_true", help="JSON output")
    ssids_p.add_argument("-d", "--dump", help="Output raw information", action="store_true")
    ssids_p.set_defaults(func=command_wlan_ssids)

    create_p: ArgumentParser = wlan_sub.add_parser("ssid-create", help="Preview an SSID create")
    create_p.add_argument("--group", required=True, help="Exact WLAN group ID or name")
    create_p.add_argument("--name", required=True, help="SSID name (1-32 UTF-8 characters)")
    create_p.add_argument("--band", type=int, default=3, help="Band bitmask 1-7 (default 3: 2.4G+5G)")
    create_p.add_argument("--security", type=int, choices=[0, 3], default=3, help="0=open, 3=WPA2-PSK (default)")
    create_p.add_argument("--password", help="WPA2-PSK password (8-63 chars, required unless open)")
    create_p.add_argument("--hidden", action="store_true", help="Do not broadcast the SSID")
    create_p.add_argument("--guest", action="store_true", help="Mark as guest network")
    create_p.add_argument("--vlan-id", type=int, help="Assign the SSID to a VLAN ID (1-4094)")
    create_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    create_p.set_defaults(func=command_ssid_create)

    update_p = wlan_sub.add_parser("ssid-update", help="Preview an SSID name/band/password/visibility/VLAN change")
    update_p.add_argument("--group", required=True, help="Exact WLAN group ID or name")
    update_p.add_argument("ssid", help="Exact SSID ID or exact name")
    update_p.add_argument("--name", help="New SSID name")
    update_p.add_argument("--band", type=int, help="Band bitmask 1-7")
    update_p.add_argument("--password", help="New WPA2-PSK password (WPA2 SSIDs only)")
    hidden_grp = update_p.add_mutually_exclusive_group()
    hidden_grp.add_argument("--hidden", dest="hidden", action="store_true", default=None, help="Hide the SSID")
    hidden_grp.add_argument("--visible", dest="hidden", action="store_false", help="Broadcast the SSID")
    guest_grp = update_p.add_mutually_exclusive_group()
    guest_grp.add_argument("--guest", dest="guest", action="store_true", default=None)
    guest_grp.add_argument("--no-guest", dest="guest", action="store_false")
    vlan_grp = update_p.add_mutually_exclusive_group()
    vlan_grp.add_argument("--vlan-id", type=int, help="Assign the SSID to a VLAN ID (1-4094)")
    vlan_grp.add_argument("--no-vlan", dest="no_vlan", action="store_true", help="Remove the SSID VLAN assignment")
    update_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    update_p.set_defaults(func=command_ssid_update)

    delete_p = wlan_sub.add_parser("ssid-delete", help="Preview an SSID deletion")
    delete_p.add_argument("--group", required=True, help="Exact WLAN group ID or name")
    delete_p.add_argument("ssid", help="Exact SSID ID or exact name")
    delete_p.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    delete_p.set_defaults(func=command_ssid_delete)
