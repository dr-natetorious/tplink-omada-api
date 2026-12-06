"""Implementation for 'auth' command group (portal, 802.1X, MAC auth)."""

import json
import sys
from argparse import _SubParsersAction
from typing import Any

from ..auth import DOT1X_BOOL_FIELDS, DOT1X_INT_FIELDS
from ..exceptions import OmadaClientException
from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def command_auth_portals(args) -> int:
    """Handles the auth portals command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        portals = await site_client.get_portals()
    if args.get("json"):
        print(json.dumps([p.raw_data for p in portals], indent=2))
    else:
        print(f"{'NAME':<24} {'ENABLED':<8}")
        print("-" * 35)
        for portal in portals:
            print(f"{(portal.name or '-'):<24} {portal.enabled!s:<8}")
            dump_raw_data(args, portal)
        if not portals:
            print("(no portals)")
    return 0


async def command_auth_dot1x(args) -> int:
    """Handles the auth dot1x command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        dot1x = await site_client.get_dot1x_config()
    if args.get("json"):
        print(json.dumps(dot1x.raw_data, indent=2))
    else:
        print(f"Enabled:      {dot1x.enabled!s}")
        print(f"VLAN assign:  {dot1x.vlan_assign!s}")
        print(f"MAB:          {dot1x.mab!s}")
        dump_raw_data(args, dot1x)
    return 0


async def command_auth_macauth(args) -> int:
    """Handles the auth macauth command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        macauth = await site_client.get_mac_auth_config()
    if args.get("json"):
        print(json.dumps(macauth.raw_data, indent=2))
    else:
        print(f"Enabled: {macauth.enabled!s}")
        dump_raw_data(args, macauth)
    return 0


def _parse_bool(value: str) -> bool:
    text = value.strip().lower()
    if text in ("true", "1", "on", "yes"):
        return True
    if text in ("false", "0", "off", "no"):
        return False
    raise ValueError(f"Invalid boolean value: {value} (expected true/false)")


async def command_dot1x_update(args: dict[str, Any]) -> int:
    """Preview an 802.1X update; write only with explicit operator approval."""
    try:
        changes: dict = {}
        for pair in args.get("set") or []:
            if "=" not in pair:
                raise ValueError(f"Invalid --set value: {pair} (expected KEY=VALUE)")
            key, _, raw = pair.partition("=")
            key = key.strip()
            if key in DOT1X_BOOL_FIELDS:
                changes[key] = _parse_bool(raw)
            elif key in DOT1X_INT_FIELDS:
                try:
                    changes[key] = int(raw.strip())
                except ValueError:
                    raise ValueError(f"Invalid {key}: expected an integer") from None
            else:
                raise ValueError(f"Unsupported field: {key}")
        if not changes:
            raise ValueError("At least one --set KEY=VALUE change is required")
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current, _ = await site.preview_dot1x_update(changes)
            print("802.1X changes:")
            for key, value in changes.items():
                print(f"  {key}: {current.raw_data.get(key)} -> {value}")
            if apply:
                await site.update_dot1x(changes)
                print("Verified: changes applied")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_macauth_set(args: dict[str, Any]) -> int:
    """Preview a MAC-auth toggle; write only with explicit operator approval."""
    try:
        enabled = args["enabled"]
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current = await site.get_mac_auth_config()
            print(f"MAC auth enabled: {current.enabled} -> {enabled}")
            if apply:
                await site.set_mac_auth_enabled(enabled)
                print("Verified: changes applied")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_portal_update(args: dict[str, Any]) -> int:
    """Preview a portal enable/name update; write only with explicit operator approval."""
    try:
        changes: dict = {}
        if args.get("name") is not None:
            changes["name"] = args["name"]
        if args.get("enabled") is not None:
            changes["enable"] = args["enabled"]
        if not changes:
            raise ValueError("At least one portal change is required")
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current, _ = await site.preview_portal_update(args["portal"], changes)
            print(f"Portal changes for {current.name} ({current.id}):")
            for key, value in changes.items():
                print(f"  {key}: {current.raw_data.get(key)} -> {value}")
            if apply:
                await site.update_portal(args["portal"], changes)
                print("Verified: changes applied")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the auth command and subcommands."""
    auth_parser = subparsers.add_parser("auth", help="Authentication reads and updates (portal, 802.1X, MAC auth)")
    auth_sub = auth_parser.add_subparsers(title="commands", metavar="command")

    for name, help_text, func in [
        ("portals", "List captive portals", command_auth_portals),
        ("dot1x", "Show 802.1X configuration", command_auth_dot1x),
        ("macauth", "Show MAC-auth configuration", command_auth_macauth),
    ]:
        sub = auth_sub.add_parser(name, help=help_text)
        sub.add_argument("--json", action="store_true", help="JSON output")
        sub.add_argument("-d", "--dump", help="Output raw information", action="store_true")
        sub.set_defaults(func=func)

    dot1x_upd = auth_sub.add_parser("dot1x-update", help="Preview an 802.1X change")
    dot1x_upd.add_argument("--set", action="append", metavar="KEY=VALUE", help="Repeatable field, e.g. --set mab=false")
    dot1x_upd.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    dot1x_upd.set_defaults(func=command_dot1x_update)

    mac_set = auth_sub.add_parser("macauth-set", help="Preview a MAC-auth toggle")
    mac_grp = mac_set.add_mutually_exclusive_group(required=True)
    mac_grp.add_argument("--enable", dest="enabled", action="store_true")
    mac_grp.add_argument("--disable", dest="enabled", action="store_false")
    mac_set.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    mac_set.set_defaults(func=command_macauth_set)

    portal_upd = auth_sub.add_parser("portal-update", help="Preview a portal enable/name change")
    portal_upd.add_argument("portal", help="Exact portal ID")
    portal_upd.add_argument("--name")
    portal_grp = portal_upd.add_mutually_exclusive_group()
    portal_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    portal_grp.add_argument("--disable", dest="enabled", action="store_false")
    portal_upd.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    portal_upd.set_defaults(func=command_portal_update)
