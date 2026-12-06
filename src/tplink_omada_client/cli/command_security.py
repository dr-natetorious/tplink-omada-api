"""Implementation for 'security' command group (ACLs, URL filters, firewall, bindings)."""

import json
import sys
from argparse import _SubParsersAction
from typing import Any

from ..exceptions import OmadaClientException
from ..security import (
    ATTACK_DEFENSE_FIELDS,
    FIREWALL_BOOL_FIELDS,
    FIREWALL_INT_FIELDS,
    GatewayAclCreate,
    GatewayAclDirection,
    GatewayAclUpdate,
    IpMacBindingCreate,
    IpMacBindingUpdate,
    UrlFilterCreate,
    UrlFilterUpdate,
    resolve_acl_target,
    resolve_binding_target,
    resolve_urlfilter_target,
)
from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def command_security_acls(args) -> int:
    """Handles the security acls command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        scope = args.get("type") or "gateway"
        if scope == "gateway":
            rules = await site_client.get_gateway_acls()
        elif scope == "switch":
            rules = await site_client.get_switch_acls()
        else:
            rules = await site_client.get_eap_acls()
    if args.get("json"):
        print(json.dumps([r.raw_data for r in rules], indent=2))
    else:
        print(f"{'ID':<26} {'NAME':<20} {'ENABLED':<8} {'POLICY':<7}")
        print("-" * 68)
        for rule in rules:
            print(
                f"{rule.id:<26} {(rule.raw_data.get('name') or '-'):<20} "
                f"{rule.enabled!s:<8} {rule.policy if rule.policy is not None else '-':<7}"
            )
            dump_raw_data(args, rule)
        if not rules:
            print("(no rules)")
    return 0


async def command_security_url_filters(args) -> int:
    """Handles the security url-filters command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        rules = await site_client.get_url_filters(scope=args.get("scope") or "gateway")
    if args.get("json"):
        print(json.dumps([r.raw_data for r in rules], indent=2))
    else:
        print(f"{'NAME':<24} {'ENABLED':<8} {'POLICY':<7}")
        print("-" * 45)
        for rule in rules:
            print(f"{(rule.name or '-'):<24} {rule.enabled!s:<8} {rule.policy if rule.policy is not None else '-':<7}")
            dump_raw_data(args, rule)
        if not rules:
            print("(no rules)")
    return 0


async def command_security_attack_defense(args) -> int:
    """Handles the security attack-defense command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        defense = await site_client.get_attack_defense()
    if args.get("json"):
        print(json.dumps(defense.raw_data, indent=2))
    else:
        print(f"TCP SYN flood:   {defense.tcp_syn_flood!s}")
        print(f"UDP flood:       {defense.udp_flood!s}")
        print(f"ICMP flood:      {defense.icmp_flood!s}")
        print(f"TCP scan reject: {defense.tcp_scan_reject!s}")
        print(f"WAN ping defend: {defense.wan_ping_attack_defense!s}")
        dump_raw_data(args, defense)
    return 0


async def command_security_firewall(args) -> int:
    """Handles the security firewall command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        firewall = await site_client.get_firewall()
    if args.get("json"):
        print(json.dumps(firewall.raw_data, indent=2))
    else:
        print(f"TCP established timeout: {firewall.tcp_established_timeout} s")
        print(f"UDP stream timeout:      {firewall.udp_stream_timeout} s")
        print(f"Broadcast ping:          {firewall.broadcast_ping!s}")
        print(f"Receive redirects:       {firewall.receive_redirects!s}")
        print(f"Send redirects:          {firewall.send_redirects!s}")
        print(f"SYN cookies:             {firewall.syn_cookies!s}")
        dump_raw_data(args, firewall)
    return 0


async def command_security_ip_mac_bindings(args) -> int:
    """Handles the security ip-mac-bindings command."""
    controller = get_target_argument(args)
    config = get_target_config(controller)
    async with to_omada_connection(config) as client:
        site_client = await client.get_site_client(config.site)
        bindings = await site_client.get_ip_mac_bindings()
    if args.get("json"):
        print(json.dumps([b.raw_data for b in bindings], indent=2))
    else:
        print(f"{'IP':<16} {'MAC':<20} {'ENABLED':<8} DESCRIPTION")
        print("-" * 70)
        for binding in bindings:
            print(f"{binding.ip:<16} {binding.mac:<20} {binding.enabled!s:<8} {binding.description or '-'}")
            dump_raw_data(args, binding)
        if not bindings:
            print("(no entries)")
    return 0


async def command_acl_create(args: dict[str, Any]) -> int:
    """Preview a gateway ACL create; write only with explicit operator approval."""
    try:
        direction = GatewayAclDirection(
            lan_to_wan=not args.get("lan_to_lan", False),
            lan_to_lan=args.get("lan_to_lan", False),
            wan_ids=args["wan_ids"].split(",") if args.get("wan_ids") else None,
            vpn_ids=args["vpn_ids"].split(",") if args.get("vpn_ids") else None,
        )
        settings = GatewayAclCreate(
            name=args["name"],
            policy=args["policy"],
            protocols=[int(p) for p in args["protocols"].split(",")],
            source_type=args["source_type"],
            source_ids=args["source_ids"].split(","),
            destination_type=args["destination_type"],
            destination_ids=args["destination_ids"].split(","),
            direction=direction,
            syslog=args.get("syslog", False),
            enabled=args.get("enable", False),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_gateway_acl_create(settings)
            print(f"Create gateway ACL rule: {settings.name} (created {'enabled' if settings.enabled else 'disabled'})")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_gateway_acl(settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_acl_update(args: dict[str, Any]) -> int:
    """Preview a gateway ACL update; write only with explicit operator approval."""
    try:
        settings = GatewayAclUpdate(
            name=args.get("name"),
            policy=args.get("policy"),
            protocols=[int(p) for p in args["protocols"].split(",")] if args.get("protocols") else None,
            enabled=args.get("enabled"),
            syslog=args.get("syslog"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            rule, payload = await site.preview_gateway_acl_update(args["rule"], settings)
            print(f"Modify gateway ACL rule: {rule.name} ({rule.id})")
            print("Before: " + json.dumps({k: rule.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_gateway_acl(rule.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_acl_delete(args: dict[str, Any]) -> int:
    """Preview a gateway ACL deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            rule = resolve_acl_target(args["rule"], await site.get_gateway_acls())
            print(f"Delete gateway ACL rule: {rule.name} ({rule.id})")
            if apply:
                await site.delete_gateway_acl(rule.id, by_id=True)
                print(f"Verified delete: {rule.name} ({rule.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_url_create(args: dict[str, Any]) -> int:
    """Preview a URL-filter create; write only with explicit operator approval."""
    try:
        settings = UrlFilterCreate(
            name=args["name"],
            policy=args["policy"],
            source_type=args["source_type"],
            source_ids=args["source_ids"].split(","),
            mode=args.get("mode") or 0,
            urls=args["urls"].split(",") if args.get("urls") else None,
            keywords=args["keywords"].split(",") if args.get("keywords") else None,
            scope=args.get("scope") or "gateway",
            enabled=args.get("enable", False),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_urlfilter_create(settings)
            print(f"Create URL filter: {settings.name} (created {'enabled' if settings.enabled else 'disabled'})")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_url_filter(settings)
                print(f"Verified create: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_url_update(args: dict[str, Any]) -> int:
    """Preview a URL-filter update; write only with explicit operator approval."""
    try:
        settings = UrlFilterUpdate(
            name=args.get("name"),
            policy=args.get("policy"),
            urls=args["urls"].split(",") if args.get("urls") else None,
            keywords=args["keywords"].split(",") if args.get("keywords") else None,
            enabled=args.get("enabled"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            rule, payload = await site.preview_urlfilter_update(args["rule"], settings)
            print(f"Modify URL filter: {rule.name} ({rule.id})")
            print("Before: " + json.dumps({k: rule.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_url_filter(rule.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_url_delete(args: dict[str, Any]) -> int:
    """Preview a URL-filter deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            rule = resolve_urlfilter_target(args["rule"], await site.get_url_filters())
            print(f"Delete URL filter: {rule.name} ({rule.id})")
            if apply:
                await site.delete_url_filter(rule.id, by_id=True)
                print(f"Verified delete: {rule.name} ({rule.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_binding_create(args: dict[str, Any]) -> int:
    """Preview an IP-MAC binding create; write only with explicit operator approval."""
    try:
        settings = IpMacBindingCreate(
            ip=args["ip"],
            mac=args["mac"],
            interface_type=args["interface_type"],
            interface_id=args["interface_id"],
            description=args.get("description") or "",
            enabled=not args.get("disabled", False),
            export_to_dhcp=args.get("export_to_dhcp", False),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            payload = await site.preview_binding_create(settings)
            print(f"Create IP-MAC binding: {settings.mac} -> {settings.ip}")
            print(json.dumps(payload, indent=2, sort_keys=True))
            if apply:
                result = await site.create_ip_mac_binding(settings)
                print(f"Verified create: {result.mac} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_binding_update(args: dict[str, Any]) -> int:
    """Preview an IP-MAC binding update; write only with explicit operator approval."""
    try:
        settings = IpMacBindingUpdate(
            ip=args.get("ip"),
            mac=args.get("mac"),
            description=args.get("description"),
            enabled=args.get("enabled"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            binding, payload = await site.preview_binding_update(args["binding"], settings)
            print(f"Modify IP-MAC binding: {binding.mac} ({binding.id})")
            print("Before: " + json.dumps({k: binding.raw_data.get(k) for k in payload}, sort_keys=True))
            print("After:  " + json.dumps(payload, sort_keys=True))
            if apply:
                result = await site.update_ip_mac_binding(binding.id, settings, by_id=True)
                print(f"Verified state: {result.mac} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_binding_delete(args: dict[str, Any]) -> int:
    """Preview an IP-MAC binding deletion; write only with explicit operator approval."""
    try:
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            binding = resolve_binding_target(args["binding"], await site.get_ip_mac_bindings())
            print(f"Delete IP-MAC binding: {binding.mac} ({binding.id})")
            if apply:
                await site.delete_ip_mac_binding(binding.id, by_id=True)
                print(f"Verified delete: {binding.mac} ({binding.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


def _parse_bool(value: str) -> bool:
    text = value.strip().lower()
    if text in ("true", "1", "on", "yes"):
        return True
    if text in ("false", "0", "off", "no"):
        return False
    raise ValueError(f"Invalid boolean value: {value} (expected true/false)")


def _parse_set_args(pairs: list[str] | None, int_fields: frozenset, bool_fields: frozenset) -> dict:
    """Parse KEY=VALUE pairs, typing values by field membership."""
    changes: dict = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise ValueError(f"Invalid --set value: {pair} (expected KEY=VALUE)")
        key, _, raw = pair.partition("=")
        key = key.strip()
        if key in int_fields:
            try:
                changes[key] = int(raw.strip())
            except ValueError:
                raise ValueError(f"Invalid {key}: expected an integer") from None
        elif key in bool_fields:
            changes[key] = _parse_bool(raw)
        else:
            raise ValueError(f"Unsupported field: {key}")
    return changes


async def command_attack_update(args: dict[str, Any]) -> int:
    """Preview an attack-defense update; write only with explicit operator approval."""
    try:
        changes = _parse_set_args(args.get("set"), frozenset(), ATTACK_DEFENSE_FIELDS)
        if not changes:
            raise ValueError("At least one --set KEY=VALUE change is required")
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current, _ = await site.preview_attack_defense_update(changes)
            print("Attack-defense changes:")
            for key, value in changes.items():
                print(f"  {key}: {current.raw_data.get(key)} -> {value}")
            if apply:
                await site.update_attack_defense(changes)
                print("Verified: changes applied")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_firewall_update(args: dict[str, Any]) -> int:
    """Preview a firewall update; write only with explicit operator approval."""
    try:
        changes = _parse_set_args(args.get("set"), FIREWALL_INT_FIELDS, FIREWALL_BOOL_FIELDS)
        if not changes:
            raise ValueError("At least one --set KEY=VALUE change is required")
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            current, _ = await site.preview_firewall_update(changes)
            print("Firewall changes:")
            for key, value in changes.items():
                print(f"  {key}: {current.raw_data.get(key)} -> {value}")
            if apply:
                await site.update_firewall(changes)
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


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configures arguments parser for the security command and subcommands."""
    security_parser = subparsers.add_parser("security", help="Security reads (ACLs, URL filters, firewall, bindings)")
    security_sub = security_parser.add_subparsers(title="commands", metavar="command")

    acls_p = security_sub.add_parser("acls", help="List ACL rules")
    acls_p.add_argument("--type", choices=["gateway", "switch", "eap"], default="gateway")
    _add_common(acls_p)
    acls_p.set_defaults(func=command_security_acls)

    acl_create = security_sub.add_parser("acl-create", help="Preview a gateway ACL create (disabled unless --enable)")
    acl_create.add_argument("--name", required=True)
    acl_create.add_argument("--policy", type=int, choices=[0, 1], required=True, help="0=deny, 1=permit")
    acl_create.add_argument("--protocols", required=True, help="Comma-separated IP protocol numbers (6=TCP)")
    acl_create.add_argument("--source-type", type=int, choices=[0, 1, 2], required=True, help="0=network,1=IP group,2=IP-port group")
    acl_create.add_argument("--source-ids", required=True, help="Comma-separated source IDs")
    acl_create.add_argument("--destination-type", type=int, choices=[1, 2], required=True, help="1=IP group,2=IP-port group")
    acl_create.add_argument("--destination-ids", required=True, help="Comma-separated destination IDs")
    acl_create.add_argument("--lan-to-lan", action="store_true", help="LAN-to-LAN direction (default LAN-to-WAN)")
    acl_create.add_argument("--wan-ids", help="Comma-separated WAN IDs for LAN-to-WAN")
    acl_create.add_argument("--vpn-ids", help="Comma-separated VPN IDs for LAN-to-WAN")
    acl_create.add_argument("--syslog", action="store_true")
    acl_create.add_argument("--enable", action="store_true", help="Create enabled (default disabled)")
    acl_create.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    acl_create.set_defaults(func=command_acl_create)

    acl_update = security_sub.add_parser("acl-update", help="Preview a gateway ACL change")
    acl_update.add_argument("rule", help="Exact rule ID or exact name")
    acl_update.add_argument("--name")
    acl_update.add_argument("--policy", type=int, choices=[0, 1])
    acl_update.add_argument("--protocols", help="Comma-separated IP protocol numbers")
    acl_update.add_argument("--syslog", dest="syslog", action="store_true", default=None)
    acl_update.add_argument("--no-syslog", dest="syslog", action="store_false")
    acl_grp = acl_update.add_mutually_exclusive_group()
    acl_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    acl_grp.add_argument("--disable", dest="enabled", action="store_false")
    acl_update.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    acl_update.set_defaults(func=command_acl_update)

    acl_delete = security_sub.add_parser("acl-delete", help="Preview a gateway ACL deletion")
    acl_delete.add_argument("rule", help="Exact rule ID or exact name")
    acl_delete.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    acl_delete.set_defaults(func=command_acl_delete)

    url_create = security_sub.add_parser("url-create", help="Preview a URL-filter create (disabled unless --enable)")
    url_create.add_argument("--name", required=True)
    url_create.add_argument("--policy", type=int, choices=[0, 1], required=True, help="0=deny, 1=permit")
    url_create.add_argument("--source-type", type=int, choices=[0, 1, 2], required=True)
    url_create.add_argument("--source-ids", required=True, help="Comma-separated source IDs")
    url_create.add_argument("--mode", type=int, choices=[0, 1], default=0, help="0=URL, 1=keyword")
    url_create.add_argument("--urls", help="Comma-separated URLs (URL mode)")
    url_create.add_argument("--keywords", help="Comma-separated keywords (keyword mode)")
    url_create.add_argument("--scope", choices=["gateway", "eap"], default="gateway")
    url_create.add_argument("--enable", action="store_true", help="Create enabled (default disabled)")
    url_create.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    url_create.set_defaults(func=command_url_create)

    url_update = security_sub.add_parser("url-update", help="Preview a URL-filter change")
    url_update.add_argument("rule", help="Exact rule ID or exact name")
    url_update.add_argument("--name")
    url_update.add_argument("--policy", type=int, choices=[0, 1])
    url_update.add_argument("--urls", help="Comma-separated URLs (replaces)")
    url_update.add_argument("--keywords", help="Comma-separated keywords (replaces)")
    url_grp = url_update.add_mutually_exclusive_group()
    url_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    url_grp.add_argument("--disable", dest="enabled", action="store_false")
    url_update.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    url_update.set_defaults(func=command_url_update)

    url_delete = security_sub.add_parser("url-delete", help="Preview a URL-filter deletion")
    url_delete.add_argument("rule", help="Exact rule ID or exact name")
    url_delete.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    url_delete.set_defaults(func=command_url_delete)

    url_p = security_sub.add_parser("url-filters", help="List URL-filtering rules")
    url_p.add_argument("--scope", choices=["gateway", "eap"], default="gateway")
    _add_common(url_p)
    url_p.set_defaults(func=command_security_url_filters)

    attack_p = security_sub.add_parser("attack-defense", help="Show attack-defense configuration")
    _add_common(attack_p)
    attack_p.set_defaults(func=command_security_attack_defense)

    fw_p = security_sub.add_parser("firewall", help="Show firewall timeouts and options")
    _add_common(fw_p)
    fw_p.set_defaults(func=command_security_firewall)

    imb_p = security_sub.add_parser("ip-mac-bindings", help="List IP-MAC binding entries")
    _add_common(imb_p)
    imb_p.set_defaults(func=command_security_ip_mac_bindings)

    imb_create = security_sub.add_parser("ip-mac-create", help="Preview an IP-MAC binding create")
    imb_create.add_argument("--ip", required=True)
    imb_create.add_argument("--mac", required=True, help="XX:XX:XX:XX:XX:XX or XX-XX-XX-XX-XX-XX")
    imb_create.add_argument("--interface-type", type=int, required=True)
    imb_create.add_argument("--interface-id", required=True, help="LAN network ID (see vlan list)")
    imb_create.add_argument("--description", default="")
    imb_create.add_argument("--disabled", action="store_true", help="Create disabled")
    imb_create.add_argument("--export-to-dhcp", action="store_true", help="Also create a DHCP reservation")
    imb_create.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    imb_create.set_defaults(func=command_binding_create)

    imb_update = security_sub.add_parser("ip-mac-update", help="Preview an IP-MAC binding change")
    imb_update.add_argument("binding", help="Exact binding ID, MAC or IP")
    imb_update.add_argument("--ip")
    imb_update.add_argument("--mac")
    imb_update.add_argument("--description")
    imb_grp = imb_update.add_mutually_exclusive_group()
    imb_grp.add_argument("--enable", dest="enabled", action="store_true", default=None)
    imb_grp.add_argument("--disable", dest="enabled", action="store_false")
    imb_update.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    imb_update.set_defaults(func=command_binding_update)

    imb_delete = security_sub.add_parser("ip-mac-delete", help="Preview an IP-MAC binding deletion")
    imb_delete.add_argument("binding", help="Exact binding ID, MAC or IP")
    imb_delete.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    imb_delete.set_defaults(func=command_binding_delete)

    attack_upd = security_sub.add_parser("attack-update", help="Preview attack-defense toggle changes")
    attack_upd.add_argument("--set", action="append", metavar="KEY=VALUE", help="Repeatable toggle, e.g. --set tcpScanReject=false")
    attack_upd.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    attack_upd.set_defaults(func=command_attack_update)

    fw_upd = security_sub.add_parser("firewall-update", help="Preview firewall timeout/option changes")
    fw_upd.add_argument("--set", action="append", metavar="KEY=VALUE", help="Repeatable field, e.g. --set tcpEstablished=7440")
    fw_upd.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    fw_upd.set_defaults(func=command_firewall_update)
