"""Implementation for the lan-dhcp CLI command group."""

import json
import sys
from argparse import ArgumentParser, _SubParsersAction
from typing import Any

from ..exceptions import OmadaClientException
from ..landhcp import LanDhcpSettings
from .config import get_target_config, to_omada_connection
from .util import dump_raw_data, get_target_argument


async def command_lan_dhcp_show(args: dict[str, Any]) -> int:
    """Show DHCP server settings of one routed LAN."""
    try:
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            networks = await site.get_lan_networks()
            matches = [n for n in networks if n.raw_data.get("id") == args["network"] or n.name == args["network"]]
            if len(matches) != 1:
                print("LAN target is missing or ambiguous; use an exact network ID", file=sys.stderr)
                return 1
            network = matches[0]
            print(f"Network: {network.name} ({network.id}), purpose={network.purpose}, subnet={network.gateway_subnet or '-'}")
            print(f"  DHCP enabled:  {network.dhcp_enabled}")
            print(f"  Pool:          {network.dhcp_range_start or '-'} - {network.dhcp_range_end or '-'}")
            print(f"  DNS mode:      {network.dhcp_dns_mode or '-'}")
            print(f"  Primary DNS:   {network.dhcp_primary_dns or '-'}")
            print(f"  Secondary DNS: {network.dhcp_secondary_dns or '-'}")
            print(f"  Lease:         {network.dhcp_lease_minutes if network.dhcp_lease_minutes is not None else '-'} minutes")
            dump_raw_data(args, network)
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


async def command_lan_dhcp_set(args: dict[str, Any]) -> int:
    """Preview DHCP server changes; write only with explicit operator approval."""
    try:
        settings = LanDhcpSettings(
            enabled=args.get("enabled"),
            dns_mode=args.get("dns_mode"),
            primary_dns=args.get("primary_dns"),
            secondary_dns=args.get("secondary_dns"),
            lease_minutes=args.get("lease_minutes"),
            range_start=args.get("range_start"),
            range_end=args.get("range_end"),
        )
        apply = args.get("apply", False)
        config = get_target_config(get_target_argument(args))
        async with to_omada_connection(config) as client:
            site = await client.get_site_client(config.site)
            network, payload = await site.preview_lan_dhcp(args["network"], settings)
            print(f"Modify DHCP on routed LAN: {network.name} ({network.id})")
            print("Before: " + json.dumps(network.raw_data.get("dhcpSettings"), sort_keys=True))
            print("After:  " + json.dumps(payload["dhcpSettings"], sort_keys=True))
            print("Scope: DHCP server settings only; subnet, VLAN, purpose and gateway are never changed here.")
            if apply:
                result = await site.update_lan_dhcp(network.id, settings, by_id=True)
                print(f"Verified state: {result.name} ({result.id})")
            else:
                print("Preview only; no mutation sent. Use --apply to execute.")
        return 0
    except (ValueError, OmadaClientException) as error:
        print(str(error), file=sys.stderr)
        return 1


def arg_parser(subparsers: _SubParsersAction) -> None:
    """Configure the lan-dhcp command group."""
    parser: ArgumentParser = subparsers.add_parser("lan-dhcp", help="Show or change DHCP server settings on routed LANs")
    commands = parser.add_subparsers(dest="lan_dhcp_command", required=True)
    show = commands.add_parser("show", help="Show DHCP server settings of one LAN")
    show.add_argument("network", help="Exact network ID or exact name")
    show.add_argument("-d", "--dump", help="Output raw LAN-network information", action="store_true")
    show.set_defaults(func=command_lan_dhcp_show)
    set_cmd = commands.add_parser("set", help="Preview a DHCP server change")
    set_cmd.add_argument("network", help="Exact network ID or exact name")
    enable_group = set_cmd.add_mutually_exclusive_group()
    enable_group.add_argument("--enable-dhcp", dest="enabled", action="store_true", default=None)
    enable_group.add_argument("--disable-dhcp", dest="enabled", action="store_false")
    set_cmd.add_argument("--dns-mode", choices=["auto", "manual"])
    set_cmd.add_argument("--primary-dns")
    set_cmd.add_argument("--secondary-dns")
    set_cmd.add_argument("--lease-minutes", type=int)
    set_cmd.add_argument("--range-start")
    set_cmd.add_argument("--range-end")
    set_cmd.add_argument("--apply", action="store_true", help="Apply after fresh validation; default is read-only preview")
    set_cmd.set_defaults(func=command_lan_dhcp_set)
