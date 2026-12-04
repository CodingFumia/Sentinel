"""Command-line entry point for Sentinel."""

import argparse
import sys
from collections.abc import Sequence

from sentinel.network import InterfaceDiscoveryError, discover_interfaces


def _show_interfaces() -> int:
    try:
        interfaces = discover_interfaces()
    except InterfaceDiscoveryError as error:
        print(f"sentinel interfaces: {error}", file=sys.stderr)
        return 1

    if not interfaces:
        print("No network interfaces found.")

    for interface in interfaces:
        ipv4 = ", ".join(map(str, interface.ipv4_addresses)) or "-"
        ipv6 = ", ".join(map(str, interface.ipv6_addresses)) or "-"
        gateways = ", ".join(interface.default_gateways) or "-"
        mtu = interface.mtu if interface.mtu is not None else "-"
        print(
            f"{interface.name} ({interface.interface_type}, {interface.operational_state})\n"
            f"  MAC: {interface.mac_address or '-'}\n"
            f"  MTU: {mtu}\n"
            f"  IPv4: {ipv4}\n"
            f"  IPv6: {ipv6}\n"
            f"  Default gateways: {gateways}"
        )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch a Sentinel command or display help."""
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="A personal network intelligence and monitoring platform.",
    )
    subcommands = parser.add_subparsers(dest="command")
    subcommands.add_parser("interfaces", help="List local Linux network interfaces.")
    args = parser.parse_args(argv)
    if args.command == "interfaces":
        return _show_interfaces()
    parser.print_help()
    return 0
