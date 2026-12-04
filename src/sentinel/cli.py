"""Command-line entry point for Sentinel."""

import argparse
import sys
from collections.abc import Sequence

from sentinel.discovery import (
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    DeviceDiscoveryError,
    discover_devices,
)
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


def _show_devices(args: argparse.Namespace) -> int:
    try:
        result = discover_devices(
            args.interface, args.subnet, timeout=args.timeout, retries=args.retries
        )
    except (DeviceDiscoveryError, InterfaceDiscoveryError) as error:
        print(f"sentinel discover: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("sentinel discover: Interrupted.", file=sys.stderr)
        return 130

    for device in result.devices:
        gateway = "  default gateway" if device.is_default_gateway else ""
        print(
            f"{device.ip_address!s:15}  {device.mac_address}  "
            f"{device.discovered_at.isoformat(timespec='seconds')}{gateway}"
        )
    responding = len({device.ip_address for device in result.devices})
    print(
        f"{args.interface} {result.subnet}: {responding}/{result.targets} IPv4 targets "
        f"responded ({len(result.devices)} unique IP/MAC pairs)."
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
    discover = subcommands.add_parser("discover", help="Discover local IPv4 devices using ARP.")
    discover.add_argument("--interface", required=True, help="Local interface to use.")
    discover.add_argument("--subnet", help="Connected IPv4 subnet or smaller CIDR range.")
    discover.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help="Response timeout in seconds (0.1–5, default 2).",
    )
    discover.add_argument(
        "--retries", type=int, default=DEFAULT_RETRIES,
        help="Additional attempts for unanswered requests (0–2, default 0).",
    )
    args = parser.parse_args(argv)
    if args.command == "interfaces":
        return _show_interfaces()
    if args.command == "discover":
        return _show_devices(args)
    parser.print_help()
    return 0
