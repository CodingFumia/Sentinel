"""One-shot IPv4 ARP discovery on an explicitly selected local link."""

from __future__ import annotations

import errno
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING

from sentinel.network import NetworkInterface, discover_interfaces

if TYPE_CHECKING:
    from scapy.packet import Packet

DEFAULT_TIMEOUT = 2.0
DEFAULT_RETRIES = 0
REQUEST_INTERVAL = 0.05
MAX_ADDRESSES = 256
_BROADCAST = "ff:ff:ff:ff:ff:ff"
_NON_UNICAST = tuple(
    map(IPv4Network, ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3"))
)


@dataclass(frozen=True)
class DiscoveredDevice:
    ip_address: IPv4Address
    mac_address: str
    discovered_at: datetime
    is_default_gateway: bool


@dataclass(frozen=True)
class DiscoveryResult:
    subnet: IPv4Network
    targets: int
    devices: tuple[DiscoveredDevice, ...]


class DeviceDiscoveryError(RuntimeError):
    """Discovery could not be completed."""


def _unicast_mac(value: object) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value) is not None
        and value != "00:00:00:00:00:00"
        and not int(value[:2], 16) & 1
    )


def _select_network(
    interface: NetworkInterface, subnet: str | None
) -> tuple[IPv4Network, IPv4Address, IPv4Network]:
    sources: dict[IPv4Network, list[IPv4Address]] = {}
    for address in interface.ipv4_addresses:
        network = address.network
        if any(network.overlaps(reserved) for reserved in _NON_UNICAST):
            continue
        if network.prefixlen < 31 and address.ip in (
            network.network_address, network.broadcast_address
        ):
            continue
        sources.setdefault(network, []).append(address.ip)

    if not sources or interface.interface_type == "loopback":
        raise DeviceDiscoveryError(f"{interface.name} has no usable IPv4 address for ARP.")
    if subnet is None:
        if len(sources) != 1:
            choices = ", ".join(map(str, sorted(sources)))
            raise DeviceDiscoveryError(f"Multiple connected IPv4 subnets ({choices}); use --subnet.")
        selected = next(iter(sources))
    else:
        try:
            selected = IPv4Network(subnet)
        except ValueError as error:
            raise DeviceDiscoveryError(f"Invalid IPv4 subnet {subnet!r}: {error}") from error

    matches = [network for network in sources if selected.subnet_of(network)]
    if not matches:
        raise DeviceDiscoveryError(f"{selected} is outside {interface.name}'s connected IPv4 subnets.")
    if selected.num_addresses > MAX_ADDRESSES:
        raise DeviceDiscoveryError("Discovery allows at most 256 addresses; select a /24 or smaller range.")

    connected = max(matches, key=lambda network: network.prefixlen)
    source = min(sources[connected], key=lambda address: (address not in selected, address))
    return selected, source, connected


def build_requests(
    targets: Iterable[IPv4Address], source_ip: IPv4Address, source_mac: str
) -> list[Packet]:
    from scapy.layers.l2 import ARP, Ether

    return [
        Ether(src=source_mac, dst=_BROADCAST)
        / ARP(op=1, hwsrc=source_mac, psrc=str(source_ip), pdst=str(target))
        for target in targets
    ]


def transmit_requests(
    requests: list[Packet], interface: str, timeout: float, retries: int
) -> list[tuple[Packet, Packet]]:
    from scapy.error import Scapy_Exception
    from scapy.sendrecv import srp

    try:
        answered, _ = srp(
            requests,
            iface=interface,
            timeout=timeout,
            retry=retries,
            inter=REQUEST_INTERVAL,
            type=0x0806,
            verbose=False,
            promisc=False,
            multi=True,
            threaded=False,
            chainEX=True,
            chainCC=True,
        )
    except OSError as error:
        if isinstance(error, PermissionError) or error.errno in (errno.EPERM, errno.EACCES):
            raise DeviceDiscoveryError(
                "Raw Ethernet access denied. ARP discovery requires CAP_NET_RAW "
                "in the current network namespace."
            ) from error
        raise DeviceDiscoveryError(f"Could not exchange ARP packets on {interface}: {error}") from error
    except (Scapy_Exception, ValueError) as error:
        raise DeviceDiscoveryError(f"Could not exchange ARP packets on {interface}: {error}") from error
    return [(request, reply) for request, reply in answered]


def process_replies(
    answers: Iterable[tuple[Packet, Packet]],
    targets: set[IPv4Address],
    source_ip: IPv4Address,
    source_mac: str,
    gateways: tuple[str, ...],
) -> tuple[DiscoveredDevice, ...]:
    from scapy.layers.l2 import ARP, Ether

    devices: dict[tuple[IPv4Address, str], DiscoveredDevice] = {}
    for request, reply in answers:
        if ARP not in request or not isinstance(reply, Ether) or not isinstance(reply.payload, ARP):
            continue
        arp = reply.payload
        mac = arp.hwsrc
        if (
            (arp.op, arp.hwtype, arp.ptype, arp.hwlen, arp.plen) != (2, 1, 0x0800, 6, 4)
            or arp.psrc != request[ARP].pdst
            or arp.pdst != str(source_ip)
            or not _unicast_mac(mac)
            or reply.src.lower() != mac.lower()
            or reply.dst.lower() != source_mac
            or arp.hwdst.lower() != source_mac
        ):
            continue
        try:
            address = IPv4Address(arp.psrc)
        except ValueError:
            continue
        if address not in targets:
            continue
        mac = mac.lower()
        key = (address, mac)
        if key not in devices:
            devices[key] = DiscoveredDevice(
                address, mac, datetime.fromtimestamp(float(reply.time), UTC),
                str(address) in gateways,
            )
    return tuple(devices[key] for key in sorted(devices))


def discover_devices(
    interface_name: str,
    subnet: str | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
) -> DiscoveryResult:
    if not 0.1 <= timeout <= 5:
        raise DeviceDiscoveryError("Response timeout must be between 0.1 and 5 seconds.")
    if type(retries) is not int or not 0 <= retries <= 2:
        raise DeviceDiscoveryError("Retry count must be between 0 and 2.")

    interface = next((item for item in discover_interfaces() if item.name == interface_name), None)
    if interface is None:
        raise DeviceDiscoveryError(f"Interface {interface_name!r} was not found.")
    selected, source, connected = _select_network(interface, subnet)
    mac = interface.mac_address
    if mac is None or not _unicast_mac(mac):
        raise DeviceDiscoveryError(f"{interface.name} has no usable Ethernet MAC address.")
    local_addresses = {address.ip for address in interface.ipv4_addresses}
    if connected.prefixlen < 31:
        local_addresses.update((connected.network_address, connected.broadcast_address))
    targets = set(selected.hosts()) - local_addresses
    if not targets:
        return DiscoveryResult(selected, 0, ())
    mac = mac.lower()
    try:
        requests = build_requests(sorted(targets), source, mac)
    except OSError as error:
        raise DeviceDiscoveryError(f"Could not initialize Scapy's network access: {error}") from error
    answers = transmit_requests(requests, interface.name, timeout, retries)
    devices = process_replies(answers, targets, source, mac, interface.default_gateways)
    return DiscoveryResult(selected, len(targets), devices)
