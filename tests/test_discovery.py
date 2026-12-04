from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

import pytest
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy import sendrecv

from sentinel import discovery
from sentinel.discovery import DeviceDiscoveryError, build_requests, discover_devices
from sentinel.network import NetworkInterface

SOURCE_MAC = "02:00:00:00:00:02"
PEER_MAC = "02:00:00:00:00:01"


def mock_interface(monkeypatch: pytest.MonkeyPatch, *addresses: str) -> None:
    interface = NetworkInterface(
        name="eth0",
        interface_type="Ethernet",
        operational_state="up",
        mac_address=SOURCE_MAC,
        ipv4_addresses=tuple(map(IPv4Interface, addresses)),
        ipv6_addresses=(),
        mtu=1500,
        default_gateways=("192.0.2.1", "fe80::1"),
    )
    monkeypatch.setattr(discovery, "discover_interfaces", lambda: [interface])


def test_builds_broadcast_arp_request_without_transmission() -> None:
    request, = build_requests(
        [IPv4Address("192.0.2.1")], IPv4Address("192.0.2.2"), SOURCE_MAC
    )
    decoded = Ether(bytes(request))
    assert decoded.dst == "ff:ff:ff:ff:ff:ff"
    assert decoded.src == decoded[ARP].hwsrc == SOURCE_MAC
    assert decoded[ARP].op == 1
    assert decoded[ARP].psrc == "192.0.2.2"
    assert decoded[ARP].pdst == "192.0.2.1"


def test_discovery_validates_deduplicates_and_sorts_replies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_interface(monkeypatch, "192.0.2.2/28", "192.0.2.3/28")

    def transmit(
        requests: list[Packet], interface: str, timeout: float, retries: int
    ) -> list[tuple[Packet, Packet]]:
        assert (interface, timeout, retries) == ("eth0", 1.0, 1)
        by_ip = {request[ARP].pdst: request for request in requests}
        assert set(by_ip) == {f"192.0.2.{i}" for i in [1, *range(4, 15)]}

        def reply(ip: str, **overrides: object) -> Packet:
            fields = {
                "op": 2, "hwsrc": PEER_MAC, "hwdst": SOURCE_MAC,
                "psrc": ip, "pdst": "192.0.2.2",
            } | overrides
            packet = Ether(bytes(Ether(src=PEER_MAC, dst=SOURCE_MAC) / ARP(**fields)))
            packet.time = 1_767_225_600
            return packet

        query = by_ip["192.0.2.1"]
        gateway = reply("192.0.2.1")
        return [
            (by_ip["192.0.2.10"], reply("192.0.2.10")),
            (query, gateway),
            (query, gateway),
            (query, reply("192.0.2.1", op=1)),
            (query, reply("192.0.2.1", hwdst=PEER_MAC)),
            (query, reply("192.0.2.1", pdst="192.0.2.3")),
            (query, reply("198.51.100.1")),
            (by_ip["192.0.2.4"], reply("192.0.2.4", hwsrc="ff:ff:ff:ff:ff:ff")),
            (by_ip["192.0.2.4"], reply("192.0.2.5")),
            (query, Ether()),
        ]

    monkeypatch.setattr(discovery, "transmit_requests", transmit)
    result = discover_devices("eth0", timeout=1.0, retries=1)
    assert result.subnet == IPv4Network("192.0.2.0/28")
    assert result.targets == 12
    assert [str(device.ip_address) for device in result.devices] == ["192.0.2.1", "192.0.2.10"]
    gateway, peer = result.devices
    assert gateway.is_default_gateway and not peer.is_default_gateway
    assert gateway.mac_address == PEER_MAC
    assert gateway.discovered_at == datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("addresses", "subnet", "message"),
    [
        ((), None, "no usable IPv4"),
        (("127.0.0.1/8",), None, "no usable IPv4"),
        (("192.0.2.2/24", "198.51.100.2/24"), None, "use --subnet"),
        (("192.0.2.2/24",), "bad", "Invalid IPv4 subnet"),
        (("192.0.2.2/24",), "192.0.2.2/24", "host bits set"),
        (("192.0.2.2/24",), "198.51.100.0/24", "outside"),
        (("192.0.2.2/16",), None, "at most 256"),
    ],
)
def test_rejects_invalid_scope_before_transmission(
    monkeypatch: pytest.MonkeyPatch, addresses: tuple[str, ...], subnet: str | None,
    message: str,
) -> None:
    mock_interface(monkeypatch, *addresses)
    monkeypatch.setattr(discovery, "transmit_requests", lambda *args: pytest.fail("unexpected send"))
    with pytest.raises(DeviceDiscoveryError, match=message):
        discover_devices("eth0", subnet)


def test_explicit_smaller_subnet_does_not_require_a_source_inside_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_interface(monkeypatch, "192.0.2.2/24", "198.51.100.2/24")

    def transmit(requests: list[Packet], *args: object) -> list:
        assert [packet[ARP].pdst for packet in requests] == ["192.0.2.65", "192.0.2.66"]
        assert all(packet[ARP].psrc == "192.0.2.2" for packet in requests)
        return []

    monkeypatch.setattr(discovery, "transmit_requests", transmit)
    assert discover_devices("eth0", "192.0.2.64/30").targets == 2


def test_missing_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_interface(monkeypatch, "192.0.2.2/24")
    with pytest.raises(DeviceDiscoveryError, match="was not found"):
        discover_devices("eth1")


@pytest.mark.parametrize(
    ("timeout", "retries", "message"),
    [(float("nan"), 0, "timeout"), (6.0, 0, "timeout"), (1.0, -1, "Retry"), (1.0, 3, "Retry")],
)
def test_bounds_timeout_and_retries(timeout: float, retries: int, message: str) -> None:
    with pytest.raises(DeviceDiscoveryError, match=message):
        discover_devices("eth0", timeout=timeout, retries=retries)


def test_raw_socket_permission_error(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_interface(monkeypatch, "192.0.2.2/30")

    def deny(requests: list[Packet], **kwargs: object) -> None:
        assert kwargs["iface"] == "eth0"
        assert kwargs["timeout"] == 2.0
        assert kwargs["retry"] == 0
        assert kwargs["inter"] == 0.05
        assert kwargs["promisc"] is False
        raise PermissionError("operation not permitted")

    monkeypatch.setattr(sendrecv, "srp", deny)
    with pytest.raises(DeviceDiscoveryError, match="CAP_NET_RAW"):
        discover_devices("eth0")
