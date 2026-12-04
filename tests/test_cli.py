from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Interface

import pytest

from sentinel import cli
from sentinel.cli import main
from sentinel.discovery import DeviceDiscoveryError, DiscoveredDevice, DiscoveryResult
from sentinel.network import InterfaceDiscoveryError, NetworkInterface


def test_no_arguments_shows_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: sentinel" in capsys.readouterr().out


def test_help_flag_exits_successfully(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])

    assert exc_info.value.code == 0
    assert "usage: sentinel" in capsys.readouterr().out


def test_unknown_argument_reports_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--unknown"])

    assert exc_info.value.code == 2
    assert "unrecognized arguments: --unknown" in capsys.readouterr().err


def test_interfaces_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    interface = NetworkInterface(
        name="eth0",
        interface_type="Ethernet",
        operational_state="up",
        mac_address="02:00:00:00:00:01",
        ipv4_addresses=(IPv4Interface("192.0.2.10/24"),),
        ipv6_addresses=(IPv6Interface("fe80::10/64"),),
        mtu=1500,
        default_gateways=("192.0.2.1",),
    )
    monkeypatch.setattr(cli, "discover_interfaces", lambda: [interface])

    assert main(["interfaces"]) == 0
    result = capsys.readouterr()
    assert result.out == (
        "eth0 (Ethernet, up)\n"
        "  MAC: 02:00:00:00:00:01\n"
        "  MTU: 1500\n"
        "  IPv4: 192.0.2.10/24\n"
        "  IPv6: fe80::10/64\n"
        "  Default gateways: 192.0.2.1\n"
    )
    assert result.err == ""


def test_interfaces_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail() -> list[NetworkInterface]:
        raise InterfaceDiscoveryError("netlink unavailable")

    monkeypatch.setattr(cli, "discover_interfaces", fail)
    assert main(["interfaces"]) == 1
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err == "sentinel interfaces: netlink unavailable\n"


def test_discover_output_and_options(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def discover(
        interface: str, subnet: str | None, *, timeout: float, retries: int
    ) -> DiscoveryResult:
        assert (interface, subnet, timeout, retries) == ("eth0", "192.0.2.0/29", 1.5, 1)
        gateway = DiscoveredDevice(
            IPv4Address("192.0.2.1"), "02:00:00:00:00:01", datetime(2026, 1, 1, tzinfo=UTC), True
        )
        return DiscoveryResult(IPv4Network("192.0.2.0/29"), 5, (gateway,))

    monkeypatch.setattr(cli, "discover_devices", discover)
    assert main([
        "discover", "--interface", "eth0", "--subnet", "192.0.2.0/29",
        "--timeout", "1.5", "--retries", "1",
    ]) == 0
    result = capsys.readouterr()
    assert "192.0.2.1        02:00:00:00:00:01  2026-01-01T00:00:00+00:00  default gateway" in result.out
    assert "eth0 192.0.2.0/29: 1/5 IPv4 targets responded (1 unique IP/MAC pairs)." in result.out
    assert result.err == ""


def test_discover_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object, **kwargs: object) -> DiscoveryResult:
        raise DeviceDiscoveryError("Raw Ethernet access denied.")

    monkeypatch.setattr(cli, "discover_devices", fail)
    assert main(["discover", "--interface", "eth0"]) == 1
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err == "sentinel discover: Raw Ethernet access denied.\n"
