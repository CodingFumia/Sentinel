import json
import subprocess
from pathlib import Path

import pytest

from sentinel.network import InterfaceDiscoveryError, discover_interfaces


def test_discovers_addresses_routes_and_otherwise_empty_links(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "wifi0" / "phy80211").mkdir(parents=True)
    responses = {
        ("-details", "address", "show"): [
            {
                "ifname": "eth0",
                "link_type": "ether",
                "operstate": "UP",
                "address": "02:00:00:00:00:01",
                "mtu": 1500,
                "addr_info": [
                    {"family": "inet", "local": "192.0.2.10", "prefixlen": 24},
                    {"family": "inet", "local": "198.51.100.10", "prefixlen": 25},
                    {"family": "inet6", "local": "2001:db8::10", "prefixlen": 64},
                    {"family": "inet6", "local": "fe80::10", "prefixlen": 64},
                    {"family": "inet", "local": "192.0.2.20"},
                ],
            },
            {"ifname": "wifi0", "link_type": "ether", "operstate": "DOWN"},
            {
                "ifname": "lo",
                "flags": ["LOOPBACK", "UP"],
                "addr_info": [
                    {"family": "inet", "local": "127.0.0.1", "prefixlen": 8},
                    {"family": "inet6", "local": "::1", "prefixlen": 128},
                ],
            },
            {"ifname": "veth0", "link_type": "ether", "linkinfo": {"info_kind": "veth"}},
            {"ifname": "other0"},
        ],
        ("-4", "route", "show", "default"): [
            {"nexthops": [{"dev": "eth0", "gateway": "192.0.2.1"}]},
            {"dev": "veth0"},
        ],
        ("-6", "route", "show", "default"): [{"dev": "eth0", "gateway": "fe80::1"}],
    }

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert command[:2] == ["ip", "-j"]
        assert kwargs["check"] is True
        assert not kwargs.get("shell")
        return subprocess.CompletedProcess(
            command, 0, stdout=json.dumps(responses[tuple(command[2:])])
        )

    monkeypatch.setattr(subprocess, "run", run)
    ethernet, wireless, loopback, virtual, unknown = discover_interfaces(tmp_path)
    assert ethernet.name == "eth0"
    assert ethernet.interface_type == "Ethernet"
    assert ethernet.operational_state == "up"
    assert ethernet.mac_address == "02:00:00:00:00:01"
    assert ethernet.mtu == 1500
    assert tuple(map(str, ethernet.ipv4_addresses)) == ("192.0.2.10/24", "198.51.100.10/25")
    assert tuple(map(str, ethernet.ipv6_addresses)) == ("2001:db8::10/64", "fe80::10/64")
    assert ethernet.default_gateways == ("192.0.2.1", "fe80::1")
    assert wireless.interface_type == "wireless"
    assert wireless.operational_state == "down"
    assert wireless.ipv4_addresses == wireless.ipv6_addresses == ()
    assert loopback.interface_type == "loopback"
    assert str(loopback.ipv4_addresses[0]) == "127.0.0.1/8"
    assert str(loopback.ipv6_addresses[0]) == "::1/128"
    assert virtual.interface_type == "virtual"
    assert virtual.default_gateways == ()
    assert unknown.interface_type == unknown.operational_state == "unknown"
    assert unknown.mac_address is unknown.mtu is None


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (FileNotFoundError(), "iproute2"),
        (subprocess.CalledProcessError(1, ["ip"], stderr="netlink unavailable"), "netlink unavailable"),
        (subprocess.TimeoutExpired(["ip"], 5), "timed out"),
    ],
)
def test_reports_command_failure(
    monkeypatch: pytest.MonkeyPatch, failure: Exception, message: str
) -> None:
    def run(*args: object, **kwargs: object) -> None:
        raise failure

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(InterfaceDiscoveryError, match=message):
        discover_interfaces()


def test_reports_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, stdout="invalid")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(InterfaceDiscoveryError, match="invalid JSON"):
        discover_interfaces()
