"""Read local Linux interface information through iproute2 and sysfs."""

import json
import subprocess
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv6Interface
from pathlib import Path
from typing import Any, Literal

InterfaceType = Literal["loopback", "Ethernet", "wireless", "virtual", "unknown"]


@dataclass(frozen=True)
class NetworkInterface:
    name: str
    interface_type: InterfaceType
    operational_state: str
    mac_address: str | None
    ipv4_addresses: tuple[IPv4Interface, ...]
    ipv6_addresses: tuple[IPv6Interface, ...]
    mtu: int | None
    default_gateways: tuple[str, ...]


class InterfaceDiscoveryError(RuntimeError):
    """The local interface inventory could not be read."""


def _ip_json(*arguments: str) -> list[dict[str, Any]]:
    command = ["ip", "-j", *arguments]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, errors="replace", check=True, timeout=5
        )
    except FileNotFoundError as error:
        raise InterfaceDiscoveryError("iproute2's 'ip' command is required.") from error
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or "").strip() or f"exit status {error.returncode}"
        raise InterfaceDiscoveryError(f"{' '.join(command)} failed: {detail}") from error
    except subprocess.TimeoutExpired as error:
        raise InterfaceDiscoveryError(f"{' '.join(command)} timed out.") from error
    except OSError as error:
        raise InterfaceDiscoveryError(f"Could not run 'ip': {error}") from error

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise InterfaceDiscoveryError(f"{' '.join(command)} returned invalid JSON.") from error
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise InterfaceDiscoveryError(f"{' '.join(command)} returned unexpected JSON.")
    return data


def _interface_type(link: dict[str, Any], sysfs: Path) -> InterfaceType:
    link_type = link.get("link_type")
    if link_type == "loopback" or "LOOPBACK" in (link.get("flags") or []):
        return "loopback"
    try:
        if (sysfs / "phy80211").exists() or (sysfs / "wireless").is_dir():
            return "wireless"
        if "/devices/virtual/net/" in sysfs.resolve().as_posix():
            return "virtual"
    except (OSError, RuntimeError):
        pass
    if (link.get("linkinfo") or {}).get("info_kind"):
        return "virtual"
    if link_type == "ether":
        return "Ethernet"
    return "unknown"


def _default_gateways() -> dict[str, list[str]]:
    gateways: dict[str, list[str]] = {}
    for family in ("-4", "-6"):
        for route in _ip_json(family, "route", "show", "default"):
            for hop in route.get("nexthops") or [route]:
                device, gateway = hop.get("dev"), hop.get("gateway")
                if isinstance(device, str) and isinstance(gateway, str):
                    values = gateways.setdefault(device, [])
                    if gateway not in values:
                        values.append(gateway)
    return gateways


def discover_interfaces(
    sysfs_root: Path = Path("/sys/class/net"),
) -> list[NetworkInterface]:
    """List links and assigned addresses in the current network namespace."""
    links = _ip_json("-details", "address", "show")
    gateways = _default_gateways()
    interfaces: list[NetworkInterface] = []
    for link in links:
        name = link.get("ifname")
        if not isinstance(name, str) or not name:
            raise InterfaceDiscoveryError("'ip' returned an interface without a name.")

        ipv4: list[IPv4Interface] = []
        ipv6: list[IPv6Interface] = []
        for address in link.get("addr_info") or []:
            local = address.get("local")
            prefix = address.get("prefixlen")
            if not isinstance(local, str) or type(prefix) is not int:
                continue
            try:
                if address.get("family") == "inet":
                    ipv4.append(IPv4Interface((local, prefix)))
                elif address.get("family") == "inet6":
                    ipv6.append(IPv6Interface((local, prefix)))
            except ValueError:
                continue

        interfaces.append(
            NetworkInterface(
                name=name,
                interface_type=_interface_type(link, sysfs_root / name),
                operational_state=(link.get("operstate") or "unknown").lower(),
                mac_address=link.get("address") if link.get("link_type") == "ether" else None,
                ipv4_addresses=tuple(ipv4),
                ipv6_addresses=tuple(ipv6),
                mtu=link.get("mtu"),
                default_gateways=tuple(gateways.get(name, [])),
            )
        )
    return interfaces
