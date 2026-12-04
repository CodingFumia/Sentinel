# Sentinel

Sentinel is a personal project for learning how network intelligence, monitoring, and intrusion detection work. Its intended scope is your own machines, your home network, and lab environments where you have explicit authorization.

Sentinel lists local Linux network interfaces and uses Scapy for one-shot IPv4 ARP discovery. Future milestones will introduce FastAPI for the backend, SQLite with SQLAlchemy for persistence, and React with TypeScript for the frontend.

## Local development

From the repository root, use Python 3.11 or newer. If you already have a project virtual environment, activate it and continue with the editable install.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
sentinel --help
python -m pytest
```

The editable install exposes the `sentinel` command and picks up source changes as you work. The `src/` layout keeps imports tied to the installed package, so the tests exercise the same package the CLI uses. The CLI uses Python's built-in `argparse`, and Pytest is installed through the optional `test` extra.

## List local network interfaces

Run `sentinel interfaces` on Linux with iproute2's `ip` command available on your PATH. Sentinel reads the current network namespace without root privileges or sending network traffic.

```text
$ sentinel interfaces
eth0 (Ethernet, up)
  MAC: 02:00:00:00:00:01
  MTU: 1500
  IPv4: 192.0.2.10/24
  IPv6: fe80::10/64
  Default gateways: 192.0.2.1
wlan0 (wireless, down)
  MAC: 02:00:00:00:00:02
  MTU: 1500
  IPv4: -
  IPv6: -
  Default gateways: -
```

The number after each address is its subnet prefix length. A dash indicates missing or inapplicable data. Gateway addresses come from the main IPv4 and IPv6 routing tables. Routes without a next-hop address have no gateway to display, and policy routing can select other tables. Interface classification uses the kernel's link metadata and available sysfs device information. If a link or route query fails, the command prints a diagnostic and exits with status 1.

## Discover local IPv4 devices

Use active discovery only on your own network or an authorized lab network. List the interfaces first to find the local interface name.

```bash
sentinel discover --interface wlp2s0
sentinel discover --interface wlp2s0 --subnet 192.168.2.0/24
sentinel discover --interface wlp2s0 --subnet 192.168.2.0/28 --timeout 1.5 --retries 1
```

Sentinel infers the subnet when the interface has one usable IPv4 prefix. With multiple prefixes, choose one explicitly. An explicit CIDR range must fit inside a prefix assigned to the selected interface and contain at most 256 addresses. Sentinel skips its own IPv4 addresses and the applicable network and broadcast addresses. It spaces requests 50 ms apart, waits up to 2 seconds for replies after each send round by default, and retries unanswered requests only when requested. Timeout accepts 0.1–5 seconds, and retries accepts 0–2 additional attempts.

Example output for a machine with one address on the selected /24:

```text
192.168.2.1      02:00:00:00:00:01  2026-12-04T16:30:20+00:00  default gateway
192.168.2.10     02:00:00:00:00:0a  2026-12-04T16:30:21+00:00
wlp2s0 192.168.2.0/24: 2/253 IPv4 targets responded (2 unique IP/MAC pairs).
```

Each row shows the responding IPv4 address, MAC address, and UTC observation time. Sentinel marks a responding address as a gateway if it matches a default next hop reported for the interface. It combines repeated observations of the same IP/MAC pair and preserves distinct MAC claims for the same IP.

### Permissions and limits

Linux packet sockets let Scapy construct and send raw Ethernet frames. Opening one requires `CAP_NET_RAW` in the user namespace governing the current network namespace. Use an authorized execution environment that already provides this permission, such as a designated lab environment. Never grant the capability to the general-purpose Python interpreter. Without access, discovery exits with an error.

ARP discovery is IPv4-only and routers normally keep Ethernet broadcasts on the local link. Wi-Fi client isolation, VLAN boundaries, and sleeping hosts can prevent replies. A missing reply gives no reliable indication that a device is offline. ARP replies are unauthenticated, and a proxy ARP responder can answer for other addresses. The results describe observed replies and do not establish device identity.

## Project layout

- `src/sentinel/` contains the Python package and CLI entry point.
- `tests/` covers CLI behavior and interface discovery with mocked system data.
- `AGENTS.md` records the architecture and development guidelines.
