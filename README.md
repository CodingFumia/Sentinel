# Sentinel

Sentinel is a personal project for learning how network intelligence, monitoring, and intrusion detection work. Its intended scope is your own machines, your home network, and lab environments where you have explicit authorization.

Sentinel currently lists local Linux network interfaces. Future milestones will introduce Scapy for networking, FastAPI for the backend, SQLite with SQLAlchemy for persistence, and React with TypeScript for the frontend.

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

## Project layout

- `src/sentinel/` contains the Python package and CLI entry point.
- `tests/` covers CLI behavior and interface discovery with mocked system data.
- `AGENTS.md` records the architecture and development guidelines.
