# Sentinel

Sentinel is a personal project for learning how network intelligence, monitoring, and intrusion detection work. Its intended scope is your own machines, your home network, and lab environments where you have explicit authorization.

The initial scaffold provides a Python package, a CLI that displays help, and a Pytest suite. Future milestones will introduce Scapy for networking, FastAPI for the backend, SQLite with SQLAlchemy for persistence, and React with TypeScript for the frontend.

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

## Project layout

- `src/sentinel/` contains the Python package and CLI entry point.
- `tests/` verifies CLI help and argument handling.
- `AGENTS.md` records the architecture and development guidelines.
