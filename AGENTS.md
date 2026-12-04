# Sentinel development guidelines

## Objectives

- Build a modular network intelligence, monitoring, and intrusion detection platform for the maintainer's own machines, home network, and explicitly authorized labs.
- Develop in small milestones with the maintainer. Explain the networking concepts and reasoning behind consequential design decisions so the maintainer can learn while building.

## Architecture

- Use a modular monolith. Introduce modules as their responsibilities become concrete, and separate CLI, networking, detection, persistence, and presentation concerns as those features arrive.
- Use type hints and prefer clear, maintainable code. Reuse existing code where it fits and defer abstractions and optimization until there is a concrete need.
- Keep dependencies minimal. The planned stack is Python, Scapy for networking, FastAPI for the backend, SQLite and SQLAlchemy for persistence, React and TypeScript for the frontend, and Pytest for tests.
- Use secure defaults and least privilege. Keep routine development and testing unprivileged, and discuss privilege requirements before introducing features that need them.

## Development

- Keep changes within the agreed milestone. Explain important trade-offs and discuss major design choices with the maintainer before implementing them.
- Use the project virtual environment. Run `python -m pytest` and check the affected public entry points before reporting a change complete.
- Keep routine tests deterministic and independent of real network traffic. Use synthetic data when adding tests for networking features.
- Keep credentials, local databases, and packet captures out of version control.
- Get explicit approval before modifying the operating system or using `sudo`.
