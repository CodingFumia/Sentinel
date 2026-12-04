"""Command-line entry point for Sentinel."""

import argparse
from collections.abc import Sequence


def main(argv: Sequence[str] | None = None) -> int:
    """Parse command-line arguments and show help."""
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="A personal network intelligence and monitoring platform.",
    )
    parser.parse_args(argv)
    parser.print_help()
    return 0
