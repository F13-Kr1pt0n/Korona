"""CLI entrypoint for running Korona as a module or script."""

# src/korona/main.py
from korona.cli.root import main as cli_main


def run(argv=None) -> int:
    return cli_main(argv)
