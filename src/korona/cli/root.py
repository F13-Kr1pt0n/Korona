"""CLI entrypoint that wires the parser from the spec contract.

This module keeps argparse setup minimal and pulls all flags from
`spec/flags_contract.py` so the CLI never drifts from the spec.
"""

# Root parser + subcommands
from __future__ import annotations

import argparse
import sys
from typing import Any, Protocol

from ..exceptions import KoronaError
from ..spec import get_all_flags
from ..spec.flags_contract import FlagSpec
from ..version import __version__
from .help_formatter import derive_engine_groups, render_help

# Commands registered for parsing but not advertised in help: they are
# scaffold-only and exit non-zero with a structured not-implemented payload.
HIDDEN_COMMANDS = frozenset({"agent"})


class _HiddenAwareParser(argparse.ArgumentParser):
    """Parser that omits hidden subcommands from invalid-choice errors.

    Hidden (scaffold-only) commands stay fully parseable when invoked
    explicitly; they are only filtered out of the enumerated "choose from"
    list argparse prints when an unknown command is given, so the
    user-facing error surface advertises only shipped commands.
    """

    def _check_value(self, action: argparse.Action, value: Any) -> None:
        choices = action.choices
        # Only rewrite the subparsers map (a dict) and only when the value is
        # invalid; valid commands (including hidden ones) pass through intact.
        if isinstance(choices, dict) and value not in choices:
            visible = {k: v for k, v in choices.items() if k not in HIDDEN_COMMANDS}
            try:
                action.choices = visible
                super()._check_value(action, value)
            finally:
                action.choices = choices
            return
        super()._check_value(action, value)


class ArgumentSink(Protocol):
    def add_argument(self, *args: str, **kwargs: Any) -> argparse.Action: ...


def _add_flag(parser: ArgumentSink, fs: FlagSpec) -> None:
    """
    Minimal FlagSpec -> argparse mapping for Day-2.

    Supported fs.type:
      - bool, int, str, path, choice, list
    """
    arg_name = fs.cli

    # bool flags map to store_true (presence => True).
    if fs.type == "bool":
        parser.add_argument(
            arg_name,
            dest=fs.dest,
            action="store_true",
            default=fs.default,
            help=fs.help,
        )
        return

    # list flags accept one or more space-separated values.
    if fs.type == "list":
        parser.add_argument(
            arg_name,
            dest=fs.dest,
            nargs="+",
            default=fs.default if fs.default is not None else None,
            help=fs.help,
        )
        return

    # choice flags enforce a fixed set of string values.
    if fs.type == "choice":
        parser.add_argument(
            arg_name,
            dest=fs.dest,
            type=str,
            choices=fs.choices or [],
            default=fs.default,
            help=fs.help,
        )
        return

    # int flags are parsed as integers.
    if fs.type == "int":
        parser.add_argument(
            arg_name,
            dest=fs.dest,
            type=int,
            default=fs.default,
            help=fs.help,
        )
        return

    # str/path are treated as simple strings for now.
    if fs.type in ("str", "path", "duration"):
        parser.add_argument(
            arg_name,
            dest=fs.dest,
            type=str,
            default=fs.default,
            help=fs.help,
        )
        return

    raise ValueError(f"Unsupported flag type: {fs.type} for {fs.name}")


def _add_flags_from_spec(
    parser: argparse.ArgumentParser,
    categories: list[str],
    specs: list[FlagSpec],
) -> None:
    """
    Day-2: wire flags from spec into argparse.
    Flags are grouped by category for help output.
    """
    # Keep category order stable so help output is predictable.
    groups = {cat: parser.add_argument_group(title=cat) for cat in categories}

    for fs in specs:
        # Each flag lands under its category heading in `--help`.
        group = groups.get(fs.category, parser)
        _add_flag(group, fs)


def _add_subcommand(
    subparsers: argparse._SubParsersAction,
    name: str,
    categories: list[str],
    specs: list[FlagSpec],
) -> None:
    # Omitting `help` hides the subcommand from argparse's command listing.
    sub_help = None if name in HIDDEN_COMMANDS else f"{name} command"
    p = subparsers.add_parser(name, help=sub_help, add_help=False)
    p.set_defaults(_cmd=name)
    p.add_argument("-h", "--help", action="store_true", help="Show help and exit")
    if name == "audit":
        p.add_argument("action", choices=["verify"], help="Audit action")
        p.add_argument("ndjson_path", help="Path to events.jsonl / audit NDJSON log")
        return
    if name == "profile":
        # Only `list` is shipped; create/show/delete parse but route to the
        # structured not-implemented path in commands/profile.py (D6 stub).
        p.add_argument(
            "action",
            nargs="?",
            choices=["list", "create", "show", "delete"],
            help="Profile action (Shipped: list; create/show/delete scaffold-only)",
        )
    if name == "engagement":
        # Engagement governance registry: action + optional id positional.
        p.add_argument(
            "action",
            choices=["create", "list", "show", "close"],
            help="Engagement action",
        )
        p.add_argument(
            "engagement_id_pos",
            nargs="?",
            help="Engagement id (for show/close)",
        )
    if name == "compare":
        # P6-T05: two positional run IDs, baseline first (D021).
        p.add_argument("baseline_run_id", help="Baseline (older) run ID")
        p.add_argument("current_run_id", help="Current (newer) run ID")
    if name == "export":
        # P7-T03: single positional run ID (D026).
        p.add_argument("run_id", help="Run ID to export from korona.db")
    if name == "report":
        # Phase 3: single positional run ID + optional baseline run for diff.
        p.add_argument("run_id", help="Run ID to build a report pack from")
        p.add_argument(
            "--baseline",
            dest="baseline_run_id",
            default=None,
            help="Baseline run ID to embed a diff section",
        )
    # Each subcommand uses the same spec-driven flag set.
    _add_flags_from_spec(p, categories, specs)


def _exit_code_from_result(result: object) -> int:
    """Translate command return objects into process exit status."""
    if getattr(result, "succeeded", True) is False:
        return 1
    return 0


def _handle_command(args: argparse.Namespace) -> int:
    # Dispatch by subcommand. Only plan has real behavior in Day-2.
    name = getattr(args, "_cmd", None)
    if not name:
        return 0

    if name == "scan":
        from .commands import scan

        return _exit_code_from_result(scan.run(args))
    if name == "plan":
        from .commands import plan

        plan.run(args)
        return 0
    if name == "validate":
        from .commands import validate

        return validate.run(args)
    if name == "resume":
        from .commands import resume

        return _exit_code_from_result(resume.run(args))
    if name == "compare":
        from .commands import compare

        compare.run(args)
        return 0
    if name == "export":
        from .commands import export

        export.run(args)
        return 0
    if name == "report":
        from .commands import report

        report.run(args)
        return 0
    if name == "ai-assess":
        from .commands import ai_assess

        return ai_assess.run(args)
    if name == "audit":
        from .commands import audit_verify

        result = audit_verify.run(args)
        return 0 if getattr(result, "status", None) != "invalid" else 1
    if name == "profile":
        from .commands import profile

        return profile.run(args)
    if name == "engagement":
        from .commands import engagement

        return engagement.run(args)
    if name == "agent":
        from .commands import agent

        return agent.run(args)

    print("Unknown command")
    return 2


def build_parser() -> argparse.ArgumentParser:
    categories, specs = get_all_flags()
    parser = _HiddenAwareParser(
        prog="korona",
        description="Korona CLI (Day 2)",
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="store_true", help="Show help and exit")
    parser.add_argument("--version", action="version", version=__version__)

    # A custom metavar stops argparse from enumerating every command (including
    # hidden ones) in the usage line; commands are documented via render_help.
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    for name in (
        "scan",
        "plan",
        "validate",
        "resume",
        "compare",
        "export",
        "report",
        "ai-assess",
        "profile",
        "engagement",
        "agent",
        "audit",
    ):
        _add_subcommand(subparsers, name, categories, specs)

    return parser


def _render_help_for_command(command: str | None) -> None:
    categories, specs = get_all_flags()
    title = "korona [command] [FLAGS]"
    if command:
        title = f"korona {command} [FLAGS]"
    render_help(
        flags=specs,
        title=title,
        subtitle="Spec-driven help (D7) with categories and acknowledgments.",
        engine_groups=derive_engine_groups(specs),
        category_order=categories,
    )


def dispatch(argv: list[str]) -> dict:
    """
    Parse argv and return the parsed arguments as a plain dict.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "help", False):
        _render_help_for_command(getattr(args, "command", None))
        return {}
    if not getattr(args, "command", None):
        return {}
    _handle_command(args)
    return vars(args)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if getattr(args, "help", False):
        _render_help_for_command(getattr(args, "command", None))
        return 0

    if not getattr(args, "command", None):
        _render_help_for_command(None)
        return 0

    try:
        return _handle_command(args)
    except KoronaError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
