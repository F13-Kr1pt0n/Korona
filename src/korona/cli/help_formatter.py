"""Spec-driven help rendering for the CLI."""

from __future__ import annotations

import sys
from collections.abc import Iterable, Mapping
from dataclasses import asdict, is_dataclass
from typing import Any, cast

try:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    RICH = True
except Exception:
    RICH = False


ACK_ICON = "🔐"


def _safe_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(map(str, value))
    return str(value)


def _get_field(flag: Any, key: str, default: Any = None) -> Any:
    if isinstance(flag, Mapping):
        return flag.get(key, default)
    return getattr(flag, key, default)


def _normalize_flag(flag: Any) -> dict[str, Any]:
    if is_dataclass(flag) and not isinstance(flag, type):
        data = asdict(cast(Any, flag))
    elif isinstance(flag, Mapping):
        data = dict(flag)
    else:
        data = {
            "name": _get_field(flag, "name"),
            "cli": _get_field(flag, "cli"),
            "dest": _get_field(flag, "dest"),
            "type": _get_field(flag, "type"),
            "default": _get_field(flag, "default"),
            "help": _get_field(flag, "help") or _get_field(flag, "description"),
            "category": _get_field(flag, "category"),
            "choices": _get_field(flag, "choices"),
            "requires": _get_field(flag, "requires", []),
            "conflicts": _get_field(flag, "conflicts", []),
            "requires_ack": _get_field(flag, "requires_ack"),
        }

    data.setdefault("help", "")
    data.setdefault("choices", None)
    data.setdefault("requires", [])
    data.setdefault("conflicts", [])
    return data


def _display_flag_key(key: str, cli_map: dict[str, str]) -> str:
    if key.startswith("--"):
        return key
    return cli_map.get(key, f"--{key.replace('_', '-')}")


def _flag_row(flag: dict[str, Any], cli_map: dict[str, str]) -> dict[str, str]:
    name = flag.get("cli") or flag.get("name") or ""
    ftype = flag.get("type", "")
    default = flag.get("default")
    help_text = flag.get("help") or flag.get("description") or ""
    choices = flag.get("choices")
    requires = flag.get("requires") or []
    conflicts = flag.get("conflicts") or []
    requires_ack = flag.get("requires_ack")

    suffix = ""
    if requires_ack:
        suffix = f" {ACK_ICON} ack-{requires_ack}"

    detail_bits: list[str] = []
    if choices:
        detail_bits.append(f"choices=[{_safe_str(choices)}]")
    if requires:
        pretty = ", ".join(_display_flag_key(r, cli_map) for r in requires)
        detail_bits.append(f"requires=[{pretty}]")
    if conflicts:
        pretty = ", ".join(_display_flag_key(c, cli_map) for c in conflicts)
        detail_bits.append(f"conflicts=[{pretty}]")

    detail = (" | " + " | ".join(detail_bits)) if detail_bits else ""
    default_str = "" if default is None else repr(default)

    return {
        "name": name,
        "type": ftype,
        "default": default_str,
        "help": f"{help_text}{suffix}{detail}",
        "ack": requires_ack or "",
    }


def group_flags_by_category(
    flags: Iterable[dict[str, Any]],
    category_order: list[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for f in flags:
        cat = f.get("category") or "uncategorized"
        grouped.setdefault(cat, []).append(f)

    for cat in grouped:
        grouped[cat] = sorted(grouped[cat], key=lambda x: x.get("cli") or x.get("name") or "")

    if category_order:
        ordered: dict[str, list[dict[str, Any]]] = {}
        for cat in category_order:
            if cat in grouped:
                ordered[cat] = grouped.pop(cat)
        for cat in sorted(grouped.keys()):
            ordered[cat] = grouped[cat]
        return ordered

    return dict(sorted(grouped.items(), key=lambda kv: kv[0]))


def derive_engine_groups(flags: Iterable[Any]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {"GLOBAL": [], "NMAP": [], "MASSCAN": []}
    for raw in flags:
        f = _normalize_flag(raw)
        name = f.get("name") or ""
        cli = f.get("cli") or name
        lower = name.lower()
        if "nmap" in lower:
            groups["NMAP"].append(cli)
        elif "masscan" in lower:
            groups["MASSCAN"].append(cli)
        else:
            groups["GLOBAL"].append(cli)

    return {k: sorted(v) for k, v in groups.items() if v}


def render_help(
    *,
    flags: Iterable[Any],
    title: str = "Korona Help",
    subtitle: str | None = None,
    engine_groups: dict[str, list[str]] | None = None,
    category_order: list[str] | None = None,
    out=None,
) -> str:
    out = out or sys.stdout

    if isinstance(flags, Mapping):
        flags = flags.values()
    normalized = [_normalize_flag(f) for f in flags]
    cli_map: dict[str, str] = {}
    for f in normalized:
        name = f.get("name")
        if name:
            cli_map[str(name)] = str(f.get("cli") or name)
    grouped = group_flags_by_category(normalized, category_order=category_order)

    if engine_groups is None:
        engine_groups = derive_engine_groups(normalized)

    use_rich = RICH and hasattr(out, "isatty") and out.isatty()

    if use_rich:
        console = Console(file=out, force_terminal=False, color_system=None)
        console.print(f"[bold]{title}[/bold]")
        if subtitle:
            console.print(subtitle)

        if engine_groups:
            console.print("\n[bold]Flag groups[/bold]")
            t = Table(show_header=True, header_style="bold", box=None)
            t.add_column("Group")
            t.add_column("Flags")
            for group_name, names in engine_groups.items():
                t.add_row(group_name, ", ".join(sorted(names)))
            console.print(t)

        for category, fs in grouped.items():
            console.print(f"\n[bold]{category}[/bold]")
            table = Table(show_header=True, header_style="bold", box=None)
            table.add_column("Flag", style="cyan", no_wrap=True)
            table.add_column("Type", style="magenta", no_wrap=True)
            table.add_column("Default", style="green")
            table.add_column("Help")

            for f in fs:
                row = _flag_row(f, cli_map)
                flag_text = Text(row["name"])
                if row["ack"]:
                    flag_text.append(f" {ACK_ICON}", style="yellow")
                table.add_row(flag_text, row["type"], row["default"], row["help"])

            console.print(table)

        return ""

    lines: list[str] = []
    lines.append(title)
    if subtitle:
        lines.append(subtitle)

    if engine_groups:
        lines.append("\nFlag groups:")
        for g, names in engine_groups.items():
            lines.append(f"  {g}: {', '.join(sorted(names))}")

    for category, fs in grouped.items():
        lines.append(f"\n{category}")
        for f in fs:
            row = _flag_row(f, cli_map)
            lines.append(f"  {row['name']} ({row['type']}) default={row['default']}")
            lines.append(f"    {row['help']}")

    text = "\n".join(lines)
    out.write(text + "\n")
    return text
