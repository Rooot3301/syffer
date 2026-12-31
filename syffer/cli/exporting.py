"""Proposition d'export apres une operation."""

from __future__ import annotations

from syffer.cli import display, prompts
from syffer.reports.exporter import export
from syffer.reports.formatters import Result


def offer_export(result: Result) -> None:
    choice = prompts.ask_export()
    if choice is None:
        return
    fmt, name = choice
    path = export(result, fmt=fmt, name=name)
    display.success(f"rapport ecrit : {path}")
