"""Enregistrement des résultats après une opération."""

from __future__ import annotations

from pathlib import Path

from syffer.cli import display, prompts
from syffer.core.models import ScanResult
from syffer.reports.exporter import export, write_report
from syffer.reports.formatters import Result
from syffer.utils.paths import resolve_extract_dir, timestamped_name


def save_arp_scan(result: ScanResult) -> Path:
    """Garde le scan ARP pour pouvoir le comparer plus tard, comme le XML de nmap."""
    prefix = "arp-" + result.cidr.replace("/", "-").replace(":", "-")
    return write_report(result, resolve_extract_dir() / timestamped_name(prefix, "json"))


def offer_export(result: Result) -> None:
    choice = prompts.ask_export()
    if choice is None:
        return
    fmt, name = choice
    display.success(f"rapport écrit : {display.short_path(export(result, fmt=fmt, name=name))}")
