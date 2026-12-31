"""Questions posées dans le menu, avec validation."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import questionary

from syffer.core.models import Host, Interface
from syffer.reports.exporter import FORMATS
from syffer.utils.validation import (
    safe_filename,
    validate_bpf,
    validate_cidr,
    validate_ip,
    validate_ports,
    validate_target,
)


def _ask(question: questionary.Question) -> Any:
    """Pose la question. Ctrl+C ramène au menu."""
    answer = question.ask()
    if answer is None:
        raise KeyboardInterrupt
    return answer


def _ask_text(message: str, validator: Callable[[str], str], default: str = "") -> str:
    def validate(value: str) -> bool | str:
        try:
            validator(value)
        except ValueError as exc:
            return str(exc)
        return True

    return validator(_ask(questionary.text(message, default=default, validate=validate)))


def ask_confirm(message: str, default: bool) -> bool:
    return bool(_ask(questionary.confirm(message, default=default)))


def ask_int(message: str, default: int, minimum: int = 1) -> int:
    def validate(value: str) -> bool | str:
        try:
            number = int(value)
        except ValueError:
            return "nombre entier attendu"
        return True if number >= minimum else f"doit être supérieur ou égal à {minimum}"

    return int(_ask(questionary.text(message, default=str(default), validate=validate)))


def ask_cidr() -> str:
    return _ask_text("Réseau à scanner (ex : 192.168.1.0/24)", validate_cidr)


def ask_ip() -> str:
    return _ask_text("Adresse IP publique", validate_ip)


def ask_target() -> str:
    return _ask_text("Cible (IP, réseau ou nom, ex : scanme.nmap.org)", validate_target)


def ask_ports() -> str:
    return _ask_text("Ports à scanner (ex : 22,80,1000-2000)", validate_ports, default="1-1024")


def ask_bpf() -> str | None:
    if not ask_confirm("Utiliser un filtre BPF ?", default=False):
        return None
    return _ask_text("Filtre BPF (ex : tcp port 443)", validate_bpf)


def ask_interface(interfaces: tuple[Interface, ...]) -> str | None:
    """Fait choisir une interface active. None : celle par défaut."""
    choices = [questionary.Choice("Par défaut", value="")]
    for iface in interfaces:
        address = next((a.address for a in iface.addresses if a.family == "AF_INET"), None)
        if iface.is_up and address:
            choices.append(questionary.Choice(f"{iface.name} ({address})", value=iface.name))
    return _ask(questionary.select("Interface à écouter", choices=choices)) or None


def ask_custom_flags() -> tuple[str, ...]:
    """Fait cocher les options nmap et renvoie celles choisies."""
    return tuple(_ask(questionary.checkbox(
        "Options nmap à activer",
        choices=[
            questionary.Choice("Services et versions (-sV)", value="-sV", checked=True),
            questionary.Choice("Scripts NSE par défaut (-sC)", value="-sC"),
            questionary.Choice("Détection de l'OS (-O, admin requis)", value="-O"),
            questionary.Choice("Ne pas vérifier que la cible répond (-Pn)", value="-Pn"),
        ],
    )))


def ask_host(hosts: tuple[Host, ...]) -> str | None:
    """Fait choisir une machine à scanner avec nmap. None : aucune."""
    choices = [questionary.Choice("Aucune, continuer", value="")]
    choices += [questionary.Choice(f"{h.ip} ({h.vendor or h.mac})", value=h.ip) for h in hosts]
    return _ask(questionary.select("Scanner une machine avec nmap ?", choices=choices)) or None


def ask_scan_file(message: str, files: list[Path]) -> Path:
    return _ask(questionary.select(message, choices=[questionary.Choice(f.name, value=f) for f in files]))


def ask_export() -> tuple[str, str] | None:
    fmt = _ask(questionary.select("Exporter le rapport ?", choices=["Non", *FORMATS]))
    if fmt == "Non":
        return None
    return fmt, _ask_text("Nom du fichier (sans extension)", safe_filename)
