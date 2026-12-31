"""Prompts questionary avec validation."""

from __future__ import annotations

import questionary

from syffer.utils.validation import (
    safe_filename,
    validate_bpf,
    validate_cidr,
    validate_ip,
    validate_ports,
    validate_target,
)


def _validate_or_error(func):
    def inner(value: str) -> bool | str:
        try:
            func(value)
        except ValueError as exc:
            return str(exc)
        return True
    return inner


def ask_cidr() -> str:
    answer = questionary.text(
        "Plage CIDR a scanner (ex: 192.168.1.0/24)",
        validate=_validate_or_error(validate_cidr),
    ).ask()
    if answer is None:
        raise KeyboardInterrupt
    return validate_cidr(answer)


def ask_ip() -> str:
    answer = questionary.text(
        "Adresse IP publique",
        validate=_validate_or_error(validate_ip),
    ).ask()
    if answer is None:
        raise KeyboardInterrupt
    return validate_ip(answer)


def ask_bpf() -> str | None:
    if not questionary.confirm("Utiliser un filtre BPF ?", default=False).ask():
        return None
    answer = questionary.text(
        "Expression BPF (ex: tcp port 443)",
        validate=_validate_or_error(validate_bpf),
    ).ask()
    if answer is None:
        raise KeyboardInterrupt
    return validate_bpf(answer)


def ask_int(message: str, default: int, minimum: int = 1) -> int:
    def _validate(value: str) -> bool | str:
        try:
            n = int(value)
            if n < minimum:
                return f"doit etre >= {minimum}"
        except ValueError:
            return "entier requis"
        return True

    answer = questionary.text(message, default=str(default), validate=_validate).ask()
    if answer is None:
        raise KeyboardInterrupt
    return int(answer)


def ask_export() -> tuple[str, str] | None:
    fmt = questionary.select(
        "Exporter le rapport ?",
        choices=["Aucun", "txt", "json", "csv"],
        default="Aucun",
    ).ask()
    if fmt is None:
        raise KeyboardInterrupt
    if fmt == "Aucun":
        return None
    name = questionary.text(
        "Nom du fichier (sans extension)",
        validate=_validate_or_error(safe_filename),
    ).ask()
    if name is None:
        raise KeyboardInterrupt
    return fmt, safe_filename(name)


def ask_target() -> str:
    answer = questionary.text(
        "Cible (IP, CIDR ou hostname, ex: scanme.nmap.org)",
        validate=_validate_or_error(validate_target),
    ).ask()
    if answer is None:
        raise KeyboardInterrupt
    return validate_target(answer)


def ask_ports() -> str:
    answer = questionary.text(
        "Ports a scanner (ex: 22,80,1000-2000)",
        default="1-1024",
        validate=_validate_or_error(validate_ports),
    ).ask()
    if answer is None:
        raise KeyboardInterrupt
    return validate_ports(answer)


def ask_custom_flags() -> tuple[str, ...]:
    """Fait cocher les options nmap et renvoie les flags correspondants."""
    flags = questionary.checkbox(
        "Options nmap a activer",
        choices=[
            questionary.Choice("Service + version (-sV)", value="-sV", checked=True),
            questionary.Choice("Scripts NSE par defaut (-sC)", value="-sC"),
            questionary.Choice("OS detection (-O, requiert admin)", value="-O"),
            questionary.Choice("Skip host discovery (-Pn)", value="-Pn"),
        ],
    ).ask()
    if flags is None:
        raise KeyboardInterrupt
    return tuple(flags)
