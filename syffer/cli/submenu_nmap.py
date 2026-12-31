"""Sous-menu Scan avance (nmap)."""

from __future__ import annotations

import subprocess

import questionary

from syffer.cli import display, prompts
from syffer.cli.exporting import offer_export
from syffer.cli.session import Session
from syffer.core import nmap_tool as nt
from syffer.core.port_scan import port_scan

# Libelle -> (nom du profil, flags nmap). Custom complete ses flags a la volee.
_PROFILES: dict[str, tuple[str, nt.NmapProfile]] = {
    "Quick (top 100 ports)": ("Quick", nt.QUICK),
    "Full TCP (65535 ports)": ("Full TCP", nt.FULL_TCP),
    "Service + version (-sV)": ("Service+Version", nt.SERVICE_VERSION),
    "OS detection (-O, requiert admin)": ("OS Detection", nt.OS_DETECTION),
    "Aggressive (-A : -sV -O -sC --traceroute)": ("Aggressive", nt.AGGRESSIVE),
    "Custom": ("Custom", nt.CUSTOM_BASE),
}


def run(session: Session) -> None:
    if not nt.NmapTool().available():
        display.error("nmap requis. Installe-le : https://nmap.org/download.html")
        return

    label = questionary.select("Profil de scan", choices=[*_PROFILES, "Retour"]).ask()
    if label in (None, "Retour"):
        return
    profile_name, flags = _PROFILES[label]

    ports: str | None = None
    try:
        target = prompts.ask_target()
        if label == "Custom":
            ports = prompts.ask_ports()
            flags = (*flags, *prompts.ask_custom_flags())
    except KeyboardInterrupt:
        return

    banner = questionary.confirm("Banner grabbing en complement ?", default=True).ask()
    if banner is None:
        return

    try:
        result = port_scan(
            target=target,
            profile=flags,
            profile_name=profile_name,
            ports=ports,
            banner=banner,
        )
    except subprocess.TimeoutExpired as exc:
        display.error(f"timeout nmap (>{exc.timeout:.0f}s), essayez le profil Quick")
        return
    except (FileNotFoundError, ValueError) as exc:
        display.error(str(exc))
        return
    except RuntimeError as exc:
        display.error(f"echec nmap : {exc}")
        return

    display.render_nmap_scan(result)
    offer_export(result)
