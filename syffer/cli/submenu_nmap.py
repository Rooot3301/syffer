"""Scan nmap depuis le menu."""

from __future__ import annotations

from dataclasses import replace

import questionary

from syffer.cli import display, prompts
from syffer.cli.exporting import offer_export
from syffer.cli.session import Session
from syffer.core import nmap_tool as nt
from syffer.core.models import NmapScan
from syffer.core.port_scan import port_scan

_BACK = "Retour"

_PROFILES: dict[str, nt.NmapProfile] = {
    "Rapide (100 ports courants)": nt.QUICK,
    "Complet (65535 ports TCP)": nt.FULL_TCP,
    "Services et versions": nt.SERVICE_VERSION,
    "Système d'exploitation (admin requis)": nt.OS_DETECTION,
    "Agressif (versions, OS, scripts, traceroute)": nt.AGGRESSIVE,
    "Personnalisé": nt.CUSTOM,
}


def _scan(target: str, profile: nt.NmapProfile, ports: str | None, banner: bool, cves: bool) -> NmapScan:
    with display.scan_progress(target) as on_progress:
        return port_scan(
            target=target, profile=profile, ports=ports, banner=banner, cves=cves, on_progress=on_progress
        )


def run(session: Session, target: str | None = None) -> None:
    if not nt.is_available():
        display.error(nt.NMAP_MISSING)
        return

    label = questionary.select("Profil de scan", choices=[*_PROFILES, _BACK]).ask()
    if label in (None, _BACK):
        return
    profile = _PROFILES[label]

    target = target or prompts.ask_target()
    ports: str | None = None
    if profile is nt.CUSTOM:
        ports = prompts.ask_ports()
        profile = replace(profile, flags=(*profile.flags, *prompts.ask_custom_flags()))
    banner = prompts.ask_confirm("Lire les bannières des ports ouverts ?", default=True)
    cves = False
    if "-sV" in profile.flags or "-A" in profile.flags:
        cves = prompts.ask_confirm("Chercher les CVE connues (envoie les versions au NVD) ?", default=False)

    result = _scan(target, profile, ports, banner, cves)
    if not any(h.state == "up" for h in result.hosts) and "-Pn" not in profile.flags:
        if prompts.ask_confirm("Aucune réponse au ping. Relancer sans cette vérification ?", default=True):
            result = _scan(target, replace(profile, flags=(*profile.flags, "-Pn")), ports, banner, cves)

    display.render_nmap_scan(result)
    offer_export(result)
