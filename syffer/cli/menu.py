"""Boucle principale du menu interactif."""

from __future__ import annotations

import logging

import questionary

from syffer.cli import display, errors, handlers, submenu_nmap
from syffer.cli.session import Session

logger = logging.getLogger(__name__)

_QUIT = "Quitter"

_ACTIONS = {
    "Scanner le réseau (ARP)": handlers.handle_scan,
    "Scanner une cible (nmap)": submenu_nmap.run,
    "Comparer deux scans": handlers.handle_diff,
    "Capturer des paquets": handlers.handle_capture,
    "Détails d'un paquet capturé": handlers.handle_packet_details,
    "Informations réseau de la machine": handlers.handle_info,
    "Géolocaliser une IP publique": handlers.handle_geo,
    "Paramètres": handlers.handle_settings,
}


def run(session: Session | None = None) -> int:
    session = session or Session()
    display.banner()
    while True:
        choice = questionary.select("Menu principal", choices=[*_ACTIONS, _QUIT]).ask()
        if choice in (None, _QUIT):
            return 0
        try:
            _ACTIONS[choice](session)
        except KeyboardInterrupt:
            display.error("interrompu")
        except errors.EXPECTED as exc:
            logger.debug("échec de %s", choice, exc_info=True)
            display.error(errors.explain(exc))
