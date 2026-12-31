"""Informations réseau de la machine (hostname, IP locale, passerelle)."""

from __future__ import annotations

import socket

from scapy.all import conf  # type: ignore[import-untyped]

from syffer.core.interfaces import list_interfaces
from syffer.core.models import NetworkInfo


def get_local_ip(timeout: float = 1.0) -> str | None:
    """Renvoie l'IP locale sortante (aucun paquet réellement envoyé)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return None


def get_default_gateway() -> str | None:
    """Renvoie la passerelle IPv4 par défaut, ou None s'il n'y en a pas."""
    _iface, _source, gateway = conf.route.route("0.0.0.0")
    return None if gateway == "0.0.0.0" else gateway


def get_network_info() -> NetworkInfo:
    """Compose une NetworkInfo complète (hostname, IP, gateway, interfaces)."""
    return NetworkInfo(
        hostname=socket.gethostname(),
        local_ip=get_local_ip(),
        default_gateway=get_default_gateway(),
        interfaces=list_interfaces(),
    )
