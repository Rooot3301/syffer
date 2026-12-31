"""Banner grabbing TCP passif (recv sans envoi de payload)."""

from __future__ import annotations

import logging
import socket

logger = logging.getLogger(__name__)

_BUF_SIZE = 1024


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str | None:
    """Ouvre une connexion TCP, lit jusqu'à 1024 octets, ferme, retourne
    la chaine nettoyée ou None sur erreur/timeout/vide.

    N'envoie AUCUN payload : c'est passif. Certains services (SSH, SMTP,
    FTP) envoient une banner spontanément, d'autres non (HTTP attend une
    requête). C'est acceptable pour du de la reconnaissance simple.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(_BUF_SIZE)
    except OSError as exc:
        logger.debug("banner %s:%d échec : %s", ip, port, exc)
        return None
    if not data:
        return None
    return data.decode("latin-1", errors="replace").strip()
