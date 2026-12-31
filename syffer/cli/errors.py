"""Traduction des erreurs attendues en messages lisibles."""

from __future__ import annotations

import subprocess

EXPECTED = (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired)


def explain(exc: BaseException) -> str:
    if isinstance(exc, PermissionError):
        return "droits insuffisants : relancez en root ou en administrateur"
    if isinstance(exc, FileNotFoundError) and exc.filename:
        return f"fichier introuvable : {exc.filename}"
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"scan arrêté au bout de {exc.timeout / 60:.0f} min : réduisez les ports ou la cible"
    if "winpcap is not installed" in str(exc).lower():
        return "Npcap est requis : https://npcap.com"
    return str(exc)
