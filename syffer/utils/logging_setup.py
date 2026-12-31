"""Configuration du logging avec RichHandler."""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

_CONFIGURED_MARKER = "_syffer_configured"


def configure(verbose: bool = False) -> None:
    """Envoie les logs sur stderr. Peut être rappelée sans dupliquer les handlers."""
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.WARNING)
    root.handlers = [h for h in root.handlers if not getattr(h, _CONFIGURED_MARKER, False)]
    handler = RichHandler(console=Console(stderr=True), rich_tracebacks=True, show_path=False, show_time=True)
    handler.setLevel(logging.DEBUG if verbose else logging.WARNING)
    setattr(handler, _CONFIGURED_MARKER, True)
    root.addHandler(handler)
