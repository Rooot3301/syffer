"""État conservé pendant l'utilisation du menu."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Session:
    captured_packets: list[Any] = field(default_factory=list)
    verbose: bool = False
