"""Wrapper generique pour outils CLI externes."""

from __future__ import annotations

import logging
import shutil
import subprocess

logger = logging.getLogger(__name__)


class ExternalTool:
    """Represente un binaire externe present sur le PATH (nmap, ...)."""

    def __init__(self, name: str) -> None:
        self.name = name

    def available(self) -> bool:
        return shutil.which(self.name) is not None

    def run(self, args: list[str], timeout: int = 30) -> subprocess.CompletedProcess[bytes]:
        binary = shutil.which(self.name)
        if binary is None:
            raise FileNotFoundError(f"binaire introuvable : {self.name}")
        logger.debug("execution externe : %s %s", binary, args)
        return subprocess.run(
            [binary, *args],
            check=False,
            capture_output=True,
            timeout=timeout,
        )
