"""Lancement du binaire nmap."""

from __future__ import annotations

import re
import shutil
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

NMAP_MISSING = "nmap est requis : https://nmap.org/download.html"

ProgressCallback = Callable[[str, float], None]

_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9:][A-Za-z0-9.:/-]*$")
_PROGRESS_RE = re.compile(r"^(.+?) Timing: About ([0-9.]+)% done")
_PORT_FLAGS = ("-F", "-p-")


@dataclass(frozen=True, slots=True)
class NmapProfile:
    name: str
    flags: tuple[str, ...]
    timeout: int


QUICK = NmapProfile("Quick", ("-T4", "-F"), 300)
FULL_TCP = NmapProfile("Full TCP", ("-T4", "-p-"), 3600)
SERVICE_VERSION = NmapProfile("Service + version", ("-T4", "-sV"), 900)
OS_DETECTION = NmapProfile("OS detection", ("-T4", "-O", "-Pn"), 900)
AGGRESSIVE = NmapProfile("Aggressive", ("-T4", "-A"), 1800)
CUSTOM = NmapProfile("Custom", ("-T4",), 3600)

PROFILES: dict[str, NmapProfile] = {
    "quick": QUICK,
    "full": FULL_TCP,
    "service": SERVICE_VERSION,
    "os": OS_DETECTION,
    "aggressive": AGGRESSIVE,
}


def is_available() -> bool:
    return shutil.which("nmap") is not None


def build_args(target: str, profile: NmapProfile, xml_path: Path, ports: str | None = None) -> list[str]:
    """Construit les arguments de nmap (sans le binaire)."""
    if not _SAFE_TARGET_RE.match(target):
        raise ValueError(f"cible refusée : {target!r}")
    flags = list(profile.flags)
    if ports is not None:
        # nmap refuse -F ou -p- combinés à une liste de ports.
        flags = [f for f in flags if f not in _PORT_FLAGS] + ["-p", ports]
    if ":" in target:
        flags.append("-6")
    return [*flags, "--stats-every", "1s", "-oX", str(xml_path), target]


def run_scan(
    target: str,
    profile: NmapProfile,
    xml_path: Path,
    ports: str | None = None,
    on_progress: ProgressCallback | None = None,
) -> None:
    """Lance nmap et écrit le résultat XML dans `xml_path`.

    `on_progress` reçoit la phase en cours et son pourcentage. nmap est
    arrêté si le délai du profil est dépassé ou si l'appel est interrompu.
    """
    binary = shutil.which("nmap")
    if binary is None:
        raise FileNotFoundError(NMAP_MISSING)
    args = [binary, *build_args(target, profile, xml_path, ports)]

    last_lines: deque[str] = deque(maxlen=10)

    def read_output() -> None:
        assert process.stdout is not None
        for raw in process.stdout:
            line = raw.decode("utf-8", errors="replace").strip()
            match = _PROGRESS_RE.match(line)
            if match and on_progress is not None:
                on_progress(match.group(1), float(match.group(2)))
            elif line:
                last_lines.append(line)

    process = subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    deadline = time.monotonic() + profile.timeout
    try:
        while process.poll() is None:
            if time.monotonic() > deadline:
                raise subprocess.TimeoutExpired("nmap", profile.timeout)
            time.sleep(0.05)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        reader.join(timeout=5)

    output = "\n".join(last_lines)
    if process.returncode != 0:
        raise RuntimeError(f"nmap a échoué (code {process.returncode}) : {output[-500:]}")
    if "Failed to resolve" in output:
        raise RuntimeError(f"nom introuvable : {target}")
