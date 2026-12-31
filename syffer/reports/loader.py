"""Relecture des scans enregistrés (XML de nmap ou export JSON)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from syffer.core.models import Cve, Host, NmapHost, NmapPort, NmapScan, NmapScript, ScanResult
from syffer.core.nmap_parser import parse_xml


def _scripts(items: list[dict[str, Any]]) -> tuple[NmapScript, ...]:
    return tuple(NmapScript(**s) for s in items)


def _port(data: dict[str, Any]) -> NmapPort:
    cves = data.get("cves")
    return NmapPort(**{
        **data,
        "scripts": _scripts(data.get("scripts", [])),
        "cpes": tuple(data.get("cpes", [])),
        "cves": None if cves is None else tuple(Cve(**c) for c in cves),
    })


def _nmap_host(data: dict[str, Any]) -> NmapHost:
    ports = tuple(_port(p) for p in data["ports"])
    return NmapHost(**{**data, "ports": ports, "scripts": _scripts(data["scripts"])})


def load_scan(path: Path) -> NmapScan | ScanResult:
    """Charge un scan ARP ou nmap. Lève ValueError si le fichier n'en est pas un."""
    if path.suffix.lower() == ".xml":
        return parse_xml(path.read_bytes())
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if "cidr" in data:
            return ScanResult(**{**data, "hosts": tuple(Host(**h) for h in data["hosts"])})
        hosts = tuple(_nmap_host(h) for h in data["hosts"])
        return NmapScan(**{**data, "hosts": hosts, "xml_path": None})
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{path.name} n'est pas un scan ARP ou nmap exporté par Syffer") from exc


def saved_scans(directory: Path) -> list[Path]:
    """Scans enregistrés automatiquement, du plus récent au plus ancien."""
    files = [*directory.glob("nmap-*.xml"), *directory.glob("arp-*.json")]
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)
