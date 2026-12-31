"""Recherche des CVE connues pour les versions détectées (API publique du NVD)."""

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import replace
from typing import Any

import requests

from syffer import config
from syffer.core.models import Cve, NmapHost, NmapPort, NmapScan

logger = logging.getLogger(__name__)

_CPE_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


class CveError(RuntimeError):
    """Le NVD n'a pas pu répondre."""


def to_cpe23(cpe: str) -> str | None:
    """Convertit un CPE de nmap au format 2.3. None si la version est absente.

    Sans version, le NVD renverrait toutes les CVE du produit.
    """
    parts = cpe.removeprefix("cpe:/").split(":")
    if not cpe.startswith("cpe:/") or len(parts) < 4:
        return None
    parts = [p or "*" for p in parts[:5]]
    if not all(p == "*" or _CPE_PART_RE.match(p) for p in parts) or parts[3] in ("*", "-"):
        return None
    return ":".join(["cpe", "2.3", *parts, *["*"] * (11 - len(parts))])


def _parse_cve(raw: dict[str, Any]) -> Cve:
    score, severity = None, None
    for name in _METRICS:
        metrics = raw.get("metrics", {}).get(name)
        if metrics:
            metric = next((m for m in metrics if m.get("type") == "Primary"), metrics[0])
            score = metric["cvssData"].get("baseScore")
            severity = metric["cvssData"].get("baseSeverity") or metric.get("baseSeverity")
            break
    summary = next((d["value"] for d in raw.get("descriptions", []) if d.get("lang") == "en"), "")
    return Cve(id=raw["id"], score=score, severity=severity, summary=" ".join(summary.split()))


def lookup(cpe23: str) -> tuple[Cve, ...]:
    """Renvoie les CVE d'un CPE 2.3, de la plus grave à la moins grave."""
    # isVulnerable écarte les CVE où le produit n'est que mentionné.
    url = f"{config.NVD_API_URL}?cpeName={cpe23}&isVulnerable&noRejected"
    api_key = os.environ.get("NVD_API_KEY")
    try:
        response = requests.get(
            url, headers={"apiKey": api_key} if api_key else None, timeout=config.NVD_TIMEOUT
        )
        response.raise_for_status()
        cves = [_parse_cve(v["cve"]) for v in response.json()["vulnerabilities"]]
    except (requests.RequestException, KeyError, ValueError) as exc:
        raise CveError(f"recherche CVE impossible pour {cpe23} : {exc}") from exc
    return tuple(sorted(cves, key=lambda c: (-(c.score or 0), c.id)))


def enrich(scan: NmapScan) -> NmapScan:
    """Ajoute les CVE connues à chaque port ouvert dont la version est identifiée."""
    results: dict[str, tuple[Cve, ...] | None] = {}
    # Limites du NVD : 5 requêtes par 30 s sans clé, 50 avec.
    pause = 0.6 if os.environ.get("NVD_API_KEY") else 6.0

    def cached(cpe23: str) -> tuple[Cve, ...] | None:
        if cpe23 not in results:
            if results:
                time.sleep(pause)
            try:
                results[cpe23] = lookup(cpe23)
            except CveError as exc:
                logger.warning("%s", exc)
                results[cpe23] = None
        return results[cpe23]

    def enrich_port(port: NmapPort) -> NmapPort:
        cpes = [c for c in map(to_cpe23, port.cpes) if c is not None]
        if port.state != "open" or not cpes:
            return port
        found = [cached(c) for c in cpes]
        if any(f is None for f in found):
            return port
        unique = {c.id: c for group in found if group for c in group}
        return replace(port, cves=tuple(sorted(unique.values(), key=lambda c: (-(c.score or 0), c.id))))

    def enrich_host(host: NmapHost) -> NmapHost:
        return replace(host, ports=tuple(enrich_port(p) for p in host.ports))

    return replace(scan, hosts=tuple(enrich_host(h) for h in scan.hosts))
