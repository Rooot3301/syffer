"""Scan de ports : nmap, puis bannières et CVE en option."""

from __future__ import annotations

import logging
import re
from dataclasses import replace

from syffer.core import cve, nmap_tool
from syffer.core.banner_grab import grab_banner
from syffer.core.models import NmapHost, NmapScan
from syffer.core.nmap_parser import parse_xml
from syffer.core.nmap_tool import NmapProfile, ProgressCallback
from syffer.utils.paths import resolve_extract_dir, timestamped_name
from syffer.utils.validation import validate_ports, validate_target

logger = logging.getLogger(__name__)

_MAX_SLUG_LEN = 80


def _enrich_with_banners(host: NmapHost) -> NmapHost:
    ports = tuple(
        replace(p, banner=grab_banner(host.ip, p.port)) if p.state == "open" and p.proto == "tcp" else p
        for p in host.ports
    )
    return replace(host, ports=ports)


def port_scan(
    target: str,
    profile: NmapProfile,
    ports: str | None = None,
    banner: bool = False,
    cves: bool = False,
    on_progress: ProgressCallback | None = None,
) -> NmapScan:
    """Scanne la cible. Le XML de nmap est conservé dans le dossier de sortie."""
    target = validate_target(target)
    if ports is not None:
        ports = validate_ports(ports)
    if not nmap_tool.is_available():
        raise FileNotFoundError(nmap_tool.NMAP_MISSING)

    slug = re.sub(r"[/:]", "-", target)[:_MAX_SLUG_LEN]
    xml_path = resolve_extract_dir() / timestamped_name(f"nmap-{slug}", "xml")
    try:
        nmap_tool.run_scan(target, profile, xml_path, ports=ports, on_progress=on_progress)
    except BaseException:
        # Un XML interrompu est illisible : ne pas le laisser parmi les vrais scans.
        xml_path.unlink(missing_ok=True)
        raise

    scan = replace(parse_xml(xml_path.read_bytes(), target=target, profile=profile.name), xml_path=xml_path)
    if banner:
        scan = replace(scan, hosts=tuple(_enrich_with_banners(h) for h in scan.hosts))
    if cves:
        scan = cve.enrich(scan)
    return scan
