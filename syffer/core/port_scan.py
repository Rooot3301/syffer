"""Orchestrateur : nmap + banner grabbing optionnel."""

from __future__ import annotations

import logging
import re
from dataclasses import replace

from syffer.core.banner_grab import grab_banner
from syffer.core.models import NmapHost, NmapScan
from syffer.core.nmap_parser import parse_xml
from syffer.core.nmap_tool import NmapProfile, NmapTool
from syffer.utils.paths import resolve_extract_dir, timestamped_name
from syffer.utils.validation import (
    safe_filename,
    validate_ports,
    validate_target,
)

logger = logging.getLogger(__name__)

_MAX_SLUG_LEN = 80


def _enrich_with_banners(host: NmapHost) -> NmapHost:
    ports = tuple(
        replace(p, banner=grab_banner(host.ip, p.port)) if p.state == "open" else p
        for p in host.ports
    )
    return replace(host, ports=ports)


def port_scan(
    target: str,
    profile: NmapProfile,
    profile_name: str,
    ports: str | None = None,
    banner: bool = False,
    timeout: int = 300,
) -> NmapScan:
    validated_target = validate_target(target)
    validated_ports = validate_ports(ports) if ports is not None else None

    tool = NmapTool()
    if not tool.available():
        raise FileNotFoundError("nmap requis : https://nmap.org/download.html")

    logger.info("nmap scan : target=%s profil=%s", validated_target, profile_name)
    xml_bytes = tool.run_scan(
        target=validated_target,
        profile=profile,
        ports=validated_ports,
        timeout=timeout,
    )

    slug = safe_filename(re.sub(r"[/:]", "-", validated_target)[:_MAX_SLUG_LEN])
    xml_path = resolve_extract_dir() / timestamped_name(f"nmap-{slug}", "xml")
    xml_path.write_bytes(xml_bytes)

    scan = parse_xml(xml_bytes, target=validated_target, profile=profile_name)

    hosts = tuple(_enrich_with_banners(h) for h in scan.hosts) if banner else scan.hosts
    return replace(scan, hosts=hosts, xml_path=xml_path)
