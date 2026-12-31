"""Capture de paquets réseau avec filtres BPF."""

from __future__ import annotations

import logging
from typing import Any

from scapy.all import sniff, wrpcap  # type: ignore[import-untyped]
from scapy.error import Scapy_Exception  # type: ignore[import-untyped]

from syffer.core.models import CaptureResult, PacketSummary
from syffer.utils.paths import resolve_extract_dir, timestamped_name
from syffer.utils.validation import validate_bpf

logger = logging.getLogger(__name__)


def summarize_packet(index: int, packet: Any) -> PacketSummary:
    """Convertit un paquet scapy en PacketSummary sérialisable."""
    try:
        summary = packet.summary()
    except Exception:
        summary = repr(packet)
    src = getattr(packet, "src", None)
    dst = getattr(packet, "dst", None)
    protocol = type(packet).__name__
    try:
        length = len(packet)
    except Exception:
        length = 0
    timestamp = float(getattr(packet, "time", 0.0))
    return PacketSummary(
        index=index,
        timestamp=timestamp,
        summary=summary,
        src=src,
        dst=dst,
        protocol=protocol,
        length=length,
    )


def capture(
    count: int,
    bpf_filter: str | None = None,
    iface: str | None = None,
    timeout: int | None = None,
) -> tuple[CaptureResult, list[Any]]:
    """Capture `count` paquets (ou jusqu'à `timeout`s) avec filtre BPF optionnel.

    Retourne (CaptureResult, packets_raw). CaptureResult est sérialisable
    (utilisé par les exporters), packets_raw contient les objets scapy
    bruts (utilisés pour l'affichage détaillé en session).
    """
    if bpf_filter is not None:
        bpf_filter = validate_bpf(bpf_filter)
    logger.debug("capture: count=%d filter=%s iface=%s timeout=%s", count, bpf_filter, iface, timeout)
    try:
        packets = sniff(count=count, filter=bpf_filter, iface=iface, timeout=timeout)
    except Scapy_Exception as exc:
        raise ValueError(f"capture refusée : {exc}") from exc

    extract = resolve_extract_dir()
    pcap_path = extract / timestamped_name("capture", "pcap")
    wrpcap(str(pcap_path), packets)
    logger.info("pcap écrit : %s", pcap_path)

    summaries = tuple(summarize_packet(i, p) for i, p in enumerate(packets))
    result = CaptureResult(
        pcap_path=pcap_path,
        packets=summaries,
        bpf_filter=bpf_filter,
        iface=iface,
    )
    return result, list(packets)
