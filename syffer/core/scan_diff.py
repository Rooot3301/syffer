"""Comparaison de deux scans du même type."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable

from syffer.core.models import Change, Host, NmapHost, NmapPort, NmapScan, ScanDiff, ScanResult

HOST_ADDED = "machine apparue"
HOST_REMOVED = "machine disparue"
MAC_CHANGED = "MAC changée"
PORT_OPENED = "port ouvert"
PORT_CLOSED = "port fermé"
SERVICE_CHANGED = "service changé"


def _ip_key(ip: str) -> tuple[int, int]:
    address = ipaddress.ip_address(ip)
    return address.version, int(address)


def _covers(spec: str | None) -> Callable[[int], bool]:
    """Indique si un port fait partie de ceux scannés. Sans information : oui."""
    if not spec:
        return lambda port: True
    ranges = []
    for chunk in spec.split(","):
        low, _, high = chunk.partition("-")
        ranges.append((int(low), int(high or low)))
    return lambda port: any(low <= port <= high for low, high in ranges)


def _describe(port: NmapPort) -> str:
    details = " ".join(filter(None, [port.service, port.product, port.version]))
    return f"{port.port}/{port.proto} {details}".strip()


def _open_ports(host: NmapHost) -> dict[tuple[int, str], NmapPort]:
    return {(p.port, p.proto): p for p in host.ports if p.state == "open"}


def _diff_arp(old: ScanResult, new: ScanResult) -> list[Change]:
    def describe(host: Host) -> str:
        return f"{host.mac} {host.vendor or ''}".strip()

    before = {h.ip: h for h in old.hosts}
    after = {h.ip: h for h in new.hosts}
    changes = []
    for ip in sorted(before.keys() | after.keys(), key=_ip_key):
        if ip not in before:
            changes.append(Change(HOST_ADDED, ip, describe(after[ip])))
        elif ip not in after:
            changes.append(Change(HOST_REMOVED, ip, describe(before[ip])))
        elif before[ip].mac.lower() != after[ip].mac.lower():
            changes.append(Change(MAC_CHANGED, ip, f"{describe(before[ip])} → {describe(after[ip])}"))
    return changes


def _diff_nmap(old: NmapScan, new: NmapScan) -> list[Change]:
    before = {h.ip: h for h in old.hosts if h.state == "up"}
    after = {h.ip: h for h in new.hosts if h.state == "up"}
    old_covers, new_covers = _covers(old.scanned_ports), _covers(new.scanned_ports)

    changes = []
    for ip in sorted(before.keys() | after.keys(), key=_ip_key):
        if ip not in before:
            ports = ", ".join(_describe(p) for p in _open_ports(after[ip]).values())
            changes.append(Change(HOST_ADDED, ip, ports or "aucun port ouvert"))
            continue
        if ip not in after:
            changes.append(Change(HOST_REMOVED, ip, before[ip].hostname or ""))
            continue
        old_ports, new_ports = _open_ports(before[ip]), _open_ports(after[ip])
        for key in sorted(old_ports.keys() | new_ports.keys()):
            was, now = old_ports.get(key), new_ports.get(key)
            if was is None and now is not None:
                if old_covers(key[0]):
                    changes.append(Change(PORT_OPENED, ip, _describe(now)))
            elif now is None and was is not None:
                if new_covers(key[0]):
                    changes.append(Change(PORT_CLOSED, ip, _describe(was)))
            elif was is not None and now is not None and was.product and now.product:
                if (was.product, was.version) != (now.product, now.version):
                    changes.append(Change(SERVICE_CHANGED, ip, f"{_describe(was)} → {_describe(now)}"))
    return changes


def compare(old: NmapScan | ScanResult, new: NmapScan | ScanResult, old_name: str, new_name: str) -> ScanDiff:
    """Liste ce qui a changé entre deux scans."""
    warnings = []
    if isinstance(old, ScanResult) and isinstance(new, ScanResult):
        changes = _diff_arp(old, new)
        targets = (old.cidr, new.cidr)
    elif isinstance(old, NmapScan) and isinstance(new, NmapScan):
        changes = _diff_nmap(old, new)
        targets = (old.target, new.target)
        if old.scanned_ports != new.scanned_ports:
            warnings.append("Ports scannés différents : seuls les ports communs sont comparés.")
    else:
        raise ValueError("impossible de comparer un scan ARP et un scan nmap")
    if targets[0] != targets[1]:
        warnings.append(f"Cibles différentes : {targets[0]} et {targets[1]}.")
    return ScanDiff(old=old_name, new=new_name, changes=tuple(changes), warnings=tuple(warnings))
