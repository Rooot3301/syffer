"""Mise en forme des résultats en txt, json et csv."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict

from syffer.core.models import (
    CaptureResult,
    GeoInfo,
    NetworkInfo,
    NmapPort,
    NmapScan,
    NmapScript,
    ScanDiff,
    ScanResult,
)

Result = CaptureResult | ScanResult | NetworkInfo | GeoInfo | NmapScan | ScanDiff

_SEPARATOR = "-" * 60


def to_json(result: Result) -> str:
    return json.dumps(asdict(result), default=str, indent=2, ensure_ascii=False)


def _nmap_port_lines(port: NmapPort) -> list[str]:
    details = " ".join(filter(None, [port.service or "?", port.product, port.version]))
    banner = f" | {port.banner}" if port.banner else ""
    lines = [f"  {port.port}/{port.proto} {port.state:<8} {details}{banner}"]
    lines += [f"    [script:{s.id}] {s.output}" for s in port.scripts]
    for cve in port.cves or ():
        score = cve.score if cve.score is not None else "?"
        lines.append(f"    [{cve.id}] score {score} : {cve.summary}")
    return lines


def to_txt(result: Result) -> str:
    if isinstance(result, ScanResult):
        lines = [
            f"Scan ARP : {result.cidr}",
            f"Durée : {result.duration_s:.2f}s",
            f"Machines détectées : {len(result.hosts)}",
            _SEPARATOR,
        ]
        lines += [f"{h.ip:<18} {h.mac:<20} {h.vendor or '?'}" for h in result.hosts]

    elif isinstance(result, CaptureResult):
        lines = [
            f"Capture : {len(result.packets)} paquets",
            f"Interface : {result.iface or 'défaut'}",
            f"Filtre BPF : {result.bpf_filter or 'aucun'}",
            f"PCAP : {result.pcap_path}",
            _SEPARATOR,
        ]
        lines += [f"[{p.index}] {p.summary} ({p.length} octets)" for p in result.packets]

    elif isinstance(result, NetworkInfo):
        lines = [
            f"Hostname : {result.hostname}",
            f"IP locale : {result.local_ip or 'inconnue'}",
            f"Passerelle : {result.default_gateway or 'inconnue'}",
            _SEPARATOR,
        ]
        for iface in result.interfaces:
            state = "UP" if iface.is_up else "DOWN"
            lines.append(f"{iface.name} [{state}] MAC={iface.mac or '?'} MTU={iface.mtu or '?'}")
            lines += [f"    {a.family}: {a.address}" for a in iface.addresses]

    elif isinstance(result, GeoInfo):
        lines = [
            f"IP : {result.ip}",
            f"Pays : {result.country or '?'}",
            f"Ville : {result.city or '?'}",
            f"Région : {result.region or '?'}",
            f"Coordonnées : {result.lat}, {result.lon}",
            f"FAI : {result.isp or '?'}",
        ]

    elif isinstance(result, NmapScan):
        lines = [
            f"Scan nmap : {result.target}",
            f"Profil : {result.profile}",
            f"Version nmap : {result.nmap_version or '?'}",
            f"Durée : {result.duration_s:.2f}s",
            f"XML : {result.xml_path or '-'}",
            _SEPARATOR,
        ]
        for host in result.hosts:
            hostname = f" ({host.hostname})" if host.hostname else ""
            lines.append(f"Machine {host.ip}{hostname} [{host.state}]")
            if host.os_guess:
                accuracy = f" {host.os_accuracy}%" if host.os_accuracy is not None else ""
                lines.append(f"  OS : {host.os_guess}{accuracy}")
            for port in host.ports:
                lines += _nmap_port_lines(port)
            lines += [f"  [script:{s.id}] {s.output}" for s in host.scripts]

    elif isinstance(result, ScanDiff):
        lines = [f"Avant : {result.old}", f"Après : {result.new}"]
        lines += [f"Attention : {w}" for w in result.warnings]
        lines += [f"Changements : {len(result.changes)}", _SEPARATOR]
        lines += [f"{c.kind:<18} {c.host:<18} {c.detail}" for c in result.changes]

    else:
        raise TypeError(f"type de résultat non géré : {type(result).__name__}")

    return "\n".join(lines) + "\n"


def _join_scripts(scripts: tuple[NmapScript, ...]) -> str:
    return " | ".join(f"{s.id}: {s.output}" for s in scripts)


def _csv_rows(result: Result) -> tuple[list[str], list[list[object]]]:
    if isinstance(result, ScanResult):
        return ["ip", "mac", "vendor"], [[h.ip, h.mac, h.vendor] for h in result.hosts]

    if isinstance(result, CaptureResult):
        return (
            ["index", "timestamp", "summary", "src", "dst", "protocol", "length"],
            [[p.index, p.timestamp, p.summary, p.src, p.dst, p.protocol, p.length] for p in result.packets],
        )

    if isinstance(result, NetworkInfo):
        return (
            ["interface", "mac", "is_up", "mtu", "addresses"],
            [
                [i.name, i.mac, i.is_up, i.mtu, ";".join(f"{a.family}:{a.address}" for a in i.addresses)]
                for i in result.interfaces
            ],
        )

    if isinstance(result, GeoInfo):
        fields = ["ip", "country", "city", "region", "lat", "lon", "isp", "status"]
        return fields, [[getattr(result, f) for f in fields]]

    if isinstance(result, NmapScan):
        rows: list[list[object]] = []
        for host in result.hosts:
            start = [host.ip, host.hostname, host.os_guess, host.os_accuracy]
            end = [_join_scripts(host.scripts)]
            # Une machine sans port listé garde sa ligne.
            if not host.ports:
                rows.append([*start, *[None] * 9, *end])
            for p in host.ports:
                rows.append([
                    *start, p.port, p.proto, p.state, p.service, p.product, p.version, p.banner,
                    _join_scripts(p.scripts), " ".join(c.id for c in p.cves or ()), *end,
                ])
        return (
            [
                "host_ip", "hostname", "os_guess", "os_accuracy", "port", "proto", "state", "service",
                "product", "version", "banner", "scripts", "cves", "host_scripts",
            ],
            rows,
        )

    if isinstance(result, ScanDiff):
        return ["change", "host", "detail"], [[c.kind, c.host, c.detail] for c in result.changes]

    raise TypeError(f"type de résultat non géré : {type(result).__name__}")


def to_csv(result: Result) -> str:
    header, rows = _csv_rows(result)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(["" if value is None else value for value in row] for row in rows)
    return buffer.getvalue()
