"""Rapport HTML autonome (un seul fichier, sans script ni ressource externe)."""

from __future__ import annotations

from datetime import datetime
from html import escape

from syffer import __version__
from syffer.core.models import CaptureResult, GeoInfo, NetworkInfo, NmapHost, NmapScan, ScanDiff, ScanResult
from syffer.reports.formatters import Result

_STYLE = """
:root { --bg: #fff; --text: #1c2024; --muted: #60676f; --line: #dfe3e7; --head: #f5f7f8; --accent: #0b6e7f; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #14171a; --text: #e6e9eb; --muted: #98a1a9; --line: #2c3237; --head: #1c2125; --accent: #5cc4d6; }
}
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 1100px; padding: 40px 24px; background: var(--bg); color: var(--text);
  font: 15px/1.5 system-ui, "Segoe UI", sans-serif; }
h1 { margin: 0 0 16px; font-size: 26px; }
h2 { margin: 36px 0 10px; font-size: 18px; }
h3 { margin: 24px 0 8px; font-size: 15px; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 20px; margin: 0; }
dt { color: var(--muted); }
dd { margin: 0; overflow-wrap: anywhere; }
.table { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 8px 12px 8px 0; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
td { overflow-wrap: anywhere; }
td:first-child { white-space: nowrap; font-variant-numeric: tabular-nums; }
pre { margin: 0; padding: 12px; background: var(--head); overflow-x: auto; font: 13px/1.5 Consolas, monospace; }
a { color: var(--accent); }
footer { margin-top: 40px; color: var(--muted); font-size: 13px; }
"""

_CVE_NOTE = (
    "Correspondances trouvées à partir du numéro de version. À vérifier : les distributions "
    "corrigent souvent une faille sans changer ce numéro."
)


def _facts(facts: list[tuple[str, object]]) -> str:
    items = "".join(
        f"<dt>{escape(label)}</dt><dd>{escape(str(value)) if value is not None else '-'}</dd>"
        for label, value in facts
    )
    return f"<dl>{items}</dl>"


def _table(headers: list[str], rows: list[list[object]]) -> str:
    if not rows:
        return "<p>Aucun résultat.</p>"
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(str(v)) if v not in (None, '') else '-'}</td>" for v in row) + "</tr>"
        for row in rows
    )
    return f'<div class="table"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _nmap_host(host: NmapHost) -> str:
    name = f"{host.ip} ({host.hostname})" if host.hostname else host.ip
    parts = [f"<h2>{escape(name)}</h2>"]
    if host.os_guess:
        accuracy = f" ({host.os_accuracy} %)" if host.os_accuracy is not None else ""
        parts.append(f"<p>Système probable : {escape(host.os_guess)}{accuracy}</p>")
    parts.append(_table(
        ["Port", "État", "Service", "Version", "Bannière"],
        [
            [f"{p.port}/{p.proto}", p.state, p.service, " ".join(filter(None, [p.product, p.version])), p.banner]
            for p in host.ports
        ],
    ))
    for port in host.ports:
        if port.cves:
            rows = "".join(
                f'<tr><td><a href="{escape(c.url)}">{escape(c.id)}</a></td>'
                f"<td>{c.score if c.score is not None else '-'}</td><td>{escape(c.summary)}</td></tr>"
                for c in port.cves
            )
            parts.append(
                f"<h3>Port {port.port} : CVE possibles ({len(port.cves)})</h3><p>{_CVE_NOTE}</p>"
                '<div class="table"><table><thead><tr><th>CVE</th><th>Score</th><th>Description</th></tr></thead>'
                f"<tbody>{rows}</tbody></table></div>"
            )
        elif port.cves is not None:
            parts.append(
                f"<h3>Port {port.port} : aucune CVE trouvée</h3>"
                "<p>Cela ne prouve pas qu'il n'y en a pas : le produit peut être référencé sous un autre nom.</p>"
            )
        for script in port.scripts:
            title = f"Port {port.port} : {script.id}"
            parts.append(f"<h3>{escape(title)}</h3><pre>{escape(script.output.strip())}</pre>")
    for script in host.scripts:
        parts.append(f"<h3>{escape(script.id)}</h3><pre>{escape(script.output.strip())}</pre>")
    return "".join(parts)


def _content(result: Result) -> tuple[str, str]:
    """Renvoie le titre et le corps du rapport."""
    if isinstance(result, NmapScan):
        started = datetime.fromtimestamp(result.started_at).strftime("%d/%m/%Y %H:%M")
        facts = _facts([
            ("Profil", result.profile), ("Date", started), ("Durée", f"{result.duration_s:.1f} s"),
            ("Version de nmap", result.nmap_version),
        ])
        hosts = "".join(_nmap_host(h) for h in result.hosts) or "<p>Aucune machine n'a répondu.</p>"
        return f"Scan de {result.target}", facts + hosts

    if isinstance(result, ScanResult):
        started = datetime.fromtimestamp(result.started_at).strftime("%d/%m/%Y %H:%M")
        facts = _facts([("Date", started), ("Machines", len(result.hosts))])
        rows: list[list[object]] = [[h.ip, h.mac, h.vendor] for h in result.hosts]
        return f"Machines du réseau {result.cidr}", facts + _table(["IP", "MAC", "Fabricant"], rows)

    if isinstance(result, CaptureResult):
        facts = _facts([
            ("Interface", result.iface or "défaut"), ("Filtre", result.bpf_filter or "aucun"),
            ("Paquets", len(result.packets)), ("Fichier", result.pcap_path.name),
        ])
        rows = [[p.index, p.summary, p.length] for p in result.packets]
        return "Capture de paquets", facts + _table(["N°", "Résumé", "Octets"], rows)

    if isinstance(result, NetworkInfo):
        facts = _facts([
            ("Hostname", result.hostname), ("IP locale", result.local_ip), ("Passerelle", result.default_gateway),
        ])
        rows = [
            [i.name, "active" if i.is_up else "inactive", i.mac, ", ".join(a.address for a in i.addresses)]
            for i in result.interfaces
        ]
        return "Informations réseau", facts + _table(["Interface", "État", "MAC", "Adresses"], rows)

    if isinstance(result, GeoInfo):
        return f"Géolocalisation de {result.ip}", _facts([
            ("Pays", result.country), ("Région", result.region), ("Ville", result.city),
            ("Latitude", result.lat), ("Longitude", result.lon), ("FAI", result.isp),
        ])

    if isinstance(result, ScanDiff):
        facts = _facts([("Avant", result.old), ("Après", result.new), ("Changements", len(result.changes))])
        warnings = "".join(f"<p>{escape(w)}</p>" for w in result.warnings)
        rows = [[c.host, c.kind, c.detail] for c in result.changes]
        return "Comparaison de deux scans", facts + warnings + _table(["Machine", "Changement", "Détail"], rows)

    raise TypeError(f"type de résultat non géré : {type(result).__name__}")


def to_html(result: Result) -> str:
    title, body = _content(result)
    return (
        '<!DOCTYPE html>\n<html lang="fr"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><h1>{escape(title)}</h1>{body}<footer>Généré par Syffer {__version__}</footer></body></html>\n"
    )
