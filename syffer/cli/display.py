"""Affichage des résultats et des messages."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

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
from syffer.core.nmap_tool import ProgressCallback
from syffer.reports.formatters import Result

# Les messages vont sur stderr pour laisser stdout aux résultats (syffer ... --json | jq).
_console = Console()
_messages = Console(stderr=True)

_MAX_BANNER_LEN = 40
_MAX_CVES = 5

_BANNER = r"""
 ▄▄▄▄▄  ▄     ▄  ▄▄▄▄▄▄  ▄▄▄▄▄▄  ▄▄▄▄▄▄  ▄▄▄▄▄
 █      █     █  █       █       █       █    █
 █▄▄▄▄  █▄▄▄▄▄█  █▄▄▄▄▄  █▄▄▄▄▄  █▄▄▄▄▄  █▄▄▄▄█
      █  █   █   █       █       █       █   █
 ▄▄▄▄▄█  █   █   █       █       █▄▄▄▄▄  █    █
"""


def _safe(value: object) -> str:
    """Neutralise un texte externe (balisage rich, séquences de contrôle)."""
    text = "".join(c for c in str(value) if c.isprintable() or c in "\n\t")
    return escape(text)


def _count(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number == 1 else plural}"


def short_path(path: Path) -> str:
    """Chemin relatif au dossier courant quand c'est possible."""
    try:
        return str(path.relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def banner() -> None:
    _console.print(Panel.fit(_BANNER, style="bold cyan", subtitle="reconnaissance réseau"))


def error(msg: str) -> None:
    _messages.print(f"[bold red]Erreur :[/bold red] {_safe(msg)}")


def success(msg: str) -> None:
    _messages.print(f"[green]{_safe(msg)}[/green]")


def status(msg: str) -> AbstractContextManager[Any]:
    return _messages.status(f"{msg} (Ctrl+C pour arrêter)")


@contextmanager
def scan_progress(target: str) -> Iterator[ProgressCallback]:
    """Barre de progression alimentée par les étapes de nmap."""
    columns = (
        TextColumn("{task.description}"), BarColumn(), TextColumn("{task.fields[percent]}"), TimeElapsedColumn(),
    )
    with Progress(*columns, console=_messages, transient=True) as progress:
        task = progress.add_task(f"Scan de {_safe(target)}", total=None, percent="")

        def update(phase: str, percent: float) -> None:
            progress.update(
                task, description=_safe(phase), total=100, completed=percent, percent=f"{percent:.0f} %"
            )

        yield update


def render(result: Result) -> None:
    """Affiche un résultat, quel que soit son type."""
    if isinstance(result, ScanResult):
        render_scan(result)
    elif isinstance(result, CaptureResult):
        render_capture(result)
    elif isinstance(result, NetworkInfo):
        render_info(result)
    elif isinstance(result, GeoInfo):
        render_geo(result)
    elif isinstance(result, NmapScan):
        render_nmap_scan(result)
    else:
        render_diff(result)


def render_scan(result: ScanResult) -> None:
    if not result.hosts:
        _console.print(f"Aucune machine trouvée sur {result.cidr}.")
        return
    table = Table(title=f"{_count(len(result.hosts), 'machine', 'machines')} sur {result.cidr}")
    table.add_column("IP", style="cyan")
    table.add_column("MAC")
    table.add_column("Fabricant")
    for host in result.hosts:
        table.add_row(host.ip, host.mac, _safe(host.vendor or "-"))
    _console.print(table)


def render_capture(result: CaptureResult) -> None:
    if not result.packets:
        _console.print("Aucun paquet capturé. Vérifiez l'interface et le filtre.")
        return
    table = Table(title=_count(len(result.packets), "paquet capturé", "paquets capturés"))
    table.add_column("N°", justify="right", style="cyan")
    table.add_column("Résumé")
    table.add_column("Octets", justify="right")
    for p in result.packets:
        table.add_row(str(p.index), _safe(p.summary), str(p.length))
    _console.print(table)
    _console.print(f"Fichier : {_safe(short_path(result.pcap_path))}")


def render_info(info: NetworkInfo) -> None:
    _console.print(f"[bold]Hostname[/bold]   {_safe(info.hostname)}")
    _console.print(f"[bold]IP locale[/bold]  {info.local_ip or '-'}")
    _console.print(f"[bold]Passerelle[/bold] {info.default_gateway or '-'}")
    table = Table(title="Interfaces")
    table.add_column("Nom")
    table.add_column("État")
    table.add_column("MAC")
    table.add_column("MTU", justify="right")
    table.add_column("Adresses")
    for iface in info.interfaces:
        state = "[green]active[/green]" if iface.is_up else "[dim]inactive[/dim]"
        addresses = "\n".join(a.address for a in iface.addresses)
        table.add_row(_safe(iface.name), state, iface.mac or "-", str(iface.mtu or "-"), _safe(addresses or "-"))
    _console.print(table)


def render_geo(info: GeoInfo) -> None:
    table = Table(title=f"Géolocalisation de {info.ip}", show_header=False)
    table.add_column(style="bold")
    table.add_column()
    for label, value in [
        ("Pays", info.country),
        ("Région", info.region),
        ("Ville", info.city),
        ("Latitude", info.lat),
        ("Longitude", info.lon),
        ("FAI", info.isp),
    ]:
        table.add_row(label, _safe(value) if value is not None else "-")
    _console.print(table)


def render_packet_details(packet: Any) -> None:
    _console.print(Panel(_safe(packet.show(dump=True)), title="Détails du paquet", border_style="cyan"))


def render_diff(diff: ScanDiff) -> None:
    for warning in diff.warnings:
        _console.print(f"[yellow]Attention :[/yellow] {_safe(warning)}")
    if not diff.changes:
        _console.print("Aucun changement entre les deux scans.")
        return
    table = Table(
        title=_count(len(diff.changes), "changement", "changements"),
        caption=f"{_safe(diff.old)} → {_safe(diff.new)}",
    )
    table.add_column("Machine", style="cyan")
    table.add_column("Changement")
    table.add_column("Détail")
    for change in diff.changes:
        table.add_row(change.host, change.kind, _safe(change.detail))
    _console.print(table)


def _render_script(script: NmapScript, port: NmapPort | None = None) -> None:
    title = _safe(script.id)
    if port is not None:
        title = f"{port.port}/{port.proto} {title}"
    _console.print(Panel(_safe(script.output.strip()), title=title, title_align="left", border_style="dim"))


def _render_cves(port: NmapPort) -> None:
    if port.cves is None:
        return
    name = _safe(" ".join(filter(None, [port.product, port.version])) or port.service or "service inconnu")
    if not port.cves:
        # Le NVD range parfois un produit sous un autre nom que nmap.
        _console.print(f"Port {port.port}, {name} : aucune CVE trouvée, ce qui ne prouve pas qu'il n'y en a pas.")
        return
    count = _count(len(port.cves), "CVE possible", "CVE possibles")
    table = Table(title=f"Port {port.port}, {name} : {count}", expand=True)
    table.add_column("CVE", style="cyan", no_wrap=True, min_width=14)
    table.add_column("Score", justify="right", min_width=5)
    table.add_column("Description", no_wrap=True, overflow="ellipsis", ratio=1)
    for cve in port.cves[:_MAX_CVES]:
        table.add_row(cve.id, str(cve.score if cve.score is not None else "-"), _safe(cve.summary))
    _console.print(table)
    if len(port.cves) > _MAX_CVES:
        _console.print(f"[dim]Les {_MAX_CVES} plus graves. La liste complète est dans les exports.[/dim]")


def render_nmap_scan(scan: NmapScan) -> None:
    _console.print(
        f"[bold]{_safe(scan.target)}[/bold]  profil {_safe(scan.profile)}, "
        f"nmap {scan.nmap_version or '?'}, {scan.duration_s:.1f} s"
    )
    hosts = [h for h in scan.hosts if h.state == "up"]
    if not hosts:
        _console.print("Aucune machine n'a répondu. Si la cible bloque le ping, essayez l'option --no-ping.")

    for host in hosts:
        title = f"{host.ip} ({_safe(host.hostname)})" if host.hostname else host.ip
        if host.os_guess:
            accuracy = f" ({host.os_accuracy} %)" if host.os_accuracy is not None else ""
            title += f"\nSystème probable : {_safe(host.os_guess)}{accuracy}"
        if host.ports:
            table = Table(title=title)
            table.add_column("Port", justify="right", style="cyan")
            table.add_column("État")
            table.add_column("Service")
            table.add_column("Version")
            table.add_column("Bannière")
            for p in host.ports:
                style = "green" if p.state == "open" else "dim"
                version = " ".join(filter(None, [p.product, p.version]))
                table.add_row(
                    f"{p.port}/{p.proto}",
                    f"[{style}]{p.state}[/{style}]",
                    _safe(p.service or "-"),
                    _safe(version or "-"),
                    _safe((p.banner or "-")[:_MAX_BANNER_LEN]),
                )
            _console.print(table)
        else:
            _console.print(f"{title} : aucun port ouvert trouvé")

        for port in host.ports:
            for script in port.scripts:
                _render_script(script, port)
        for script in host.scripts:
            _render_script(script)
        for port in host.ports:
            _render_cves(port)

    if any(p.cves for h in hosts for p in h.ports):
        _console.print(
            "[yellow]CVE à vérifier :[/yellow] elles sont déduites du numéro de version. "
            "Les distributions corrigent souvent une faille sans le changer."
        )
    if scan.xml_path is not None:
        _console.print(f"[dim]XML : {_safe(short_path(scan.xml_path))}[/dim]")
