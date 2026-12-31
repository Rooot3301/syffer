"""Commandes directes, pour utiliser Syffer sans le menu."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path

from syffer import __version__, config
from syffer.cli import display
from syffer.cli.exporting import save_arp_scan
from syffer.core import geolocation, network_info, network_scan, nmap_tool, packet_capture, scan_diff
from syffer.core.port_scan import port_scan
from syffer.reports.exporter import FORMATS, render, write_report
from syffer.reports.formatters import Result
from syffer.reports.loader import load_scan


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("doit être supérieur à 0")
    return number


def _report_path(value: str) -> Path:
    path = Path(value)
    if path.suffix.lstrip(".").lower() not in FORMATS:
        raise argparse.ArgumentTypeError(f"extension attendue : {', '.join(FORMATS)}")
    return path


def _scan(args: argparse.Namespace) -> Result:
    with display.status("Scan ARP en cours"):
        result = network_scan.arp_scan(args.reseau, timeout=args.timeout)
    save_arp_scan(result)
    return result


def _nmap(args: argparse.Namespace) -> Result:
    profile = nmap_tool.PROFILES[args.profile]
    if args.no_ping and "-Pn" not in profile.flags:
        profile = replace(profile, flags=(*profile.flags, "-Pn"))
    with display.scan_progress(args.cible) as on_progress:
        return port_scan(
            args.cible, profile, ports=args.ports, banner=args.banner, cves=args.cve, on_progress=on_progress
        )


def _capture(args: argparse.Namespace) -> Result:
    with display.status("Capture en cours"):
        result, _raw = packet_capture.capture(
            count=args.count, bpf_filter=args.filter, iface=args.interface, timeout=args.timeout
        )
    return result


def _info(args: argparse.Namespace) -> Result:
    return network_info.get_network_info()


def _geo(args: argparse.Namespace) -> Result:
    return geolocation.lookup(args.ip)


def _diff(args: argparse.Namespace) -> Result:
    return scan_diff.compare(load_scan(args.avant), load_scan(args.apres), args.avant.name, args.apres.name)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="syffer", description="Reconnaissance réseau. Sans commande, ouvre le menu interactif."
    )
    parser.add_argument("--version", action="version", version=f"syffer {__version__}")
    commands = parser.add_subparsers(title="commandes", metavar="")

    common = argparse.ArgumentParser(add_help=False)
    output = common.add_argument_group("sortie")
    formats = output.add_mutually_exclusive_group()
    formats.add_argument("--json", dest="fmt", action="store_const", const="json", help="affiche du JSON")
    formats.add_argument("--csv", dest="fmt", action="store_const", const="csv", help="affiche du CSV")
    output.add_argument(
        "-o", "--output", type=_report_path, metavar="FICHIER",
        help=f"écrit un rapport, au format de l'extension ({', '.join(FORMATS)})",
    )
    output.add_argument("-v", "--verbose", action="store_true", help="affiche les logs détaillés")

    def add(name: str, func, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text, parents=[common])
        command.set_defaults(func=func)
        return command

    scan = add("scan", _scan, "liste les machines d'un réseau local (ARP)")
    scan.add_argument("reseau", help="réseau à scanner, ex : 192.168.1.0/24")
    scan.add_argument("-t", "--timeout", type=_positive_int, default=config.DEFAULT_ARP_TIMEOUT, metavar="S",
                      help="attente des réponses en secondes (défaut : %(default)s)")

    nmap = add("nmap", _nmap, "scanne les ports et services d'une cible")
    nmap.add_argument("cible", help="IP, réseau ou nom")
    nmap.add_argument("-p", "--ports", help="ports à scanner, ex : 22,80,1000-2000")
    nmap.add_argument("--profile", choices=nmap_tool.PROFILES, default="quick", help="défaut : %(default)s")
    nmap.add_argument("--banner", action="store_true", help="lit les bannières des ports ouverts")
    nmap.add_argument("--cve", action="store_true",
                      help="cherche les CVE des versions trouvées (profils service et aggressive)")
    nmap.add_argument("--no-ping", action="store_true", help="scanne même si la cible ne répond pas au ping")

    capture = add("capture", _capture, "capture des paquets dans un fichier pcap")
    capture.add_argument("-n", "--count", type=_positive_int, default=config.DEFAULT_CAPTURE_COUNT, metavar="N",
                         help="nombre de paquets (défaut : %(default)s)")
    capture.add_argument("-t", "--timeout", type=_positive_int, default=config.DEFAULT_CAPTURE_TIMEOUT, metavar="S",
                         help="durée maximale en secondes (défaut : %(default)s)")
    capture.add_argument("-i", "--interface", help="interface à écouter")
    capture.add_argument("-f", "--filter", metavar="BPF", help="filtre BPF, ex : 'tcp port 443'")

    add("info", _info, "affiche la configuration réseau de la machine")

    geo = add("geo", _geo, "géolocalise une IP publique")
    geo.add_argument("ip")

    diff = add("diff", _diff, "compare deux scans enregistrés")
    diff.add_argument("avant", type=Path, help="scan de référence (.xml ou .json)")
    diff.add_argument("apres", type=Path, help="scan plus récent (.xml ou .json)")
    return parser


def run(args: argparse.Namespace) -> int:
    result = args.func(args)
    if args.fmt:
        print(render(result, args.fmt).rstrip("\n"))
    elif args.output is None:
        display.render(result)
    if args.output is not None:
        display.success(f"rapport écrit : {write_report(result, args.output)}")
    return 0
