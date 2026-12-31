"""Actions du menu. Les erreurs attendues sont affichées par la boucle du menu."""

from __future__ import annotations

from syffer import config
from syffer.cli import display, prompts, submenu_nmap
from syffer.cli.exporting import offer_export, save_arp_scan
from syffer.cli.session import Session
from syffer.core import geolocation, network_info, network_scan, nmap_tool, packet_capture, scan_diff
from syffer.core.interfaces import list_interfaces
from syffer.reports.loader import load_scan, saved_scans
from syffer.utils import logging_setup
from syffer.utils.paths import resolve_extract_dir


def handle_capture(session: Session) -> None:
    iface = prompts.ask_interface(list_interfaces())
    count = prompts.ask_int("Nombre de paquets", default=config.DEFAULT_CAPTURE_COUNT)
    timeout = prompts.ask_int("Durée maximale en secondes", default=config.DEFAULT_CAPTURE_TIMEOUT)
    bpf = prompts.ask_bpf()
    with display.status("Capture en cours"):
        result, raw = packet_capture.capture(count=count, bpf_filter=bpf, iface=iface, timeout=timeout)

    session.captured_packets = raw
    display.render_capture(result)
    if raw:
        offer_export(result)


def handle_scan(session: Session) -> None:
    cidr = prompts.ask_cidr()
    with display.status("Scan ARP en cours"):
        result = network_scan.arp_scan(cidr, timeout=config.DEFAULT_ARP_TIMEOUT)
    save_arp_scan(result)
    display.render_scan(result)
    if not result.hosts:
        return
    offer_export(result)
    if nmap_tool.is_available():
        target = prompts.ask_host(result.hosts)
        if target is not None:
            submenu_nmap.run(session, target=target)


def handle_info(session: Session) -> None:
    info = network_info.get_network_info()
    display.render_info(info)
    offer_export(info)


def handle_geo(session: Session) -> None:
    info = geolocation.lookup(prompts.ask_ip())
    display.render_geo(info)
    offer_export(info)


def handle_packet_details(session: Session) -> None:
    if not session.captured_packets:
        display.error("aucun paquet en mémoire : lancez d'abord une capture")
        return
    last = len(session.captured_packets) - 1
    index = prompts.ask_int(f"Numéro du paquet (0 à {last})", default=0, minimum=0)
    if index > last:
        display.error(f"numéro hors limites (0 à {last})")
        return
    display.render_packet_details(session.captured_packets[index])


def handle_diff(session: Session) -> None:
    files = saved_scans(resolve_extract_dir())
    if len(files) < 2:
        display.error("il faut au moins deux scans enregistrés pour comparer")
        return
    new = prompts.ask_scan_file("Scan le plus récent", files)
    old = prompts.ask_scan_file("Scan de référence, plus ancien", [f for f in files if f != new])
    result = scan_diff.compare(load_scan(old), load_scan(new), old.name, new.name)
    display.render_diff(result)
    if result.changes:
        offer_export(result)


def handle_settings(session: Session) -> None:
    session.verbose = prompts.ask_confirm("Afficher les logs détaillés ?", default=session.verbose)
    logging_setup.configure(verbose=session.verbose)
    display.success(f"logs détaillés {'activés' if session.verbose else 'désactivés'}")
