"""Tests du menu et de ses actions."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from syffer.cli import handlers, menu, submenu_nmap
from syffer.cli.session import Session
from syffer.core.models import CaptureResult, GeoInfo, Host, NmapHost, NmapScan, PacketSummary, ScanResult


def _answers(*values):
    return [MagicMock(ask=MagicMock(return_value=v)) for v in values]


@pytest.fixture(autouse=True)
def ui(mocker, tmp_extract_dir: Path):
    mocker.patch("syffer.cli.prompts.ask_export", return_value=None)
    return {
        name: mocker.patch(f"syffer.cli.display.{name}")
        for name in ("error", "render_scan", "render_nmap_scan", "render_geo", "render_capture", "render_diff",
                     "render_packet_details")
    }


def _nmap_result(state: str = "up") -> NmapScan:
    host = NmapHost("1.2.3.4", None, state, None, None, (), ())
    return NmapScan("1.2.3.4", "Quick", 0.0, 0.0, (host,), None, None)


@pytest.mark.parametrize("error", [PermissionError(), RuntimeError("panne"), KeyboardInterrupt()])
def test_menu_survives_errors(mocker, ui, error):
    mocker.patch("questionary.select", side_effect=_answers("Géolocaliser une IP publique", "Quitter"))
    mocker.patch("syffer.cli.prompts.ask_ip", side_effect=error)
    assert menu.run() == 0
    ui["error"].assert_called_once()


def test_geo(mocker, ui):
    geo = GeoInfo("8.8.8.8", "US", None, None, None, None, None, "success")
    mocker.patch("syffer.cli.prompts.ask_ip", return_value="8.8.8.8")
    mocker.patch("syffer.core.geolocation.lookup", return_value=geo)
    handlers.handle_geo(Session())
    ui["render_geo"].assert_called_once_with(geo)


def test_arp_scan_is_saved_and_leads_to_nmap(mocker, tmp_extract_dir: Path):
    result = ScanResult("10.0.0.0/24", 0.0, 0.1, (Host("10.0.0.7", "aa:bb", None),))
    mocker.patch("syffer.cli.prompts.ask_cidr", return_value="10.0.0.0/24")
    mocker.patch("syffer.core.network_scan.arp_scan", return_value=result)
    mocker.patch("syffer.core.nmap_tool.is_available", return_value=True)
    mocker.patch("syffer.cli.prompts.ask_host", return_value="10.0.0.7")
    nmap = mocker.patch("syffer.cli.submenu_nmap.run")

    session = Session()
    handlers.handle_scan(session)
    nmap.assert_called_once_with(session, target="10.0.0.7")
    assert len(list(tmp_extract_dir.glob("arp-10.0.0.0-24-*.json"))) == 1


def test_capture_passes_interface_and_duration(mocker, ui):
    packet = PacketSummary(0, 0.0, "TCP", None, None, None, 60)
    result = CaptureResult(Path("x.pcap"), (packet,), None, "eth0")
    mocker.patch("syffer.cli.prompts.ask_interface", return_value="eth0")
    mocker.patch("syffer.cli.prompts.ask_int", side_effect=[5, 30])
    mocker.patch("syffer.cli.prompts.ask_bpf", return_value=None)
    capture = mocker.patch("syffer.core.packet_capture.capture", return_value=(result, ["brut"]))

    session = Session()
    handlers.handle_capture(session)
    capture.assert_called_once_with(count=5, bpf_filter=None, iface="eth0", timeout=30)
    assert session.captured_packets == ["brut"]


def test_packet_details(mocker, ui):
    handlers.handle_packet_details(Session())
    ui["error"].assert_called_once()

    text = mocker.patch("questionary.text", return_value=_answers("0")[0])
    handlers.handle_packet_details(Session(captured_packets=["brut"]))
    assert text.call_args.kwargs["validate"]("0") is True
    ui["render_packet_details"].assert_called_once_with("brut")


def test_diff_needs_two_scans(ui):
    handlers.handle_diff(Session())
    ui["error"].assert_called_once()


def test_nmap_missing(mocker, ui):
    mocker.patch("syffer.core.nmap_tool.is_available", return_value=False)
    submenu_nmap.run(Session())
    ui["error"].assert_called_once()


def test_nmap_custom_profile(mocker):
    mocker.patch("syffer.core.nmap_tool.is_available", return_value=True)
    mocker.patch("questionary.select", side_effect=_answers("Personnalisé"))
    mocker.patch("questionary.checkbox", side_effect=_answers(["-sV", "-Pn"]))
    mocker.patch("syffer.cli.prompts.ask_ports", return_value="22,80")
    mocker.patch("syffer.cli.prompts.ask_confirm", side_effect=[False, True])
    scan = mocker.patch("syffer.cli.submenu_nmap.port_scan", return_value=_nmap_result())

    submenu_nmap.run(Session(), target="1.2.3.4")
    kwargs = scan.call_args.kwargs
    assert kwargs["profile"].flags == ("-T4", "-sV", "-Pn")
    assert (kwargs["target"], kwargs["ports"], kwargs["banner"], kwargs["cves"]) == ("1.2.3.4", "22,80", False, True)


def test_nmap_offers_to_skip_ping(mocker, ui):
    mocker.patch("syffer.core.nmap_tool.is_available", return_value=True)
    mocker.patch("questionary.select", side_effect=_answers("Rapide (100 ports courants)"))
    mocker.patch("syffer.cli.prompts.ask_confirm", side_effect=[False, True])
    up = _nmap_result()
    scan = mocker.patch("syffer.cli.submenu_nmap.port_scan", side_effect=[_nmap_result("down"), up])

    submenu_nmap.run(Session(), target="1.2.3.4")
    assert "-Pn" in scan.call_args.kwargs["profile"].flags
    ui["render_nmap_scan"].assert_called_once_with(up)
