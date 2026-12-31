"""Tests du rendu : les donnees venant du reseau ne doivent pas etre interpretees."""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from syffer.cli import display
from syffer.core.models import (
    Cve,
    Host,
    NmapHost,
    NmapPort,
    NmapScan,
    NmapScript,
    ScanResult,
)


@pytest.fixture()
def output(monkeypatch: pytest.MonkeyPatch) -> io.StringIO:
    buffer = io.StringIO()
    for name in ("_console", "_messages"):
        monkeypatch.setattr(display, name, Console(file=buffer, width=200))
    return buffer


def _scan(port: NmapPort, scripts: tuple[NmapScript, ...] = ()) -> NmapScan:
    host = NmapHost(
        ip="1.2.3.4", hostname=None, state="up", os_guess=None, os_accuracy=None,
        ports=(port,), scripts=scripts,
    )
    return NmapScan(
        target="1.2.3.4", profile="Quick", started_at=0.0, duration_s=0.0,
        hosts=(host,), nmap_version=None, xml_path=None,
    )


def _port(**kwargs) -> NmapPort:
    values = dict(
        port=80, proto="tcp", state="open", service=None, product=None,
        version=None, banner=None,
    )
    return NmapPort(**{**values, **kwargs})


def test_banner_with_markup_is_displayed_literally(output):
    display.render_nmap_scan(_scan(_port(banner="[/oops] hi")))
    assert "[/oops] hi" in output.getvalue()


def test_banner_control_characters_are_removed(output):
    display.render_nmap_scan(_scan(_port(banner="\x1b[2Jevil")))
    assert "\x1b" not in output.getvalue()
    assert "evil" in output.getvalue()


def test_script_outputs_are_displayed_literally(output):
    port = _port(scripts=(NmapScript(id="http-title", output="[/a] port"),))
    display.render_nmap_scan(_scan(port, (NmapScript(id="smb", output="[/b] host"),)))
    assert "http-title" in output.getvalue()
    assert "[/a] port" in output.getvalue()
    assert "[/b] host" in output.getvalue()


def test_error_message_is_displayed_literally(output):
    display.error("echec [/oops]")
    assert "echec [/oops]" in output.getvalue()


@pytest.mark.parametrize("width", [80, 200])
def test_cve_columns_stay_readable(monkeypatch, width):
    buffer = io.StringIO()
    monkeypatch.setattr(display, "_console", Console(file=buffer, width=width))
    cves = (Cve("CVE-2020-12345", 9.8, "CRITICAL", "Une description très longue. " * 20),)
    display.render_nmap_scan(_scan(_port(service="http", cves=cves)))
    assert "CVE-2020-12345" in buffer.getvalue()
    assert "9.8" in buffer.getvalue()
    assert "Port 80, http : 1 CVE possible\n" in "\n".join(x.strip() for x in buffer.getvalue().splitlines()) + "\n"


def test_no_cve_found_is_not_presented_as_safe(output):
    display.render_nmap_scan(_scan(_port(product="vsftpd", version="3.0.3", cves=())))
    assert "ne prouve pas" in output.getvalue()


def test_render_scan_without_vendor(output):
    host = Host(ip="10.0.0.2", mac="02:00:00:00:00:01", vendor=None)
    display.render_scan(ScanResult(cidr="10.0.0.0/24", started_at=0.0, duration_s=0.0, hosts=(host,)))
    assert "10.0.0.2" in output.getvalue()
