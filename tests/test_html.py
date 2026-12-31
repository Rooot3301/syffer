"""Tests du rapport HTML."""

from __future__ import annotations

from pathlib import Path

import pytest

from syffer.core.models import (
    CaptureResult,
    Change,
    Cve,
    GeoInfo,
    Host,
    NetworkInfo,
    NmapHost,
    NmapPort,
    NmapScan,
    NmapScript,
    ScanDiff,
    ScanResult,
)
from syffer.reports.html import to_html

_EVIL = "<script>alert(1)</script>"


def _nmap() -> NmapScan:
    port = NmapPort(
        80, "tcp", "open", "http", _EVIL, "1.0", _EVIL, (NmapScript("http-title", _EVIL),),
        cves=(Cve("CVE-2020-0001", 9.8, "CRITICAL", _EVIL),),
    )
    host = NmapHost("1.2.3.4", _EVIL, "up", _EVIL, 90, (port,), (NmapScript("smb", _EVIL),))
    return NmapScan("1.2.3.4", "Service", 0.0, 1.0, (host,), "7.94", None)


def test_network_data_is_escaped():
    html = to_html(_nmap())
    assert "<script" not in html
    assert html.count("&lt;script&gt;alert(1)") == 7
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2020-0001"' in html


@pytest.mark.parametrize(("result", "expected"), [
    (ScanResult("10.0.0.0/24", 0.0, 0.0, (Host("10.0.0.1", "aa:bb", None),)), "10.0.0.1"),
    (CaptureResult(Path("x.pcap"), (), None, None), "x.pcap"),
    (NetworkInfo("poste", None, None, ()), "poste"),
    (GeoInfo("8.8.8.8", "US", None, None, None, None, None, "success"), "8.8.8.8"),
    (ScanDiff("a", "b", (Change("port ouvert", "10.0.0.1", "22/tcp"),)), "22/tcp"),
])
def test_every_result_type_has_a_report(result, expected):
    assert expected in to_html(result)
