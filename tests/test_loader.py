"""Tests de la relecture des scans."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest

from syffer.core.models import Cve, Host, NmapHost, NmapPort, NmapScan, NmapScript, ScanResult
from syffer.reports.exporter import write_report
from syffer.reports.loader import load_scan, saved_scans

_FIXTURE = Path(__file__).parent / "fixtures" / "nmap-sample.xml"


def test_arp_json_roundtrip(tmp_path: Path):
    scan = ScanResult("10.0.0.0/24", 1.0, 2.0, (Host("10.0.0.1", "aa:bb", None),))
    assert load_scan(write_report(scan, tmp_path / "arp.json")) == scan


@pytest.mark.parametrize("cves", [None, (), (Cve("CVE-2020-0001", 5.0, "MEDIUM", "x"),)])
def test_nmap_json_roundtrip(tmp_path: Path, cves):
    script = NmapScript("id", "sortie")
    port = NmapPort(22, "tcp", "open", "ssh", None, None, None, (script,), ("cpe:/a:b:c:1",), cves)
    host = NmapHost("10.0.0.1", None, "up", None, None, (port,), (script,))
    scan = NmapScan("10.0.0.1", "Quick", 1.0, 2.0, (host,), "7.94", tmp_path / "x.xml", "22")
    assert load_scan(write_report(scan, tmp_path / "nmap.json")) == replace(scan, xml_path=None)


def test_nmap_xml_recovers_target():
    scan = load_scan(_FIXTURE)
    assert isinstance(scan, NmapScan)
    assert scan.target == "scanme.nmap.org"


@pytest.mark.parametrize("content", ["pas du json", "[]", "{}", '{"cidr": "10.0.0.0/24"}'])
def test_other_files_are_rejected(tmp_path: Path, content: str):
    path = tmp_path / "autre.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="autre.json"):
        load_scan(path)


def test_saved_scans_lists_most_recent_first(tmp_path: Path):
    for age, name in enumerate(["arp-a.json", "nmap-b.xml", "rapport.json"]):
        (tmp_path / name).touch()
        os.utime(tmp_path / name, (age, age))
    assert [p.name for p in saved_scans(tmp_path)] == ["nmap-b.xml", "arp-a.json"]
