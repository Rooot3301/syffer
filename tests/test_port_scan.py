"""Tests de syffer.core.port_scan."""

from __future__ import annotations

from pathlib import Path

import pytest

from syffer.core.nmap_tool import QUICK
from syffer.core.port_scan import port_scan

_XML = b"""<?xml version="1.0"?>
<nmaprun version="7.94" start="0" args="nmap -F 1.2.3.4">
  <scaninfo type="syn" protocol="tcp" numservices="2" services="22,80"/>
  <host><status state="up"/><address addr="1.2.3.4" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
    </ports>
  </host>
  <runstats><finished elapsed="1.0"/></runstats>
</nmaprun>"""


@pytest.fixture()
def nmap(mocker, tmp_extract_dir: Path):
    mocker.patch("syffer.core.nmap_tool.is_available", return_value=True)
    return mocker.patch(
        "syffer.core.nmap_tool.run_scan",
        side_effect=lambda target, profile, xml_path, **kwargs: xml_path.write_bytes(_XML),
    )


@pytest.mark.parametrize("kwargs", [{"target": "bad target!!!"}, {"target": "1.2.3.4", "ports": "99999"}])
def test_invalid_input_never_reaches_nmap(nmap, kwargs):
    with pytest.raises(ValueError):
        port_scan(profile=QUICK, **kwargs)
    nmap.assert_not_called()


def test_refuses_when_nmap_is_missing(mocker, tmp_extract_dir: Path):
    mocker.patch("syffer.core.nmap_tool.is_available", return_value=False)
    with pytest.raises(FileNotFoundError):
        port_scan("1.2.3.4", QUICK)


def test_keeps_xml_and_returns_scan(nmap, tmp_extract_dir: Path):
    scan = port_scan("1.2.3.4", QUICK)
    assert scan.target == "1.2.3.4"
    assert scan.profile == "Quick"
    assert scan.scanned_ports == "22,80"
    assert scan.xml_path is not None and scan.xml_path.parent == tmp_extract_dir
    assert scan.xml_path.read_bytes() == _XML


def test_failed_scan_leaves_no_file(nmap, tmp_extract_dir: Path):
    def fail(target, profile, xml_path, **kwargs):
        xml_path.write_text("<nmaprun>")
        raise KeyboardInterrupt

    nmap.side_effect = fail
    with pytest.raises(KeyboardInterrupt):
        port_scan("1.2.3.4", QUICK)
    assert list(tmp_extract_dir.iterdir()) == []


def test_reads_banner_of_open_ports_only(mocker, nmap):
    grab = mocker.patch("syffer.core.port_scan.grab_banner", return_value="SSH-2.0-OpenSSH")
    ports = port_scan("1.2.3.4", QUICK, banner=True).hosts[0].ports
    grab.assert_called_once_with("1.2.3.4", 22)
    assert [p.banner for p in ports] == ["SSH-2.0-OpenSSH", None]


def test_banner_and_cves_are_off_by_default(mocker, nmap):
    grab = mocker.patch("syffer.core.port_scan.grab_banner")
    enrich = mocker.patch("syffer.core.cve.enrich")
    port_scan("1.2.3.4", QUICK)
    grab.assert_not_called()
    enrich.assert_not_called()


def test_accepts_long_hostname(nmap):
    scan = port_scan(".".join(["a" * 40] * 4), QUICK)
    assert scan.xml_path is not None and scan.xml_path.exists()
