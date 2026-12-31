"""Tests des commandes directes."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from syffer import __version__
from syffer.__main__ import main
from syffer.core.models import GeoInfo, Host, NmapScan, ScanResult

_ARP = ScanResult("10.0.0.0/24", 0.0, 0.1, (Host("10.0.0.1", "aa:bb", "Société"),))
_GEO = GeoInfo("8.8.8.8", "US", None, None, None, None, None, "success")


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_scan_json_is_alone_on_stdout(mocker, capsys, tmp_extract_dir: Path):
    mocker.patch("syffer.core.network_scan.arp_scan", return_value=_ARP)
    assert main(["scan", "10.0.0.0/24", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["hosts"][0]["vendor"] == "Société"
    assert len(list(tmp_extract_dir.glob("arp-*.json"))) == 1


def test_csv_output(mocker, capsys):
    mocker.patch("syffer.core.geolocation.lookup", return_value=_GEO)
    assert main(["geo", "8.8.8.8", "--csv"]) == 0
    assert next(csv.DictReader(io.StringIO(capsys.readouterr().out)))["country"] == "US"


def test_output_file_uses_extension(mocker, tmp_path: Path):
    mocker.patch("syffer.core.geolocation.lookup", return_value=_GEO)
    path = tmp_path / "rapport.html"
    assert main(["geo", "8.8.8.8", "-o", str(path)]) == 0
    assert path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_nmap_options_are_passed(mocker, capsys):
    scan = mocker.patch(
        "syffer.cli.commands.port_scan", return_value=NmapScan("h", "Service", 0.0, 0.0, (), None, None)
    )
    assert main(["nmap", "h", "--profile", "service", "-p", "22", "--no-ping", "--cve"]) == 0
    assert scan.call_args.args[1].flags == ("-T4", "-sV", "-Pn")
    assert scan.call_args.kwargs["ports"] == "22"
    assert scan.call_args.kwargs["cves"] is True
    assert scan.call_args.kwargs["banner"] is False


@pytest.mark.parametrize("argv", [["geo", "8.8.8.8", "-o", "x.pdf"], ["capture", "-n", "0"], ["inconnue"]])
def test_bad_usage_exits_with_2(argv):
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


def test_errors_are_readable(capsys):
    assert main(["geo", "pas-une-ip"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""


def test_missing_diff_file(tmp_path: Path):
    assert main(["diff", str(tmp_path / "a.json"), str(tmp_path / "b.json")]) == 1


def test_diff_reads_files(mocker, capsys, tmp_path: Path):
    from syffer.reports.exporter import write_report

    old = write_report(ScanResult("10.0.0.0/24", 0.0, 0.0, ()), tmp_path / "a.json")
    new = write_report(_ARP, tmp_path / "b.json")
    assert main(["diff", str(old), str(new), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["changes"][0]["host"] == "10.0.0.1"
