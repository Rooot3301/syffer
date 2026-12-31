"""Tests de la comparaison de scans."""

from __future__ import annotations

import pytest

from syffer.core import scan_diff
from syffer.core.models import Host, NmapHost, NmapPort, NmapScan, ScanResult
from syffer.core.scan_diff import compare


def _arp(*hosts: tuple[str, str], cidr: str = "10.0.0.0/24") -> ScanResult:
    return ScanResult(cidr, 0.0, 0.0, tuple(Host(ip, mac, None) for ip, mac in hosts))


def _port(number: int, product: str | None = None, version: str | None = None, state: str = "open") -> NmapPort:
    return NmapPort(number, "tcp", state, None, product, version, None)


def _nmap(ports: list[NmapPort], scanned: str | None = "1-1000", ip: str = "10.0.0.1", state: str = "up") -> NmapScan:
    host = NmapHost(ip, None, state, None, None, tuple(ports), ())
    return NmapScan("10.0.0.0/24", "Quick", 0.0, 0.0, (host,), None, None, scanned)


def _changes(old, new) -> list[tuple[str, str]]:
    return [(c.kind, c.host) for c in compare(old, new, "avant", "après").changes]


def test_arp_changes_are_sorted_by_address():
    old = _arp(("10.0.0.9", "aa"), ("10.0.0.2", "bb"), ("10.0.0.3", "CC"))
    new = _arp(("10.0.0.10", "dd"), ("10.0.0.2", "ee"), ("10.0.0.3", "cc"))
    assert _changes(old, new) == [
        (scan_diff.MAC_CHANGED, "10.0.0.2"),
        (scan_diff.HOST_REMOVED, "10.0.0.9"),
        (scan_diff.HOST_ADDED, "10.0.0.10"),
    ]


def test_ports_opened_and_closed():
    result = compare(_nmap([_port(22), _port(80)]), _nmap([_port(22), _port(443), _port(80, state="closed")]), "a", "b")
    assert [(c.kind, c.detail) for c in result.changes] == [
        (scan_diff.PORT_CLOSED, "80/tcp"), (scan_diff.PORT_OPENED, "443/tcp"),
    ]
    assert result.warnings == ()


def test_ports_outside_the_other_scan_are_ignored():
    result = compare(_nmap([_port(22), _port(8080)], "1-10000"), _nmap([_port(22)], "22,80"), "a", "b")
    assert result.changes == ()
    assert "ports communs" in result.warnings[0]


def test_service_change_needs_a_version_on_both_sides():
    assert _changes(_nmap([_port(80)]), _nmap([_port(80, "nginx", "1.2")])) == []
    assert _changes(_nmap([_port(80, "nginx", "1.0")]), _nmap([_port(80, "nginx", "1.2")])) == [
        (scan_diff.SERVICE_CHANGED, "10.0.0.1"),
    ]


def test_down_host_counts_as_removed():
    assert _changes(_nmap([]), _nmap([], state="down")) == [(scan_diff.HOST_REMOVED, "10.0.0.1")]


def test_different_targets_are_reported():
    result = compare(_arp(), _arp(cidr="10.1.0.0/24"), "a", "b")
    assert "Cibles différentes" in result.warnings[0]


def test_cannot_mix_scan_types():
    with pytest.raises(ValueError):
        compare(_arp(), _nmap([]), "a", "b")
