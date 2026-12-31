"""Tests de syffer.core.cve (aucun appel réel au NVD)."""

from __future__ import annotations

import pytest
import requests

from syffer.core import cve
from syffer.core.models import Cve, NmapHost, NmapPort, NmapScan

_CPE = "cpe:/a:apache:http_server:2.4.7"
_CPE23 = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"


def _raw(cve_id: str, **metrics) -> dict:
    return {"cve": {
        "id": cve_id, "metrics": metrics,
        "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": "A\n flaw"}],
    }}


def _scan(*ports: NmapPort) -> NmapScan:
    host = NmapHost("1.2.3.4", None, "up", None, None, ports, ())
    return NmapScan("1.2.3.4", "Service", 0.0, 0.0, (host,), None, None)


def _port(number: int, *cpes: str, state: str = "open") -> NmapPort:
    return NmapPort(number, "tcp", state, "http", "Apache", "2.4.7", None, cpes=cpes)


@pytest.fixture(autouse=True)
def no_wait(mocker, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    return mocker.patch("time.sleep")


def test_to_cpe23():
    assert cve.to_cpe23(_CPE) == _CPE23


@pytest.mark.parametrize("cpe", [
    "cpe:/o:linux:linux_kernel", "cpe:/a:apache:http_server", "cpe:/a:apache:http_server:-",
    "cpe:/a:x:y:1.0&apiKey=1", "autre",
])
def test_to_cpe23_needs_a_plain_version(cpe):
    assert cve.to_cpe23(cpe) is None


def test_lookup_sorts_by_score_and_prefers_recent_metric(mocker):
    v2 = [{"type": "Primary", "cvssData": {"baseScore": 9.9}, "baseSeverity": "HIGH"}]
    v31 = [
        {"type": "Secondary", "cvssData": {"baseScore": 1.0, "baseSeverity": "LOW"}},
        {"type": "Primary", "cvssData": {"baseScore": 5.3, "baseSeverity": "MEDIUM"}},
    ]
    get = mocker.patch("requests.get")
    get.return_value.json.return_value = {"vulnerabilities": [
        _raw("CVE-2020-0001"),
        _raw("CVE-2020-0002", cvssMetricV2=v2, cvssMetricV31=v31),
        _raw("CVE-2020-0003", cvssMetricV2=v2),
    ]}
    result = cve.lookup(_CPE23)
    assert [(c.id, c.score) for c in result] == [
        ("CVE-2020-0003", 9.9), ("CVE-2020-0002", 5.3), ("CVE-2020-0001", None),
    ]
    assert result[1].severity == "MEDIUM"
    assert result[0].summary == "A flaw"
    assert "isVulnerable" in get.call_args.args[0]


def test_lookup_wraps_network_errors(mocker):
    mocker.patch("requests.get", side_effect=requests.ConnectionError("hors ligne"))
    with pytest.raises(cve.CveError):
        cve.lookup(_CPE23)


def test_enrich_asks_once_per_version(mocker, no_wait):
    found = (Cve("CVE-2020-0001", 5.0, "MEDIUM", ""),)
    lookup = mocker.patch("syffer.core.cve.lookup", return_value=found)
    ports = cve.enrich(_scan(_port(80, _CPE), _port(81, _CPE), _port(82, _CPE, state="closed"))).hosts[0].ports
    lookup.assert_called_once_with(_CPE23)
    assert [p.cves for p in ports] == [found, found, None]
    no_wait.assert_not_called()


def test_enrich_waits_between_requests(mocker, no_wait):
    mocker.patch("syffer.core.cve.lookup", return_value=())
    cve.enrich(_scan(_port(80, _CPE), _port(22, "cpe:/a:openbsd:openssh:9.6")))
    no_wait.assert_called_once_with(6.0)


def test_enrich_does_not_claim_safe_when_lookup_fails(mocker):
    mocker.patch("syffer.core.cve.lookup", side_effect=cve.CveError("panne"))
    assert cve.enrich(_scan(_port(80, _CPE))).hosts[0].ports[0].cves is None
