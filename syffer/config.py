"""Constantes de Syffer."""

from __future__ import annotations

from pathlib import Path

EXTRACT_DIR: Path = Path("extract").resolve()

DEFAULT_ARP_TIMEOUT: int = 3
DEFAULT_CAPTURE_COUNT: int = 10
DEFAULT_CAPTURE_TIMEOUT: int = 60
DEFAULT_HTTP_TIMEOUT: int = 5

IP_API_URL: str = "http://ip-api.com/json/{ip}"

NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TIMEOUT: int = 60
