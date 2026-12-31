"""Tests de syffer.core.nmap_tool, avec un faux nmap écrit en Python."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from syffer.core import nmap_tool
from syffer.core.nmap_tool import FULL_TCP, PROFILES, QUICK, SERVICE_VERSION, build_args, run_scan

_XML = Path("out.xml")


@pytest.fixture()
def fake_nmap(monkeypatch: pytest.MonkeyPatch):
    """Remplace nmap par un script Python."""

    def install(script: str) -> None:
        real_popen = subprocess.Popen
        monkeypatch.setattr("shutil.which", lambda name: "nmap")
        monkeypatch.setattr(
            nmap_tool.subprocess, "Popen",
            lambda args, **kwargs: real_popen([sys.executable, "-c", script, *args[1:]], **kwargs),
        )

    return install


def test_build_args_keeps_target_last():
    args = build_args("1.2.3.4", QUICK, _XML)
    assert args[:2] == ["-T4", "-F"]
    assert args[args.index("-oX") + 1] == "out.xml"
    assert args[-1] == "1.2.3.4"
    assert "-6" not in args


@pytest.mark.parametrize("profile", [QUICK, FULL_TCP])
def test_build_args_custom_ports_replace_profile_ports(profile):
    args = build_args("1.2.3.4", profile, _XML, ports="22,80")
    assert "-F" not in args and "-p-" not in args
    assert args[args.index("-p") + 1] == "22,80"


@pytest.mark.parametrize("target", ["::1", "2001:db8::/120"])
def test_build_args_enables_ipv6(target):
    assert "-6" in build_args(target, QUICK, _XML)


@pytest.mark.parametrize("target", ["1.2.3.4; rm -rf /", "-iL", ""])
def test_build_args_rejects_unsafe_target(target):
    with pytest.raises(ValueError):
        build_args(target, QUICK, _XML)


def test_full_scan_has_more_time_than_quick():
    assert FULL_TCP.timeout > SERVICE_VERSION.timeout > QUICK.timeout
    assert set(PROFILES) == {"quick", "full", "service", "os", "aggressive"}


def test_run_scan_requires_nmap(mocker):
    mocker.patch("shutil.which", return_value=None)
    with pytest.raises(FileNotFoundError, match="nmap.org"):
        run_scan("1.2.3.4", QUICK, _XML)


def test_run_scan_reports_progress(fake_nmap):
    fake_nmap("print('SYN Stealth Scan Timing: About 42.50% done; ETC: 10:00')")
    seen = []
    run_scan("1.2.3.4", QUICK, _XML, on_progress=lambda phase, percent: seen.append((phase, percent)))
    assert seen == [("SYN Stealth Scan", 42.5)]


def test_run_scan_raises_with_nmap_message(fake_nmap):
    fake_nmap("import sys; print('requires root privileges'); sys.exit(1)")
    with pytest.raises(RuntimeError, match="requires root privileges"):
        run_scan("1.2.3.4", QUICK, _XML)


def test_run_scan_raises_when_name_is_unknown(fake_nmap):
    fake_nmap("print('Failed to resolve \"absent.test\".')")
    with pytest.raises(RuntimeError, match="nom introuvable"):
        run_scan("absent.test", QUICK, _XML)


def test_run_scan_stops_after_timeout(fake_nmap):
    fake_nmap("import time; time.sleep(30)")
    with pytest.raises(subprocess.TimeoutExpired):
        run_scan("1.2.3.4", replace(QUICK, timeout=0), _XML)
