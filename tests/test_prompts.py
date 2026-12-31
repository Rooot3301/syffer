"""Tests des prompts valides."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from syffer.cli import prompts
from syffer.core.models import Interface, InterfaceAddress


def _validator(mocker, **kwargs):
    text = mocker.patch("questionary.text", return_value=MagicMock(ask=lambda: "3"))
    assert prompts.ask_int("n", default=3, **kwargs) == 3
    return text.call_args.kwargs["validate"]


def test_ask_int_requires_positive_by_default(mocker):
    validate = _validator(mocker)
    assert validate("1") is True
    assert validate("0") is not True
    assert validate("abc") is not True


def test_ask_int_accepts_custom_minimum(mocker):
    validate = _validator(mocker, minimum=0)
    assert validate("0") is True
    assert validate("-1") is not True


def test_ask_interface_lists_active_ipv4_only(mocker):
    def iface(name: str, is_up: bool, *families: str) -> Interface:
        addresses = tuple(InterfaceAddress(f, "10.0.0.1", None, None) for f in families)
        return Interface(name, None, is_up, None, addresses)

    select = mocker.patch("questionary.select", return_value=MagicMock(ask=lambda: ""))
    interfaces = (iface("eth0", True, "AF_INET"), iface("eth1", False, "AF_INET"), iface("eth2", True, "AF_INET6"))
    assert prompts.ask_interface(interfaces) is None
    assert [c.value for c in select.call_args.kwargs["choices"]] == ["", "eth0"]


def test_cancelled_question_raises(mocker):
    mocker.patch("questionary.text", return_value=MagicMock(ask=lambda: None))
    with pytest.raises(KeyboardInterrupt):
        prompts.ask_cidr()
