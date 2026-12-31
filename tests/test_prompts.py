"""Tests des prompts valides."""

from __future__ import annotations

from unittest.mock import MagicMock

from syffer.cli import prompts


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
