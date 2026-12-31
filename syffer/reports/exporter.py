"""Écriture des rapports."""

from __future__ import annotations

from pathlib import Path

from syffer.reports.formatters import Result, to_csv, to_json, to_txt
from syffer.reports.html import to_html
from syffer.utils.paths import safe_output_path

_FORMATTERS = {"txt": to_txt, "json": to_json, "csv": to_csv, "html": to_html}
FORMATS = tuple(_FORMATTERS)


def render(result: Result, fmt: str) -> str:
    if fmt not in _FORMATTERS:
        raise ValueError(f"format inconnu : {fmt or 'aucun'} (choix : {', '.join(FORMATS)})")
    return _FORMATTERS[fmt](result)


def write_report(result: Result, path: Path) -> Path:
    """Écrit le rapport à l'emplacement donné, au format de son extension."""
    content = render(result, path.suffix.lstrip(".").lower())
    path.write_text(content, encoding="utf-8")
    return path


def export(result: Result, fmt: str, name: str) -> Path:
    """Écrit le rapport dans le dossier de sortie."""
    return write_report(result, safe_output_path(name, fmt))
