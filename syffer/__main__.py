"""Point d'entrée de Syffer."""

from __future__ import annotations

import io
import logging
import sys

from syffer.cli import commands, display, errors, menu
from syffer.utils import logging_setup

logger = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> int:
    """Lance la commande demandée, ou le menu s'il n'y en a pas."""
    # Une sortie redirigée sous Windows n'est pas en UTF-8 par défaut. On passe par
    # sys.__stdout__ car colorama, chargé par une dépendance, remplace sys.stdout.
    for stream in (sys.__stdout__, sys.__stderr__):
        if isinstance(stream, io.TextIOWrapper) and not stream.isatty():
            stream.reconfigure(encoding="utf-8")

    parser = commands.build_parser()
    args = parser.parse_args(argv)
    logging_setup.configure(verbose=getattr(args, "verbose", False))
    try:
        if not hasattr(args, "func"):
            if not sys.stdin.isatty():
                parser.error("le menu demande un terminal interactif, précisez une commande")
            return menu.run()
        return commands.run(args)
    except KeyboardInterrupt:
        display.error("interrompu")
        return 130
    except errors.EXPECTED as exc:
        logger.debug("échec de la commande", exc_info=True)
        display.error(errors.explain(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
