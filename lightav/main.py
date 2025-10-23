"""LightAV entry point.

Initializes core components and launches the GUI.
"""
from __future__ import annotations

import os
import sys

from .ui.gui import LightAVWindow, QtWidgets  # type: ignore
from .utils.logger import get_logger


def main() -> int:
    logger = get_logger("lightav")
    logger.info("Starting LightAV")

    # Determine default directories to scan: user's home directory
    home = os.path.expanduser("~")
    roots = [home]

    if QtWidgets is not None:
        app = QtWidgets.QApplication(sys.argv)
        window = LightAVWindow(root_dirs=roots)
        window.show()
        return app.exec_()
    else:  # Tkinter fallback implicitly handled in window implementation
        window = LightAVWindow(root_dirs=roots)
        window.mainloop()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
