#!/usr/bin/python3 -I
"""fwl, the f policy compiler, as installed.

Installed as `<prefix>/bin/fwl` by both `cmake --install` (and so the
.deb) and `f-install stage`. The compiler itself is a private package
tree under `<prefix>/lib/f/python`, found relative to this file so the
same launcher works at any prefix and inside a staged root. Its
dependencies (lark, click, PyYAML) are the distribution's packages.

`-I` keeps a user's PYTHONPATH and site-packages from deciding which
compiler a firewall runs.

This replaced `pip install --break-system-packages`, which wrote fwl
into the Python installation apt owns, on every box, as root.
"""
import sys
from pathlib import Path

sys.path.insert(
  0, str(Path(__file__).resolve().parent.parent / "lib" / "f" / "python"))
from fwl.cli import main  # noqa: E402

sys.exit(main())
