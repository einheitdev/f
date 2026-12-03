#!/usr/bin/python3 -I
"""kubectl-f, f's cluster CLI (`kubectl f ...`), as installed.

Installed as `<prefix>/bin/kubectl-f` by `cmake --install` (and so the
.deb and the compiler image) beside f-agent, for the same reasons
(deploy/fwl_launcher.py): a private package tree under
`<prefix>/lib/f/python`, found relative to this file, and `-I` so a
user's PYTHONPATH cannot decide which CLI runs. From a checkout, `pip
install ./kubectl-f` gives the same command.
"""
import sys
from pathlib import Path

sys.path.insert(
  0, str(Path(__file__).resolve().parent.parent / "lib" / "f" / "python"))
from kubectl_f.cli import main  # noqa: E402

sys.exit(main())
