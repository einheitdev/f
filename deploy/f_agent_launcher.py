#!/usr/bin/python3 -I
"""f-agent, f's Kubernetes node agent, as installed.

Installed as `<prefix>/bin/f-agent` by `cmake --install` (and so the
.deb) and `f-install stage`, beside the compiler's launcher and for the
same reasons (deploy/fwl_launcher.py): a private package tree under
`<prefix>/lib/f/python`, found relative to this file, and `-I` so a
user's PYTHONPATH cannot decide which agent a node runs.
"""
import sys
from pathlib import Path

sys.path.insert(
  0, str(Path(__file__).resolve().parent.parent / "lib" / "f" / "python"))
from f_agent.agent import main  # noqa: E402

sys.exit(main())
