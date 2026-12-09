#!/usr/bin/python3 -I
"""f-events, drops, flows and leases as log lines, as installed.

The f_agent package beside the compiler (deploy/f_agent_launcher.py says
why it is a private tree), with a launcher of its own.
"""
import sys
from pathlib import Path

sys.path.insert(
  0, str(Path(__file__).resolve().parent.parent / "lib" / "f" / "python"))
from f_agent.logbridge import main  # noqa: E402

sys.exit(main())
