#!/usr/bin/python3 -I
"""f-metrics, the box's Prometheus endpoint, as installed.

The f_agent package beside the compiler (deploy/f_agent_launcher.py says
why it is a private tree under `<prefix>/lib/f/python`): the exporter
shares f-agent's renderer and catalogue, so it is one package with two
launchers.
"""
import sys
from pathlib import Path

sys.path.insert(
  0, str(Path(__file__).resolve().parent.parent / "lib" / "f" / "python"))
from f_agent.appliance import main  # noqa: E402

sys.exit(main())
