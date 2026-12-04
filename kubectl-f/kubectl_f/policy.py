"""`kubectl f policy test`: check FirewallPolicies before they reach a node.

The check is f-agent's own (f_agent/firewall.py `check`): the spec, the
program through fwl's analyzer, what a node can embed, and the policy's
own .pkt tests -- with fwl's BPF oracle too where the kernel allows it,
as `fwl test` runs them. A policy this refuses, every node's agent
refuses, and keeps the version in force that last passed; so this is
the command for CI, run before `kubectl apply`.

Where kubectl-f is installed beside f-agent (the .deb, the compiler
image) the check runs in this process. From a checkout installed with
pip alone, it runs in the compiler image of this release (`--image`)
with docker or podman, the files on its standard input and no network.
No cluster is asked anything.
"""

import shutil
import subprocess
import sys

from kubectl_f import __version__
from kubectl_f import render
from kubectl_f import versions

ENGINES = ("docker", "podman")

def default_image():
  """The compiler image of this release."""
  return f"{render.COMPILER_REPOSITORY}:{__version__}"

def _in_process():
  """f-agent's check, or None where f-agent is not importable."""
  try:
    from f_agent import firewall  # noqa: PLC0415 - optional
  except ImportError:
    return None
  return firewall

def _read(files, stdin):
  texts = []
  for f in files:
    if f == "-":
      texts.append(stdin.read())
    else:
      with open(f, encoding="utf-8") as fh:
        texts.append(fh.read())
  return "\n---\n".join(texts)

def run(args, out, err, stdin=None, runner=subprocess.run,
        which=shutil.which, in_process=_in_process):
  """`kubectl f policy test`; its exit status: 0 every policy passes, 1
  some is refused, 2 nothing could be checked."""
  stdin = stdin or sys.stdin
  flags = (["--no-bpf"] if args.no_bpf else []) + (
    ["--json"] if args.json else [])
  firewall = None if args.image else in_process()
  if firewall is not None:
    return firewall.test_cli(list(args.files) + flags, out, err, stdin)
  engine = args.engine or next((e for e in ENGINES if which(e)), None)
  if engine is None:
    print("kubectl f policy test: f-agent is not installed beside this "
          "command, and neither docker nor podman is on PATH to run the "
          f"compiler image ({default_image()}) with", file=err)
    return 2
  try:
    text = _read(args.files, stdin)
  except OSError as exc:
    print(f"kubectl f policy test: {exc}", file=err)
    return 2
  image = args.image or default_image()
  # Said before the engine runs: a first run pulls the image, which
  # takes a while and prints nothing here.
  print(f"kubectl f policy test: checking in {image} with {engine} (it "
        f"pulls the image first if it is not here)", file=err, flush=True)
  if not args.image and versions.is_dev(__version__):
    print(f"kubectl f policy test: this kubectl-f is a development build, "
          f"and no registry has {image}: build it (ci/build.py image) "
          f"and pass --image", file=err, flush=True)
  argv = [engine, "run", "--rm", "-i", "--network", "none",
          "--entrypoint", "f-agent", image, "firewall", "test", "-",
          *flags]
  try:
    p = runner(argv, input=text, text=True, capture_output=True,
               check=False)
  except OSError as exc:
    print(f"kubectl f policy test: {engine}: {exc}", file=err)
    return 2
  out.write(p.stdout or "")
  err.write(p.stderr or "")
  return p.returncode
