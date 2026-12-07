#!/usr/bin/env python3
"""docs/quickstart-kind.md, run as written, its output held to the page.

Runs every ```sh block of the page in order, in bash, in one work
directory, and compares what it prints (stdout and stderr together, as
a terminal shows them) with the ```text block that follows it on the
page, if there is one. The only changes are the ones a test machine
needs, and each is printed as `run as:`:

  - a block that uses sudo is skipped (the inotify limit: this never
    changes the machine);
  - `pipx install` of kubectl-f is dropped: `kubectl f` on PATH is a
    shim running kubectl-f from this tree (or from --ref);
  - kind's cluster is named --name (`kind create|delete cluster --name`).

`--ref vX.Y.Z` takes the page and kubectl-f from that tag instead of
this tree. kubectl-f installs the images of its own version, so the
version must be a release. Before the release is published, pass the
local build as --image and --compiler-image: they are tagged with the
release's names (`ghcr.io/einheitdev/f:X.Y.Z`), loaded into the nodes
right after the cluster is made, and the tags removed at the end.

How output is compared: blank lines are ignored; runs of whitespace
match any whitespace (tables pad to the node names); every number, a pod
name's generated suffix (`-cl6h2`) and `kind-control-plane` or
`kind-worker` match their kind, as does which of `kubectl f connectivity
test`'s `server-a` and `server-b` answered, since addresses, names,
nodes and backends differ (a version, `0.12.0`, must match as written);
a line ending in `...` matches any line it begins; a line that is only
`...` allows any lines; and kubectl's own `created`, `labeled`,
`configured` and `condition met` lines may appear anywhere, as the page
says it leaves them out, as may `kubectl f install`'s `waiting:`
progress lines, whose steps depend on timing. A block without expected
output must exit 0. The first block that fails stops the run.

`--page FILE` reads the page from FILE instead: on master, whose
kubectl-f is a -dev build, `--ref vX.Y.Z --page docs/quickstart-kind.md`
runs this tree's page against the release it pins (its `pipx install`
line), which is what a reader of master's page runs.

`--list` only parses the page and prints each block, how it would run
and what it must print. The transcript is <work>/transcript.md.
"""

import argparse
import dataclasses
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
PAGE = "docs/quickstart-kind.md"
# What a ref's page and kubectl-f need: kubectl_f's VERSION and
# f-cni.yaml are links to these.
# With what kubectl-f links to outside its own directory: an archive
# without a link's target unpacks a dangling link.
SOURCES = (PAGE, "kubectl-f", "VERSION", "deploy/k8s/f-cni.yaml",
           "agent/f_agent/configspec.py")
RELEASED = "ghcr.io/einheitdev/{name}:{version}"
LOCAL = "docker.io/library/"
# Lines the page may leave out: kubectl's own, and `kubectl f install`'s
# progress, whose steps depend on timing.
NOISE = re.compile(r"\s(created|labeled|configured|unchanged|"
                   r"condition met)$|^waiting: ")
# A version (three dotted numbers) is matched as written; any other
# number, a generated name suffix and a kind node's name by their kind.
TOKENS = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?![\d.])"
                    r"|kind-(?:control-plane|worker)|\bserver-[ab]\b"
                    r"|-(?=[a-z0-9]*\d)[a-z0-9]{4,}\b|\d+")
VERSION = re.compile(r"\d+\.\d+\.\d+")

@dataclasses.dataclass
class Block:
  """One ```sh block of the page and the ```text block after it."""
  number: int
  body: str
  expected: str = None
  run: str = None
  skip: str = ""

def fenced(text):
  """(language, body) of every fenced block, in order."""
  return [(m.group(1), m.group(2)) for m in re.finditer(
    r"^```(\w*)\n(.*?)^```$", text, re.S | re.M)]

def logical_lines(body):
  """The block's lines with backslash continuations joined, each as the
  list of its physical lines."""
  out, cur = [], []
  for line in body.splitlines():
    cur.append(line)
    if not line.endswith("\\"):
      out.append(cur)
      cur = []
  if cur:
    out.append(cur)
  return out

def adapt(body, name):
  """(the block as run here, or None, why it is skipped)."""
  if re.search(r"\bsudo\b", body):
    return None, "uses sudo: this check never changes the machine"
  kept = [ln for ln in logical_lines(body)
          if not ln[0].lstrip().startswith("pipx install")]
  run = "".join(line + "\n" for ln in kept for line in ln)
  run = re.sub(r"\bkind (create|delete) cluster\b",
               rf"kind \1 cluster --name {name}", run)
  return run, ""

def blocks(text, name):
  """Every ```sh block, its expected output and how it runs."""
  fences = fenced(text)
  out = []
  for i, (lang, body) in enumerate(fences):
    if lang != "sh":
      continue
    nxt = fences[i + 1] if i + 1 < len(fences) else None
    expected = nxt[1] if nxt and nxt[0] == "text" else None
    run, skip = adapt(body, name)
    out.append(Block(len(out) + 1, body, expected, run, skip))
  return out

def token_pattern(token):
  """A regex for one whitespace-free token of expected output."""
  out, pos = [], 0
  for m in TOKENS.finditer(token):
    out.append(re.escape(token[pos:m.start()]))
    word = m.group(0)
    if VERSION.fullmatch(word):
      out.append(re.escape(word))
    elif word.startswith("kind-"):
      out.append("kind-(?:control-plane|worker)")
    elif word.startswith("server-"):
      out.append("server-[ab]")
    elif word.startswith("-"):
      out.append("-[a-z0-9]+")
    else:
      out.append(r"\d+")
    pos = m.end()
  out.append(re.escape(token[pos:]))
  return "".join(out)

def line_pattern(line):
  """A regex for one expected line (see the module's docstring)."""
  body = line.strip()
  prefix = body.endswith("...")
  if prefix:
    body = body[:-3].rstrip()
  pat = r"\s+".join(token_pattern(t) for t in body.split())
  return re.compile(r"^" + pat + ("" if prefix else r"$"))

def normalize(actual, name):
  """Actual output with the cluster's name read as kind's default."""
  return actual.replace(f"{name}-control-plane", "kind-control-plane") \
               .replace(f"{name}-worker", "kind-worker")

def compare(expected, actual, name="kind"):
  """(matched, the first expected line not found, or why)."""
  want = [ln for ln in expected.splitlines() if ln.strip()]
  got = [ln.strip() for ln in normalize(actual, name).splitlines()
         if ln.strip()]
  pos = 0
  gap = False
  for line in want:
    if line.strip() == "...":
      gap = True
      continue
    pat = line_pattern(line)
    while pos < len(got) and not pat.match(got[pos]):
      if not gap and not NOISE.search(got[pos]):
        return False, f"expected {line.strip()!r}, got {got[pos]!r}"
      pos += 1
    if pos == len(got):
      return False, f"expected {line.strip()!r}: not printed"
    pos += 1
    gap = False
  rest = [ln for ln in got[pos:] if not NOISE.search(ln)]
  if rest and not gap:
    return False, f"printed more than the page shows: {rest[0]!r}"
  return True, ""

def page_text(src, page=""):
  """The page: `page` (a path) when given, else the source tree's."""
  return pathlib.Path(page).read_text() if page else (src / PAGE).read_text()

def version_at(src):
  """kubectl-f's version in a source tree."""
  return (src / "kubectl-f" / "kubectl_f" / "VERSION").read_text().strip()

def source(ref, work):
  """The tree the page and kubectl-f are taken from."""
  if not ref:
    return REPO
  dest = work / "src"
  shutil.rmtree(dest, ignore_errors=True)
  dest.mkdir(parents=True)
  archive = subprocess.run(
    ["git", "-C", str(REPO), "archive", ref, *SOURCES],
    capture_output=True, check=True).stdout
  subprocess.run(["tar", "-x", "-C", str(dest)], input=archive, check=True)
  return dest

def tools(work, src, kind, kubectl):
  """A bin directory: kind, kubectl, and kubectl-f from `src`."""
  bin_dir = work / "bin"
  bin_dir.mkdir(parents=True, exist_ok=True)
  for name, target in (("kind", kind), ("kubectl", kubectl)):
    link = bin_dir / name
    if link.is_symlink() or link.exists():
      link.unlink()
    link.symlink_to(pathlib.Path(target).resolve())
  shim = bin_dir / "kubectl-f"
  shim.write_text("#!/bin/sh\n"
                  f"PYTHONPATH={src / 'kubectl-f'} "
                  "PYTHONDONTWRITEBYTECODE=1 "
                  f'exec {sys.executable} -m kubectl_f "$@"\n')
  shim.chmod(0o755)
  return bin_dir

def docker_has(ref):
  """Whether docker has an image by this name."""
  return subprocess.run(["docker", "image", "inspect", ref],
                        capture_output=True, check=False).returncode == 0

def stage(args, version):
  """Tag --image and --compiler-image with the release's names: the
  tags made (to remove at the end) and the names to load into kind."""
  made, names = [], []
  for name, image in (("f", args.image), ("f-compiler",
                                          args.compiler_image)):
    if not image:
      continue
    ref = RELEASED.format(name=name, version=version)
    if not docker_has(ref):
      subprocess.run(["docker", "tag", image, ref], check=True)
      made.append(ref)
    names.append(ref)
  return made, names

def list_blocks(page, name):
  """Print every block, how it runs and what it must print."""
  for b in blocks(page, name):
    print(f"## block {b.number}\n\n```sh\n{b.body}```")
    if b.skip:
      print(f"SKIPPED: {b.skip}\n")
      continue
    if b.run != b.body:
      print(f"run as:\n```sh\n{b.run}```")
    if b.expected is not None:
      print(f"expected:\n```text\n{b.expected}```")
    else:
      print("expected: exit 0")
    print()

def run_blocks(args, work, env, page, loads):
  """Run the blocks; (every block passed, the transcript)."""
  out = []
  ok = True
  for b in blocks(page, args.name):
    out.append(f"## block {b.number}\n\n```sh\n{b.body}```\n")
    if b.skip:
      out.append(f"SKIPPED: {b.skip}\n")
      print(out[-2] + out[-1], flush=True)
      continue
    if b.run != b.body:
      out.append(f"run as:\n```sh\n{b.run}```\n")
    t = time.time()
    r = subprocess.run(["bash", "-c", b.run], cwd=work, env=env, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=args.timeout, check=False)
    took = time.time() - t
    if loads and re.search(r"\bkind create cluster\b", b.run):
      subprocess.run([env["PATH"].split(":")[0] + "/kind", "load",
                      "docker-image", "--name", args.name, *loads],
                     env=env, check=True, capture_output=True)
      out.append(f"loaded {' '.join(loads)} into the nodes\n")
    out.append(f"exit {r.returncode}, {took:.0f} s\n\nactual:\n"
               f"```text\n{r.stdout}```\n")
    if b.expected is not None:
      matched, why = compare(b.expected, r.stdout, args.name)
      out.append(f"expected:\n```text\n{b.expected}```\n")
    else:
      matched, why = r.returncode == 0, f"exit {r.returncode}"
    out.append(f"{'PASS' if matched else 'FAIL'}  block {b.number}"
               + (f": {why}" if why else "") + "\n")
    print("\n".join(out[-4:]), flush=True)
    if not matched:
      ok = False
      break
  return ok, out

def main():
  """List, or run the page and compare."""
  ap = argparse.ArgumentParser(
    description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
  ap.add_argument("--kind", default="")
  ap.add_argument("--kubectl", default="")
  ap.add_argument("--name", default="f-quickstart")
  ap.add_argument("--work", default=str(pathlib.Path(tempfile.gettempdir())
                                        / "f-quickstart"))
  ap.add_argument("--ref", default="",
                  help="take the page and kubectl-f from this git ref")
  ap.add_argument("--image", default="",
                  help="a local build to stand in for the release's "
                  "runtime image")
  ap.add_argument("--compiler-image", default="")
  ap.add_argument("--page", default="",
                  help="read the page from this file (with --ref: this "
                  "tree's page against the release it pins)")
  ap.add_argument("--timeout", type=int, default=900,
                  help="seconds one block may take")
  ap.add_argument("--list", action="store_true",
                  help="only parse the page and list its blocks")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end, if the page's "
                  "own clean-up did not")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  src = source(args.ref, work)
  page = page_text(src, args.page)
  if args.list:
    list_blocks(page, args.name)
    return 0
  if not args.kind or not args.kubectl:
    ap.error("--kind and --kubectl are needed to run the page")
  version = version_at(src)
  if version.endswith("-dev"):
    ap.error(f"kubectl-f here is {version}, not a release: run at a "
             "release commit, or --ref vX.Y.Z")
  bin_dir = tools(work, src, args.kind, args.kubectl)
  env = {"PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
         "HOME": str(work), "KUBECONFIG": str(work / "kubeconfig")}
  made, loads = stage(args, version) if args.image else ([], [])
  ok = False
  out = []
  try:
    ok, out = run_blocks(args, work, env, page, loads)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
    out.append(f"stopped: {exc}\n")
  finally:
    (work / "transcript.md").write_text("\n".join(out))
    if args.delete:
      subprocess.run([str(bin_dir / "kind"), "delete", "cluster", "--name",
                      args.name], env=env, check=False)
    for ref in made:
      subprocess.run(["docker", "rmi", ref], capture_output=True,
                     check=False)
  print(f"\n{'PASS' if ok else 'FAIL'}  {PAGE} as written "
        f"(transcript: {work / 'transcript.md'})")
  return 0 if ok else 1

if __name__ == "__main__":
  os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
  sys.exit(main())
