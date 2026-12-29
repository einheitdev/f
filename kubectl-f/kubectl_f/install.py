"""`kubectl f install`: f on a cluster, in one command, and wait for it.

1. Read the cluster (platforms.gather) and decide (platforms.plan): the
   settings, what stops the install, what only the cloud's console can
   do. Errors stop it unless `--force`.
2. Render deploy/k8s/f-cni.yaml with the settings (render.render) and
   apply it -- or, with `--dry-run`, print it and the `helm` command
   line that installs the same objects, and stop. The DaemonSet's pod
   template carries a hash of f-cni-config (`stamp_config`), so a
   changed setting rolls the agents, which read it only at start.
3. Wait until f is the cluster's network: the DaemonSet's pod ready on
   every node, every node Ready and rid of the not-ready taint, and
   CoreDNS available on f's addresses.
"""

import hashlib
import json
import time

from kubectl_f import __version__
from kubectl_f import cilium
from kubectl_f import docs
from kubectl_f import platforms
from kubectl_f import render
from kubectl_f import versions

# This kubectl-f's release: the manifest's images are tagged with it.
VERSION = __version__

# The pod template's annotation holding f-cni-config's hash.
CONFIG_HASH = "f.einheit.dev/config-hash"

def config_hash(data):
  """A short, order-independent hash of a ConfigMap's data."""
  text = json.dumps(data or {}, sort_keys=True, separators=(",", ":"))
  return hashlib.sha256(text.encode()).hexdigest()[:16]

def stamp_config(objects):
  """Put f-cni-config's hash on the DaemonSet's pod template, in place.

  The agents read f-cni-config only when they start, and applying a
  changed ConfigMap alone changes no pod: an upgrade that turns on
  `encryption: wireguard` would wait for nothing and leave every agent
  on the old settings. With the hash in the template a changed setting
  rolls the DaemonSet, and an unchanged one rolls nothing.
  """
  cm = render.find(objects, "ConfigMap", render.CONFIGMAP)
  ds = render.find(objects, "DaemonSet", render.DAEMONSET)
  md = ds["spec"]["template"].setdefault("metadata", {})
  annotations = md.get("annotations")
  if annotations is None:
    annotations = md["annotations"] = {}
  annotations[CONFIG_HASH] = config_hash(cm.get("data"))
  return objects

def say_plan(p, out, given=()):
  """Print what was decided: each f-cni-config setting with why it was
  chosen (`p.reasons`), or `--set` for those in `given`."""
  print(f"f {'upgrade' if any('upgrade' in n for n in p.notes) else 'install'}"
        f" on {p.platform}", file=out)
  cfg = p.settings.config
  if cfg:
    print("  f-cni-config:", file=out)
  for k, v in sorted(cfg.items()):
    why = "--set" if k in given else p.reasons.get(k)
    print(f"    {k}={v}" + (f" ({why})" if why else ""), file=out)
  if p.settings.cni_bin_dir != render.CNI_BIN_DIR:
    print(f"  CNI plugins in {p.settings.cni_bin_dir} (where the "
          f"{p.platform} kubelet looks for them)", file=out)
  for img in (p.settings.image, p.settings.compiler_image):
    if img:
      print(f"  image {img}", file=out)
  if p.settings.l7:
    print("  Layer 7: f-l7 beside fd on every node (--l7), for "
          "FQDNPolicy's tls", file=out)
    workers = p.settings.l7_workers
    print("    f-l7 workers: " + (f"{workers} (--l7-workers)"
                                  if workers is not None else
                                  "one a CPU, at most 4 (f-l7's default)"),
          file=out)
    bound = p.settings.l7_max_table_entries
    if bound is not None:
      print(f"    f-l7 table entries: at most {bound} "
            f"(--l7-max-table-entries)", file=out)
  for n in p.notes:
    print(f"  note: {n}", file=out)
  for w in p.warnings:
    print(f"  WARNING: {w}", file=out)
  for e in p.errors:
    print(f"  ERROR: {e}", file=out)

def check_images(p, version):
  """A development kubectl-f renders images no registry has: an error
  unless both are given."""
  if not versions.is_dev(version):
    return
  if p.settings.image and p.settings.compiler_image:
    return
  p.errors.append(
    f"this kubectl-f is a development build ({version}), and no "
    f"registry has images tagged {version}: pass --image and "
    f"--compiler-image (built from this tree: ci/build.py image), or "
    f"install the kubectl-f of a release: "
    f"{docs.url('quickstart-kind.md', '2-install-f', version='')}")

def say_cloud(p, out):
  """Print the steps only the cloud can take."""
  if not p.cloud:
    return
  print("\nIn your cloud's console or CLI (kubectl f creates and changes "
        "no cloud resource):", file=out)
  for i, step in enumerate(p.cloud, 1):
    print(f"  {i}. {step}", file=out)

def node_ready(obj):
  """Whether a Node object is Ready."""
  return any(c.get("type") == "Ready" and c.get("status") == "True"
             for c in obj.get("status", {}).get("conditions", ()))

def readiness(kube, namespace=render.NAMESPACE):
  """What is not ready yet: a list of sentences, [] when f is the
  cluster's network."""
  waiting = []
  ds = kube.get("daemonset", render.DAEMONSET, namespace)
  if ds is None:
    return ["the f DaemonSet does not exist"]
  st = ds.get("status", {})
  want = st.get("desiredNumberScheduled", 0)
  ready = st.get("numberReady", 0)
  updated = st.get("updatedNumberScheduled", 0)
  if (ds["metadata"].get("generation", 0)
      > st.get("observedGeneration", 0)):
    waiting.append("the DaemonSet's change is not observed yet")
  elif not want or ready < want or updated < want:
    waiting.append(f"f ready on {ready} of {want} nodes "
                   f"({updated} updated)")
  for n in kube.items("nodes"):
    name = n["metadata"]["name"]
    if not node_ready(n):
      waiting.append(f"node {name} is not Ready")
    keys = {t.get("key") for t in n.get("spec", {}).get("taints") or ()}
    if platforms.TAINT in keys:
      waiting.append(f"node {name} still has {platforms.TAINT}")
  # The cluster's DNS: kind's and EKS's CoreDNS, GKE's kube-dns.
  for name in ("coredns", "kube-dns"):
    dns = kube.get("deployment", name, "kube-system")
    if dns is not None and not dns.get("status", {}).get(
        "availableReplicas"):
      waiting.append(f"{name} is not available")
  return waiting

def wait_ready(kube, timeout=600, out=None, clock=time.monotonic,
               sleep=time.sleep, every=5):
  """Poll `readiness` until nothing is left or `timeout`; the last
  list (empty on success)."""
  deadline = clock() + timeout
  last = None
  while True:
    left = readiness(kube)
    if left != last and out is not None:
      print("  waiting: " + ("; ".join(left) if left else "done"),
            file=out, flush=True)
    last = left
    if not left or clock() >= deadline:
      return left
    sleep(every)

def run(kube, args, out, gather=platforms.gather, sleep=time.sleep,
        clock=time.monotonic):
  """The install; an exit code."""
  config = {}
  for kv in args.set or ():
    key, sep, value = kv.partition("=")
    if not sep:
      print(f"--set {kv}: not KEY=VALUE", file=out)
      return 2
    config[key] = value
  facts = gather(kube)
  if getattr(facts, "helm_release", "") and not (args.force
                                                 or args.dry_run):
    # Helm's install is refused before anything else is said: a plan
    # that reads as an upgrade, then a refusal, says two things.
    print("ERROR: " + platforms.helm_refusal(facts, config), file=out)
    print("\nNothing was changed.", file=out)
    return 1
  p = platforms.plan(args.platform, facts, encryption=args.encryption,
                     config=config, image=args.image,
                     compiler_image=args.compiler_image,
                     pod_cidr_pool=args.pod_cidr_pool)
  p.settings.l7 = bool(getattr(args, "l7", False))
  p.settings.l7_workers = getattr(args, "l7_workers", None)
  if p.settings.l7_workers is not None and not p.settings.l7:
    p.errors.append("--l7-workers sets f-l7's workers: it needs --l7")
    p.settings.l7_workers = None
  elif p.settings.l7_workers is not None and not (
      1 <= p.settings.l7_workers <= 4):
    p.errors.append(f"--l7-workers is 1 to 4, not {p.settings.l7_workers}")
    p.settings.l7_workers = None
  bound = getattr(args, "l7_max_table_entries", None)
  if bound is not None and not p.settings.l7:
    p.errors.append("--l7-max-table-entries bounds f-l7's tables: it "
                    "needs --l7")
  elif bound is not None and bound < 1:
    p.errors.append(f"--l7-max-table-entries is at least 1, not {bound}")
  else:
    p.settings.l7_max_table_entries = bound
  check_images(p, VERSION)
  # Cilium's leftovers in the API: its nodes and its policies.
  p.warnings += cilium.install_warnings(
    kube, getattr(facts, "daemonsets", frozenset()),
    f_installed=getattr(facts, "f_installed", False))
  say_plan(p, out, given=config)
  stopped = bool(p.errors) and not args.force
  if stopped and not args.dry_run:
    say_cloud(p, out)
    print("\nNothing was changed. Fix the errors above, or --force to "
          "install anyway.", file=out)
    return 1
  try:
    objects = stamp_config(render.render(p.settings))
  except ValueError as exc:
    # A value the agent would refuse: not even --force applies it.
    print(f"\nERROR: {exc}\n\nNothing was changed.", file=out)
    return 1
  if args.dry_run:
    # Printed whatever the errors say: on a cluster Helm installed f on,
    # the Helm command is what the reader came for.
    print("\n# The objects kubectl f would apply:", file=out)
    print(render.to_yaml(objects), file=out)
    print("# The same with Helm:\n# " + " ".join(
      _quote(a) for a in render.helm_command(
        p.settings, version=VERSION,
        release=getattr(facts, "helm_release", "") or "f")), file=out)
    say_cloud(p, out)
    if stopped:
      print("\nWithout --dry-run, kubectl f install would stop at the "
            "errors above.", file=out)
      return 1
    return 0
  print(f"\nApplying f {VERSION} with these settings: the DaemonSet f in "
        f"{render.NAMESPACE}, its RBAC, the FQDNPolicy, FirewallPolicy and "
        f"LoadBalancerPool CRDs, and f-cni-config", file=out, flush=True)
  out.write(kube.apply(objects))
  if args.no_wait:
    say_cloud(p, out)
    return 0
  left = wait_ready(kube, timeout=args.timeout, out=out, clock=clock,
                    sleep=sleep)
  say_cloud(p, out)
  if left:
    print(f"\nf is not ready after {args.timeout} s: "
          + "; ".join(left), file=out)
    print("kubectl f status says more.", file=out)
    return 1
  print("\nf is the cluster's network. Next: kubectl f status, then "
        "kubectl f connectivity test", file=out)
  return 0

def _quote(arg):
  return arg if all(c.isalnum() or c in "-_./:=,@\\" for c in arg) else (
    "'" + arg.replace("'", "'\\''") + "'")
