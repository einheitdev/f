"""deploy/k8s/f-cni.yaml with a cluster's settings, and the same as Helm
values.

One description of an install, `Settings`, gives both: `render` changes
the manifest's objects the way the chart's templates change them for
`helm_values(settings)`. deploy/tests/test_helm_chart.py renders both
for every platform's settings and requires the same objects, so the
CLI's install and `helm install` with the values it prints cannot say
different things.
"""

import copy
import dataclasses

import yaml

from kubectl_f import configspec
from kubectl_f import manifest_text

# The f-cni-config keys, the chart's list too
# (deploy/helm/f/templates/_helpers.tpl), and what each may hold
# (configspec.py, the agent's own table).
CONFIG_KEYS = configspec.KEYS

REPOSITORY = "ghcr.io/einheitdev/f"
COMPILER_REPOSITORY = "ghcr.io/einheitdev/f-compiler"
CNI_BIN_DIR = "/opt/cni/bin"
CNI_CONF_DIR = "/etc/cni/net.d"
NAMESPACE = "kube-system"
DAEMONSET = "f"
CONFIGMAP = "f-cni-config"

@dataclasses.dataclass
class Settings:
  """What an install sets beyond the manifest's defaults. Empty images
  keep the manifest's (the release's own)."""
  config: dict = dataclasses.field(default_factory=dict)
  image: str = ""
  compiler_image: str = ""
  cni_bin_dir: str = CNI_BIN_DIR
  cni_conf_dir: str = CNI_CONF_DIR
  # None: the agent's default taint; "": remove none.
  ready_taint: str = None
  # Layer 7: f-l7 beside fd in every f pod (the chart's l7.enabled).
  l7: bool = False
  # f-l7's worker threads (the chart's l7.workers), 1 to 4; None: f-l7's
  # own default, one a CPU it may run on, at most 4.
  l7_workers: int = None
  # The most entries f-l7 holds in all its tables (the chart's
  # l7.maxTableEntries); None: no bound.
  l7_max_table_entries: int = None

  def check(self):
    """Raise ValueError for a key that is not an f-cni-config key, or a
    value the agent would refuse (configspec.py)."""
    unknown = sorted(set(self.config) - set(CONFIG_KEYS))
    if unknown:
      raise ValueError(f"not f-cni-config keys: {', '.join(unknown)} "
                       f"(the keys: {', '.join(CONFIG_KEYS)})")
    bad = configspec.problems({k: v for k, v in self.config.items()
                               if v is not None})
    if bad:
      raise ValueError("f-cni-config " + "; ".join(bad))
    if self.l7_workers is not None and not self.l7:
      raise ValueError("f-l7's workers are set without f-l7 (--l7)")
    if self.l7_workers is not None and not 1 <= self.l7_workers <= 4:
      raise ValueError(f"f-l7's workers are 1 to 4, not "
                       f"{self.l7_workers}")
    if self.l7_max_table_entries is not None and not self.l7:
      raise ValueError("f-l7's bound on table entries is set without "
                       "f-l7 (--l7)")
    if self.l7_max_table_entries is not None and (
        self.l7_max_table_entries < 1):
      raise ValueError(f"f-l7's bound on table entries is at least 1, "
                       f"not {self.l7_max_table_entries}")

def load(text=None):
  """The manifest's objects, in order."""
  return [d for d in yaml.safe_load_all(text or manifest_text()) if d]

def find(objects, kind, name):
  """The object of `kind` named `name`."""
  for o in objects:
    if o.get("kind") == kind and o["metadata"]["name"] == name:
      return o
  raise KeyError(f"{kind}/{name} is not in the manifest")

# The init container only `encryption: wireguard` needs, and the only
# privileged one in the compiler image: the manifest has it (it exits at
# once there without encryption, and an edit of the ConfigMap by hand
# may turn encryption on), `render` and the chart only with encryption.
WIREGUARD_INIT = "wireguard"

def without_wireguard_init(spec, config):
  """Drop the `wireguard` init container from a pod `spec` unless
  `config` (f-cni-config's data) turns encryption on."""
  if config.get("encryption") == "wireguard":
    return
  spec["initContainers"] = [c for c in spec.get("initContainers", [])
                            if c["name"] != WIREGUARD_INIT]

# Layer 7 (the chart's `l7.enabled`, templates/daemonset.yaml and
# configmap.yaml): fd.yaml's `l7` section, f-l7's container and its
# scratch volume, as the chart renders them with its default values.
L7_FD_YAML = """\
# f-l7, the DaemonSet's `l7` container (docs/kubernetes.md, "Names
# in TLS"): fwd hands it the datapath over the socket, given to the
# group f-l7 (gid 65532 in f's image, the container's group). The
# mark is a bit no tunnel stamp and no kube-proxy mark uses, and so
# is terminate_mark, which a connection a FirewallPolicy hands to a
# proxy carries to f-l7's listener (docs/kubernetes.md, "Handing
# connections to a proxy").
l7:
  enabled: true
  mark: 0x1000
  terminate_mark: 0x2000
  socket: /run/f/l7.sock
  group: f-l7
"""
L7_CONTAINER = "l7"
# f-l7's state file, and its probes of it (f/l7/health.h): ready while
# it can work, alive while it writes the file at all.
L7_STATS = "/run/f-l7/stats.json"
L7_HEALTH = "/run/f-l7/health.json"
L7_PROBE = ["/usr/bin/f-l7", "--probe"]
L7_VOLUME = "l7-run"

def l7_container(image, pull_policy, workers=None, max_entries=None):
  """f-l7's container, from the runtime image `image`; `workers`, its
  worker threads (None: f-l7's default); `max_entries`, the most
  entries its tables hold together (None: no bound)."""
  more = ["--workers", str(workers)] if workers is not None else []
  if max_entries is not None:
    more += ["--max-table-entries", str(max_entries)]
  return {
    "name": L7_CONTAINER,
    "image": image,
    "imagePullPolicy": pull_policy,
    "terminationMessagePolicy": "FallbackToLogsOnError",
    "args": ["/usr/bin/f-l7", "--socket", "/run/f/l7.sock", "--stats",
             L7_STATS, "--health", L7_HEALTH] + more,
    "securityContext": {
      "runAsUser": 65532,
      "runAsGroup": 65532,
      "runAsNonRoot": True,
      "allowPrivilegeEscalation": False,
      "readOnlyRootFilesystem": True,
      "capabilities": {"drop": ["ALL"]},
      "seccompProfile": {"type": "Unconfined"},
    },
    "volumeMounts": [
      {"name": "run", "mountPath": "/run/f", "readOnly": True},
      {"name": L7_VOLUME, "mountPath": "/run/f-l7"},
    ],
    "readinessProbe": {
      "exec": {"command": L7_PROBE + ["ready", "--health", L7_HEALTH]},
      "periodSeconds": 5,
      "timeoutSeconds": 3,
    },
    "livenessProbe": {
      "exec": {"command": L7_PROBE + ["alive", "--health", L7_HEALTH]},
      "initialDelaySeconds": 10,
      "periodSeconds": 10,
      "timeoutSeconds": 3,
      "failureThreshold": 3,
    },
    "resources": {
      "limits": {"memory": "256Mi"},
      "requests": {"cpu": "50m", "memory": "32Mi"},
    },
  }

def with_l7(spec, data, workers=None, max_entries=None):
  """f-l7 in a pod `spec` and fd.yaml (in f-cni-config's `data`), with
  `workers` worker threads (None: f-l7's default) and at most
  `max_entries` table entries (None: no bound)."""
  data["fd.yaml"] = data["fd.yaml"] + L7_FD_YAML
  fd = next(c for c in spec["containers"] if c["name"] == "fd")
  spec["containers"].append(l7_container(fd["image"],
                                         fd["imagePullPolicy"], workers,
                                         max_entries))
  spec["volumes"].append({"name": L7_VOLUME, "emptyDir": {}})

def _containers(spec):
  return spec.get("initContainers", []) + spec.get("containers", [])

def _is_compiler(image):
  return image.rsplit(":", 1)[0].endswith("f-compiler")

def split_digest(ref):
  """(the reference without its digest, the digest or "")."""
  name, sep, digest = ref.partition("@")
  return (name, digest) if sep else (ref, "")

def split_image(ref):
  """(repository, tag) of an image reference; a digest is left out."""
  ref = split_digest(ref)[0]
  repo, sep, tag = ref.rpartition(":")
  if not sep or "/" in tag:
    return ref, ""
  return repo, tag

def render(settings, objects=None):
  """The manifest's objects with `settings` applied; `objects` default
  to this release's manifest."""
  settings.check()
  out = copy.deepcopy(objects if objects is not None else load())
  cm = find(out, "ConfigMap", CONFIGMAP)
  data = cm.setdefault("data", {})
  for key, value in settings.config.items():
    if value is not None:
      data[key] = str(value)
  # Every key, "" where it is the agent's default, as the chart renders
  # it: a key an earlier install set and this one does not is then
  # overwritten, not left behind by a three-way merge (Helm's, or
  # kubectl apply's against an object another tool wrote).
  for key in CONFIG_KEYS:
    data.setdefault(key, "")
  ds = find(out, "DaemonSet", DAEMONSET)
  pod = ds["spec"]["template"]
  spec = pod["spec"]
  without_wireguard_init(spec, data)
  for c in _containers(spec):
    if settings.compiler_image and _is_compiler(c["image"]):
      c["image"] = settings.compiler_image
    elif settings.image and not _is_compiler(c["image"]):
      c["image"] = settings.image
  if settings.l7:
    with_l7(spec, data, settings.l7_workers,
            settings.l7_max_table_entries)
  for v in spec["volumes"]:
    if v["name"] == "cni-bin":
      v["hostPath"]["path"] = settings.cni_bin_dir
    if v["name"] == "cni-conf":
      v["hostPath"]["path"] = settings.cni_conf_dir
  port = settings.config.get("metrics-port")
  agent = next(c for c in spec["containers"] if c["name"] == "agent")
  if port is not None:
    if str(port) == "0":
      pod["metadata"].pop("annotations", None)
      agent.pop("ports", None)
    else:
      pod["metadata"]["annotations"]["prometheus.io/port"] = str(port)
      agent["ports"][0]["containerPort"] = int(port)
  if settings.ready_taint is not None:
    env = agent["env"]
    at = next(i for i, e in enumerate(env) if e["name"] == "F_DAEMONSET")
    env.insert(at + 1, {"name": "F_READY_TAINT",
                        "value": settings.ready_taint})
  return out

def helm_values(settings):
  """The chart's values for `settings`: only what differs from the
  chart's defaults."""
  settings.check()
  values = {}
  config = {k: str(v) for k, v in settings.config.items() if v is not None}
  if config:
    values["config"] = config
  for key, ref in (("image", settings.image),
                   ("compilerImage", settings.compiler_image)):
    if ref:
      repo, tag = split_image(ref)
      digest = split_digest(ref)[1]
      values[key] = {"repository": repo}
      # The chart renders repository@digest when a digest is given.
      if digest:
        values[key]["digest"] = digest
      elif tag:
        values[key]["tag"] = tag
  if settings.cni_bin_dir != CNI_BIN_DIR:
    values["cniBinDir"] = settings.cni_bin_dir
  if settings.cni_conf_dir != CNI_CONF_DIR:
    values["cniConfDir"] = settings.cni_conf_dir
  if settings.ready_taint is not None:
    values["readyTaint"] = settings.ready_taint
  if settings.l7:
    values["l7"] = {"enabled": True}
    if settings.l7_workers is not None:
      values["l7"]["workers"] = settings.l7_workers
    if settings.l7_max_table_entries is not None:
      values["l7"]["maxTableEntries"] = settings.l7_max_table_entries
  return values

def _flatten(prefix, value, out):
  if isinstance(value, dict):
    for k, v in value.items():
      _flatten(f"{prefix}.{k}" if prefix else k, v, out)
  else:
    out.append((prefix, value))

def helm_set_args(settings):
  """`--set-string k=v` arguments giving `helm_values(settings)`; a
  bool `--set k=true`, which the chart's schema reads as one."""
  pairs = []
  _flatten("", helm_values(settings), pairs)
  args = []
  for key, value in pairs:
    if isinstance(value, bool):
      args += ["--set", f"{key}={str(value).lower()}"]
      continue
    # Helm's --set reads commas and dots in a value as syntax.
    value = str(value).replace("\\", "\\\\").replace(",", "\\,")
    args += ["--set-string", f"{key}={value}"]
  return args

def helm_command(settings, chart="oci://ghcr.io/einheitdev/charts/f",
                 version=None, release="f"):
  """The `helm install` command line that installs what `render`
  renders, as Helm release `release`."""
  argv = ["helm", "upgrade", "--install", release, chart,
          "--namespace", NAMESPACE]
  if version:
    argv += ["--version", version]
  return argv + helm_set_args(settings)

def to_yaml(objects):
  """The objects as one multi-document YAML."""
  return yaml.safe_dump_all(objects, sort_keys=False,
                            default_flow_style=False)
