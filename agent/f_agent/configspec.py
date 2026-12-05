"""What each f-cni-config key may hold: the one table, checked everywhere.

The agent reads each key as an environment variable when it starts
(`F_` and the key, upper-cased, dashes as underscores), `kubectl f
install` writes them, and the Helm chart renders them from
`.Values.config`. A value none of them checked used to be taken as the
default without a word -- `routing: tunel` ran natively routed and
reported healthy -- or crash the agent with a traceback naming the
environment variable rather than the key (`mtu: 1500b`). So every value
is checked against this table:

  * by the agent at start (`check_env`), which refuses to start and says
    which key holds what, and what it may hold;
  * by `kubectl f install` before it applies anything (render.Settings);
  * by `kubectl f status`, which names a bad value in the live
    ConfigMap;
  * by the chart, from `chart_spec()`'s patterns, held equal to the
    chart's own copy by deploy/tests/test_helm_chart.py.

An empty value is every key's default. This file has no dependency
beyond the standard library: kubectl-f carries it too
(kubectl-f/kubectl_f/configspec.py is a link to it).
"""

import dataclasses
import ipaddress
import re

# The levels both of f's processes know: fd's names (spdlog), which the
# agent maps onto Python's.
LOG_LEVELS = ("trace", "debug", "info", "warn", "error")

@dataclasses.dataclass(frozen=True)
class Setting:
  """One key: `pattern` (anchored, RE2- and Python-compatible) what its
  text must match; `lo`/`hi` the range of a number; `check` a further
  test raising ValueError; `allowed` what it may hold, in words."""
  pattern: str
  allowed: str
  lo: int = None
  hi: int = None
  check: object = None

def _number(lo, hi, what="a number"):
  return Setting(r"^[0-9]*$", f"{what} from {lo} to {hi}", lo=lo, hi=hi)

def _choice(*names):
  words = (", ".join(names[:-1]) + " or " + names[-1]) if len(names) > 1 \
    else names[0]
  return Setting("^(" + "|".join(names) + ")?$", words)

def _flag():
  return Setting(r"^[01]?$", '"0" or "1"')

def _rate(what):
  return Setting(r"^(?i:on|off|true|false|yes|no|[0-9]+)?$",
                 f"on, off, or {what} a second from 1 to 1000000",
                 check=_check_rate)

def _check_rate(text):
  word = text.strip().lower()
  if word in ("on", "off", "true", "false", "yes", "no"):
    return
  if not 0 <= int(word) <= 1_000_000:
    raise ValueError("out of range")

def _check_host(text):
  if ":" in text:
    ipaddress.ip_address(text)

def _check_prefixes(text):
  for part in text.split(","):
    if part.strip():
      ipaddress.ip_network(part.strip(), strict=False)

def _check_pool(text):
  if ipaddress.ip_network(text.strip(), strict=True).version != 4:
    raise ValueError("not IPv4")

def _check_address(text):
  if text != "node":
    ipaddress.ip_address(text)

def _check_url(text):
  if not re.match(r"^https?://[^/\s]+", text):
    raise ValueError("no host")

SPEC = {
  "api-host": Setting(r"^[A-Za-z0-9.:_-]*$",
                      "an address or a name the node's resolver knows",
                      check=_check_host),
  "api-port": _number(1, 65535, "a port"),
  "socket-lb": _flag(),
  "nodeports": _flag(),
  "nodeport-mode": _choice("snat", "dsr"),
  "nodeport-acceleration": _choice("off", "xdp"),
  "masquerade": _flag(),
  "cluster-cidrs": Setting(r"^[0-9A-Fa-f.:/, ]*$",
                           "comma-separated address ranges "
                           "(10.96.0.0/12,fd00::/108)",
                           check=_check_prefixes),
  "masquerade6": _flag(),
  "routing": _choice("native", "tunnel"),
  "encryption": _choice("none", "wireguard"),
  "wireguard-port": _number(1, 65535, "a port"),
  "routes": _flag(),
  "mtu": _number(576, 65535),
  "ipv6": _flag(),
  "pod-cidr-pool": Setting(r"^[0-9./]*$",
                           "an IPv4 range (10.244.0.0/16)",
                           check=_check_pool),
  "pod-cidr-size": _number(1, 30, "a prefix length"),
  "proxy-healthz": _number(0, 65535, "a port (0: off)"),
  "metrics-port": _number(0, 65535, "a port (0: off)"),
  "metrics-address": Setting(r"^(node|[0-9A-Fa-f.:]+)?$",
                             "node or an address", check=_check_address),
  "drop-events": _rate("a rate"),
  "flow-records": _rate("a rate"),
  "flow-sample": _number(1, 1_000_000),
  "flow-otlp-endpoint": Setting(r"^(https?://\S+)?$",
                                "an http:// or https:// URL",
                                check=_check_url),
  "services-max": _number(1, 1 << 20),
  "dns-service": Setting(r"^([a-z0-9-]+/[a-z0-9.-]+)?$",
                         "namespace/name of a Service"),
  "dns-upstream": Setting(r"^[0-9A-Fa-f.:/, ]*$",
                          "comma-separated addresses or prefixes",
                          check=_check_prefixes),
  "fqdn-ttl-min": _number(1, 2_147_483_647, "seconds"),
  "fqdn-ttl-max": _number(1, 2_147_483_647, "seconds"),
  "log-level": _choice(*LOG_LEVELS),
}

# The keys, in the order the chart's values and the manifest list them.
KEYS = tuple(SPEC)

def env_name(key):
  """The environment variable the DaemonSet hands key `key` in."""
  return "F_" + key.upper().replace("-", "_")

def _quoted(value):
  return '"' + str(value).replace('"', '\\"') + '"'

def problem(key, value):
  """Why `value` is not one key `key` may hold, in a sentence naming
  both; None when it may. An unknown key is a problem too."""
  spec = SPEC.get(key)
  if spec is None:
    return (f"{key} is not an f-cni-config key (the keys: "
            f"{', '.join(KEYS)})")
  text = "" if value is None else str(value)
  if text == "":
    return None
  bad = f"{key}: {_quoted(text)} is not {spec.allowed}"
  if not re.match(spec.pattern, text):
    return bad
  if spec.lo is not None and not spec.lo <= int(text) <= spec.hi:
    return bad
  if spec.check is not None:
    try:
      spec.check(text)
    except ValueError:
      return bad
  return None

def problems(data):
  """Every problem of the ConfigMap data `data` (a dict), sorted by key;
  keys not in SPEC (fd.yaml) are left to their own readers."""
  out = []
  for key in sorted(data or {}):
    if key in SPEC:
      p = problem(key, data[key])
      if p:
        out.append(p)
  return out + _together(data or {})

def _together(data):
  """What two keys say to each other."""
  out = []
  lo, hi = data.get("fqdn-ttl-min") or "", data.get("fqdn-ttl-max") or ""
  if (str(lo).isdigit() and str(hi).isdigit() and int(lo) > int(hi)):
    out.append(f"fqdn-ttl-min {lo} is more than fqdn-ttl-max {hi}")
  return out

def from_env(environ):
  """The f-cni-config keys set in `environ`, by key."""
  return {k: environ[env_name(k)] for k in KEYS if env_name(k) in environ}

def check_env(environ):
  """`problems` of the settings the DaemonSet handed in `environ`."""
  return problems(from_env(environ))

def chart_spec():
  """What the chart checks (deploy/helm/f/templates/_helpers.tpl,
  f.configSpec): per key its pattern and words, and a number's range."""
  out = {}
  for key, s in SPEC.items():
    d = {"pattern": s.pattern, "allowed": s.allowed}
    if s.lo is not None:
      d["min"], d["max"] = s.lo, s.hi
    out[key] = d
  return out
