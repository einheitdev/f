"""FirewallPolicy: FWL as cluster policy, with its own tests.

docs/kubernetes.md § "FirewallPolicy: policy written in FWL". A
cluster-scoped resource of f's own whose body is an FWL program:

    apiVersion: f.einheit.dev/v1alpha1
    kind: FirewallPolicy
    metadata: {name: shop-ssh-guard}
    spec:
      namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop}}
      podSelector: {matchLabels: {app: sshd}}
      policy: |
        table banned { kind = ipv4  max = 65536  ttl = 3600 }
        endpoints pods
        @tc_egress(pods)
        drop if pkt.src_ip in banned
        remember pkt.src_ip in banned if pkt.proto == tcp and ...
      tests:
        - name: the eleventh SYN in a second is banned
          hook: tc_egress
          sequence: [...]

**The program is a whole FWL unit**, so `fwl check` compiles it and
`fwl test` runs `.pkt` cases against it as they are: its `tests` are
`.pkt` cases without `source_fw`. It names at most two endpoints zones,
`pods` (the selected pods' veths: `@tc_ingress` is what a pod sends,
`@tc_egress` what is delivered to it) and `uplink` (the node's uplink:
`@tc_ingress` from the wire, `@tc_egress` to it), with Tier 1 rules
only, and the tables it declares: learned (`ttl`, written by its own
`remember`) or fed (`source`, whose entries are the spec's `tables`).

**How it composes** (`Embedded.lines`). Each block's rules are put at
the top of the same hook of the node's policy, before the
NetworkPolicy checks and before conntrack admits an established flow,
guarded by the policy's selector (`pkt.endpoint in <prefix>`: the
selected pods' identities, and the node's own for its uplink). A
FirewallPolicy only ever takes traffic away: its `drop` drops; its
`allow` -- and falling off its end -- means "this policy has no
objection", and the packet goes on to the next FirewallPolicy (in
order of name) and then to NetworkPolicy and FQDNPolicy, which decide
as they would without it. So `allow if A` becomes `not (A)` in every
later rule of the block, which is why an allow's condition must read
the same at every later rule: no `rate_limit`, no `count(...)`, no
table a later `remember` writes (`_check_allow`).

**Validated before it is in force** (`check`): the spec's shape, the
program compiled by fwl's analyzer, what the node can embed, and its
own tests through fwl's specification and interpreter oracles (`fwl
test` without the BPF oracle). A policy that fails is not put in force;
the version that last passed stays (`Registry`), and the agent says so
(`Health`: an Event on the FirewallPolicy, `f_agent_firewall_policies`,
`/status`). `f-agent firewall test` and `kubectl f policy test` run the
same check offline, with the BPF oracle where the kernel allows it.

Every name a policy declares -- its tables and counters -- is
prefixed with the policy's own (`prefix_for`), so two policies never
share state, and a ban survives any other policy's change: a learned
table keeps its name, and fd adopts it across a reload.

**Rules by name** (docs/kubernetes.md, "Dropping by name"). A rule of
`@tc_ingress(pods)` may read a Layer 7 field (`tls.sni`, `http.host`,
...): a drop of what the selected pods send, decided once per
connection by f-l7 on its first bytes. Such a block's rules from its
first rule by name on (its tail) are all drops by name; each becomes a
rule of the node's L7 section, at the end of the pods' @tc_ingress
after every per-packet check (fwl's rule 5: what follows the first L7
rule reads only what f-l7 reads). Its selector there is the selected
pods' addresses on the node, in tables f-l7 alone reads (`l7_only`,
`<prefix>_l7src`, `<prefix>_l7src6`), so a policy by name costs the
hook no map; an allow above the tail is carried into it as `not (A)`
when f-l7 can read A, and left out when A says `and not l7` (it never
exempts a held connection). `l7` in the policy's own rules is its own
hold predicate, written out. Beside an FQDNPolicy's `tls` the tails go
before its sets of names at the same park, and what the sender's policy
admits otherwise after them, which the park reads for f-l7 (fwl's rule
10, the datapath tail; `translate._sni_lines`). A node without Layer 7
leaves the tails out and says so (`translate.Plan.firewall_partial`,
`Health`): the rest of the policy is in force, its drops by name are
not.
"""

import argparse
import dataclasses
import hashlib
import ipaddress
import json
import logging
import os
import pathlib
import re
import sys
import tempfile

from f_agent import events
from f_agent import labels

LOG = logging.getLogger("f-agent.firewall")

GROUP = "f.einheit.dev"
VERSION = "v1alpha1"
KIND = "FirewallPolicy"
PLURAL = "firewallpolicies"
API_PATH = f"/apis/{GROUP}/{VERSION}/{PLURAL}"

# The endpoints zones a policy may name: the pods' veths and the node's
# uplink, as the agent's own policy names them (translate.py).
POD_ZONE = "pods"
HOST_ZONE = "uplink"
ZONES = (POD_ZONE, HOST_ZONE)
HOOKS = ("tc_ingress", "tc_egress")

# Table kinds a policy may declare. A learned table is written by its
# own `remember`; a fed one holds the spec's `tables` entries, written
# by the agent as fd's runtime writes (no compile when they change).
LEARNED_KINDS = ("ipv4", "ipv6")
FED_KINDS = ("cidr4", "cidr6", "ipv4", "ipv6", "port", "fqdn")
# A fed table of names (`tls.sni in <table>`): each entry a name, `*.`
# and a name, or `*`, as fwl's fqdn kind takes them, written with the
# one class every entry has (a rule by name reads membership alone).
NAMES_KIND = "fqdn"
NAME_CLASS = 1
# The tables f-l7 alone reads that hold the selected pods' addresses on
# a node, for the policy's rules by name.
L7_SRC = "l7src"
L7_SRC6 = "l7src6"
# Where rules by name may stand: the park sits at the pods' @tc_ingress,
# what a selected pod sends.
L7_BLOCK = (POD_ZONE, "tc_ingress")

# Tokens a policy may not use, and why (the node's policy owns them).
_REFUSED = {
  "GEOIP": "geoip() is not available to a FirewallPolicy: the agent's "
           "bundle has no GeoIP database",
  "IDENT": "ident() reads the agent's identity tables, which are not a "
           "FirewallPolicy's to read; select pods with the selectors",
  "ENDPOINT_FIELD": "pkt.endpoint is the agent's identity numbering; "
                    "select pods with the selectors",
  "ZONE_FIELD": "pkt.zone is refused: a block already is one zone",
  "OBSERVE": "observe is refused: what the pods learn from DNS is "
             "FQDNPolicy's",
  "REDIRECT": "redirect is refused: delivery is the agent's",
  "MASQUERADE": "masquerade is refused: the uplink's translations are "
                "the agent's",
  "SNAT": "snat is refused: NAT is not a rule action at a tc hook",
  "DNAT": "dnat is refused: NAT is not a rule action at a tc hook",
  "DEF": "a def (Tier 2 or a helper) is refused: a FirewallPolicy is "
         "a list of rules (Tier 1)",
  "CHAIN": "chain is refused: the node's policy is split by the compiler",
  "ZONE": "a listed zone is refused: name `endpoints pods` or "
          "`endpoints uplink`",
}

# The rule actions a policy may take. allow and drop are terminal;
# the others record and fall through.
_ACTIONS = ("ALLOW", "DROP", "LOG", "COUNT", "REMEMBER")

class PolicyError(ValueError):
  """Why a FirewallPolicy cannot be put in force, in one sentence."""

@dataclasses.dataclass
class FirewallPolicy:
  """An f.einheit.dev/v1alpha1 FirewallPolicy (cluster-scoped)."""
  name: str
  spec: dict
  generation: int = 0
  # For an Event's involvedObject: `kubectl describe` finds a cluster-
  # scoped object's Events by uid (and an empty namespace).
  uid: str = dataclasses.field(default="", compare=False)

  @property
  def key(self):
    """The policy's name: it is cluster-scoped."""
    return self.name

  @classmethod
  def from_api(cls, obj):
    """From the API object."""
    meta = obj.get("metadata") or {}
    spec = obj.get("spec")
    return cls(name=meta.get("name", ""),
               spec=spec if isinstance(spec, dict) else {},
               generation=int(meta.get("generation") or 0),
               uid=meta.get("uid", "") or "")

def digest(spec):
  """A spec, as one comparable string: what a check is cached by."""
  return hashlib.sha256(json.dumps(spec, sort_keys=True, default=str)
                        .encode()).hexdigest()[:16]

def prefix_for(name):
  """The prefix of every name a policy declares in the node's policy,
  and the name of its selector table: `fwp_`, the policy's name as an
  identifier, and 4 hex digits of its digest (two names that read the
  same as identifiers stay apart)."""
  slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:24]
  return f"fwp_{slug}_{hashlib.sha256(name.encode()).hexdigest()[:4]}"

@dataclasses.dataclass(frozen=True)
class TableSpec:
  """A table a policy declares. `ttl` set: learned; else fed with
  `entries`."""
  name: str
  kind: str
  max_entries: int
  ttl: int | None = None
  entries: tuple = ()

  @property
  def learned(self):
    """Whether rules write it (`remember`), rather than the agent."""
    return self.ttl is not None

  @property
  def role(self):
    """The reconciler's role for a fed table's entries."""
    if self.kind == NAMES_KIND:
      return "names"
    return "fw_port" if self.kind == "port" else "fw_addr"

@dataclasses.dataclass(frozen=True)
class Rule:
  """One rule of a policy's block, as written and as embedded.

  `emitted` is None for a rule that is not a rule of its own in the
  node's policy: an allow (it becomes a negated guard of the rules
  after it) or a `default allow`. `by_name`: a drop by name, which
  goes to the node's L7 section; its `emitted` starts with `drop if
  <SRC_GUARD>`, the selected pods' addresses (`Embedded.l7_lines`).
  """
  index: int
  line: int
  text: str
  emitted: str | None
  by_name: bool = False

# Where a rule by name's selector goes, filled in per node (the tables
# it names depend on the node's families).
SRC_GUARD = "@SRC@"

@dataclasses.dataclass(frozen=True)
class Embedded:
  """A checked FirewallPolicy, ready for the node's policy text."""
  name: str
  digest: str
  prefix: str
  pod_selector: object = None
  ns_selector: object = None
  node_selector: object = None
  # ((zone, hook), (Rule, ...)), in the program's order.
  blocks: tuple = ()
  tables: tuple = ()
  # (passed, total) of its own tests.
  tests: tuple = (0, 0)
  # The tables only its rules by name read (by the policy's names): a
  # node that leaves those rules out declares none of them.
  by_name_tables: frozenset = frozenset()

  def zones(self):
    """The zones the policy has blocks for."""
    return {z for (z, _h), _r in self.blocks}

  def table_name(self, table):
    """The node's name for one of the policy's tables."""
    return f"{self.prefix}_{table}"

  def selects_node(self, node_labels):
    """Whether the policy is put on a node with these labels."""
    if self.node_selector is None:
      return True
    return labels.matches(self.node_selector, node_labels or {})

  def rules(self, zone, hook):
    """The policy's rules of one block, () when it has none."""
    for (z, h), rules in self.blocks:
      if (z, h) == (zone, hook):
        return rules
    return ()

  def lines(self, zone, hook):
    """The policy's text for one hook of the node's policy: a comment
    naming the policy and the rule before each embedded rule (which
    `f-agent explain` reads back), nothing for a hook it has no block
    for. Its rules by name are `l7_lines`'."""
    out = []
    for r in self.rules(zone, hook):
      if r.emitted is None or r.by_name:
        continue
      out.append(comment(self.name, r))
      out.append(r.emitted)
    return out

  def by_name(self):
    """The policy's rules by name, every block's, in order."""
    return [r for _zh, rules in self.blocks for r in rules if r.by_name]

  def l7_src(self, family=4):
    """The node's name of the table of the selected pods' addresses its
    rules by name read (f-l7's alone)."""
    return f"{self.prefix}_{L7_SRC if family == 4 else L7_SRC6}"

  def l7_lines(self, zone, hook, dual=False):
    """The policy's rules by name for the node's L7 section of one
    hook, each after its comment, selecting the pods by their addresses
    (`l7_src`; with `dual`, either family's)."""
    guard = f"pkt.src_ip in {self.l7_src(4)}"
    if dual:
      guard = f"({guard} or pkt.src_ip6 in {self.l7_src(6)})"
    out = []
    for r in self.rules(zone, hook):
      if not r.by_name:
        continue
      out.append(comment(self.name, r))
      out.append(r.emitted.replace(SRC_GUARD, guard, 1))
    return out

  def declarations(self, table_dir, selector_max, dual=False, l7=False):
    """The table declarations the policy adds to the node's policy:
    its selector, then its own tables under their node names, and with
    `l7` (its rules by name are in force on the node) the tables of the
    selected pods' addresses they read, which f-l7 alone reads."""
    out = [_decl(self.prefix, "ident", selector_max,
                 source=f"{table_dir}/{self.prefix}.txt")]
    if l7 and self.by_name():
      families = (4, 6) if dual else (4,)
      for f in families:
        name = self.l7_src(f)
        out.append(_decl(name, "cidr4" if f == 4 else "cidr6",
                         selector_max, source=f"{table_dir}/{name}.txt",
                         l7_only=True))
    for t in self.tables:
      if t.name in self.by_name_tables and not l7:
        continue
      name = self.table_name(t.name)
      if t.learned:
        out.append(_decl(name, t.kind, t.max_entries, ttl=t.ttl))
      else:
        out.append(_decl(name, t.kind, t.max_entries,
                         source=f"{table_dir}/{name}.txt"))
    return out

def _decl(name, kind, max_entries, source=None, ttl=None, l7_only=False):
  body = f"table {name} {{\n  kind = {kind}\n  max = {max_entries}\n"
  if ttl is not None:
    body += f"  ttl = {ttl}\n"
  else:
    body += f"  source = \"{source}\"\n  writable = true\n"
  if l7_only:
    body += "  l7_only = true\n"
  return body + "}\n"

# The comment the agent writes above each embedded rule.
_COMMENT = "# FirewallPolicy {name} rule {index} (line {line}): {text}"
_COMMENT_RE = re.compile(
  r"^# FirewallPolicy (\S+) rule (\d+|default) \(line (\d+)\): (.*)$")

def comment(name, rule):
  """The comment line naming where an embedded rule came from."""
  return _COMMENT.format(name=name, index=rule.index, line=rule.line,
                         text=rule.text)

def origin(text_lines, line):
  """{policy, index, line, text} of the FirewallPolicy rule at `line`
  (1-based) of the node's policy text, from the comment above it; None
  for a rule that is not a FirewallPolicy's."""
  if line < 2 or line - 2 >= len(text_lines):
    return None
  m = _COMMENT_RE.match(text_lines[line - 2].strip())
  if m is None:
    return None
  index = m.group(2)
  return {"policy": m.group(1),
          "index": index if index == "default" else int(index),
          "line": int(m.group(3)), "text": m.group(4)}

def policies_in(lines):
  """The names of the FirewallPolicies whose rules the node's policy
  text embeds, from the comments above them, sorted."""
  names = set()
  for line in lines:
    m = _COMMENT_RE.match(line.strip())
    if m is not None:
      names.add(m.group(1))
  return sorted(names)

# ---------------------------------------------------------------------------
# Checking a policy
# ---------------------------------------------------------------------------

def load_fwl():
  """fwl's modules this needs, imported only when a policy exists."""
  from fwl import analyzer, parser, pkt, runner  # noqa: PLC0415
  from fwl import ast, l7_rules, table_entries  # noqa: PLC0415
  from fwl.errors import FwlException  # noqa: PLC0415
  return type("Fwl", (), {
    "analyzer": analyzer, "parser": parser, "pkt": pkt, "runner": runner,
    "table_entries": table_entries, "FwlException": FwlException,
    "ast": ast, "l7_rules": l7_rules})

def _selector(spec, field, where):
  sel = spec.get(field)
  if sel is None:
    return None
  if not isinstance(sel, dict):
    raise PolicyError(f"{where}: {field} is not a label selector")
  try:
    labels.matches(sel, {})
  except labels.SelectorError as exc:
    raise PolicyError(f"{where}: {field}: {exc}") from exc
  return labels.canonical(sel)

def _one_line(exc):
  return " ".join(str(exc).split())

def _pos(tok):
  return (tok.line, tok.column)

def _first_by_name(zp, fwl):
  """The index of a block's first rule by name, None without one."""
  return next((i for i, r in enumerate(zp.rules)
               if fwl.l7_rules.is_l7_rule(r)), None)

def _says_not_held(cond, fwl):
  """Whether a condition has `not l7` as one of its `and` operands: it
  is false for every connection the block holds."""
  return any(isinstance(c, fwl.ast.NotOp)
             and isinstance(c.inner, fwl.ast.L7Held)
             for c in fwl.l7_rules.conjuncts(cond))

def _f_l7_reads(cond, decls, fwl):
  """Whether f-l7 can answer `cond` from a connection's tuple: its
  addresses, ports and protocol, against literals or fed tables of
  those (fwl's rule 5, `l7_rules._check_tuple_leaf`)."""
  a = fwl.ast
  for n in fwl.l7_rules.walk(cond):
    if isinstance(n, (a.AndOp, a.OrOp, a.NotOp)):
      continue
    if not (isinstance(n, a.Comparison) and n.lookup is None
            and n.field.name in fwl.l7_rules._TUPLE_FIELDS
            and not isinstance(n.operand, a.GeoIp)):
      return False
    if isinstance(n.operand, a.TableRef):
      d = decls.get(n.operand.name)
      if (d is None or d.source is None or d.ttl_s is not None
          or d.kind not in fwl.l7_rules._TUPLE_TABLE_KINDS):
        return False
  return True

def _check_by_name_blocks(parsed, where, fwl):
  """Where a policy's rules by name may stand, and what may stand
  beside them (module docstring, "Rules by name"). {block index:
  (index of its first rule by name, {index of an allow above it: True
  when the tail carries it as `not (A)`, False when it says `and not
  l7`})} of the blocks with any."""
  decls = {t.name: t for t in parsed.tables}
  out = {}
  for b, zp in enumerate(parsed.programs):
    first = _first_by_name(zp, fwl)
    if first is None:
      continue
    r0 = zp.rules[first]
    line = r0.span.line
    if (zp.zone_name, zp.hook.kind) != L7_BLOCK:
      if zp.zone_name == HOST_ZONE:
        why = ("the node's uplink is where the pods' masqueraded replies "
               "and NodePort connections arrive, translated at its "
               "@tc_ingress, where f-l7 cannot hold a connection, and "
               "the node's own connections leave through its @tc_egress, "
               "where no connection is held")
      else:
        why = ("a connection is held where it enters, and what is "
               "delivered to a pod entered at its client's veth, the "
               "node's uplink or the tunnel")
      raise PolicyError(
        f"{where}: line {line}: a rule by name in "
        f"@{zp.hook.kind}({zp.zone_name}): {why}. Rules by name go in "
        f"@tc_ingress({POD_ZONE}), what the selected pods send")
    for i, r in enumerate(zp.rules[first:], first):
      if not fwl.l7_rules.is_l7_rule(r):
        raise PolicyError(
          f"{where}: line {r.span.line}: a rule after the first rule by "
          f"name (line {line}) is decided by f-l7 once per connection; "
          "in a FirewallPolicy every rule from there on is a drop by "
          "name. Move it above line "
          f"{line}")
      if r.action != fwl.ast.Action.DROP:
        raise PolicyError(
          f"{where}: line {r.span.line}: a rule by name in a "
          "FirewallPolicy drops (a FirewallPolicy only takes traffic "
          f"away), not {r.action.value}")
      held = [n for n in fwl.l7_rules.walk(r.condition)
              if isinstance(n, fwl.ast.L7Held)]
      if held:
        raise PolicyError(
          f"{where}: line {r.span.line}: `l7` in a rule by name; it "
          "belongs to a rule above the first rule by name")
    if (zp.default is not None
        and zp.default.action == fwl.ast.Action.DROP):
      raise PolicyError(
        f"{where}: line {zp.default.span.line}: `default drop` in a block "
        "with rules by name would be decided by f-l7 for every held "
        "connection; write the drops it means as rules above line "
        f"{line}")
    carry = {}
    for i, r in enumerate(zp.rules[:first]):
      if r.action != fwl.ast.Action.ALLOW or r.condition is None:
        continue
      if _says_not_held(r.condition, fwl):
        carry[i] = False
      elif _f_l7_reads(r.condition, decls, fwl):
        carry[i] = True
      else:
        raise PolicyError(
          f"{where}: line {r.span.line}: this allow comes before the "
          f"rules by name (line {line}), which f-l7 decides once per "
          "connection from its addresses, ports and protocol and fed "
          "tables of those; write it with those alone, or add `and not "
          "l7` to leave held connections to the rules by name")
    out[b] = (first, carry)
  return out

def _cond_tokens(rt):
  """The tokens of a rule's condition: after `if`, up to `limited`."""
  types = [t.type for t in rt]
  if "IF" not in types:
    return []
  start = types.index("IF") + 1
  end = types.index("LIMITED") if "LIMITED" in types else len(rt)
  return rt[start:end]

def _top_conjuncts(tokens):
  """A condition's tokens split at its top-level `and`s; one part when
  it has a top-level `or`."""
  depth = 0
  parts, cur = [], []
  for t in tokens:
    if t.type in ("LPAR", "LSQB"):
      depth += 1
    elif t.type in ("RPAR", "RSQB"):
      depth -= 1
    elif t.type == "OR" and depth == 0:
      return [list(tokens)]
    if t.type == "AND" and depth == 0:
      parts.append(cur)
      cur = []
      continue
    cur.append(t)
  parts.append(cur)
  return [p for p in parts if p]

def _hold_text(tails, renames):
  """The block's hold predicate as fwl derives it (`l7_rules._hold`):
  each rule by name's packet part, with the protocols it holds when it
  names none (TCP, and UDP for QUIC when it reads `tls.*`), any of
  them. What `l7` means in the policy's own program."""
  alts = []
  for rt in tails:
    conds = _top_conjuncts(_cond_tokens(rt))
    part = [c for c in conds
            if not any(t.type == "L7_FIELD" for t in c)]
    texts = [_join(c, renames) for c in part]
    if not any(c[0].type == "PROTO_FIELD" for c in part):
      tls = any(t.type == "L7_FIELD" and str(t).startswith("tls.")
                for c in conds for t in c)
      texts.insert(0, "pkt.proto in [tcp, udp]" if tls
                   else "pkt.proto == tcp")
    alt = " and ".join(texts)
    if alt not in alts:
      alts.append(alt)
  if len(alts) == 1:
    return alts[0]
  return " or ".join(f"({a})" for a in alts)

def compile_policy(policy, fwl=None):
  """The Embedded form of `policy`, its tests not run; PolicyError
  when the spec, the program or what the node can embed refuses it."""
  fwl = fwl or load_fwl()
  spec = policy.spec or {}
  where = f"FirewallPolicy {policy.name}"
  text = spec.get("policy")
  if not isinstance(text, str) or not text.strip():
    raise PolicyError(f"{where}: spec.policy, the FWL program, is "
                      "missing")
  try:
    parsed = fwl.parser.parse(text)
  except fwl.FwlException as exc:
    raise PolicyError(f"{where}: the program does not compile: "
                      f"{_one_line(exc)}") from exc
  by_name = _check_by_name_blocks(parsed, where, fwl)
  try:
    fwl.analyzer.analyze(fwl.parser.parse(text))
  except fwl.FwlException as exc:
    raise PolicyError(f"{where}: the program does not compile: "
                      f"{_one_line(exc)}") from exc
  toks = list(fwl.parser._PARSER.lex(text))
  for i, t in enumerate(toks):
    if t.type in _REFUSED:
      raise PolicyError(f"{where}: line {t.line}: {_REFUSED[t.type]}")
    if (t.type == "ENDPOINTS" and i + 2 < len(toks)
        and toks[i + 2].type == "LBRACE"):
      raise PolicyError(
        f"{where}: line {t.line}: an endpoints zone's attributes are the "
        "agent's; write `endpoints pods` or `endpoints uplink`")
  if parsed.table_aliases:
    raise PolicyError(f"{where}: a table alias is refused; name the table")
  names = [e.name for e in parsed.endpoints]
  bad = [n for n in names if n not in ZONES]
  if bad or not names:
    raise PolicyError(
      f"{where}: the program names the endpoints zones {names or 'none'}; "
      f"a FirewallPolicy names `{POD_ZONE}` (the selected pods), "
      f"`{HOST_ZONE}` (the node's uplink) or both")
  zones = {zp.zone_name for zp in parsed.programs}
  pod_selector = _selector(spec, "podSelector", where)
  ns_selector = _selector(spec, "namespaceSelector", where)
  node_selector = _selector(spec, "nodeSelector", where)
  if POD_ZONE in zones and pod_selector is None:
    raise PolicyError(f"{where}: it has `{POD_ZONE}` blocks and no "
                      "podSelector ({} is every pod)")
  if POD_ZONE not in zones and (pod_selector is not None
                                or ns_selector is not None):
    raise PolicyError(f"{where}: a pod or namespace selector with no "
                      f"`{POD_ZONE}` block selects nothing")
  tables = _tables(parsed, spec, where, fwl)
  table_names = {t.name for t in tables}
  learned = {t.name for t in tables if t.learned}
  # Rule boundaries: every rule's first token, each `default`, and the
  # hooks; a rule's tokens run to the next boundary.
  starts = {}
  for zp in parsed.programs:
    for i, r in enumerate(zp.rules):
      starts[(r.span.line, r.span.column)] = (zp, i)
  bounds = sorted(set(starts) | {_pos(t) for t in toks
                                 if t.type in ("DEFAULT", "TC_HOOK")})
  hooks = [_pos(t) for t in toks if t.type == "TC_HOOK"]
  # Each `default` belongs to the block of the last hook before it.
  defaults = {}
  for t in toks:
    if t.type == "DEFAULT":
      defaults[sum(1 for h in hooks if h < _pos(t)) - 1] = _pos(t)

  def tokens_of(start):
    nxt = next((b for b in bounds if b > start), None)
    return [t for t in toks
            if _pos(t) >= start and (nxt is None or _pos(t) < nxt)]

  counters = set()
  per_block = []
  for b, zp in enumerate(parsed.programs):
    rules = []
    for i, r in enumerate(zp.rules):
      pos = (r.span.line, r.span.column)
      rules.append((i, pos, tokens_of(pos)))
    if b in defaults:
      rules.append(("default", defaults[b], tokens_of(defaults[b])))
    for _i, _p, rt in rules:
      for a, b in zip(rt, rt[1:]):
        if a.type == "COUNT" and b.type == "IDENTIFIER":
          counters.add(b.value)
    per_block.append((zp, rules))
  renames = {n: f"{prefix_for(policy.name)}_{n}"
             for n in table_names | counters}
  blocks = []
  for b, (zp, rules) in enumerate(per_block):
    blocks.append(((zp.zone_name, zp.hook.kind),
                   tuple(_embed_block(zp, rules, renames, learned,
                                      prefix_for(policy.name), where,
                                      by_name.get(b)))))
  read, read_by_name = set(), set()
  for b, (_zp, rules) in enumerate(per_block):
    first = by_name.get(b, (None,))[0]
    for i, _p, rt in rules:
      names = {t.value for t in rt if t.type == "IDENTIFIER"}
      if first is not None and isinstance(i, int) and i >= first:
        read_by_name |= names
      else:
        read |= names
  for t in tables:
    if not t.learned and t.name not in read | read_by_name:
      raise PolicyError(f"{where}: table {t.name} is read by no rule")
  return Embedded(name=policy.name, digest=digest(spec),
                  prefix=prefix_for(policy.name), pod_selector=pod_selector,
                  ns_selector=ns_selector, node_selector=node_selector,
                  blocks=tuple(blocks), tables=tuple(tables),
                  by_name_tables=frozenset(
                    t.name for t in tables
                    if t.name in read_by_name and t.name not in read))

def _tables(parsed, spec, where, fwl):
  data = spec.get("tables") or {}
  if not isinstance(data, dict):
    raise PolicyError(f"{where}: spec.tables is not a map of table "
                      "name to entries")
  out = []
  declared = {}
  for t in parsed.tables:
    declared[t.name] = t
    if t.name in (L7_SRC, L7_SRC6):
      raise PolicyError(f"{where}: table {t.name}: the name is the "
                        "agent's (the selected pods' addresses its rules "
                        "by name read); name it otherwise")
    if getattr(t, "l7_only", False):
      raise PolicyError(f"{where}: table {t.name}: l7_only is the "
                        "agent's; a FirewallPolicy's tables are read as "
                        "written")
    if t.ttl_s is not None:
      if t.kind not in LEARNED_KINDS:
        raise PolicyError(f"{where}: table {t.name}: a learned table is "
                          f"{' or '.join(LEARNED_KINDS)}")
      if t.name in data:
        raise PolicyError(f"{where}: table {t.name} is learned (ttl): its "
                          "rules write it, and spec.tables may not")
      out.append(TableSpec(t.name, t.kind, t.max_entries, ttl=t.ttl_s))
      continue
    # A table of names carries its class, as fwl's fqdn kind always does.
    valued = t.value is not None and t.kind != NAMES_KIND
    if t.kind not in FED_KINDS or valued:
      raise PolicyError(
        f"{where}: table {t.name}: kind {t.kind}"
        + (f" with value = {t.value}" if t.value else "")
        + " is refused; a fed table is one of " + ", ".join(FED_KINDS))
    entries = data.get(t.name) or []
    if not isinstance(entries, list):
      raise PolicyError(f"{where}: spec.tables.{t.name} is not a list")
    norm = set()
    for e in entries:
      if t.kind == NAMES_KIND and "=" in str(e):
        raise PolicyError(f"{where}: spec.tables.{t.name}: {e!r}: a "
                          "table of names holds names, with no class")
      try:
        parsed_e = fwl.table_entries.parse(t.kind, None,
                                           _entry_text(t.kind, e))
      except fwl.table_entries.EntryError as exc:
        raise PolicyError(f"{where}: spec.tables.{t.name}: {e!r}: "
                          f"{_one_line(exc)}") from exc
      if parsed_e is None:
        raise PolicyError(f"{where}: spec.tables.{t.name}: {e!r} is not "
                          f"of the table's family ({t.kind})")
      norm.add(_norm_entry(t.kind, str(e)))
    if len(norm) > t.max_entries:
      raise PolicyError(f"{where}: spec.tables.{t.name} has {len(norm)} "
                        f"entries and the table holds {t.max_entries}")
    out.append(TableSpec(t.name, t.kind, t.max_entries,
                         entries=tuple(sorted(norm))))
  extra = sorted(set(data) - set(declared))
  if extra:
    raise PolicyError(f"{where}: spec.tables names {', '.join(extra)}, "
                      "which the program does not declare")
  return out

def _entry_text(kind, entry):
  """A spec.tables entry as fwl's table entries spell it: a name of a
  table of names with its class."""
  text = str(entry).strip()
  if kind == NAMES_KIND and "=" not in text:
    return f"{text}={NAME_CLASS}"
  return text

def _norm_entry(kind, text):
  """An entry as the agent writes it and fd prints it."""
  if kind == "port":
    return str(int(text.strip(), 0))
  if kind == NAMES_KIND:
    return f"{text.strip().lower().rstrip('.')}={NAME_CLASS}"
  return str(ipaddress.ip_network(text.strip(), strict=False))

def _join(tokens, renames, held=None):
  """Tokens as the node's text writes them: the policy's names renamed,
  and with `held` (the block's hold predicate, `_hold_text`) `l7`
  written out as it, since the node's own `l7` holds more."""
  out = []
  for i, t in enumerate(tokens):
    value = str(t)
    # A rate_limit option is no name of the policy's: neither `scope=`'s
    # value nor `precision=` and its value, whatever the policy calls
    # its tables and counters.
    option = i >= 2 and tokens[i - 1].type == "EQUAL" and (
      tokens[i - 2].type == "SCOPE" or str(tokens[i - 2]) == "precision")
    option = option or (value == "precision" and i + 1 < len(tokens)
                        and tokens[i + 1].type == "EQUAL")
    if t.type == "IDENTIFIER" and value in renames and not option:
      value = renames[value]
    elif t.type == "IDENTIFIER" and value == "l7" and held is not None:
      value = f"({held})"
    out.append(value)
  return " ".join(out)

def _check_allow(cond, later, learned, where, line):
  """Refuse an allow condition that could read otherwise at a later
  rule: the allow is written as `not (<cond>)` in each of them."""
  kinds = {t.type for t in cond}
  if "RATE_LIMIT" in kinds:
    raise PolicyError(f"{where}: line {line}: an allow may not read "
                      "rate_limit(): in a FirewallPolicy an allow is the "
                      "negated guard of every rule after it, and a "
                      "limiter read twice counts twice")
  if "COUNT" in kinds:
    raise PolicyError(f"{where}: line {line}: an allow may not read a "
                      "counter: a later count rule would change what it "
                      "reads")
  reads = {str(t) for t in cond if t.type == "IDENTIFIER"} & learned
  written = set()
  for rt in later:
    if rt and rt[0].type == "REMEMBER":
      written |= {str(t) for t in rt if t.type == "IDENTIFIER"}
  clash = sorted(reads & written)
  if clash:
    raise PolicyError(f"{where}: line {line}: an allow may not read "
                      f"{', '.join(clash)}, which a later rule remembers "
                      "into")

def _embed_block(zp, rules, renames, learned, guard_table, where,
                 by_name=None):
  """The block's rules as the node's policy writes them (module
  docstring, "How it composes" and "Rules by name"). `by_name`: (index
  of the first rule by name, {allow above it: carried into the tail})
  of a block with rules by name (`_check_by_name_blocks`)."""
  guard = f"pkt.endpoint in {guard_table}"
  first, carry = by_name if by_name is not None else (None, {})
  held = None
  if first is not None:
    held = _hold_text([rt for i, _p, rt in rules
                       if isinstance(i, int) and i >= first], renames)
  allows = []
  # The allows above the tail that f-l7 reads too, as the tail reads
  # them.
  tail_allows = []
  out = []
  stopped = False
  for n, (index, _pos_, rt) in enumerate(rules):
    line = rt[0].line
    text = " ".join(str(t) for t in rt)
    if stopped:
      out.append(Rule(index, line, text, None))
      continue
    if first is not None and isinstance(index, int) and index >= first:
      cond = _cond_tokens(rt)
      parts = [SRC_GUARD] + [f"not ({a})" for a in tail_allows]
      parts.append(f"({_join(cond, renames)})")
      out.append(Rule(index, line, text, "drop if " + " and ".join(parts),
                      by_name=True))
      continue
    if rt[0].type == "DEFAULT":
      if rt[1].type == "DROP":
        parts = [guard] + [f"not ({a})" for a in allows]
        out.append(Rule("default", line, text,
                        "drop if " + " and ".join(parts)))
      else:
        out.append(Rule("default", line, text, None))
      stopped = True
      continue
    if rt[0].type not in _ACTIONS:
      raise PolicyError(f"{where}: line {line}: {rt[0].value} is not a "
                        "FirewallPolicy action (allow, drop, log, count, "
                        "remember)")
    types = [t.type for t in rt]
    at_if = types.index("IF") if "IF" in types else None
    at_lim = types.index("LIMITED") if "LIMITED" in types else None
    end_action = min(x for x in (at_if, at_lim, len(rt)) if x is not None)
    action = rt[:end_action]
    cond = (rt[at_if + 1:at_lim if at_lim is not None else len(rt)]
            if at_if is not None else [])
    mod = rt[at_lim:] if at_lim is not None else []
    if rt[0].type == "ALLOW":
      if mod:
        raise PolicyError(f"{where}: line {line}: `allow ... limited by` "
                          "is refused: it allows the excess (see "
                          "docs/fwl/07-rate-limiting.md); write `drop if "
                          "... limited by` instead")
      if not cond:
        out.append(Rule(index, line, text, None))
        stopped = True
        continue
      _check_allow(cond, [r for _i, _p, r in rules[n + 1:]], learned,
                   where, line)
      allows.append(_join(cond, renames, held))
      if carry.get(index):
        tail_allows.append(_join(cond, renames))
      out.append(Rule(index, line, text, None))
      continue
    parts = [guard] + [f"not ({a})" for a in allows]
    if cond:
      parts.append(f"({_join(cond, renames, held)})")
    emitted = f"{_join(action, renames, held)} if {' and '.join(parts)}"
    if mod:
      emitted += f" {_join(mod, renames, held)}"
    out.append(Rule(index, line, text, emitted))
  return out

def _test_source(text, fwl):
  """The program as its tests run it: every endpoints zone with its
  source check off, on the line it is declared on. The tests judge the
  policy's rules; the source check is the node's, and runs before
  them."""
  lines = text.split("\n")
  for t in fwl.parser._PARSER.lex(text):
    if t.type != "ENDPOINTS":
      continue
    row = lines[t.line - 1]
    m = re.match(r"(\s*endpoints\s+[a-z_][a-z0-9_]*)", row[t.column - 1:])
    if m:
      at = t.column - 1 + len(m.group(1))
      lines[t.line - 1] = (row[:at] + " { source_check = off }" + row[at:])
  return "\n".join(lines)

@dataclasses.dataclass
class TestResult:
  """One of a policy's own tests."""
  name: str
  passed: bool
  detail: str = ""

def run_tests(policy, fwl=None, bpf=False):
  """Run the policy's own `.pkt` cases; [TestResult]. `bpf`: the BPF
  oracle too, where the kernel lets this process load a program."""
  fwl = fwl or load_fwl()
  spec = policy.spec or {}
  cases = spec.get("tests") or []
  where = f"FirewallPolicy {policy.name}"
  if not isinstance(cases, list):
    raise PolicyError(f"{where}: spec.tests is not a list of .pkt cases")
  source = _test_source(spec.get("policy") or "", fwl)
  data = spec.get("tables") or {}
  try:
    kinds = {t.name: t.kind
             for t in fwl.parser.parse(spec.get("policy") or "").tables}
  except fwl.FwlException:
    kinds = {}

  def entries(name, values):
    # A table of names' entries carry the class the agent writes.
    return [_entry_text(kinds.get(name), v) for v in values]
  out = []
  with tempfile.TemporaryDirectory(prefix="f-fwpol-") as d:
    for i, case in enumerate(cases):
      name = (case or {}).get("name") if isinstance(case, dict) else None
      name = name or f"tests[{i}]"
      if not isinstance(case, dict):
        out.append(TestResult(name, False, "not a .pkt case"))
        continue
      if "source_fw" in case:
        out.append(TestResult(name, False, "a test has no source_fw: the "
                              "policy is its source"))
        continue
      doc = dict(case)
      doc["name"] = name
      doc["source_fw"] = source
      tdata = {k: entries(k, v) for k, v in data.items()}
      own = doc.get("table_data") or {}
      if not isinstance(own, dict):
        out.append(TestResult(name, False, "table_data is not a map of "
                              "table name to entries"))
        continue
      tdata.update({k: entries(k, v) if isinstance(v, list) else v
                    for k, v in own.items()})
      if tdata:
        doc["table_data"] = tdata
      path = os.path.join(d, f"{i:03d}.pkt")
      with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
      try:
        loaded = fwl.pkt.load(pathlib.Path(path))
      except (ValueError, KeyError, TypeError) as exc:
        out.append(TestResult(name, False,
                              f"does not load: {_one_line(exc)}"))
        continue
      try:
        r = fwl.runner.run_case(loaded, bpf=bpf)
      except Exception as exc:  # noqa: BLE001 - a case never kills a pass
        out.append(TestResult(name, False, f"error: {_one_line(exc)}"))
        continue
      bad = [f"{o.name}: {_one_line(o.detail)}" for o in r.oracles
             if o.status not in ("pass", "skip")]
      out.append(TestResult(name, r.passed, "; ".join(bad)))
  return out

@dataclasses.dataclass
class Checked:
  """The outcome of checking one policy."""
  name: str
  digest: str
  embedded: Embedded | None = None
  error: str | None = None
  results: list = dataclasses.field(default_factory=list)

  @property
  def ok(self):
    """Whether it may be put in force."""
    return self.embedded is not None and self.error is None

def check(policy, fwl=None, bpf=False):
  """Compile `policy` and run its tests: a Checked."""
  d = digest(policy.spec or {})
  try:
    fwl = fwl or load_fwl()
    emb = compile_policy(policy, fwl)
    results = run_tests(policy, fwl, bpf)
  except PolicyError as exc:
    return Checked(policy.name, d, error=str(exc))
  failed = [r for r in results if not r.passed]
  if failed:
    first = failed[0]
    return Checked(
      policy.name, d, results=results,
      error=(f"FirewallPolicy {policy.name}: {len(failed)} of "
             f"{len(results)} of its tests fail; the first, "
             f"{first.name!r}: {first.detail or 'failed'}"))
  emb = dataclasses.replace(emb, tests=(len(results), len(results)))
  return Checked(policy.name, d, embedded=emb, results=results)

# ---------------------------------------------------------------------------
# Which version of each policy is in force
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Status:
  """One policy's standing on this node."""
  name: str
  digest: str
  # "enforced": the current spec; "previous": the current spec is
  # refused and the last that passed is in force; "refused": refused,
  # and nothing of it is in force.
  state: str
  reason: str = ""
  # The digest in force when it is not the current one.
  in_force: str = ""
  tests: tuple = (0, 0)

@dataclasses.dataclass
class Resolution:
  """Which policies are in force, and every policy's Status."""
  embedded: dict
  status: dict

  def in_force(self):
    """The Embedded policies to write, in order of name."""
    return [self.embedded[n] for n in sorted(self.embedded)]

class Registry:
  """The last version of each policy that passed its check, kept
  across passes (and, with `path`, across restarts of the agent), so a
  policy changed into one that fails leaves the one that passed in
  force."""

  def __init__(self, path=None, checker=check):
    self.path = path
    self.checker = checker
    # (name, digest) -> Checked.
    self._checked = {}
    # name -> (digest, spec) of the last version that passed.
    self.good = {}
    self._load()

  def _load(self):
    if not self.path:
      return
    try:
      with open(self.path, encoding="utf-8") as fh:
        doc = json.load(fh)
      self.good = {n: (v["digest"], v["spec"]) for n, v in doc.items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
      self.good = {}

  def _save(self):
    if not self.path:
      return
    try:
      d = os.path.dirname(self.path) or "."
      os.makedirs(d, exist_ok=True)
      fd, tmp = tempfile.mkstemp(dir=d, prefix=".firewall.")
      with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({n: {"digest": dg, "spec": s}
                   for n, (dg, s) in sorted(self.good.items())}, fh,
                  sort_keys=True, indent=1)
      os.replace(tmp, self.path)
    except OSError as exc:
      LOG.warning("firewall: cannot record the policies in force at %s: "
                  "%s", self.path, exc)

  def _check(self, policy):
    key = (policy.name, digest(policy.spec or {}))
    got = self._checked.get(key)
    if got is None:
      try:
        got = self.checker(policy)
      except Exception as exc:  # noqa: BLE001 - one policy, not the pass
        LOG.exception("firewall: checking FirewallPolicy %s failed",
                      policy.name)
        got = Checked(policy.name, key[1],
                      error=f"FirewallPolicy {policy.name}: the check "
                      f"failed: {_one_line(exc)}")
      self._checked[key] = got
    return got

  def resolve(self, cluster):
    """A Resolution for the cluster's FirewallPolicies."""
    policies = getattr(cluster, "firewall_policies", None) or {}
    embedded, status = {}, {}
    changed = False
    for name in sorted(policies):
      p = policies[name]
      c = self._check(p)
      if c.ok:
        embedded[name] = c.embedded
        status[name] = Status(name, c.digest, "enforced",
                              tests=c.embedded.tests)
        if self.good.get(name, (None,))[0] != c.digest:
          self.good[name] = (c.digest, p.spec)
          changed = True
        continue
      prev = self.good.get(name)
      if prev is not None:
        old = self._check(FirewallPolicy(name, prev[1]))
        if old.ok:
          embedded[name] = old.embedded
          status[name] = Status(name, c.digest, "previous", c.error or "",
                                in_force=old.digest,
                                tests=old.embedded.tests)
          continue
      status[name] = Status(name, c.digest, "refused", c.error or "")
    gone = set(self.good) - set(policies)
    for name in gone:
      del self.good[name]
      changed = True
    keep = {(n, s.digest) for n, s in status.items()} | {
      (n, dg) for n, (dg, _s) in self.good.items()}
    self._checked = {k: v for k, v in self._checked.items() if k in keep}
    if changed:
      self._save()
    return Resolution(embedded, status)

def recorded(path):
  """The last version of each policy that passed, as an agent recorded
  them at `path` ({name: (digest, spec)}; {} without a record). Only
  read: the record stays the agent's."""
  return Registry(path).good

# The checks of explain's model views, shared by every node it models.
_MODEL = Registry()

def resolve_for_model(cluster, good=None):
  """The policies in force as a node's agent would have them: `good`
  is the last version of each that passed (`recorded`), which an agent
  keeps in force while the current one fails; None, no history -- a
  policy whose current version fails has nothing in force. For a model
  of a node (explain, simulate). The checks themselves are kept, by
  version."""
  _MODEL.good = dict(good or {})
  return _MODEL.resolve(cluster)

# ---------------------------------------------------------------------------
# Saying so
# ---------------------------------------------------------------------------

def _stamp():
  import datetime  # noqa: PLC0415
  return datetime.datetime.now(datetime.timezone.utc).strftime(
    "%Y-%m-%dT%H:%M:%SZ")

class Health:
  """Says, once per version, when a FirewallPolicy is not in force as
  written on this node: an ERROR line, a Warning Event on the policy
  (`FirewallPolicyRefused`), and `f_agent_firewall_policies`."""

  def __init__(self, stats, node_name, post=None, now=_stamp):
    self.stats = stats
    self.node_name = node_name
    self.post = post
    self.now = now
    # (name, digest, reason) said.
    self.said = set()

  def observe(self, resolution, skipped=None, uids=None, partial=None):
    """One pass. `skipped`: {name: why} of the policies in force that
    this node's policy left out (translate.Plan.firewall_skipped);
    `partial`: {name: why} of those whose rules by name it left out
    (translate.Plan.firewall_partial); `uids`: {name: the object's uid},
    for the Event's reference."""
    skipped = skipped or {}
    partial = partial or {}
    uids = uids or {}
    counts = {"enforced": 0, "previous": 0, "refused": 0, "skipped": 0,
              "partial": 0}
    for name, st in sorted(resolution.status.items()):
      state = st.state
      if name in skipped:
        state = "skipped"
      elif name in partial and st.state == "enforced":
        state = "partial"
      counts[state] += 1
      if state == "enforced":
        continue
      why = skipped.get(name) or (partial.get(name) if state == "partial"
                                  else st.reason)
      mark = (name, st.digest, why)
      if mark in self.said:
        continue
      self.said.add(mark)
      if state == "partial":
        LOG.warning("firewall: FirewallPolicy %s on node %s: %s", name,
                    self.node_name, why)
        self._event(name, "Warning", "FirewallPolicyPartlyEnforced",
                    f"f-agent on node {self.node_name}: {why}.",
                    uid=uids.get(name, ""))
        continue
      if state == "previous":
        tail = (f"the version that last passed (digest {st.in_force}) "
                "stays in force")
      elif state == "skipped":
        tail = "it is not in force on this node"
      else:
        tail = "nothing of it is in force"
      LOG.error("firewall: FirewallPolicy %s is refused on node %s: %s; "
                "%s", name, self.node_name, why, tail)
      self._event(name, "Warning", "FirewallPolicyRefused",
                  f"f-agent on node {self.node_name}: {why}; {tail}.",
                  uid=uids.get(name, ""))
    live = {n: s.digest for n, s in resolution.status.items()}
    self.said = {m for m in self.said if live.get(m[0]) == m[1]}
    for state, n in counts.items():
      self.stats.set("firewall_policies", n, state=state)

  def _event(self, name, kind, reason, message, uid=""):
    if self.post is None:
      return
    stamp = self.now()
    # A cluster-scoped object's Events live in `default`; `kubectl
    # describe firewallpolicy` finds them by the policy's uid.
    event = {
      "apiVersion": "v1", "kind": "Event",
      "metadata": {"generateName": f"{name}.", "namespace": "default"},
      "involvedObject": events.reference(f"{GROUP}/{VERSION}", KIND, name,
                                         uid=uid),
      "type": kind, "reason": reason, "message": message[:1024],
      "source": {"component": "f-agent", "host": self.node_name},
      "reportingComponent": "f-agent",
      "reportingInstance": self.node_name,
      "firstTimestamp": stamp, "lastTimestamp": stamp, "count": 1,
    }
    try:
      self.post("default", event)
    except Exception as exc:  # noqa: BLE001 - an Event never fails a pass
      LOG.warning("firewall: cannot post the %s Event: %s", reason, exc)

def facts(resolution, skipped=None, partial=None):
  """The `firewall` fact of /status. A policy whose rules by name are
  not in force on the node (`partial`) is not in force as written, and
  is listed with the refused, with what of it is."""
  skipped = skipped or {}
  partial = partial or {}
  out = {"policies": len(resolution.status), "enforced": [],
         "refused": []}
  for name, st in sorted(resolution.status.items()):
    if name in skipped:
      out["refused"].append({"name": name, "reason": skipped[name],
                             "in_force": "none on this node"})
    elif name in partial and st.state == "enforced":
      out["refused"].append({"name": name, "reason": partial[name],
                             "in_force": "all of it but its rules by name"})
    elif st.state == "enforced":
      out["enforced"].append(name)
    else:
      out["refused"].append({
        "name": name, "reason": st.reason,
        "in_force": ("the previous version" if st.state == "previous"
                     else "none")})
  return out

# ---------------------------------------------------------------------------
# f-agent firewall test: the same check, offline
# ---------------------------------------------------------------------------

def load_documents(text):
  """The FirewallPolicy objects in a YAML or JSON stream (a List's
  items too); ValueError when it is neither."""
  docs = None
  try:
    import yaml  # noqa: PLC0415 - fwl's dependency, there when fwl is
    docs = [d for d in yaml.safe_load_all(text) if d]
  except ImportError:
    docs = [json.loads(text)]
  except Exception as exc:  # noqa: BLE001 - yaml's errors, as one
    raise ValueError(f"not YAML: {_one_line(exc)}") from exc
  out = []
  for d in docs:
    if not isinstance(d, dict):
      raise ValueError("a document is not an object")
    if d.get("kind") == "List":
      out += [i for i in d.get("items") or [] if i.get("kind") == KIND]
    elif d.get("kind") == KIND:
      out.append(d)
  return out

def format_check(c):
  """A Checked, for a person."""
  lines = [f"{'PASS' if c.ok else 'FAIL'}  FirewallPolicy {c.name}"]
  for r in c.results:
    lines.append(f"  {'pass' if r.passed else 'FAIL'}  {r.name}"
                 + (f" -- {r.detail}" if r.detail else ""))
  if c.error:
    lines.append(f"  refused: {c.error}")
  elif c.embedded is not None:
    for (zone, hook), rules in c.embedded.blocks:
      n = sum(1 for r in rules if r.emitted is not None)
      m = sum(1 for r in rules if getattr(r, "by_name", False))
      lines.append(f"  @{hook}({zone}): {n} rule{'' if n == 1 else 's'} "
                   "in the node's policy"
                   + (f", {m} by name (decided by f-l7, where the node "
                      "has Layer 7)" if m else ""))
  return "\n".join(lines)

def test_cli(argv=None, out=None, err=None, stdin=None, checker=check):
  """`f-agent firewall test FILE...`: 0 every policy passes, 1 some is
  refused, 2 nothing to check."""
  out, err = out or sys.stdout, err or sys.stderr
  stdin = stdin or sys.stdin
  ap = argparse.ArgumentParser(
    prog="f-agent firewall test",
    description="Check FirewallPolicies as f-agent does before putting "
    "them in force -- the spec, the program, what a node can embed, and "
    "the policy's own .pkt tests -- with fwl's BPF oracle too where the "
    "kernel allows it.")
  ap.add_argument("files", nargs="+", metavar="FILE",
                  help="YAML or JSON with FirewallPolicy objects; - is "
                  "standard input")
  ap.add_argument("--no-bpf", action="store_true",
                  help="the specification and interpreter oracles only, "
                  "as the agent runs them")
  ap.add_argument("--json", action="store_true", help="JSON output")
  args = ap.parse_args(argv)
  objs = []
  for f in args.files:
    try:
      text = stdin.read() if f == "-" else open(f, encoding="utf-8").read()
      objs += load_documents(text)
    except (OSError, ValueError) as exc:
      print(f"f-agent firewall test: {f}: {exc}", file=err)
      return 2
  if not objs:
    print("f-agent firewall test: no FirewallPolicy in "
          + ", ".join(args.files), file=err)
    return 2
  checks = [checker(FirewallPolicy.from_api(o), bpf=not args.no_bpf)
            for o in objs]
  if args.json:
    print(json.dumps([{
      "name": c.name, "ok": c.ok, "error": c.error,
      "tests": [dataclasses.asdict(r) for r in c.results]}
      for c in checks], indent=2, sort_keys=True), file=out)
  else:
    print("\n".join(format_check(c) for c in checks), file=out)
  return 0 if all(c.ok for c in checks) else 1

def cli(argv=None, out=None, err=None):
  """`f-agent firewall ...`."""
  err = err or sys.stderr
  argv = list(sys.argv[1:] if argv is None else argv)
  if argv[:1] == ["test"]:
    return test_cli(argv[1:], out, err)
  print("usage: f-agent firewall test FILE...", file=err)
  return 2
