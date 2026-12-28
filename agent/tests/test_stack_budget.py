"""Every policy the agent writes fits the BPF stack on f's kernels.

The verifier refuses a program whose deepest chain of bpf-to-bpf calls
needs more than 512 bytes of stack, and how it counts a frame depends
on the kernel (`fwl/fwl/stack_budget.py`, from `kernel/bpf/verifier.c`
`check_max_stack_depth_subprog`): Linux 6.6 rounds each frame up to 32
bytes and counts an empty one as 32, Linux 6.9 on with the JIT (6.12
here) to 16 and an empty one as 0. f's floor is 6.6. When this test
counted 16 alone, the pods' @tc_ingress of a dual-stack node with
Services was 464 and `fwl_frag_note`'s 48: 512 on 6.12, which loads,
and 544 on 6.6, which does not ("combined stack size of 2 calls is
544. Too large"). Nothing smaller than the agent's own text exposes it:
the frame is the sum of every inlined Services, masquerade and policy
path the zone has.

The shapes measured are the agent's widest (dual-stack with ipBlocks of
both families, NodePorts, drop events, sampled flow records, origins
and affinity, natively routed or tunnelled, in the clear or with
WireGuard, with and without an FQDNPolicy), the same with one Layer 7
rule in the pods' @tc_ingress (`with_l7`: what phase 4 will write),
and a covering set of the rest (`covering`): every setting of every
option the text depends on, flipped one at a time from the widest, and
every pair of settings of two options in some shape. Each distinct
object is compiled once, and its chains are read from its instructions
(the deepest `r10` offset of each function, as the verifier's
`stack_depth` is, and its calls), so this needs clang and llvm-objdump
but no privilege.

Measured on 2026-12-13 (Linux 6.6 / 6.12), the widest pods'
@tc_ingress went from 544 / 512 (464 and `fwl_frag_note`'s 48) to
416 / 400 (352 and 48) once the Services translation built its refusal
and read its IPv6 flow in per-CPU slots and the IPv6 conntrack probe's
keys ended with their lookups; with one L7 rule from 544 / 528 (480 and
`fwl_l7_tc_sum`'s 40) to 448 / 432 (376 and 40); the widest
@tc_egress, with an FQDNPolicy, from 512 / 496 to 480 / 448. Every
chain the model predicted, the kernels' verifiers agreed with: on
6.12 the 13 objects of these shapes over 512 were refused for their
stack and the others loaded, and each program's "stack depth" was the
model's; on 6.6.164 likewise.

A FirewallPolicy's rules by name (`fwl7`: FW_L7, a head the node reads
per packet with an allow carried into four rules by name of every
form) measured on 2026-12-13: the widest pods' @tc_ingress at 480 /
464 (416 and `fwl_l7_tc_sum`'s 40), within the 32 bytes kept for phase
4; without the carried allow's fed table, 448 / 432, as one rule by
name. Each object is also held to the verifier's 64 maps a program
(`maps_used`): the widest pods' @tc_ingress uses 61 with FW_L7, as
with eight FQDNPolicy name sets, and 59 with one rule by name; its
rules by name read no map, its head its selector and fed table.

A FirewallPolicy by name for the node's own connections (`FW_NODE`,
rules by name at the end of the uplink's @tc_egress, the park for the
box's own sockets) measured on 2026-12-16: the uplink's @tc_egress and
@tc_ingress (its server-facing check) fit, beside every other policy
by name, and the pods' hooks cost what they did without it (`-node`).

A pods block's per-packet rules for the hostNetwork pods it selects
(`FW_PKT`, `FW_PKT_DEFAULT`; the `-hostnetpkt` shapes), at the uplink's
@tc_egress under the pods' cgroups, measured on 2026-12-27: that
program uses 50 maps with the pair beside the node's own rules by name
(46 without), 54 with four of `FW_PKT_DEFAULT`; its @tc_ingress, which
tracks the node's own connections for them (`pkt.to_box`), keeps its
48, and its stack goes from 448 / 416 to 480 / 464 (the IPv6
conntrack probe's keys); the pods' hooks are as they were.

A `proxy to` by name (`FW_PROXY_NAME`) measured on 2026-12-15: with
its bound on the cluster read from the masquerade's `cluster` and
`cluster6`, the widest pods' @tc_ingress beside eight FQDNPolicy name
sets used 66 maps (the agent wrote f-l7's reset); read from the ipcache
the hook loads anyway, 64, as by port, and with `fwl7` too 65 (reset,
63). The stack is 448 / 416 on every such shape, before and after.
"""

import concurrent.futures
import dataclasses
import hashlib
import itertools
import os
import pathlib
import shutil
import subprocess
import tempfile
import textwrap

import pytest

from f_agent import firewall
from f_agent import translate
from fwl import analyzer, bpf_runner, emitter, parser
from fwl import stack_budget as sb

LIMIT = sb.LIMIT

# One rule by name, as a FirewallPolicy's L7 field would place it in the
# pods' @tc_ingress (LAYER7_PHASE1.md milestone 5, constraint 2).
L7_RULE = ('drop if pkt.dst_port == 443 and tls.sni ends_with '
           '".tiktok.com"')
_ESTABLISHED = "allow if conntrack(pkt).state in [established, related]"

def with_l7(text, unavailable=None):
  """`text` with one rule by name in the pods' @tc_ingress: its
  established shortcut written `and not l7`, the rule before the
  block's last line, and the zone's `l7_unavailable` when given."""
  i = text.index("@tc_ingress(pods)\n")
  j = text.index("\n\n", i)
  block = text[i:j].replace(_ESTABLISHED, _ESTABLISHED + " and not l7", 1)
  last = block.rindex("\n")
  block = block[:last] + "\n" + L7_RULE + block[last:]
  out = text[:i] + block + text[j:]
  if unavailable:
    out = out.replace("endpoints pods { ",
                      f"endpoints pods {{ l7_unavailable = {unavailable} ",
                      1)
  return out

# What the text depends on: each option's settings, the widest first.
# `flow` is (flow_records, flow_sample); `blocks_in` and `blocks_eg` the
# families of an ingress and an egress ipBlock.
OPTIONS = {
  "routing": ("tunnel", "native"),
  "encryption": ("wireguard", "none"),
  "nodeports": (True, False),
  "nodeport_mode": ("dsr", "snat"),
  "nodeport_acceleration": ("xdp", "off"),
  "masquerade": (True, False),
  "masquerade6": (None, True, False),
  "sockets": (True, False),
  "deliver": (True, False),
  "drop_events": (100, 0),
  "flow": ((100, 4), (100, 1), (0, 1)),
  "dual": (True, False),
  "origins": (True, False),
  "affinity": (True, False),
  "blocks_in": ((4, 6), (4,), (6,), ()),
  "blocks_eg": ((4, 6), (4,), (6,), ()),
  "fqdn_on": (True, False),
}
_RENDER = ("dual", "origins", "affinity", "blocks_in", "blocks_eg",
           "fqdn_on")

# How many sets of names an FQDNPolicy's tls shape holds (fqdn.py): the
# rules by name it writes, whose source tables f-l7 alone reads.
SNI_SLOTS = 8

# The widest FirewallPolicy by name (firewall.py, "Rules by name"): a
# head the node reads per packet (its selector, a fed table, the
# policy's own hold predicate for `l7`) and rules by name of each form
# (an exact name, a suffix, a table of names, an HTTP Host), with an
# allow f-l7 reads carried into each. Its rules on tls.* name no
# protocol, so they hold QUIC (UDP) as well as TCP: the park's UDP code
# is in the program.
FW_L7 = textwrap.dedent("""\
  table blocked {
    kind = fqdn
    max = 100000
    source = "/x"
  }
  table ours {
    kind = cidr4
    max = 1024
    source = "/y"
  }
  endpoints pods
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  allow if pkt.dst_ip in ours
  drop if pkt.dst_port in [443, 8443] and tls.sni == "www.tiktok.com"
  drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".tiktok.com"
  drop if pkt.dst_port in [443, 8443] and tls.sni in blocked
  drop if pkt.proto == tcp and pkt.dst_port == 80 and http.host in blocked
  """)

# The widest FirewallPolicy by name for the node's own connections: the
# same forms at the end of the uplink's @tc_egress, an allow f-l7 reads
# carried in, every rule on tls.* holding QUIC as well.
FW_NODE = textwrap.dedent("""\
  table blocked {
    kind = fqdn
    max = 100000
    source = "/x"
  }
  table ours {
    kind = cidr4
    max = 1024
    source = "/y"
  }
  endpoints uplink
  @tc_egress(uplink)
  allow if conntrack(pkt).state in [established, related] and not l7
  allow if pkt.dst_ip in ours
  drop if pkt.dst_port in [443, 8443] and tls.sni == "www.tiktok.com"
  drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".tiktok.com"
  drop if pkt.dst_port in [443, 8443] and tls.sni in blocked
  drop if pkt.proto == tcp and pkt.dst_port == 80 and http.host in blocked
  """)

def fw_node():
  """FW_NODE, checked."""
  c = firewall.check(firewall.FirewallPolicy("node-by-name", {
    "policy": FW_NODE,
    "tables": {"blocked": ["*.tiktok.com"], "ours": ["10.0.0.0/8"]}}))
  assert c.ok, firewall.format_check(c)
  return c.embedded

def fw_l7(name="by-name"):
  """FW_L7, checked: what the node embeds."""
  c = firewall.check(firewall.FirewallPolicy(name, {
    "podSelector": {}, "policy": FW_L7,
    "tables": {"blocked": ["*.tiktok.com"], "ours": ["10.0.0.0/8"]}}))
  assert c.ok, firewall.format_check(c)
  return c.embedded

# How many FW_L7 policies the `-hostnetN` shapes decide hostNetwork
# pods by name with: each costs the uplink's @tc_egress two maps (its
# cgroup table and `ours`), and the pods' @tc_ingress three (its
# selector and `ours`, and its l7src, f-l7's alone, none).
HOSTNET = 4

# The widest pods block that decides a hostNetwork pod's packets at the
# uplink as well as by name (translate._hostnet): per-packet drops of
# each form (a port list, a destination outside a fed table, a
# protocol), each reading the established shortcut and the allow above
# it, then the rules by name with the allow carried in. And one with a
# `default drop` (no rule by name may follow it). On the uplink each
# reads the pod's cgroups before anything else. Two maps each in the
# pods' @tc_ingress, as FW_L7: its selector and `ours`.
FW_PKT = textwrap.dedent("""\
  table blocked {
    kind = fqdn
    max = 100000
    source = "/x"
  }
  table ours {
    kind = cidr4
    max = 1024
    source = "/y"
  }
  endpoints pods
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  drop if pkt.proto == tcp and pkt.dst_port in [25, 465, 587]
  drop if pkt.proto == udp and pkt.dst_port == 53 and not pkt.dst_ip in ours
  allow if pkt.dst_ip in ours
  drop if pkt.proto == udp and pkt.dst_port == 443
  drop if pkt.dst_port in [443, 8443] and tls.sni == "www.tiktok.com"
  drop if pkt.dst_port in [443, 8443] and tls.sni in blocked
  drop if pkt.proto == tcp and pkt.dst_port == 80 and http.host in blocked
  """)

FW_PKT_DEFAULT = textwrap.dedent("""\
  table ours {
    kind = cidr4
    max = 1024
    source = "/y"
  }
  endpoints pods
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related]
  drop if pkt.proto == tcp and pkt.dst_port in [25, 465, 587]
  allow if pkt.dst_ip in ours
  allow if pkt.proto == udp and pkt.dst_port == 123
  default drop
  """)

def fw_pkt(name="pkt", policy=FW_PKT):
  """FW_PKT (or `policy`), checked."""
  c = firewall.check(firewall.FirewallPolicy(name, {
    "podSelector": {}, "policy": policy,
    "tables": {"blocked": ["*.tiktok.com"], "ours": ["10.0.0.0/8"]}
    if policy == FW_PKT else {"ours": ["10.0.0.0/8"]}}))
  assert c.ok, firewall.format_check(c)
  return c.embedded

# The widest FirewallPolicy with `proxy to` (firewall.py, "Handing
# connections to a proxy"): a drop by name and the rest of two ports
# handed to an upstream, every pod selected. While it hands connections
# over, the datapath reads the selected pods' addresses, a table of
# each family.
FW_PROXY = textwrap.dedent("""\
  endpoints pods
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  drop if pkt.dst_port == 443 and tls.sni == "evil.example"
  proxy to squid if pkt.proto == tcp and pkt.dst_port in [80, 443]
  """)

# The same by name and by destination: only names under .example.com
# handed over, the rest connected onward from the node's address, two
# ranges exempted (carried into the rule, so the datapath terminates
# none of them). The terminate predicate reads what FW_PROXY's does:
# the destination lists are literals.
FW_PROXY_NAME = textwrap.dedent("""\
  endpoints pods
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  allow if pkt.dst_ip in [10.0.0.0/8, 172.16.0.0/12]
  drop if pkt.dst_port == 443 and tls.sni == "evil.example"
  """) + (
    "proxy to squid if pkt.proto == tcp and pkt.dst_port in [80, 443] "
    "and (tls.sni ends_with \".example.com\" or http.host ends_with "
    "\".example.com\")\n")

def fw_proxy(policy=FW_PROXY):
  """FW_PROXY (or `policy`), checked."""
  c = firewall.check(firewall.FirewallPolicy("egress-proxy", {
    "podSelector": {}, "policy": policy,
    "upstreams": {"squid": {"address": "10.96.0.50", "port": 3128}}}))
  assert c.ok, firewall.format_check(c)
  return c.embedded

def render(shape, sni_slots=0, fw=(), proxy=(), hostnet=(),
           hostnet_pkt=()):
  """The agent's policy text for one shape ({option: setting}); with
  `sni_slots`, as FQDNPolicies with tls make it (`sni_slots` sets of
  names); with `fw`, the FirewallPolicies (firewall.Embedded) whose
  rules by name the node holds for f-l7; with `proxy`, those of them
  whose `proxy to` hands connections over (the rest reset them); with
  `hostnet`, those of them that decide the hostNetwork pods they select
  by name at the uplink, by the pods' cgroups; with `hostnet_pkt`,
  those whose rules that decide every packet decide those pods' too."""
  cfg = {k: v for k, v in shape.items()
         if k not in _RENDER and k != "flow"}
  cfg["flow_records"], cfg["flow_sample"] = shape["flow"]
  config = translate.Config(node_name="n1", l7=bool(sni_slots or fw),
                            **cfg)
  blocks = tuple(sorted(set(shape["blocks_in"]) | set(shape["blocks_eg"])))
  return translate.render(
      config, dual=shape["dual"], origins=shape["origins"],
      affinity=shape["affinity"], blocks=blocks,
      blocks_in=shape["blocks_in"], blocks_eg=shape["blocks_eg"],
      fqdn_on=shape["fqdn_on"], sni_slots=sni_slots, firewall=list(fw),
      fw_l7=[e.name for e in fw],
      fw_proxy={e.name: {u.name: u.address for u in e.upstreams}
                for e in proxy},
      fw_hostnet=[e.name for e in hostnet],
      fw_hostnet_pkt=[e.name for e in hostnet_pkt])

def widest():
  """(name, shape) of the widest of each routing, encryption and FQDN
  setting."""
  base = {k: v[0] for k, v in OPTIONS.items()}
  for routing, enc, fqdn in itertools.product(
      ("native", "tunnel"), ("none", "wireguard"), (False, True)):
    yield (f"{routing}-{enc}" + ("-fqdn" if fqdn else ""),
           dict(base, routing=routing, encryption=enc, fqdn_on=fqdn))

def covering():
  """(name, shape) of shapes that between them hold every setting of
  each option against the widest (one option flipped at a time), and
  every pair of settings of two options (a greedy pairwise covering
  array, the same on every run)."""
  base = {k: v[0] for k, v in OPTIONS.items()}
  for k, values in OPTIONS.items():
    for v in values[1:]:
      yield f"widest-{k}={v}", dict(base, **{k: v})
  names = list(OPTIONS)
  todo = {(a, va, b, vb)
          for a, b in itertools.combinations(names, 2)
          for va in OPTIONS[a] for vb in OPTIONS[b]}

  def gain(shape, k, v):
    return sum((x, shape[x], k, v) in todo or (k, v, x, shape[x]) in todo
               for x in shape)

  n = 0
  while todo:
    # Seeded with a pair still to cover; every other option given the
    # setting that covers the most pairs still to cover with those set.
    a, va, b, vb = min(todo, key=repr)
    shape = {a: va, b: vb}
    for k in names:
      if k not in shape:
        shape[k] = max(OPTIONS[k], key=lambda v, k=k: (
            gain(shape, k, v), -OPTIONS[k].index(v)))
    todo -= {(x, shape[x], y, shape[y])
             for x, y in itertools.combinations(names, 2)}
    n += 1
    yield f"pairs-{n}", {k: shape[k] for k in names}

def all_shapes():
  """(name, policy text) of every shape measured."""
  for name, shape in widest():
    text = render(shape)
    yield name, text
    yield f"{name}-l7", with_l7(text)
    yield f"{name}-l7-bypass", with_l7(text, "bypass")
    if shape["fqdn_on"]:
      yield f"{name}-sni", render(shape, SNI_SLOTS)
      yield f"{name}-sni-fwl7", render(shape, SNI_SLOTS, fw=[fw_l7()])
      # `proxy to` beside tls: what the agent writes. With fwl7 too the
      # sources' maps are past the kernel's 64 (`sni-fwl7-proxy-over`,
      # never written), and it writes the reset instead.
      p = fw_proxy()
      yield f"{name}-sni-proxy", render(shape, SNI_SLOTS, fw=[p], proxy=[p])
      yield (f"{name}-sni-fwl7-proxy-reset",
             render(shape, SNI_SLOTS, fw=[fw_l7(), p]))
      # By name beside tls: the cluster's ranges, which it never
      # terminates, are read from the ipcache the hook loads anyway, so
      # it costs what by port does. With fwl7 too it is past the 64, as
      # by port is, and the agent writes the reset.
      n = fw_proxy(FW_PROXY_NAME)
      yield (f"{name}-sni-proxyname",
             render(shape, SNI_SLOTS, fw=[n], proxy=[n]))
      yield (f"{name}-sni-fwl7-proxyname-reset",
             render(shape, SNI_SLOTS, fw=[fw_l7(), n]))
    yield f"{name}-fwl7", render(shape, fw=[fw_l7()])
    yield f"{name}-node", render(shape, fw=[fw_node()])
    yield f"{name}-fwl7-node", render(shape, fw=[fw_l7(), fw_node()])
    # The widest policy by name deciding the hostNetwork pods it selects
    # at the uplink too, beside the node's: its cgroup table and its
    # fed table there, and the walk up the socket's cgroups in every
    # rule's hold and in the copy. And HOSTNET policies of it: what the
    # uplink holds most often.
    w = fw_l7()
    yield (f"{name}-fwl7-node-hostnet",
           render(shape, fw=[w, fw_node()], hostnet=[w]))
    many = [fw_l7(f"by-name-{i}") for i in range(HOSTNET)]
    yield (f"{name}-node-hostnet{HOSTNET}",
           render(shape, fw=many + [fw_node()], hostnet=many))
    # Their per-packet rules too (FW_PKT, FW_PKT_DEFAULT): every rule a
    # walk up the socket's cgroups, the uplink's @tc_ingress tracking
    # the node's own connections for them. And HOSTNET of
    # FW_PKT_DEFAULT (beside FW_PKT too, whose head reads more, the
    # pods' @tc_ingress is past its 64 maps, hostNetwork pods or not).
    k, d = fw_pkt(), fw_pkt("pkt-default", FW_PKT_DEFAULT)
    yield (f"{name}-fwl7-node-hostnetpkt",
           render(shape, fw=[k, d, fw_node()], hostnet=[k],
                  hostnet_pkt=[k, d]))
    many = [fw_pkt(f"pkt-{i}", FW_PKT_DEFAULT) for i in range(HOSTNET)]
    yield (f"{name}-node-hostnetpkt{HOSTNET}",
           render(shape, fw=many + [fw_node()], hostnet_pkt=many))
    if shape["fqdn_on"]:
      yield (f"{name}-sni-fwl7-node",
             render(shape, SNI_SLOTS, fw=[fw_l7(), fw_node()]))
    p = fw_proxy()
    yield f"{name}-proxy", render(shape, fw=[p], proxy=[p])
    yield f"{name}-fwl7-proxy", render(shape, fw=[fw_l7(), p], proxy=[p])
    n = fw_proxy(FW_PROXY_NAME)
    yield f"{name}-proxyname", render(shape, fw=[n], proxy=[n])
  for name, shape in covering():
    yield name, render(shape)

@dataclasses.dataclass
class Measured:
  """{shape: {object: {kernel: {program: chain}}}} of every shape, and
  how many distinct C sources that took; `maps`, {shape: {object: how
  many maps its programs use}}."""
  shapes: dict
  compiled: int
  maps: dict = dataclasses.field(default_factory=dict)

# The verifier's bound on the maps one program uses (MAX_USED_MAPS in
# include/linux/bpf_verifier.h, the same on 6.6 and 6.12).
MAPS_MAX = 64

def maps_used(obj_path):
  """How many maps the object's code reads: the `.maps` symbols its
  instructions are relocated against. Each tc object holds one program
  and its subprograms, so this is what the verifier counts for it."""
  dump = subprocess.run(["llvm-objdump", "-t", "-r", str(obj_path)],
                        capture_output=True, text=True, check=True).stdout
  maps = set()
  for line in dump.splitlines():
    if " .maps" in line and not line.startswith(" "):
      maps.add(line.split()[-1])
  used = set()
  for line in dump.splitlines():
    parts = line.split()
    if len(parts) >= 3 and parts[1].startswith("R_BPF") and (
        parts[-1] in maps):
      used.add(parts[-1])
  return len(used)

def _compile(key, src, headers, work):
  """({kernel: {program: chain}}, maps used) of one C source beside its
  headers."""
  one = work / key
  one.mkdir()
  for name, text in headers.items():
    (one / name).write_text(text)
  with bpf_runner.compile_c(src, work_dir=one) as c:
    return sb.measure(c.obj_path), maps_used(c.obj_path)

def measure(named_texts, work, jobs=None):
  """Measures every object of every (name, policy text), each distinct
  C source (with its headers) compiled once, `jobs` at a time."""
  sources = {}
  plan = {}
  for name, text in named_texts:
    files = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))
    headers = {n: s for n, s in files.items() if not n.endswith(".bpf.c")}
    plan[name] = {}
    for n, src in sorted(files.items()):
      if not n.endswith(".bpf.c"):
        continue
      h = hashlib.sha256(src.encode())
      for hn in sorted(headers):
        h.update(hn.encode() + headers[hn].encode())
      key = h.hexdigest()[:20]
      sources.setdefault(key, (src, headers))
      plan[name][n.removesuffix(".bpf.c")] = key
  jobs = jobs or min(6, os.cpu_count() or 1)
  with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
    futures = {k: pool.submit(_compile, k, s, h, work)
               for k, (s, h) in sources.items()}
    done = {k: f.result() for k, f in futures.items()}
  return Measured({name: {o: done[k][0] for o, k in objs.items()}
                   for name, objs in plan.items()}, len(sources),
                  {name: {o: done[k][1] for o, k in objs.items()}
                   for name, objs in plan.items()})

def _need_tools():
  if shutil.which("llvm-objdump") is None or shutil.which("clang") is None:
    pytest.skip("clang or llvm-objdump not found")

@pytest.fixture(scope="module")
def measured():
  """Every shape, measured once."""
  _need_tools()
  with tempfile.TemporaryDirectory() as d:
    try:
      return measure(all_shapes(), pathlib.Path(d))
    except bpf_runner.BpfUnavailable as exc:
      pytest.skip(str(exc))

def _chains(measured, shapes=None):
  """(shape, object, kernel, program, chain) of every chain measured."""
  for shape, objs in measured.shapes.items():
    if shapes is not None and shape not in shapes:
      continue
    for obj, kernels in objs.items():
      for kernel, progs in kernels.items():
        for prog, chain in progs.items():
          yield shape, obj, kernel, prog, chain

def test_every_shape_fits_the_stack_on_every_kernel(measured):
  over = []
  for shape, obj, kernel, prog, chain in _chains(measured):
    print(f"{shape:30} {obj:20} {kernel:5} {prog:18} {chain}")
    if chain.bytes > LIMIT:
      over.append(f"{shape} {obj} {prog} on {kernel}: {chain}")
  assert not over, "over the verifier's 512 bytes:\n" + "\n".join(over)

def test_the_widest_pods_hooks_keep_a_margin(measured):
  # Room for what phase 4 adds to the pods' hooks: 32 bytes, the
  # granule of the tighter count, 6.6's.
  names = {n for w, _ in widest()
           for n in (w, f"{w}-l7", f"{w}-sni", f"{w}-fwl7",
                     f"{w}-sni-fwl7", f"{w}-proxy", f"{w}-fwl7-proxy",
                     f"{w}-sni-proxy", f"{w}-sni-fwl7-proxy-reset",
                     f"{w}-proxyname", f"{w}-sni-proxyname",
                     f"{w}-sni-fwl7-proxyname-reset")}
  for shape, obj, kernel, prog, chain in _chains(measured, names):
    if obj.startswith("pods."):
      assert chain.bytes <= LIMIT - 32, (shape, obj, kernel, str(chain))

def test_the_pods_programs_are_measured(measured):
  # The programs the limit was hit on are found, with their
  # subprograms, or the tests above pass on nothing.
  for name, _ in widest():
    for variant in (name, f"{name}-l7"):
      objs = measured.shapes[variant]
      for kernel in ("6.6", "6.12"):
        ingress = objs["pods.tc_ingress"][kernel]["fwl_tc_ingress"]
        assert ingress.bytes > 300 and len(ingress.frames) >= 2
        assert objs["pods.tc_egress"][kernel]["fwl_tc_egress"].bytes > 250
  assert len(measured.shapes) > 60
  assert measured.compiled > 100

def test_the_covering_set_covers_every_pair():
  names = list(OPTIONS)
  seen = set()
  for _, shape in covering():
    assert list(shape) == names
    seen |= {(a, shape[a], b, shape[b])
             for a, b in itertools.combinations(names, 2)}
  want = {(a, va, b, vb) for a, b in itertools.combinations(names, 2)
          for va in OPTIONS[a] for vb in OPTIONS[b]}
  assert want <= seen

def test_every_shape_renders():
  # Every setting is one the agent can be given: each shape's text is a
  # policy the compiler takes.
  for _, text in all_shapes():
    analyzer.analyze(parser.parse(text))

def test_with_l7_writes_one_rule_by_name_after_the_shortcut():
  text = render(next(widest())[1])
  out = with_l7(text, "bypass")
  block = out[out.index("@tc_ingress(pods)"):]
  lines = block[:block.index("\n\n")].splitlines()
  assert _ESTABLISHED + " and not l7" in lines
  assert lines[-2] == L7_RULE
  assert lines[-1] in ("allow", "redirect to pods")
  assert "l7_unavailable = bypass" in out
  prog = analyzer.analyze(parser.parse(out))
  assert any("fwl_l7" in src for src in emitter.emit_bundle(prog).values())

def test_the_chain_counts_each_kernels_rounding(tmp_path):
  # Two sibling subprograms: the chain is the program and the larger,
  # each frame rounded as each kernel rounds it; and a frame that
  # touches no stack counts 32 on 6.6, nothing on 6.12.
  src = """
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
static __noinline int a(struct __sk_buff *ctx) {
  char x[40];
  bpf_skb_load_bytes(ctx, 0, x, sizeof(x));
  return bpf_skb_store_bytes(ctx, 0, x, sizeof(x), 0);
}
static __noinline int b(struct __sk_buff *ctx) {
  char y[100];
  bpf_skb_load_bytes(ctx, 0, y, sizeof(y));
  return y[0];
}
static __noinline int e(int v) { return v + 1; }
SEC("tc") int prog(struct __sk_buff *ctx) {
  char z[200];
  bpf_skb_load_bytes(ctx, 0, z, sizeof(z));
  return a(ctx) + b(ctx) + z[0];
}
SEC("tc") int bare(struct __sk_buff *ctx) { return e(ctx->len); }
char LICENSE[] SEC("license") = "GPL";
"""
  _need_tools()
  try:
    with bpf_runner.compile_c(src, work_dir=tmp_path) as c:
      got = sb.measure(c.obj_path)
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))
  for kernel in sb.KERNELS:
    chain = got[kernel.name]["prog"]
    frames = dict(f.split("=") for f in chain.frames)
    assert list(frames) == ["prog", "b"]
    assert chain.bytes == kernel.frame(int(frames["prog"])) + kernel.frame(
        int(frames["b"]))
  assert got["6.6"]["prog"].bytes == 224 + 128
  assert got["6.12"]["prog"].bytes == 208 + 112
  assert got["6.6"]["bare"].bytes == 64
  assert got["6.12"]["bare"].bytes == 0

def test_the_sni_shapes_hold_by_the_ports_alone():
  # The sets' source tables are f-l7's alone (`l7_only`): the pods'
  # @tc_ingress reads `sni_ports` and `pol_sni`, and no map of a set,
  # so eight sets cost what one does.
  for name, shape in widest():
    if not shape["fqdn_on"]:
      continue
    text = render(shape, SNI_SLOTS)
    prog = analyzer.analyze(parser.parse(text))
    ids = analyzer.table_map_id(prog)
    src = emitter.emit_bundle(prog)["pods.tc_ingress.bpf.c"]
    for k in range(SNI_SLOTS):
      for t in (f"sni_src{k}", f"sni_src6_{k}", f"sni_names{k}"):
        assert f"fwl_tbl_{ids[t]} " not in src, (name, t)
    for t in ("sni_ports", "pol_sni"):
      assert f"fwl_tbl_{ids[t]}" in src, (name, t)

def test_every_shape_uses_at_most_64_maps_a_program(measured):
  over = []
  for shape, objs in measured.maps.items():
    for obj, n in objs.items():
      if n > MAPS_MAX:
        over.append(f"{shape} {obj}: {n} maps")
  assert not over, "over the verifier's 64 maps:\n" + "\n".join(over)
  # And the counts are real: the widest pods' @tc_ingress uses dozens.
  assert max(objs["pods.tc_ingress"] for objs in measured.maps.values()
             if "pods.tc_ingress" in objs) > 40

def test_a_policy_by_name_costs_only_the_maps_its_head_reads(measured):
  # Its selector and its fed table, which its head reads; its rules by
  # name read tables f-l7 alone reads (the sources, `l7_only`) and a
  # table of names, no map of either. The park's own maps are what one
  # rule by name costs (`-l7`).
  for name, _ in widest():
    plain = measured.maps[f"{name}-l7"]["pods.tc_ingress"]
    fw = measured.maps[f"{name}-fwl7"]["pods.tc_ingress"]
    assert fw <= plain + 2, (name, plain, fw)

def test_the_firewall_shape_holds_by_name_in_the_pods_ingress():
  e = fw_l7()
  for name, shape in widest():
    text = render(shape, fw=[e])
    prog = analyzer.analyze(parser.parse(text))
    ids = analyzer.table_map_id(prog)
    src = emitter.emit_bundle(prog)["pods.tc_ingress.bpf.c"]
    assert "fwl_l7" in src, name
    for t in (e.l7_src(4), e.l7_src(6), e.table_name("blocked")):
      if t in ids:
        assert f"fwl_tbl_{ids[t]} " not in src, (name, t)
    assert len(e.by_name()) == 4

def test_by_name_beside_tls_costs_what_its_head_reads(measured):
  # A FirewallPolicy by name beside an FQDNPolicy's tls: one park, its
  # rules by name before the sets of names, what the sender's policy
  # admits otherwise in the datapath tail (fwl's rule 10), whose maps
  # the hook reads already. Its head's selector and fed table are what
  # it adds.
  for name, shape in widest():
    if not shape["fqdn_on"]:
      continue
    sni = measured.maps[f"{name}-sni"]["pods.tc_ingress"]
    both = measured.maps[f"{name}-sni-fwl7"]["pods.tc_ingress"]
    assert both <= sni + 2, (name, sni, both)
    text = render(shape, SNI_SLOTS, fw=[fw_l7()])
    src = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))[
      "pods.tc_ingress.bpf.c"]
    assert "__u32 fwl_l7t = " in src, name

def test_the_agents_count_of_maps_is_the_objects(measured):
  # translate.pods_ingress_maps, which decides whether a node hands
  # connections to a proxy, counts what the compiled object holds.
  texts = dict(all_shapes())
  for name, objs in measured.maps.items():
    if "pods.tc_ingress" in objs:
      assert translate.pods_ingress_maps(texts[name]) == (
        objs["pods.tc_ingress"]), name

def test_proxy_to_beside_every_policy_by_name_is_past_the_maps():
  # The widest shape with an FQDNPolicy's tls, a FirewallPolicy by name
  # and one with `proxy to`: the sources' two maps are past the
  # kernel's 64, so the agent writes the reset, which reads none.
  e, p = fw_l7(), fw_proxy()
  for name, shape in widest():
    if not shape["fqdn_on"]:
      continue
    over = render(shape, SNI_SLOTS, fw=[e, p], proxy=[p])
    assert translate.pods_ingress_maps(over) > MAPS_MAX, name
    reset = render(shape, SNI_SLOTS, fw=[e, p])
    assert translate.pods_ingress_maps(reset) <= MAPS_MAX, name

def test_the_nodes_rules_by_name_hold_at_the_uplink_alone(measured):
  # The park for the box's own sockets is in the uplink's @tc_egress
  # and its server-facing check in the uplink's @tc_ingress (and, with
  # the tunnel or WireGuard, in its device's @tc_egress, where the
  # node's own connections to other nodes' pods leave); the pods' hooks
  # are as they were without it, in maps and in stack.
  for name, shape in widest():
    prog = analyzer.analyze(parser.parse(render(shape, fw=[fw_node()])))
    parks = {(z.zone_name, z.hook.kind) for z in prog.programs
             if z.l7_park is not None}
    want = {("uplink", "tc_egress")}
    if shape["routing"] == "tunnel" and shape["encryption"] == "none":
      want.add(("overlay", "tc_egress"))
    if shape["encryption"] == "wireguard":
      want.add(("wg", "tc_egress"))
    assert parks == want, name
    for a, b in ((f"{name}-fwl7", f"{name}-fwl7-node"),) + (
        ((f"{name}-sni-fwl7", f"{name}-sni-fwl7-node"),)
        if shape["fqdn_on"] else ()):
      for obj in ("pods.tc_ingress", "pods.tc_egress"):
        assert measured.maps[a][obj] == measured.maps[b][obj], (b, obj)
        for kernel in ("6.6", "6.12"):
          before = measured.shapes[a][obj][kernel]
          after = measured.shapes[b][obj][kernel]
          assert {p: c.bytes for p, c in before.items()} == {
            p: c.bytes for p, c in after.items()}, (b, obj, kernel)
      for obj in ("uplink.tc_egress", "uplink.tc_ingress",
                  "overlay.tc_egress", "overlay.tc_ingress",
                  "wg.tc_egress", "wg.tc_ingress"):
        if obj in measured.maps[b]:
          assert measured.maps[b][obj] <= MAPS_MAX, (b, obj)

def test_a_proxy_by_name_costs_what_one_by_port_does(measured):
  # A `proxy to` by name terminates by its packet part (the sources'
  # tables as one by port, destination literals, which are no map) and
  # never what the node does not masquerade, read from the ipcache
  # (`ipcache`, `ipcache6`), which the hook reads for every NetworkPolicy
  # check anyway: no map more than by port. The masquerade's own tables
  # (`cluster`, `cluster6`) would be two more, past the 64 beside tls
  # on this shape (66). Beside tls it fits; with the fwl7 policy too it
  # is past the 64 as by port is, and the agent writes the reset.
  e, n = fw_l7(), fw_proxy(FW_PROXY_NAME)
  for name, shape in widest():
    by_name = measured.maps[f"{name}-proxyname"]["pods.tc_ingress"]
    by_port = measured.maps[f"{name}-proxy"]["pods.tc_ingress"]
    assert by_name == by_port, (name, by_port, by_name)
    prog = analyzer.analyze(parser.parse(render(shape, fw=[n], proxy=[n])))
    src = emitter.emit_bundle(prog)["pods.tc_ingress.bpf.c"]
    ids = analyzer.table_map_id(prog)
    for t in ("cluster", "cluster6"):
      if t in ids:
        assert f"fwl_tbl_{ids[t]} " not in src, (name, t)
    if not shape["fqdn_on"]:
      continue
    fits = measured.maps[f"{name}-sni-proxyname"]["pods.tc_ingress"]
    assert fits == measured.maps[f"{name}-sni-proxy"]["pods.tc_ingress"]
    assert fits <= MAPS_MAX, (name, fits)
    over = render(shape, SNI_SLOTS, fw=[e, n], proxy=[n])
    assert translate.pods_ingress_maps(over) > MAPS_MAX, name
    reset = render(shape, SNI_SLOTS, fw=[e, n])
    assert translate.pods_ingress_maps(reset) <= MAPS_MAX, name

def test_hostnet_policies_cost_the_uplink_their_maps_alone(measured):
  # A policy by name deciding the hostNetwork pods it selects puts its
  # cgroup table and the tables its drops read in the datapath into the
  # uplink's @tc_egress: two maps for FW_L7 (`pod_cg`, `ours`), within
  # the 64; the pods' hooks are as they were.
  for name, shape in widest():
    base = measured.maps[f"{name}-fwl7-node"]
    one = measured.maps[f"{name}-fwl7-node-hostnet"]
    assert one["uplink.tc_egress"] == base["uplink.tc_egress"] + 2, name
    for obj in ("pods.tc_ingress", "pods.tc_egress", "uplink.tc_ingress"):
      assert one[obj] == base[obj], (name, obj)
    many = measured.maps[f"{name}-node-hostnet{HOSTNET}"]
    assert many["uplink.tc_egress"] <= MAPS_MAX, name
    assert many["uplink.tc_egress"] == (
      measured.maps[f"{name}-node"]["uplink.tc_egress"] + 2 * HOSTNET), name

def test_hostnet_packet_rules_fit_the_uplink(measured):
  # Per-packet rules for the hostNetwork pods a pods block selects: the
  # tables they read and the cgroup table in the uplink's @tc_egress,
  # and in its @tc_ingress the node's own addresses (`pkt.to_box`) and
  # conntrack, tracking the connections the node accepts. Within the
  # 64; the pods' hooks are as they were.
  for name, _shape in widest():
    base = measured.maps[f"{name}-fwl7-node"]
    for v in ("-fwl7-node-hostnetpkt", f"-node-hostnetpkt{HOSTNET}"):
      got = measured.maps[name + v]
      print(f"{name + v:44} uplink.tc_egress {got['uplink.tc_egress']:3} "
            f"uplink.tc_ingress {got['uplink.tc_ingress']:3} "
            f"(without: {base['uplink.tc_egress']}, "
            f"{base['uplink.tc_ingress']})")
      for obj in ("uplink.tc_egress", "uplink.tc_ingress"):
        assert got[obj] <= MAPS_MAX, (name + v, obj, got[obj])
      for obj in ("pods.tc_ingress", "pods.tc_egress"):
        assert got[obj] <= MAPS_MAX, (name + v, obj)
