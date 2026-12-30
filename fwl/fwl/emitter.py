"""BPF C code generator.

Given an analyzed AST, emits a C source string that clang compiles to
a verifier-accepted XDP program. Bounds checks at every layer; IPv4
IHL handled correctly; TCP/UDP ports in host byte order.

The emitter analyzes the program once to decide which protocol layers
need parsing. Layers not referenced are skipped to keep the BPF
instruction budget low. Each parse step gates its pointer dereference
with an inline bounds check; on failure, the relevant field defaults
to 0 (or the rule's condition naturally evaluates to false).
"""
from __future__ import annotations

import dataclasses
import enum
import functools
import hashlib
import re

from . import analyzer
from . import ast
from . import drop_abi
from . import verdict_abi
from . import reject_abi
from . import flow_abi
from . import l7_abi
from . import l7park
from . import l7_companion
from . import l7_guard
from . import l7_relabel
from . import l7_lookup
from . import l7_rules
from . import l7ruleset
from . import log_abi
from . import parse_through as pt
from . import splitter
from .errors import FwlError, FwlException


class MapScope(enum.Enum):
  """Whether a generated BPF map's contents are bundle-wide or per-zone.

  SHARED — the map keeps one bundle-global name, so every zone object
    in a bundle resolves it (through the common bpffs pin root) to the
    SAME kernel map. Legitimate only when the contents are meaningful
    bundle-wide by construction: keyed by a flow tuple, holding one
    unit-wide setting, or sized from a constant.

  PRIVATE — two zones must never land on one kernel map, so the name
    carries the zone (or the map is never pinned at all and the object
    boundary isolates it). There are three grounds for that, and only
    the first was known when this enum was written:

      * the map's size, or the meaning of its indices, comes from ONE
        zone's analysis, so sharing it would make two zones report each
        other's numbers (fwl_counters, fwl_log_sample, fwl_rl_map_N,
        fwl_geoip_N);
      * the map CANNOT be shared through bpffs at all, whatever its
        contents mean. `fwl_devmap_<dest>` is the case: the kernel sets
        BPF_F_RDONLY_PROG inside `dev_map_alloc` and libbpf's pin-reuse
        check compares an object's declared `map_flags` (0) against the
        pinned map's reported flags (128), which can never agree — so
        the SECOND object to declare a pinned devmap fails to load;
      * the CONTENTS are a per-zone fact under a bundle-wide name.
        `fwl_nat_cfg` is the case: one slot holding "the masquerade
        source address", which is the address of the zone THIS zone
        redirects to. Nothing makes two masquerading zones redirect to
        the same place, and while the map was shared the last zone
        loaded decided what every masquerading program translated to.
        Unlike the first ground the SHAPE is bundle-wide (one slot, one
        __u32, sized from a constant), so `_check_bundle_pinned_maps`
        cannot see it: the declarations agree perfectly and the map is
        still wrong.

    The question the enum answers is the same in all three cases — may
    two zone objects of one bundle land on one kernel map? — so neither
    later ground needed a third value. What each needed was for the
    answer to stop being derived from a different question: "are the
    contents bundle-wide" (which put the devmap in SHARED), or "do the
    declarations agree" (which kept fwl_nat_cfg there).

  There are two VALUES and no default — three grounds, two answers. A
  map that reaches the generated source without a scope is a hard
  compile error, because the failure mode of forgetting is silent: two
  zones' objects load cleanly, share one kernel map, and report each
  other's numbers.
  """
  SHARED = "shared"
  PRIVATE = "private"


class MapLifetime(enum.Enum):
  """Whether a map's CONTENTS still mean anything under the next policy.

  A second, independent axis from `MapScope`. Scope answers "may two
  zones of ONE bundle land on one kernel map?"; lifetime answers "may
  the contents of this map, left pinned in bpffs by a PREVIOUS
  compilation, be carried into the next one?" The two do not coincide:
  `fwl_rl_g<slot>` is SHARED — bundle-wide by declaration — and still
  POLICY, because slot 0 of the next policy is a different rule.

  POLICY — the size, or the meaning of an index, or the contents come
    from ONE compilation's analysis. A pin left by a previous policy is
    worthless and actively misleading: adopting it reports a dead
    policy's numbers against live rules, or fails the load outright when
    the shape moved. `fd` discards these before every load.

  FLOW — keyed by something a policy does not define (today: the flow
    5-tuple), so an entry means the same thing under any policy. These
    are what `fd` may adopt across a policy change or a process
    restart, and dropping them drops established connections.

  EXTERNAL — contents authored outside this compilation, key space
    declared by the policy. A `table` is neither of the two above and
    calling it either would be a lie in the registry that the registry
    exists to prevent: its prefixes come from a file `fd` reads, not
    from the compiler's analysis (so not POLICY), and its key space is
    a `table` declaration rather than a wire fact like a 5-tuple (so
    not FLOW). A policy edit does not invalidate a blocklist, and a
    table erased by every policy edit is not a table — so these are
    adopted across a reload, alongside the FLOW rows, whenever the
    incoming bundle declares the same shape.

    What makes that adoption safe without a name registry is that the
    contents are disk-authoritative and reconciled at EVERY load: `fd`
    diffs the map against the source file, so whatever it adopted
    holds exactly the file's prefixes by the time the datapath is
    armed. An id that shifted between compilations can therefore
    re-use a map object, but it cannot carry one table's entries into
    another's — the diff overwrites the difference. That stops being
    true the moment an entry can exist that is not in the file, which
    is why TABLES.md puts the allocated-id registry with the runtime
    write path rather than here.

  There is no default, for the same reason MapScope has none: a map
  whose lifetime nobody declared would be adopted by whatever the
  daemon's fallback happens to be, and being wrong that way is silent.
  LEARNED — key space declared by the policy, contents written by the
    DATAPATH. Neither of the three above fits and calling it EXTERNAL
    would break the one argument that makes EXTERNAL safe: a fed table
    is reconciled against its file at every load, so an id that shifted
    between compilations can re-use a map object but cannot carry one
    table's entries into another's -- the diff overwrites the
    difference. A learned table has no file. Nothing would correct a
    mis-adoption, and one policy's remembered addresses would silently
    become another's.

    So these are adopted BY NAME through the manifest's id -> name
    registry, never by id, and only when the incoming declaration
    matches in kind and capacity. A learned table that cannot be
    matched that way is discarded rather than guessed at: losing a
    baseline costs a relearn, and adopting the wrong one enforces a
    policy nobody wrote.


  Discarding is the safe direction — at worst it costs state that could
  have been kept — so a new map that nobody thought about must land in
  POLICY, which is what `_MapKind` requiring the field guarantees.
  """
  POLICY = "policy"
  FLOW = "flow"
  EXTERNAL = "external"
  LEARNED = "learned"


@dataclasses.dataclass(frozen=True)
class _MapKind:
  """One map the emitter can declare, with its sharing scope declared.

  `base` is a regex fullmatched against the map name as written at the
  declaration site (before any zone qualification). `private_name` is
  the zone-qualified name template for a PRIVATE map — `{zone}` plus
  `\\1`..`\\9` backreferences into `base`'s groups — or None when the
  map is never pinned, so no name change is needed for two zones to
  keep separate kernel maps.

  `lifetime` says whether the contents survive a recompilation, and
  `lifetime_why` says on what grounds. Both are required: the daemon
  reads the FLOW names out of the bundle manifest and discards every
  other pin under its root, so a row that skipped the question would
  have its map silently discarded (or, under the old prefix-list
  loader, silently adopted).
  """
  base: str
  scope: MapScope
  why: str
  lifetime: MapLifetime
  lifetime_why: str
  private_name: str | None = None


# EVERY map the emitter can declare appears here, with its sharing
# stated. This table is where a map's sharing is decided — not the
# declaration site, and not a rewrite pass over the generated text.
#
# A map that reaches the output without a row here fails the compile
# (`_check_map_scopes`). That is deliberate: an allowlist of the maps
# that are private makes *sharing* the default, and the same defect
# has been found three times under that default (fwl_counters,
# fwl_log_sample, and again past a docstring explaining it). Two of the
# three were omissions rather than misjudgements, so the protection
# has to be against omission.
_MAP_KINDS: tuple[_MapKind, ...] = (
  _MapKind(
    r"conntrack", MapScope.SHARED,
    "keyed by the flow 5-tuple: a flow established on one zone is "
    "ESTABLISHED for every other zone (v0.4 § 6.2)",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "an established connection is a fact about the wire, not about "
      "the policy that admitted it. Discarding this map on a reload "
      "or a restart drops every established connection, which is the "
      "outage the state exists to prevent. The daemon adopts it only "
      "when the incoming bundle declares the same definition, and "
      "sweeps it against the GC's own age rule before arming the "
      "datapath"
    ),
  ),
  _MapKind(
    r"conntrack6", MapScope.SHARED,
    "the IPv6 half of `conntrack`, keyed by the flow's 5-tuple with "
    "16-byte addresses: a flow established on one zone is ESTABLISHED "
    "for every other zone, exactly as for IPv4",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "the same argument as `conntrack`, for the other family: an "
      "established connection is a fact about the wire. Declared only "
      "by a unit that reads conntrack state AND parses IPv6, so it is "
      "named in the manifest only then, as `fwl_flow` is"
    ),
  ),
  _MapKind(
    r"fwl_nat", MapScope.SHARED,
    "keyed by the flow 5-tuple; the egress zone installs the reply "
    "mapping that the ingress zone consumes",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "same key, same argument, and the consequence of losing it is "
      "worse than losing conntrack: a reply whose mapping is gone is "
      "not merely re-evaluated, it is forwarded un-translated to a "
      "host that never sent the request"
    ),
  ),
  _MapKind(
    r"fwl_nat_stats", MapScope.SHARED,
    "counts events of the one bundle-wide fwl_nat table, so it has to "
    "be the one bundle-wide tally: a per-zone copy would report the "
    "refusals of whichever zone happened to translate, not of the "
    "table. Slots are numbered by the emitter's own header, not by a "
    "policy, so the same slot means the same event in every zone",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a counter, and counters restart from zero across a reload for "
      "the same reason every other one does — a number carried over "
      "from a policy that is no longer running is attributed to rules "
      "that never produced it. The mappings themselves are FLOW and "
      "are inherited; the tally of what happened to them is not"
    ),
  ),
  _MapKind(
    r"fwl_egress_stats", MapScope.SHARED,
    "counts what the ONE egress tracker did at the qdisc layer. The "
    "tracker is a single object attached to every interface the bundle "
    "attaches XDP to, so a per-zone copy would have no zone to belong "
    "to; slots are numbered by the emitter's own header, so a slot "
    "means the same event whatever the policy",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a counter, like every other one here: a number carried over "
      "from a policy that is no longer running is attributed to flows "
      "it never tracked. The conntrack entries the tracker created "
      "are FLOW and ARE inherited; the tally of how they got there "
      "is not"
    ),
  ),
  _MapKind(
    r"fwl_route_stats", MapScope.SHARED,
    "counts what the ONE routing table under this box did to forwarded "
    "frames. Routing is a property of the host, not of a zone, so a "
    "per-zone copy would report whichever zone happened to forward "
    "rather than what the box does; slots are numbered by the "
    "emitter's own header, so a slot means the same event everywhere",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a counter, and every other counter restarts from zero across a "
      "reload for the same reason: a number carried over from a policy "
      "that is no longer running is attributed to a redirect that "
      "never produced it"
    ),
  ),
  _MapKind(
    r"fwl_neigh_wanted", MapScope.SHARED,
    "the next hops the box could not address a forward to. The "
    "neighbour table is the HOST's, not a zone's: two zones redirecting "
    "to one uplink want the same gateway resolved, and resolving it "
    "once serves both. Keyed by (ifindex, next hop) — kernel facts, not "
    "anything a zone's analysis produces — and sized from a constant, "
    "so the shape and the contents are bundle-wide by the same "
    "argument that puts fwl_route_stats here. It also has to be ONE "
    "map for a reason the counters do not have: `fd` drains it and "
    "solicits what is in it, and a per-zone copy would make the queue "
    "the daemon reads depend on which zone's object it happened to "
    "open",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "an entry is a demand THIS policy's datapath made. The next "
      "policy may not redirect there at all, and carrying the queue "
      "across a reload would have the daemon put ARP on the wire for a "
      "next hop nothing routes to any more — the one thing a component "
      "that originates traffic must not do. Nothing is lost by "
      "dropping it: a next hop the new policy does route to is "
      "re-recorded by the first frame that needs it"
    ),
  ),
  _MapKind(
    r"fwl_nat_cfg", MapScope.PRIVATE,
    "slot 0 is THIS zone's masquerade source — the address of the "
    "zone it redirects to — and nothing makes two masquerading zones "
    "redirect to the same place. Under the bundle-global name it was "
    "one kernel map with one slot 0, written once per masquerading "
    "zone by `fd`, so the LAST zone loaded decided what every "
    "masquerading program in the bundle translated to. That is a "
    "third ground for PRIVATE and it is the one this row got wrong: "
    "the contents are a per-zone FACT wearing a bundle-wide name "
    "(\"one unit-wide masquerade address\", which is only true of a "
    "box with one uplink)",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "derived by the daemon at every load from THIS zone's redirect "
      "topology and the live interface addresses, so nothing is lost "
      "by dropping it — while a stale value would translate to an "
      "address the new policy never named"
    ),
    private_name=r"fwl_nat_cfg_{zone}",
  ),
  _MapKind(
    r"fwl_nat6", MapScope.SHARED,
    "the IPv6 half of `fwl_nat`, keyed by the reply's 5-tuple with "
    "16-byte addresses: the uplink's @tc_egress (or a NodePort's "
    "@tc_ingress) installs the mapping its @tc_ingress consumes",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "the same argument as `fwl_nat`: a reply whose mapping is gone "
      "reaches the node addressed to it rather than the pod that sent "
      "the request. Declared only when a zone translates IPv6, so it "
      "is named in the manifest only then, as `conntrack6` is"
    ),
  ),
  _MapKind(
    r"fwl_nat6_cfg", MapScope.PRIVATE,
    "slot 0 is THIS zone's IPv6 source, the IPv6 address of the "
    "endpoint attached to it: a per-zone fact, for the reason "
    "`fwl_nat_cfg` is one",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "written by the daemon at every load from the address it "
      "recorded for the zone's endpoint, before the programs go on; a "
      "stale value would translate to an address the node no longer "
      "has"
    ),
    private_name=r"fwl_nat6_cfg_{zone}",
  ),
  _MapKind(
    r"fwl_log_events", MapScope.SHARED,
    "one ring buffer per bundle; every record carries the zone id of "
    "the object that wrote it, so the per-zone rule_index they share "
    "is disambiguated in the record rather than by the map name",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "an unconsumed event carries the rule_index of the compilation "
      "that emitted it; read back against the next policy it names "
      "the wrong rule"
    ),
  ),
  _MapKind(
    r"fwl_devmap_\w+", MapScope.PRIVATE,
    "never pinned, because a devmap CANNOT be reused through a pin: "
    "the kernel forces BPF_F_RDONLY_PROG in dev_map_alloc (so the "
    "verifier cannot let a program write through a devmap lookup) "
    "while the object declares map_flags 0, and libbpf's pin-reuse "
    "check compares the two — 0 against 128, which never agrees. So "
    "the SECOND zone object to declare a pinned fwl_devmap_<dest> "
    "fails to load, which is every gateway with two inside zones "
    "behind one uplink. Declaring the flag does not help either: "
    "DEV_CREATE_FLAG_MASK excludes it and creation returns -EINVAL. "
    "Nothing is lost by dropping the pin: `fd` populates each "
    "object's OWN copy from the manifest's redirects_to, so the "
    "copies hold identical ifindexes without ever being one map "
    "(v0.4 § 6.3)",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, so nothing of it reaches bpffs to be adopted — "
      "and that costs nothing, because the daemon writes every slot "
      "from THIS bundle's manifest at every load. The stale-state "
      "failure this row used to guard against (an adopted entry "
      "surviving un-overwritten, because a zone interface that is not "
      "up yet is skipped rather than written, and redirecting packets "
      "out of an interface the new policy never named) is now "
      "unreachable rather than defended: an unpinned map dies with "
      "the object that held it"
    ),
  ),
  _MapKind(
    r"fwl_rl_g\d+", MapScope.SHARED,
    "v0.4 § 6.7 scope=global bucket: a bundle-wide budget BY "
    "DECLARATION, slot numbered unit-wide, sized from the "
    "_RL_MAX_ENTRIES constant and never from a zone's rule count",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "the case where the two axes visibly disagree: bundle-wide by "
      "declaration, yet slot g0 of the next policy is a different "
      "rule with a different budget, and inheriting its accumulated "
      "token state throttles a rule that never spent them"
    ),
  ),
  _MapKind(
    r"fwl_counters", MapScope.PRIVATE,
    "sized by this zone's counter count; slot i means this zone's "
    "i-th counter and nothing else",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "slot i is the i-th counter THIS compilation allocated; the "
      "next one numbers its own"
    ),
    private_name=r"fwl_counters_{zone}",
  ),
  _MapKind(
    r"fwl_log_sample", MapScope.PRIVATE,
    "sized by this zone's rule count; index i is this zone's i-th "
    "rule, and the value is that rule's sampling phase",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "indexed by this compilation's rule numbering, and the value is "
      "a sampling phase that belongs to that rule"
    ),
    private_name=r"fwl_log_sample_{zone}",
  ),
  _MapKind(
    r"fwl_rl_map_(\d+)", MapScope.PRIVATE,
    "addressed by this zone's own rule index (v0.4 § 6.7 scope=zone, "
    "the default)",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "named for a rule index this compilation assigned; the same "
      "name in the next policy is a different rule"
    ),
    private_name=r"fwl_rl_{zone}_\1",
  ),
  _MapKind(
    r"fwl_rl_t2_(\d+)", MapScope.PRIVATE,
    "addressed by this zone's own rate_limit() call index (v0.4 § 6.7; "
    "the Tier 2 condition form, whose call sites are numbered per zone "
    "exactly as Tier 1's are numbered per rule)",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "named for a call index this compilation assigned; the same "
      "name in the next policy is a different call site"
    ),
    private_name=r"fwl_rl_t2_{zone}_\1",
  ),
  _MapKind(
    r"fwl_geoip_(\d+)", MapScope.PRIVATE,
    "one LPM trie per geoip() call site, numbered within the zone",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "numbered per geoip() call site, and repopulated from the "
      "bundle's geoip.json at every load — an adopted trie would "
      "answer for a country the new call site never asked about"
    ),
    private_name=r"fwl_geoip_{zone}_\1",
  ),
  _MapKind(
    r"fwl_flow", MapScope.SHARED,
    "one record per flow, holding what the FIRST packet of that flow "
    "carried. Read by `flow.<field>` so a rule can ask whether the "
    "packet in front of it agrees with the rest of its conversation",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the 5-tuple, which no policy defines, so an entry "
      "means the same thing under any policy. Discarding it on a "
      "policy edit would make every established flow look new and "
      "every rule written against flow.<field> stop firing until each "
      "conversation restarted -- which is the moment an operator is "
      "least able to tell a policy change from an attack"
    ),
  ),
  _MapKind(
    r"fwl_lrn_([0-9a-f]{7})", MapScope.SHARED,
    "one LRU hash per WRITTEN `table` -- a table a rule remembers "
    "into rather than one loaded from a file. The suffix is a digest "
    "of the table's NAME, not its allocated id: a learned table has "
    "no file to be reconciled against, so an id that moved between "
    "compilations would hand one table's entries to another. Named "
    "apart from `fwl_tbl_` so the distinction is visible in "
    "`bpftool map list` "
    "and not only in a manifest, because the two have different "
    "adoption rules and a reader who cannot tell them apart will "
    "eventually apply the wrong one",
    lifetime=MapLifetime.LEARNED,
    lifetime_why=(
      "the key space is declared by the policy but the contents were "
      "written by the datapath, so there is no file to reconcile "
      "against and nothing to correct a mis-adoption. A seven-day "
      "baseline is exactly the state a policy edit must not discard, "
      "and equally exactly the state that must not be handed to a "
      "different table because an id moved -- so `fd` adopts these by "
      "NAME through the manifest registry, matching kind and "
      "capacity, and discards what it cannot match"
    ),
  ),
  _MapKind(
    r"fwl_tbl_(\d+)", MapScope.SHARED,
    "one map per declared fed `table` -- an LPM trie for a prefix "
    "kind, a hash for an exact one (TABLES.md). Bundle-global by "
    "declaration and not by accident: a table is named once for the "
    "whole unit, every zone that matches against it means the SAME "
    "set, and a shared blocklist that each zone held its own copy of "
    "would be N copies to keep in step. The name carries the "
    "allocated id rather than the table's own name because "
    "BPF_OBJ_NAME_LEN is 16 -- `bpftool map list` already shows four "
    "zones' counter maps as one truncated `fwl_counters_in` -- and "
    "the manifest carries the id -> name mapping so the daemon reads "
    "it instead of re-deriving it",
    lifetime=MapLifetime.EXTERNAL,
    lifetime_why=(
      "the contents are a file on the appliance, not an output of "
      "this compilation: the compiler never opens the feed and the "
      "bundle never carries a prefix. A policy edit says nothing "
      "about whether an address is still hostile, so discarding the "
      "trie because the rules changed would throw away state this "
      "compilation neither produced nor invalidated — and a table "
      "erased by every policy edit is not a table. `fd` reconciles "
      "it against `source` at every load by diff, so an adopted trie "
      "holds exactly the file's prefixes before the datapath is armed"
    ),
  ),
  _MapKind(
    r"fwl_ep_addr[46]", MapScope.SHARED,
    "the endpoint address maps (IV-A3): a local endpoint's IPv4 or "
    "IPv6 address -> the interface it is delivered through, its MAC, "
    "the MAC of the node's side of its veth, its identity and its "
    "endpoints zone, written by `fd` on `attach endpoint ... ip`. One "
    "map per family for the node: every tc object that delivers asks "
    "the same question about the same pods",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "the contents are `fd`'s record of the endpoints it attached, "
      "rewritten into the new bundle's maps before any endpoint is "
      "moved onto the new programs -- the rule `fwl_endpoints` "
      "follows, for the same reason: an adopted pin would deliver to "
      "an ifindex the kernel may since have given to another veth"
    ),
  ),
  _MapKind(
    r"fwl_ep_stats", MapScope.SHARED,
    "the delivery tally (IV-A3): per-CPU counts of frames delivered to "
    "an endpoint, and of the ones handed to the stack instead and why. "
    "A property of the node's datapath, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did. A reload starts it "
      "again, as it starts the zone counters"
    ),
  ),
  _MapKind(
    r"fwl_ep_guard", MapScope.SHARED,
    "the source check's tally (per-endpoint anti-spoofing): per-CPU "
    "counts of frames a pod sent from an address fd did not record for "
    "its veth, by kind. A property of the node's datapath, read as one "
    "figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs dropped. A reload starts it "
      "again, as it starts the zone counters"
    ),
  ),
  _MapKind(
    r"fwl_drop_events", MapScope.SHARED,
    "drop events: one ring buffer for the bundle, written by every "
    "program of a zone with `drop_events`; each record carries its "
    "zone id and hook, so one consumer reads them all",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "an unconsumed record names a rule by its index in the "
      "compilation that wrote it; read against the next policy it names "
      "the wrong rule"
    ),
  ),
  _MapKind(
    r"fwl_drop_rl", MapScope.SHARED,
    "drop events: the one window of the node's rate, shared by every "
    "recording program so the budget is the node's",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a second's budget; the next policy starts its own"
    ),
  ),
  _MapKind(
    r"fwl_drop_stats", MapScope.SHARED,
    "drop events: per-CPU counts of records written, suppressed by the "
    "rate and lost to a full ring. A property of the node's datapath, "
    "read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did. A reload starts it "
      "again, as it starts the zone counters"
    ),
  ),
  _MapKind(
    r"fwl_verdicts", MapScope.PRIVATE,
    "verdict counters: per-CPU packets and bytes of every verdict THIS "
    "program returned (`stats = on`). One program's own tally: a zone's "
    "figures are its own, and an endpoints zone's two hooks see "
    "different packets",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running program did. A reload starts it "
      "again, as it starts the zone counters"
    ),
    private_name=r"fwl_verdicts_{zone}",
  ),
  _MapKind(
    r"fwl_reject_rl", MapScope.PRIVATE,
    "reject: the one-second window of answers (a TCP RST, an ICMP "
    "unreachable) THIS program has sent, which holds it to "
    "`reject_abi.RATE` a second. A program's own: the answers leave by "
    "the port its zone's packets came in by",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a second's budget; the next policy starts its own"
    ),
    private_name=r"fwl_reject_rl_{zone}",
  ),
  _MapKind(
    r"fwl_flow_events", MapScope.SHARED,
    "flow records: one ring buffer for the bundle, written by every "
    "program of a zone with `flow_records`; each record carries its "
    "zone id and hook, so one consumer reads them all",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "an unconsumed record names the admitting rule by its index in "
      "the compilation that wrote it; read against the next policy it "
      "names the wrong rule"
    ),
  ),
  _MapKind(
    r"fwl_flow_rl", MapScope.SHARED,
    "flow records: the one window of the node's rate, shared by every "
    "recording program so the budget is the node's",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a second's budget; the next policy starts its own"
    ),
  ),
  _MapKind(
    r"fwl_flow_stats", MapScope.SHARED,
    "flow records: per-CPU counts of new flows recorded, suppressed by "
    "the rate, lost to a full ring and left out by the sample. A "
    "property of the node's datapath, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did. A reload starts it "
      "again, as it starts the zone counters"
    ),
  ),
  _MapKind(
    r"fwl_flow_key", MapScope.PRIVATE,
    "the key a flow record's Service lookup is built in (FWL_V04_SPEC.md "
    "§ Flow records): per-CPU, per record, never pinned; the pods' "
    "hooks have no stack to spare for it",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, so nothing of it reaches bpffs to be adopted; "
      "its contents do not outlive one lookup"
    ),
  ),
  _MapKind(
    r"fwl_endpoints", MapScope.SHARED,
    "the endpoint map (IV-A4): ifindex -> the identity of the endpoint "
    "on that interface, written by `fd` on `attach endpoint`. Keyed "
    "by an interface, which is a fact about the node and not about any "
    "one program, and read by BOTH tc programs of an endpoints zone -- "
    "the ingress and the egress object of one pod must agree on which "
    "pod it is, so they resolve one kernel map",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "the contents are `fd`'s own record of what it attached, which it "
      "keeps in memory and in /run and writes into the new bundle's map "
      "before it moves an endpoint onto the new programs. Adopting a "
      "pin instead would carry identities for interfaces `fd` no longer "
      "has attached -- an ifindex the kernel has since given to a "
      "different veth would read as the old pod"
    ),
  ),
  _MapKind(
    r"fwl_svclb_(\d+)", MapScope.SHARED,
    "Services: one selection table per service number of frontend "
    "table <id>, which `fd` derives from that table's backend table at "
    "every load and after every write to it. Bundle-global for the "
    "reason the tables it is derived from are: every zone that "
    "translates a frontend must pick the backend the others would",
    lifetime=MapLifetime.EXTERNAL,
    lifetime_why=(
      "the contents are a function of the backend table's file, which "
      "`fd` recomputes and rewrites at every load before any program "
      "attaches. Adopting the pin keeps every service translatable "
      "during the reload; the rewrite corrects whatever it held"
    ),
  ),
  _MapKind(
    r"fwl_svc_fwd", MapScope.SHARED,
    "Services: the backend each translated flow was given, keyed by "
    "the client's 5-tuple to the frontend. One per node, because a "
    "flow is the node's, whichever endpoint sent it",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the 5-tuple, which no policy defines. Discarding it "
      "on a reload would reselect every established flow, and a flow "
      "whose slot had moved to a newer backend would be cut"
    ),
  ),
  _MapKind(
    r"fwl_svc_rev", MapScope.SHARED,
    "Services: each translated flow's reply tuple -> the frontend the "
    "reply is translated back to. Written by the client's @tc_ingress "
    "and read by its @tc_egress, so it is one map for both",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the reply's 5-tuple. A reply whose entry is gone "
      "reaches the client from the backend's own address and its "
      "socket refuses it, so losing this map on a reload cuts every "
      "connection made through a Service"
    ),
  ),
  _MapKind(
    r"fwl_svc6_fwd", MapScope.SHARED,
    "IPv6 Services: the backend each translated IPv6 flow was given, "
    "keyed by the client's 5-tuple to the frontend. fwl_svc_fwd's "
    "IPv6 twin, declared only when a zone names `services6`",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the 5-tuple, which no policy defines; as fwl_svc_fwd"
    ),
  ),
  _MapKind(
    r"fwl_svc6_rev", MapScope.SHARED,
    "IPv6 Services: each translated IPv6 flow's reply tuple -> the "
    "frontend the reply is translated back to. fwl_svc_rev's IPv6 "
    "twin",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the reply's 5-tuple; losing it cuts every IPv6 "
      "connection made through a Service, as for fwl_svc_rev"
    ),
  ),
  _MapKind(
    r"fwl_svc_life", MapScope.SHARED,
    "Services: how long each fwl_svc_rev entry lives -- when its flow "
    "last sent a packet and what its packets showed (answered, a FIN "
    "each way, a RST) -- and the client's own port when its flow "
    "leaves with another, under the same reply tuple. Written by both "
    "tc programs of every zone that translates, so one map for all",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the reply's 5-tuple, as fwl_svc_rev. Losing it only "
      "makes every entry live until its flow's next packet, as entries "
      "did before lifetimes; keeping it keeps a closed flow from "
      "translating a later flow's replies across a reload"
    ),
  ),
  _MapKind(
    r"fwl_svc6_life", MapScope.SHARED,
    "IPv6 Services: fwl_svc_life's IPv6 twin, beside fwl_svc6_rev",
    lifetime=MapLifetime.FLOW,
    lifetime_why="keyed by the reply's 5-tuple; as fwl_svc_life",
  ),
  _MapKind(
    r"fwl_svc_port", MapScope.SHARED,
    "Services: each direct flow (to no frontend) given another source "
    "port because its 4-tuple at the backend was a live flow's -- the "
    "flow as the client sent it -> that port. Written and read by the "
    "@tc_ingress program of every zone that translates; its replies "
    "find the client's port in fwl_svc_life",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the client's flow, which no policy defines. Losing it "
      "on a reload would send a moved connection's next packets from "
      "the client's own port, which the backend holds for the other "
      "flow: the connection the move saved would be reset"
    ),
  ),
  _MapKind(
    r"fwl_svc6_port", MapScope.SHARED,
    "IPv6 Services: fwl_svc_port's IPv6 twin",
    lifetime=MapLifetime.FLOW,
    lifetime_why="keyed by the client's flow; as fwl_svc_port",
  ),
  _MapKind(
    r"fwl_svc_aff", MapScope.SHARED,
    "Services: ClientIP affinity with a timeout -- (service number, "
    "client address) -> the backend that client was given, the "
    "generation it was chosen at and when the client was last seen. "
    "One per node, written by every zone's translation and by the "
    "socket programs, so a client is one client on every path",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by clients, which no policy defines. Discarding it on a "
      "reload would hand every client a fresh choice before its "
      "timeout, which is what affinity promises not to do"
    ),
  ),
  _MapKind(
    r"fwl_svc6_aff", MapScope.SHARED,
    "IPv6 Services: fwl_svc_aff's IPv6 twin, declared only when a "
    "`services6` frontend table names an affinity table",
    lifetime=MapLifetime.FLOW,
    lifetime_why=("keyed by clients, which no policy defines; as "
                  "fwl_svc_aff"),
  ),
  _MapKind(
    r"fwl_svc_stats", MapScope.SHARED,
    "Services: per-CPU counts of translations, selections, refusals "
    "for want of a backend, reverse translations and hairpins. A "
    "property of the node's datapath, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did. A reload starts it "
      "again, as it starts the zone counters"
    ),
  ),
  _MapKind(
    r"fwl_sock_fwd", MapScope.SHARED,
    "socket-level Services: the backend each node socket was given for "
    "a frontend, keyed by the socket's cookie. One per node, like the "
    "sockets it is about",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by a socket, which no policy defines. Discarding it on a "
      "reload would reselect a long-lived UDP socket's backend on its "
      "next datagram, moving it if its slot had gone to a newer backend"
    ),
  ),
  _MapKind(
    r"fwl_sock_rev", MapScope.SHARED,
    "socket-level Services: (socket, backend) -> the frontend the "
    "socket asked for, read at recvmsg and getpeername. Written and "
    "read by the one socket object",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by live sockets. Losing it on a reload would have every "
      "UDP client translated before it read its answers from the "
      "backend's own address, which a resolver refuses"
    ),
  ),
  _MapKind(
    r"fwl_sock6_fwd", MapScope.SHARED,
    "socket-level IPv6 Services: fwl_sock_fwd's IPv6 twin, declared "
    "only when the sockets zone names `services6`",
    lifetime=MapLifetime.FLOW,
    lifetime_why=("keyed by a socket, which no policy defines; as "
                  "fwl_sock_fwd"),
  ),
  _MapKind(
    r"fwl_sock6_rev", MapScope.SHARED,
    "socket-level IPv6 Services: fwl_sock_rev's IPv6 twin",
    lifetime=MapLifetime.FLOW,
    lifetime_why=("keyed by live sockets; as fwl_sock_rev"),
  ),
  _MapKind(
    r"fwl_sock_stats", MapScope.SHARED,
    "socket-level Services: per-CPU counts of connects and datagrams "
    "translated, new choices, refusals for want of a backend, reverse "
    "translations, and frontends asked for from another namespace. A "
    "property of the node, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did; a reload starts it "
      "again, as it starts every other counter"
    ),
  ),
  _MapKind(
    r"fwl_sock_cfg", MapScope.PRIVATE,
    "the socket object's own: the cookie of the network namespace "
    "whose sockets it translates, which `fd` writes into the object it "
    "has just loaded. Never pinned: nothing else reads it",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "written by `fd` at every load before the programs go on, from "
      "the namespace it runs in; nothing is lost by dropping it"
    ),
  ),
  _MapKind(
    r"fwl_tun_stats", MapScope.SHARED,
    "Encapsulation: per-CPU counts of packets given a tunnel key and "
    "packets decapsulated, and of each reason one was dropped (no "
    "node, no known source, a destination on this node, no key, a "
    "source the sending node does not hold, a reserved identity). A "
    "property of the node's tunnel device, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did. A reload starts it "
      "again, as it starts the zone counters"
    ),
  ),
  _MapKind(
    r"fwl_masq_stats", MapScope.SHARED,
    "Masquerade and SNAT to a remote backend: per-CPU counts of "
    "packets masqueraded, Service flows sent on to another node, their "
    "replies sent back, sends with no route, and translations with no "
    "zone address. A property of the node's uplink, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did; the mappings are in "
      "fwl_nat, which is FLOW and is kept"
    ),
  ),
  _MapKind(
    r"fwl_dsr_stats", MapScope.SHARED,
    "Direct server return: per-CPU counts of Service flows' packets "
    "sent on to another node's backend with the client's address, of "
    "those given the option that names the frontend, of datagrams that "
    "went the snat_remote way instead, of SYNs dropped that could not "
    "carry the option, and of options read from the wire, accepted or "
    "refused. A property of the node's uplink, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did; the reverse entries "
      "an option writes are in fwl_svc_rev, which is FLOW and is kept"
    ),
  ),
  _MapKind(
    r"fwl_handoff_stats", MapScope.SHARED,
    "Handoff: per-CPU counts of replies a handoff zone's program handed "
    "to the ingress of the zone that translates them, and of those it "
    "could not give an Ethernet header. A property of the node's L3 "
    "device (WireGuard), read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running program did; a reload starts it "
      "again, as it starts every other counter"
    ),
  ),
  _MapKind(
    r"fwl_frag", MapScope.SHARED,
    "IP fragments: a datagram's first transport bytes (ports, or an "
    "ICMP type), keyed by both addresses, the identification and the "
    "protocol, as a translation read them in the first fragment, for "
    "the later ones. Every parse writes under the addresses it read, "
    "so two objects remember the same bytes for the same key and one "
    "map per node serves the datagram on every hook it crosses",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "an entry lives for the milliseconds between a datagram's first "
      "fragment and its last. Discarding it on a reload loses at most "
      "the datagrams in flight, which the sender retries"
    ),
  ),
  _MapKind(
    r"fwl_scratch", MapScope.PRIVATE,
    "per-packet per-CPU parse metadata for THIS object's tail-call "
    "chain; never pinned, or two split zones would cross-wire their "
    "pipelines (v0.4 § 6.6)",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, so nothing of it reaches bpffs to be adopted; "
      "its contents do not outlive a single packet either way"
    ),
  ),
  _MapKind(
    r"fwl_dnl_([0-9a-f]{7})", MapScope.SHARED,
    "one LRU hash per `kind = dns` table (FWL_V04_SPEC.md § DNS-observed "
    "tables): (endpoint, answer address) -> the name class and when the "
    "answer's TTL runs out, written by `observe dns_responses` in the "
    "zone's @tc_egress object and read by `ident()` in both. Named for "
    "the table's NAME, as a remembered table is, and apart from "
    "`fwl_lrn_` because its key and value are another layout",
    lifetime=MapLifetime.LEARNED,
    lifetime_why=(
      "the contents were written by the datapath from what DNS told the "
      "endpoints; there is no file to reconcile against, and losing them "
      "at a policy edit would cut every connection an endpoint opens to "
      "an address it resolved before the edit. Adopted by NAME through "
      "the manifest, like a remembered table"
    ),
  ),
  _MapKind(
    r"fwl_dnc_([0-9a-f]{7})", MapScope.SHARED,
    "one LRU hash per `kind = dns` table an @xdp block observes into "
    "(FWL_V04_SPEC.md § DNS-observed tables, \"On a gateway\"): "
    "(client address, answer address) -> the name class and when the "
    "answer's TTL runs out, written by `observe dns_responses` in the "
    "@xdp block of the zone the responses arrive on and read by "
    "`ident()` in any @xdp block. Apart from `fwl_dnl_` because its "
    "key is another layout",
    lifetime=MapLifetime.LEARNED,
    lifetime_why=(
      "the contents were written by the datapath from what DNS told the "
      "clients; there is no file to reconcile against, and losing them "
      "at a policy edit would cut every connection a client opens to "
      "an address it resolved before the edit. Adopted by NAME through "
      "the manifest, like a remembered table"
    ),
  ),
  _MapKind(
    r"fwl_dns_scratch", MapScope.PRIVATE,
    "the per-CPU slot a DNS response is parsed in, and a DNS-observed "
    "table's key is built in (FWL_V04_SPEC.md § DNS-observed tables): "
    "the name, its trie key, the learned key and value. Per packet, "
    "never pinned; the pods' hooks have no stack to spare for it",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, so nothing of it reaches bpffs to be adopted; "
      "its contents do not outlive one packet"
    ),
  ),
  _MapKind(
    r"fwl_pair_key", MapScope.PRIVATE,
    "the key a policy table's pair lookup is built in (FWL_V04_SPEC.md "
    "§ Policy over identities at scale): per-CPU, per packet, never "
    "pinned",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, so nothing of it reaches bpffs to be adopted; "
      "its contents do not outlive one lookup"
    ),
  ),
  _MapKind(
    r"fwl_v6_key", MapScope.PRIVATE,
    "the key an IPv6 table's lookup is built in (an ipv6 or cidr6 "
    "table's membership or identity read): per-CPU, per packet, never "
    "pinned",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, so nothing of it reaches bpffs to be adopted; "
      "its contents do not outlive one lookup"
    ),
  ),
  _MapKind(
    r"fwl_svc6?_scratch", MapScope.PRIVATE,
    "the per-CPU slot a Services translation builds its refusal of a "
    "frontend with no backend in, and IPv6's reads its flow into: per "
    "packet, never pinned; the pods' hooks have no stack to spare for "
    "them",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, so nothing of it reaches bpffs to be adopted; "
      "its contents do not outlive one packet"
    ),
  ),
  _MapKind(
    r"fwl_xa_cb", MapScope.PRIVATE,
    "XDP NodePort acceleration: the per-CPU words the zone's @tc_ingress "
    "code keeps in the skb's control block, for the one packet the XDP "
    "object is running; never pinned, its contents do not outlive the "
    "packet",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, and holds nothing past a single packet"
    ),
  ),
  _MapKind(
    r"fwl_xdp_stats", MapScope.SHARED,
    "XDP NodePort acceleration: per-CPU counts of the packets the "
    "uplink's XDP object sent on (a frontend's flow, a reply), passed "
    "to the tc objects, dropped, and of those it took that did not end "
    "in a send. A property of the node's uplink, read as one figure",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a tally of what the running programs did. A reload starts it "
      "again, as it starts the zone counters"
    ),
  ),
  _MapKind(
    r"fwl_stages", MapScope.PRIVATE,
    "this object's own stage prog_array; never pinned, for the same "
    "reason as fwl_scratch",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned, and holds program fds belonging to one loaded "
      "object"
    ),
  ),
) + tuple(
  _MapKind(
    ring, MapScope.SHARED,
    "one of the Layer 7 park's copy rings (LAYER7_REDESIGN.md § 2.3). "
    "A flow's copies go to the ring its tuple hashes to, whichever "
    "zone held it, and f-l7 drains each ring with one worker: a "
    "per-zone copy would split one flow's copies between workers",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "f-l7 holds the ring's descriptor across a reload. A new ring "
      "per policy would leave it draining one no program writes, and "
      "the copies in flight carry flow tuples and the zone's id, "
      "nothing a compilation numbers"
    ),
  )
  for ring in l7_abi.RING_MAPS
) + (
  _MapKind(
    l7_abi.CFG_MAP, MapScope.SHARED,
    "the Layer 7 park's heartbeat, which the one f-l7 writes for every "
    "zone that holds flows",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "written by f-l7, which holds its descriptor across a reload. A "
      "map discarded at a reload would leave f-l7 writing its heartbeat "
      "where no program reads it, and every held flow would meet the "
      "fail mode"
    ),
  ),
  _MapKind(
    l7_abi.STATS_MAP, MapScope.SHARED,
    "what the park did to held flows' segments, per CPU. Slots are "
    "numbered by `l7_abi.STATS`, not by a policy, and one f-l7 serves "
    "every zone, so the tally is the bundle's",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "a counter: a reload starts it again, as it starts every other "
      "tally of what the running programs did"
    ),
  ),
  *(_MapKind(
    name, MapScope.SHARED,
    "the box's own addresses, which fwd writes from the kernel's "
    "address list: the same for every zone that holds flows or reads "
    "pkt.to_box",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "written by fwd, from no policy. A map discarded at a reload would "
      "hold no address until fwd wrote it again: a connection to the "
      "box opened meanwhile would be held, and pkt.to_box would read "
      "false for it"
    ),
  ) for name in l7_abi.LOCAL_MAPS),
  _MapKind(
    l7_abi.HOP_MAP, MapScope.SHARED,
    "the link each held flow's segments last left by, which the zone "
    "that holds the flow writes and f-l7 reads by the flow's tuple: "
    "one f-l7 serves every zone",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "keyed by the flow's tuple and written by what forwarding did, "
      "from no policy. A map discarded at a reload would send a held "
      "flow's segments by the raw socket until its next forwarded "
      "segment wrote it again"
    ),
  ),
  _MapKind(
    l7_abi.INJECT_MAP, MapScope.SHARED,
    "the zone ports, each with the mode its XDP runs in, which fwd "
    "writes at every load: where a held flow the kernel forwards may "
    "have f-l7's frames enter as its own segments did, and the link "
    "guard may turn them into the port's ingress",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "written by fwd, from no policy. A map discarded at a reload would "
      "send a held flow the kernel forwards by the raw socket until fwd "
      "wrote it again"
    ),
  ),
  _MapKind(
    l7_abi.SEAL_MAP, MapScope.SHARED,
    "the seal, 16 random bytes fwd writes once, which the link guard "
    "appends to a frame it turns into a generic-XDP port's ingress and "
    "the zone's program knows that frame by",
    lifetime=MapLifetime.FLOW,
    lifetime_why=(
      "written by fwd, from no policy. A seal discarded at a reload "
      "would leave a frame the guard sealed just before it held again, "
      "and a guard still attached from the previous load sealing with "
      "bytes no program knows"
    ),
  ),
  _MapKind(
    l7_abi.REFUSAL_MAP, MapScope.SHARED,
    "the last frame the link guard refused, which fwd reads to name it",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "one diagnostic slot: a reload starts it empty, as the tally the "
      "refusals are counted in"
    ),
  ),
  _MapKind(
    l7_abi.SCRATCH_MAP, MapScope.PRIVATE,
    "the copy event being built and the wire tuple remembered before "
    "the block's rewrites, per CPU, for one packet at a time; never "
    "pinned, as fwl_scratch is not",
    lifetime=MapLifetime.POLICY,
    lifetime_why="never pinned, and holds nothing past one packet",
  ),
  _MapKind(
    l7_abi.TC_SCRATCH_MAP, MapScope.PRIVATE,
    "the tc companion's buffer for the bytes it cuts off a segment, "
    "per CPU, for one packet at a time (l7_companion.py)",
    lifetime=MapLifetime.POLICY,
    lifetime_why="never pinned, and holds nothing past one packet",
  ),
  _MapKind(
    l7_lookup.LISTEN_MAP, MapScope.PRIVATE,
    "f-l7's listeners for `proxy to`, by family, which the sk_lookup "
    "program answers a terminated flow's SYN with (l7_lookup.py); fwd "
    "fills it from the sockets it holds after loading the object",
    lifetime=MapLifetime.POLICY,
    lifetime_why=(
      "never pinned: fwd puts its listeners into each object it loads"
    ),
  ),
)


def _map_kind(base_name: str) -> _MapKind | None:
  """The registry row for `base_name`, or None if it has no scope."""
  for kind in _MAP_KINDS:
    if re.fullmatch(kind.base, base_name):
      return kind
  return None


# A `base` pattern that is just a name — no regex metacharacters, so the
# name it matches is the name itself.
_LITERAL_NAME_RE = re.compile(r"\w+")


# The Layer 7 maps a unit declares only where it holds flows.
_L7_RUNTIME_MAPS = l7_abi.RING_MAPS + l7_abi.LOCAL_MAPS + (
  l7_abi.HOP_MAP, l7_abi.INJECT_MAP, l7_abi.SEAL_MAP)


def persistent_map_names(
  program: "ast.Program | None" = None,
) -> tuple[str, ...]:
  """The pinned map names whose contents survive a policy change.

  Written into every bundle's manifest as `persistent_maps`. `fd`
  reconciles bpffs against this list before each load: a pin named here
  may be adopted (if the incoming bundle declares the same definition),
  and every other pin under its root is removed. The daemon therefore
  never has to re-derive the rule from name prefixes — a second copy of
  this decision, in another language, which is how the same defect got
  in three times before `_MAP_KINDS` existed.

  A FLOW map must be SHARED and must have a literal name: the manifest
  carries names, not patterns, and a per-zone or numbered map cannot be
  keyed by something a policy does not define in the first place. A row
  that breaks either rule is a contradiction in the registry, not a
  compile error in the user's policy, so it raises here.

  EXTERNAL rows are the one case with a numbered name, and they are
  resolved rather than exempted: a `table`'s map is `fwl_tbl_<id>`, so
  the concrete names come from `program`'s declarations and go into
  the manifest literally, exactly as the FLOW names do. `fd` still
  compares a string against a string and re-derives nothing. Called
  without a `program` — the shape older callers and the lifetime
  suite use — the list is the FLOW rows alone, which is correct for a
  unit that declares no tables.
  """
  names: list[str] = []
  for kind in _MAP_KINDS:
    if kind.lifetime is MapLifetime.EXTERNAL:
      if kind.scope is not MapScope.SHARED:
        raise _codegen_error(
          f"map '{kind.base}' is MapLifetime.EXTERNAL but "
          f"MapScope.PRIVATE. Contents authored outside the "
          f"compilation are the same set for every zone that reads "
          f"them; a per-zone copy would be N copies of one feed."
        )
      continue
    if kind.lifetime is not MapLifetime.FLOW:
      continue
    if kind.base in ("fwl_flow", CONNTRACK6_MAP, SVC_FWD_MAP, SVC_REV_MAP,
                     SOCK_FWD_MAP, SOCK_REV_MAP, SVC6_FWD_MAP,
                     SVC6_REV_MAP, SOCK6_FWD_MAP, SOCK6_REV_MAP,
                     NAT6_MAP, SVC_AFF_MAP, SVC6_AFF_MAP, SVC_LIFE_MAP,
                     SVC6_LIFE_MAP, SVC_PORT_MAP, SVC6_PORT_MAP,
                     l7_abi.CFG_MAP) or kind.base in _L7_RUNTIME_MAPS:
      # Program-dependent, like a table: a unit that never reads
      # flow.<field> declares no such map, and naming it here would
      # send `fd` looking for a pin no object contains. Added below
      # only when the program actually uses it.
      continue
    if not _LITERAL_NAME_RE.fullmatch(kind.base):
      raise _codegen_error(
        f"_MAP_KINDS row '{kind.base}' is MapLifetime.FLOW but its "
        f"name is a pattern. The bundle manifest carries the "
        f"persistent names literally, so fd can compare them against "
        f"what is pinned in bpffs; give the row a literal name or "
        f"classify it POLICY."
      )
    if kind.scope is not MapScope.SHARED:
      raise _codegen_error(
        f"map '{kind.base}' is MapLifetime.FLOW but MapScope.PRIVATE. "
        f"A map that survives a policy change is keyed by something "
        f"the policy does not define, which is exactly what makes it "
        f"safe to share across zones; a per-zone map cannot qualify."
      )
    names.append(kind.base)
  if program is not None:
    if any(_program_uses_flow(u) for u in program.programs):
      names.append("fwl_flow")
    nat6 = any(e.translates6 for e in getattr(program, "endpoints", ()))
    l7 = bundle_holds_l7(program)
    if nat6 or l7 or any(_tracks_v6(u) for u in program.programs):
      # The IPv6 tc NAT anchors its mappings in conntrack6 even in a
      # zone whose rules read no conntrack state, and the park holds
      # IPv6 flows in it whatever the rules read.
      names.append(CONNTRACK6_MAP)
    if l7 or bundle_reads_to_box(program):
      # The box's own addresses: the park's, and what `pkt.to_box`
      # asks about.
      names.extend(l7_abi.LOCAL_MAPS)
    if l7:
      names.extend(l7_abi.RING_MAPS)
      names.append(l7_abi.CFG_MAP)
      names.append(l7_abi.HOP_MAP)
      # Declared by the @xdp objects alone (`l7park.shared_decls`).
      if any(not zp.hook.is_tc for zp in program.programs):
        names.extend((l7_abi.INJECT_MAP, l7_abi.SEAL_MAP))
    if nat6:
      names.append(NAT6_MAP)
    for name in sorted(table_map_names(program)):
      names.append(name)
    lb_names = service_lb_map_names(program)
    if lb_names:
      names.extend((SVC_FWD_MAP, SVC_REV_MAP, SVC_LIFE_MAP, SVC_PORT_MAP))
    v6 = any(e.services6 is not None
             for e in getattr(program, "endpoints", ()))
    if v6:
      names.extend((SVC6_FWD_MAP, SVC6_REV_MAP, SVC6_LIFE_MAP,
                    SVC6_PORT_MAP))
    for name in sorted(lb_names):
      names.append(name)
    # Affinity state exists where a frontend table names an affinity
    # table, per family.
    eps = getattr(program, "endpoints", ())
    if any(e.affinity is not None and e.affinity.name for e in eps):
      names.append(SVC_AFF_MAP)
    if any(e.affinity6 is not None and e.affinity6.name for e in eps):
      names.append(SVC6_AFF_MAP)
    sock = analyzer.socket_zone(program)
    if sock is not None:
      names.extend((SOCK_FWD_MAP, SOCK_REV_MAP))
      if sock.services6 is not None:
        names.extend((SOCK6_FWD_MAP, SOCK6_REV_MAP))
  return tuple(names)


def service_lb_map_names(program: "ast.Program") -> list[str]:
  """The `fwl_svclb_<id>` of every frontend table a zone translates."""
  out: list[str] = []
  for e in getattr(program, "endpoints", ()):
    for ref in (e.services, e.services6):
      if ref is not None and ref.table_id >= 0:
        name = svc_lb_map(ref.table_id)
        if name not in out:
          out.append(name)
  return out


def check_learned_name_collisions(program: "ast.Program") -> None:
  """Refuse two learned tables whose map names would collide.

  The suffix is seven hex characters of a digest, so a collision is
  vanishingly unlikely and catastrophic if it happens: two tables
  would share one kernel map, and each would enforce entries the other
  remembered. The compiler knows every table name, so this is decided
  once at compile time and can never surprise a running box.
  """
  seen: dict[str, str] = {}
  names = MapNames()
  for decl in getattr(program, "tables", ()):
    if decl.ttl_s is None:
      continue
    map_name = names.learned_map(decl)
    clash = seen.get(map_name)
    if clash is not None:
      raise _codegen_error(
        f"tables '{clash}' and '{decl.name}' both hash to the kernel "
        f"map '{map_name}'. They would share one map and each would "
        f"enforce what the other remembered. Rename one of them"
      )
    seen[map_name] = decl.name


def table_map_names(program: "ast.Program") -> list[str]:
  """The `fwl_tbl_<id>` name of every table this unit REFERENCES.

  Declared-but-unmatched tables are left out on purpose: no lookup
  needs them, so the emitter declares no map for them, and a manifest
  naming a map no object contains would have `fd` looking for a pin
  that cannot exist.
  """
  ids = analyzer.table_map_id(program)
  decls = {d.name: d for d in program.tables}
  names = MapNames()
  out: list[str] = []
  seen: set[str] = set()
  for ref in analyzer.table_refs(program):
    # f-l7 alone reads an `l7_only` table: no object holds a map of it.
    if ref.l7_only:
      continue
    # A written table's map is `fwl_lrn_<id>`, not `fwl_tbl_<id>`.
    # Deriving the name from the id alone here would put a name in the
    # manifest that no object declares, and `fd` would spend the load
    # looking for a pin that cannot exist.
    decl = decls.get(ref.resolved)
    if decl is not None and decl.ttl_s is not None:
      name = names.learned_map(decl)
    else:
      name = names.table(ids[ref.resolved])
    if name not in seen:
      seen.add(name)
      out.append(name)
  return out


def _codegen_error(message: str) -> FwlException:
  """An emitter-detected error that stops the compile."""
  return FwlException(FwlError(category="codegen", message=message))


def emitting_zone_names(program: ast.Program) -> list[str]:
  """Every zone name a log event of this unit can carry, in order.

  The declared zones plus every @xdp block's zone. They are usually the
  same list, but not always: the degenerate `@xdp(eth0)` unit declares
  no zones at all and still emits events tagged `eth0`, so a table
  built from `program.zones` alone would not resolve its own records.
  """
  names: list[str] = [z.name for z in program.zones]
  names += [e.name for e in getattr(program, "endpoints", [])]
  for zp in program.programs:
    if zp.zone_name not in names:
      names.append(zp.zone_name)
  return names


def _check_zone_ids(program: ast.Program) -> None:
  """Every zone that can emit a log event needs a distinct `zone_id`.

  Runs on every compile, single-object and bundle alike. A collision is
  the one failure mode `log_abi.zone_id`'s hash has, and it is silent
  in exactly the way the zone tag exists to prevent: two zones' events
  become indistinguishable again, and a consumer reads one zone's rule
  numbering against the other's rules. So it fails the compile, with
  both names in the message, rather than reaching a bundle.
  """
  seen: dict[int, str] = {}
  for name in emitting_zone_names(program):
    tag = log_abi.zone_id(name)
    if tag == log_abi.ZONE_ID_NONE:
      raise _codegen_error(
        f"zone '{name}' hashes to the reserved zone id 0, which a log "
        f"consumer reads as 'unattributed'. Rename the zone."
      )
    other = seen.get(tag)
    if other is not None and other != name:
      raise _codegen_error(
        f"zones '{other}' and '{name}' share log-event zone id "
        f"0x{tag:08X}. Log events identify their zone by a hash of "
        f"its name, so a collision makes the two zones' events "
        f"indistinguishable — the ambiguity the zone tag removes. "
        f"Rename one of them."
      )
    seen[tag] = name


def _unclassified_map_error(name: str) -> FwlException:
  """The error for a map that reached the output with no scope."""
  return _codegen_error(
    f"map '{name}' is emitted with no declared sharing scope. Every "
    f"map the emitter can produce needs a row in emitter._MAP_KINDS "
    f"saying MapScope.SHARED (bundle-wide state: one kernel map for "
    f"every zone) or MapScope.PRIVATE (sized or indexed from one "
    f"zone's analysis, so its name must carry the zone). There is no "
    f"default on purpose: an unclassified map keeps a bundle-global "
    f"pinned name, and zones whose shapes happen to agree then share "
    f"one kernel map with no error and no symptom."
  )


class MapNames:
  """The names one zone object's maps are emitted under.

  Constructed once per object being emitted. `zone` is None for
  single-object emission (`emit()`, the test runner's BPF oracle),
  where nothing is pinned and the base names are unambiguous; in a
  bundle it is the zone being emitted, and every PRIVATE map's name
  carries it.

  Every declaration site takes its name from here, so a map's name and
  its sharing decision are made in one place. Asking for a name the
  registry does not classify raises immediately, before any C is
  generated.
  """

  def __init__(self, zone: str | None = None):
    self.zone = zone
    # Emitted name -> the registry row it came from. `_check_map_scopes`
    # uses this to tell a name that was issued here from one that was
    # hardcoded at a declaration site.
    self.issued: dict[str, _MapKind] = {}

  def qualified(self, base: str) -> str:
    """The emitted name for the map whose base name is `base`."""
    kind = _map_kind(base)
    if kind is None:
      raise _unclassified_map_error(base)
    name = base
    if (
      kind.scope is MapScope.PRIVATE
      and kind.private_name is not None
      and self.zone is not None
    ):
      match = re.fullmatch(kind.base, base)
      assert match is not None
      name = match.expand(kind.private_name.format(zone=self.zone))
    self.issued[name] = kind
    return name

  def counters(self) -> str:
    """The per-zone counter array."""
    return self.qualified("fwl_counters")

  def verdicts(self) -> str:
    """The per-program verdict counters."""
    return self.qualified(verdict_abi.MAP)

  def reject_rl(self) -> str:
    """The per-program window of a `reject`'s answers."""
    return self.qualified("fwl_reject_rl")

  def log_sample(self) -> str:
    """The per-zone log-sampling accumulator."""
    return self.qualified("fwl_log_sample")

  def nat_cfg(self) -> str:
    """This zone's masquerade source address slot."""
    return self.qualified("fwl_nat_cfg")

  def nat6_cfg(self) -> str:
    """This zone's IPv6 masquerade source address slot."""
    return self.qualified("fwl_nat6_cfg")

  def geoip(self, call_index: int) -> str:
    """The LPM trie backing geoip call site `call_index`."""
    return self.qualified(f"fwl_geoip_{call_index}")

  def table(self, table_id: int) -> str:
    """The LPM trie backing the declared table with id `table_id`.

    SHARED, so the name is the same in every zone object of a bundle
    and the id needs no zone qualification — which is the point: two
    zones matching `pkt.src_ip in badhosts` mean one set.
    """
    return self.qualified(f"fwl_tbl_{table_id}")

  def learned_map(self, decl: "ast.TableDecl") -> str:
    """The map of a table the datapath writes, whichever writes it:
    `fwl_dnl_` for a DNS-observed table, `fwl_lrn_` for a remembered
    one -- the same digest of the name, another layout."""
    if decl.kind == ast.TABLE_DNS_KIND:
      digest = hashlib.sha256(decl.name.encode()).hexdigest()[:7]
      prefix = ("fwl_dnc_" if decl.dns_key == ast.DNS_KEY_CLIENT
                else "fwl_dnl_")
      return self.qualified(f"{prefix}{digest}")
    return self.learned_table(decl.name)

  def learned_table(self, table_name: str) -> str:
    """The map for a table rules write (CONVERSATIONAL_RULES.md).

    Named from the table's OWN NAME rather than its allocated id, and
    that is the whole point. A fed table may safely be adopted under
    an id that moved between compilations because `fd` reconciles it
    against its file and the diff corrects any mismatch. A learned
    table has no file, so an id that moved would hand one table's
    remembered addresses to another and nothing would notice.

    A digest of the name removes the hazard instead of checking for
    it: identity is intrinsic to the map name, so the same table keeps
    its map across compilations regardless of declaration order, and
    two differently-named tables can never share one. Seven hex
    characters after `fwl_lrn_` is the most BPF_OBJ_NAME_LEN allows,
    and the emitter refuses a collision at compile time rather than
    leaving one to be discovered as a policy enforcing entries it
    never learned.

    The manifest still carries the literal name, so `fd` compares a
    string against a string and re-derives nothing.
    """
    digest = hashlib.sha256(table_name.encode()).hexdigest()[:7]
    return self.qualified(f"fwl_lrn_{digest}")

  def rate_limit(self, mod: ast.RateLimit, rule_idx: int) -> str:
    """The bucket map for a rate_limit rule (v0.4 § 6.7)."""
    return self.qualified(_rl_base_name(mod, rule_idx))

  def rate_limit_call(self, call_index: int) -> str:
    """The bucket map for a Tier 2 `rate_limit(...)` call site.

    Always zone-scoped. The Tier 1 modifier can be declared GLOBAL and
    share one budget across zones; the Tier 2 call form has no such
    spelling, so there is nothing to widen and the private name is the
    only correct one.
    """
    return self.qualified(f"fwl_rl_t2_{call_index}")


_PROTO_TO_IPPROTO = {
  ast.Proto.TCP: "IPPROTO_TCP",
  ast.Proto.UDP: "IPPROTO_UDP",
  ast.Proto.ICMP: "IPPROTO_ICMP",
  ast.Proto.ICMP6: "IPPROTO_ICMPV6",
}


_HEADER = """\
// Generated by fwl. Do not edit.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Minimal ICMP/ICMPv6 header. The kernel's <linux/icmp.h> transitively
// pulls in <linux/if.h> and glibc socket headers that don't compile
// under `clang -target bpf`, so we declare just the two bytes v0.4
// reads (type at offset 0, code at offset 1). The layout is identical
// for ICMPv4 and ICMPv6 (RFC 792 / RFC 4443).
struct fwl_icmphdr {
  __u8 type;
  __u8 code;
};

// ICMPv4 types that carry the datagram that provoked them (RFC 792):
// destination unreachable, source quench, redirect, time exceeded,
// parameter problem. The same five Linux treats as errors when it
// tracks connections. Every other type is a query — its body is its
// own, not a copy of somebody else's packet — so it names no flow.
#define FWL_ICMP_IS_ERROR(t) \\
  ((t) == 3 || (t) == 4 || (t) == 5 || (t) == 11 || (t) == 12)

// The full 8-byte ICMP header, declared alongside the 2-byte one
// because reading a type is not writing a checksum: a struct that
// stops before the checksum field cannot address it, and the ICMP
// checksum covers the embedded datagram an error translation rewrites.
// For type 3 code 4 the second half of `rest` is the next-hop MTU
// (RFC 1191) — read by the host that receives the error, never here.
struct fwl_icmp_err {
  __u8  type;
  __u8  code;
  __u16 check;
  __u32 rest;
};

// The 8 bytes of embedded transport header an ICMP error is required
// to carry ("the first 64 bits of the original datagram's data"). The
// ports sit at the same two offsets in TCP and UDP, which is the only
// reason one struct serves both.
struct fwl_inner_l4 {
  __be16 source;
  __be16 dest;
  __u32 rest;
};

struct fwl_rl_state {
  __u64 ts;
  __u32 count;
};

// A `precision=exact` bucket (the default): one value for every CPU,
// read and written under its lock, so the budget is the machine's and
// not each CPU's.
struct fwl_rl_shared {
  struct bpf_spin_lock lock;
  __u32 count;
  __u64 ts;
};

// 802.1Q VLAN tag (v0.4): the 4 bytes between the Ethernet source MAC
// and the real EtherType. `tci` packs PCP(3) | DEI(1) | VID(12);
// `inner_proto` is the EtherType of the encapsulated L3 frame.
struct fwl_vlanhdr {
  __u16 tci;
  __u16 inner_proto;
};

// v0.4 § 6.5 multi-def: helper `def`s compile to `static __noinline`
// BPF-to-BPF functions returning an XDP action, or this sentinel when
// the helper reached no terminal action (the caller then continues).
// -1 never collides with a real XDP_* code (XDP_ABORTED..XDP_REDIRECT
// are 0..4).
#define FWL_CONTINUE (-1)

// What a `reject` returns from a rule, a block or a helper: no XDP
// action either. The object's entry program turns it into the answer
// (`fwl_reject`, fwl/fwl/reject_abi.py) once the verdict counter and
// the drop record have seen the packet as it arrived.
#define FWL_REJECT 100

// bpf_fib_lookup wants an address family and <linux/bpf.h> does not
// carry one; <sys/socket.h> does not compile under `clang -target bpf`.
#ifndef AF_INET
#define AF_INET 2
#endif
"""


# --- IV-A4: the program kind an object is emitted for -----------------
#
# XDP and tc (`sched_cls`) programs read a packet through the same three
# context fields -- `data`, `data_end`, `ingress_ifindex` -- at the same
# names, in `struct xdp_md` and `struct __sk_buff` alike. Everything the
# emitter writes against a packet (the parse prelude, every match, the
# table and identity reads, conntrack, counters, rate limits, the log
# record, the Tier 2 body, helpers and the tail-call pipeline) is
# therefore the same C at both hooks, and is generated once.
#
# What differs is four tokens -- the context type, the two verdicts and
# the section name -- plus what only one hook has: XDP's devmap
# redirect, FIB lookup and NAT rewrite, and tc's endpoint read and
# linearisation. The first are rewritten at one place, `_retarget`, and
# the second are refused there if they ever reach a tc object, rather
# than emitted for a hook that would reject them at load. The XDP output
# is untouched by any of this: `_retarget` is the identity for it, and
# `fwl/tests/unit/test_tc_target.py` holds the XDP C of every corpus
# case to what it was before the target existed.


@dataclasses.dataclass(frozen=True)
class Target:
  """What an object's program kind changes in its C (IV-A4)."""
  hook: str
  # The kernel program type, as `BPF_PROG_TEST_RUN` and the daemon name
  # it: "xdp" or "sched_cls".
  prog_type: str
  # The entry program's name in the object; what `fd` resolves and what
  # its incumbent check reads back from the kernel.
  entry: str
  # XDP token -> this target's token, applied as whole words.
  tokens: tuple[tuple[str, str], ...]

  @property
  def is_tc(self) -> bool:
    """True for a tc (`sched_cls`) object."""
    return self.prog_type == "sched_cls"


XDP_TARGET = Target(hook=ast.HOOK_XDP, prog_type="xdp", entry="fwl_prog",
                    tokens=())

_TC_TOKENS: tuple[tuple[str, str], ...] = (
  ("struct xdp_md", "struct __sk_buff"),
  # TC_ACT_OK ends the classifier chain and hands the packet on, the
  # same as XDP_PASS; TC_ACT_SHOT drops it. Under tcx they are TCX_PASS
  # and TCX_DROP, the same values.
  ("XDP_PASS", "TC_ACT_OK"),
  ("XDP_DROP", "TC_ACT_SHOT"),
  ('SEC("xdp")', 'SEC("tc")'),
)

# Kernel program names are 15 characters; both of these fit.
TC_TARGETS: dict[str, Target] = {
  ast.HOOK_TC_INGRESS: Target(
    hook=ast.HOOK_TC_INGRESS, prog_type="sched_cls",
    entry="fwl_tc_ingress", tokens=_TC_TOKENS),
  ast.HOOK_TC_EGRESS: Target(
    hook=ast.HOOK_TC_EGRESS, prog_type="sched_cls",
    entry="fwl_tc_egress", tokens=_TC_TOKENS),
}


def target_for(zp: ast.ZoneProgram) -> Target:
  """The target a block compiles to, from its hook."""
  return TC_TARGETS.get(zp.hook.kind, XDP_TARGET)


def object_stem(zp: ast.ZoneProgram) -> str:
  """The bundle filename stem of a block's object.

  `<zone>` for an XDP block, which is every bundle before tc; a tc
  block is `<zone>.<hook>`, because one endpoints zone has two objects.
  """
  if zp.hook.kind == ast.HOOK_XDP:
    return zp.zone_name
  return f"{zp.zone_name}.{zp.hook.kind}"


# Tokens that exist only at the XDP hook. One of them in a tc object
# means an XDP-only construct got past the analyzer, and the verifier
# would reject the program at load with a message about a helper id;
# the compile is refused here instead, naming the construct.
_XDP_ONLY_TOKENS = ("xdp_md", "XDP_", "bpf_redirect_map", "bpf_xdp_",
                    "fwl_route_l2")

_COMMENT_RE = re.compile(r"//[^\n]*")


def _retarget(src: str, target: Target, zone: str) -> str:
  """Rewrite an object's XDP vocabulary into `target`'s.

  The identity for XDP. For tc, the whole-word token swap and the entry
  program's name, then a check that nothing XDP-only survived outside
  a comment.
  """
  if not target.tokens:
    return src
  for old, new in target.tokens:
    src = re.sub(
      r"(?<![A-Za-z0-9_])" + re.escape(old) + r"(?![A-Za-z0-9_])",
      new, src)
  src = src.replace("int fwl_prog(", f"int {target.entry}(")
  code = _COMMENT_RE.sub("", src)
  for token in _XDP_ONLY_TOKENS:
    if token in code:
      raise _codegen_error(
        f"zone {zone!r} ({target.hook}): the generated tc program "
        f"still contains `{token}`, which exists only at the XDP hook. "
        f"A construct the analyzer should have refused for a tc block "
        f"reached the emitter; this is a compiler bug, and the object "
        f"is refused rather than handed to a verifier that would "
        f"reject it with less to go on."
      )
  return src


# The bytes a tc program asks to have in the linear part of the skb
# before it parses: Ethernet (14) + two tags (8) + the largest IPv4
# header (60) + an ICMP header (8) + the embedded datagram an ICMP error
# carries, itself up to 60 + 8. Every IPv4 header FWL reads lies inside
# it, and an IPv6 chain of five headers of 8 bytes and the transport
# header, so after the pull `data`..`data_end` covers what the parse
# prelude reaches; a longer chain past it reads as cut short.
TC_PULL_LEN = 160

# IV-A4, emitted into every tc object after the common header.
#
# A tc program sees an skb, and an skb's headers need not all be in its
# linear part: GSO and GRO leave payload -- and on some paths headers --
# in page fragments, where `data`/`data_end` cannot reach. The XDP
# parse prelude would then read a short frame and decide on a packet it
# could not see. `bpf_skb_pull_data` makes the first `len` bytes linear;
# it is called only when they are not already, because it may also
# unclone the skb, which is a copy. It invalidates every packet pointer,
# which is harmless here: it runs before the prelude takes any.
_TC_DECL = f"""\
// IV-A4: this object is a tc (sched_cls) program on an endpoint's
// host-side interface. TC_ACT_OK hands the packet on; TC_ACT_SHOT
// drops it (TCX_PASS / TCX_DROP under tcx, the same values).
#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif
#ifndef TC_ACT_SHOT
#define TC_ACT_SHOT 2
#endif

#define FWL_TC_PULL_LEN {TC_PULL_LEN}

static __always_inline void fwl_tc_linearize(struct __sk_buff *ctx) {{
  __u32 want = ctx->len < FWL_TC_PULL_LEN ? ctx->len : FWL_TC_PULL_LEN;
  if ((void *)(long)ctx->data + want > (void *)(long)ctx->data_end)
    bpf_skb_pull_data(ctx, want);
}}

// The context fields a rule reads, each loaded straight off `ctx` by
// one instruction. A plain `ctx->ifindex` read once per rule term lets
// clang keep `&ctx->ifindex` in a register (or spill it) and load
// through that later -- a modified ctx pointer, which the verifier
// refuses ("dereference of modified ctx ptr"). It did, for a
// NetworkPolicy of 35 peers on one pod. The asm names `ctx` itself and
// the field's offset, so no derived pointer ever exists, however many
// reads a policy has. Volatile: the mark is written later in a pass.
static __always_inline __u32 fwl_ctx_ifindex(struct __sk_buff *ctx) {{
  __u32 v;
  asm volatile("%0 = *(u32 *)(%1 + %2)" : "=r"(v)
               : "r"(ctx), "i"(__builtin_offsetof(struct __sk_buff,
                                                  ifindex)));
  return v;
}}

static __always_inline __u32 fwl_ctx_mark(struct __sk_buff *ctx) {{
  __u32 v;
  asm volatile("%0 = *(u32 *)(%1 + %2)" : "=r"(v)
               : "r"(ctx), "i"(__builtin_offsetof(struct __sk_buff,
                                                  mark)));
  return v;
}}
"""

# The endpoint map and its read (IV-A4), emitted into a tc object whose
# policy reads `pkt.endpoint`. `fd` writes ifindex -> identity when it
# attaches an endpoint and deletes it on detach; the program asks with
# the interface it is running on, which at both clsact hooks of a veth
# is that veth. A miss -- an interface fd attached with no identity, or
# one it has since detached -- reads as world, the rule ident() follows.
ENDPOINT_MAP = "fwl_endpoints"
ENDPOINT_MAP_MAX = 4096

_ENDPOINT_DECL_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, {max});
}} {name} SEC(".maps");

static __always_inline __u32 fwl_endpoint_ident(struct __sk_buff *ctx) {{
  __u32 key = fwl_ctx_ifindex(ctx);
  __u32 *id = bpf_map_lookup_elem(&{name}, &key);
  return id ? *id : {miss}u;
}}
"""


# IV-A3: delivery to a local endpoint by lookup.
#
# `redirect to <endpoints zone>` in a @tc_ingress block admits the
# packet as `allow` does and then asks where its destination lives. A
# local endpoint's address is in `fwl_ep_addr4` / `fwl_ep_addr6`, which
# `fd` writes on `attach endpoint ... ip <addr> mac <mac>`; the frame is
# re-addressed as a router would -- destination MAC the pod's, source
# MAC the node's side of the pod's veth, TTL or hop limit decremented --
# and handed straight to that veth. Anything else (no entry, an entry
# of another endpoints zone, a TTL about to expire, a frame that is not
# untagged IPv4 or IPv6) goes to the host stack exactly as `allow` would
# have sent it, which is where off-node traffic is routed.
#
# How the frame is handed over depends on the DESTINATION zone:
#
# - a zone with no @tc_egress block: `bpf_redirect_peer`, into the
#   pod's own namespace, which skips the node's stack and the veth's
#   egress hook altogether;
# - a zone with one: `bpf_redirect` to the egress of the node's side of
#   the veth, so that program -- the destination's own policy -- still
#   runs, and the frame then crosses the veth into the pod. The node's
#   IP stack (routing, netfilter) is skipped all the same.
#
# `bpf_redirect_peer` would skip the egress hook, so using it into a
# policed zone would deliver what that zone's policy has not seen.
# Measured on Linux 6.12 (FWL_V04_SPEC.md § Forwarding to endpoints).
# Both helpers are older than the documented kernel floor (6.6).
EP_ADDR_MAP4 = "fwl_ep_addr4"
EP_ADDR_MAP6 = "fwl_ep_addr6"
EP_STATS_MAP = "fwl_ep_stats"
# Two addresses per endpoint, one of each family, at the endpoint
# map's capacity.
EP_ADDR_MAP_MAX = 4096

# `fwl_ep_stats` slots. Read by name by the oracles and the system test
# from these #defines, never restated.
_EP_STATS_DECL = f"""\
#ifndef TC_ACT_REDIRECT
#define TC_ACT_REDIRECT 7
#endif

#define FWL_EP_STAT_DELIVERED 0
#define FWL_EP_STAT_MISS      1
#define FWL_EP_STAT_TTL       2
#define FWL_EP_STAT_NOT_IP    3
#define FWL_EP_STAT_SLOTS     4

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_EP_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
}} {EP_STATS_MAP} SEC(".maps");
"""

# The address maps themselves, which delivery and the source check
# (below) both read: declared once in an object that does either.
_EP_ADDR_DECL = f"""\
// What `fd` writes per local endpoint address. `include/f/types.h`
// EndpointAddrValue is the same 24 bytes, pinned by tests/test_types.cc.
struct fwl_ep_addr {{
  __u32 ifindex;     // the node's side of the endpoint's veth
  __u32 ident;       // the endpoint's identity, as in fwl_endpoints
  __u32 zone;        // zone_id() of its endpoints zone
  __u8 mac[6];       // the endpoint's own MAC: the new destination
  __u8 host_mac[6];  // the node's side of its veth: the new source
}};

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __be32);
  __type(value, struct fwl_ep_addr);
  __uint(max_entries, {EP_ADDR_MAP_MAX});
}} {EP_ADDR_MAP4} SEC(".maps");

struct fwl_ep_key6 {{
  __u8 addr[16];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct fwl_ep_key6);
  __type(value, struct fwl_ep_addr);
  __uint(max_entries, {EP_ADDR_MAP_MAX});
}} {EP_ADDR_MAP6} SEC(".maps");
"""

_EP_HELPERS = """\
static __always_inline void fwl_ep_stat(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_ep_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}

// Deliver an admitted frame to the local endpoint that owns its
// destination address, or hand it to the stack. `zone` is the zone_id
// of the endpoints zone the policy named: an address of another zone's
// endpoint is not this redirect's to deliver. `peer` is a compile-time
// constant: nonzero when the destination zone has no @tc_egress block
// (see the comment above `_EP_STATS_DECL` in the emitter).
//
// The packet pointers are taken here, after the policy has run, from
// the context: the prelude's are not in scope in a split pipeline's
// last stage, and nothing between this read and the writes below calls
// a helper that could move the packet.
static __always_inline int fwl_ep_deliver(struct __sk_buff *ctx,
                                          __u32 zone, int peer) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) {
    fwl_ep_stat(FWL_EP_STAT_NOT_IP);
    return TC_ACT_OK;
  }
  struct fwl_ep_addr *ep = 0;
  if (eth->h_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
      fwl_ep_stat(FWL_EP_STAT_NOT_IP);
      return TC_ACT_OK;
    }
    __be32 k4 = ip->daddr;
    ep = bpf_map_lookup_elem(&fwl_ep_addr4, &k4);
    if (!ep || ep->zone != zone) {
      fwl_ep_stat(FWL_EP_STAT_MISS);
      return TC_ACT_OK;
    }
    // A router decrements. At 1 the packet dies, and the ICMP
    // time-exceeded that says so is the stack's to send.
    if (ip->ttl <= 1) {
      fwl_ep_stat(FWL_EP_STAT_TTL);
      return TC_ACT_OK;
    }
    // RFC 1141: the incremental update for a TTL decrement. The IPv4
    // header's ones' complement sum is unchanged by the pair of
    // writes, so an skb carrying CHECKSUM_COMPLETE stays valid.
    __u32 check = (__u32)ip->check;
    check += (__u32)bpf_htons(0x0100);
    ip->check = (__u16)(check + (check >= 0xFFFF));
    ip->ttl--;
  } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end) {
      fwl_ep_stat(FWL_EP_STAT_NOT_IP);
      return TC_ACT_OK;
    }
    struct fwl_ep_key6 k6 = {};
    __builtin_memcpy(k6.addr, &ip6->daddr, 16);
    ep = bpf_map_lookup_elem(&fwl_ep_addr6, &k6);
    if (!ep || ep->zone != zone) {
      fwl_ep_stat(FWL_EP_STAT_MISS);
      return TC_ACT_OK;
    }
    if (ip6->hop_limit <= 1) {
      fwl_ep_stat(FWL_EP_STAT_TTL);
      return TC_ACT_OK;
    }
    // IPv6 has no header checksum.
    ip6->hop_limit--;
  } else {
    // A tagged frame, ARP, anything that is not IP: the stack's.
    fwl_ep_stat(FWL_EP_STAT_NOT_IP);
    return TC_ACT_OK;
  }
  __builtin_memcpy(eth->h_dest, ep->mac, ETH_ALEN);
  __builtin_memcpy(eth->h_source, ep->host_mac, ETH_ALEN);
  fwl_ep_stat(FWL_EP_STAT_DELIVERED);
  if (peer) return bpf_redirect_peer(ep->ifindex, 0);
  return bpf_redirect(ep->ifindex, 0);
}
"""

# One per destination zone, under the name `_redirect_return` calls: a
# tc object redirects only to endpoints zones (the analyzer refuses
# anything else there), so `fwl_redirect_<zone>` is a delivery in a tc
# object and a devmap redirect in an XDP one, and never both.
_EP_ZONE_TEMPLATE = """\
static __always_inline int fwl_redirect_{zone}(struct __sk_buff *ctx) {{
  // {how}
  return fwl_ep_deliver(ctx, 0x{zone_id:08X}u, {peer});
}}
"""


def _emit_endpoint_delivery(
  zones: list[str], endpoints: list[ast.EndpointsDecl], pinned: bool,
) -> tuple[str, str]:
  """(map declarations, helpers) for an object that delivers (IV-A3).

  Empty for an object that does not. `endpoints` are the unit's
  declarations, stamped by the analyzer with the hooks each has a
  block for, which is what decides `bpf_redirect_peer` against
  `bpf_redirect` per destination.
  """
  if not zones:
    return "", ""
  by_name = {e.name: e for e in endpoints}
  fns = []
  for z in zones:
    decl = by_name.get(z)
    policed = decl.polices_delivery if decl is not None else True
    how = (
      f"'{z}' has a @tc_egress block: through the egress hook of the "
      f"node's side of the veth, so it runs"
      if policed else
      f"'{z}' has no @tc_egress block: into the pod's own namespace"
    )
    fns.append(_EP_ZONE_TEMPLATE.format(
      zone=z, zone_id=log_abi.zone_id(z), peer=0 if policed else 1,
      how=how))
  return (_maybe_pin(_EP_STATS_DECL, pinned),
          _EP_HELPERS + "\n" + "\n".join(fns))


# --- Per-endpoint anti-spoofing ----------------------------------------
#
# Every check after the sender's own hook reads a pod by its source
# ADDRESS: the receiver's hook and every hook on another node look the
# sender up in the ipcache (`ident(pkt.src_ip, ipcache)`), and an
# ipBlock peer is an address range. A pod that forged another pod's
# address would be judged as that pod everywhere but at its own veth.
# So the @tc_ingress program of an endpoints zone -- what a pod sends --
# first checks that the frame's source is an address `fd` recorded for
# THIS veth (`endpoint attach ... ip`, `fwl_ep_addr4`/`6`, whose entry
# carries the ifindex), and drops and counts it otherwise, before any
# rule runs. On by default for every endpoints zone; `endpoints <zone>
# { source_check = off }` turns it off, and the analyzer gives a zone
# with no @tc_ingress block of its own one that only checks and allows.
#
# What passes, and why (FWL_V04_SPEC.md § Source addresses):
#
# - IPv4 whose source is this endpoint's recorded address. Nothing else:
#   not 0.0.0.0 (a pod is addressed by IPAM and runs no DHCP client), not
#   169.254/16 (the pod's gateway is a route, never a source).
# - ARP whose sender address is this endpoint's, or 0.0.0.0 (an RFC 5227
#   probe, which claims nothing): the node's neighbour table for this
#   veth is the only thing an ARP reaches.
# - IPv6 whose source is this endpoint's recorded address; a link-local
#   source (fe80::/10) only to a link-local or multicast destination --
#   neighbour discovery, router solicitation, MLD, all to the node --
#   because a router must not forward a link-local source and delivery
#   would; the unspecified source (::) only for a neighbour
#   solicitation, which is duplicate-address detection.
# - Nothing that is not IPv4, IPv6 or ARP, and no VLAN tag.
#
# A frame whose header the check cannot read is counted as L2.
EP_GUARD_MAP = "fwl_ep_guard"

_EP_GUARD_DECL = f"""\
#define FWL_EP_GUARD_SRC4  0
#define FWL_EP_GUARD_SRC6  1
#define FWL_EP_GUARD_ARP   2
#define FWL_EP_GUARD_L2    3
#define FWL_EP_GUARD_SLOTS 4

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_EP_GUARD_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
}} {EP_GUARD_MAP} SEC(".maps");
"""

_EP_GUARD_HELPERS = """\
static __always_inline int fwl_ep_guard_drop(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_ep_guard, &slot);
  if (c) __sync_fetch_and_add(c, 1);
  return 0;
}

// Whether `addr` is an IPv4 address fd recorded for interface `ifindex`.
static __always_inline int fwl_ep_mine4(__be32 addr, __u32 ifindex) {
  struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr4, &addr);
  return ep && ep->ifindex == ifindex;
}

// 1 when the frame's source is this endpoint's own (see the comment
// above `_EP_GUARD_DECL` in the emitter for what passes); 0, counted,
// when it is not. Reads the packet from the context, before the parse
// prelude takes its pointers.
static __always_inline int fwl_ep_source_ok(struct __sk_buff *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  __u32 ifindex = ctx->ifindex;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end || ctx->vlan_present)
    return fwl_ep_guard_drop(FWL_EP_GUARD_L2);
  if (eth->h_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
      return fwl_ep_guard_drop(FWL_EP_GUARD_L2);
    if (fwl_ep_mine4(ip->saddr, ifindex))
      return 1;
    return fwl_ep_guard_drop(FWL_EP_GUARD_SRC4);
  }
  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end)
      return fwl_ep_guard_drop(FWL_EP_GUARD_L2);
    __u8 *s6 = (__u8 *)&ip6->saddr;
    __u8 *d6 = (__u8 *)&ip6->daddr;
    if (s6[0] == 0xfe && (s6[1] & 0xc0) == 0x80) {
      // Link-local: only to the link.
      if (d6[0] == 0xff || (d6[0] == 0xfe && (d6[1] & 0xc0) == 0x80))
        return 1;
      return fwl_ep_guard_drop(FWL_EP_GUARD_SRC6);
    }
    __u64 hi, lo;
    __builtin_memcpy(&hi, s6, 8);
    __builtin_memcpy(&lo, s6 + 8, 8);
    if ((hi | lo) == 0) {
      // Unspecified: duplicate-address detection's solicitation only.
      __u8 *icmp6 = (__u8 *)(ip6 + 1);
      if (ip6->nexthdr == 58 && (void *)(icmp6 + 1) <= data_end &&
          icmp6[0] == 135)
        return 1;
      return fwl_ep_guard_drop(FWL_EP_GUARD_SRC6);
    }
    struct fwl_ep_key6 k6 = {};
    __builtin_memcpy(k6.addr, s6, 16);
    struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr6, &k6);
    if (ep && ep->ifindex == ifindex)
      return 1;
    return fwl_ep_guard_drop(FWL_EP_GUARD_SRC6);
  }
  if (eth->h_proto == bpf_htons(ETH_P_ARP)) {
    // Ethernet / IPv4 ARP: htype 1, ptype 0x0800, hlen 6, plen 4, then
    // op, the sender's MAC and the sender's address at offset 14.
    __u8 *arp = (__u8 *)(eth + 1);
    if ((void *)(arp + 18) > data_end)
      return fwl_ep_guard_drop(FWL_EP_GUARD_ARP);
    if (arp[0] != 0 || arp[1] != 1 || arp[2] != 0x08 || arp[3] != 0 ||
        arp[4] != 6 || arp[5] != 4)
      return fwl_ep_guard_drop(FWL_EP_GUARD_ARP);
    __be32 spa;
    __builtin_memcpy(&spa, arp + 14, 4);
    if (spa == 0 || fwl_ep_mine4(spa, ifindex))
      return 1;
    return fwl_ep_guard_drop(FWL_EP_GUARD_ARP);
  }
  return fwl_ep_guard_drop(FWL_EP_GUARD_L2);
}
"""

_EP_GUARD_CALL = "  if (!fwl_ep_source_ok(ctx)) return TC_ACT_SHOT;\n"

# Drop events: the return every policy drop of a recording object takes
# instead of `return XDP_DROP;` (`drop_abi.HELPER_TEMPLATE`).
DROP_EVENT_RETURN = "return fwl_drop_event(ctx, {rule});"


def zone_decl_of(zp: ast.ZoneProgram, endpoints, zones=()):
  """The declaration of `zp`'s zone: the `endpoints` one of a tc block,
  the `zone` one of an XDP block; None for the undeclared zone of a
  bare `@xdp(<interface>)`."""
  decls = endpoints if zp.hook.is_tc else zones
  return next((d for d in decls or () if d.name == zp.zone_name), None)


# The one tc verdict the common tc declarations do not name.
_TC_REDIRECT_DECL = """\
#ifndef TC_ACT_REDIRECT
#define TC_ACT_REDIRECT 7
#endif

"""


def drop_events_rate(zp: ast.ZoneProgram,
                     endpoints: list[ast.EndpointsDecl],
                     zones: list[ast.ZoneDecl] | tuple = ()) -> int:
  """The `drop_events` rate of `zp`'s zone; 0 when it records none."""
  decl = zone_decl_of(zp, endpoints, zones)
  return decl.drop_events if decl is not None else 0


def counts_verdicts(zp: ast.ZoneProgram,
                    endpoints: list[ast.EndpointsDecl],
                    zones: list[ast.ZoneDecl] | tuple = ()) -> bool:
  """Whether `zp`'s zone says `stats = on`."""
  decl = zone_decl_of(zp, endpoints, zones)
  return decl is not None and decl.stats


def verdict_map_name(zp: ast.ZoneProgram, bundle: bool = True) -> str:
  """The name `zp`'s object declares its verdict counters under: in a
  bundle, or alone (the BPF oracle's object)."""
  return MapNames(zp.unit_name if bundle else None).verdicts()


def _record_drops(text: str, rule: int | None) -> str:
  """`text` (one rule's C, or the default's) with its policy drop
  returning through the drop-event helper. `rule` None is the default.

  A Tier 1 rule's C returns XDP_DROP only for its own `drop` (a
  rate-limited one's included) and, in an XDP block, for a NAT rule
  whose rewrite could claim no reply mapping -- which is not a policy
  drop, has its tally (`fwl_nat_stats`), and is kept from here by
  `_records_drops`. The Services, masquerade, routing and source-check
  refusals are in helpers, not in a rule's text.
  """
  name = "FWL_DROP_DEFAULT" if rule is None else rule
  ret = DROP_EVENT_RETURN.format(rule=name)
  # A `reject` is a drop that answers: recorded as the packet arrived,
  # and then returned for the entry program to answer.
  rejected = f"return {reject_abi.RETURN};"
  recorded = (f"return (fwl_drop_event(ctx, {name}), "
              f"{reject_abi.RETURN});")
  return text.replace("return XDP_DROP;", ret).replace(rejected, recorded)


# Flow records: the conntrack inserts every admission of a NEW flow
# makes (`_emit_ct_create`), and what they become in a recording object:
# the same insert, and the helper called when it made the entry.
_CT_INSERTS = (
  "bpf_map_update_elem(&conntrack, &_ct_ck, &_ct_cv, BPF_NOEXIST);",
  "bpf_map_update_elem(&conntrack6, &_ct6_ck, &_ct6_cv, BPF_NOEXIST);",
)
FLOW_EVENT_CALL = ("if ({insert} == 0 && fwl_flow_sampled(ctx)) "
                   "fwl_flow_event(ctx, {rule});")


def flow_records_rate(zp: ast.ZoneProgram,
                      endpoints: list[ast.EndpointsDecl]) -> int:
  """The `flow_records` rate of `zp`'s zone; 0 when it records none."""
  if zp.hook.kind not in (ast.HOOK_TC_INGRESS, ast.HOOK_TC_EGRESS):
    return 0
  decl = next((e for e in endpoints if e.name == zp.zone_name), None)
  return decl.flow_records if decl is not None else 0


def _record_flows(text: str, rule: int | None) -> str:
  """`text` (one rule's C, or the default's) with every conntrack insert
  of an admitted NEW flow reporting the flow it opened. `rule` None is
  the default.

  The insert is BPF_NOEXIST: it makes the entry exactly once, for the
  packet that opens the flow, and every later packet of the flow reads
  `established` and never reaches it -- so a record costs the opening
  packet one call, and an established flow nothing.
  """
  name = "FWL_FLOW_DEFAULT" if rule is None else str(rule)
  for insert in _CT_INSERTS:
    text = text.replace(
      insert, FLOW_EVENT_CALL.format(insert=insert[:-1], rule=name))
  return text


def _records_drops(rule: ast.Rule) -> bool:
  """Whether `rule`'s own XDP_DROP is a policy drop: every rule's but a
  NAT action's, whose only drop is its refusal."""
  return rule.action not in ast.NAT_ACTIONS


# The entry of every program an object holds, as the emitter writes it.
_PROGRAM_HEAD_RE = re.compile(
  r'SEC\("xdp"\)\nint (fwl_\w+)\(struct xdp_md \*ctx\) \{')


def _count_verdicts(programs: str) -> str:
  """`programs` (an object's entry program, or the stages of its
  pipeline) with every program counting the verdict it returns: its
  body becomes an inlined function and the program runs it and counts
  (`verdict_abi.WRAPPER_TEMPLATE`)."""
  entries = _PROGRAM_HEAD_RE.findall(programs)
  bodies = _PROGRAM_HEAD_RE.sub(
    r"static __always_inline int \1_body(struct xdp_md *ctx) {",
    programs)
  return bodies + "\n" + "\n".join(
    verdict_abi.wrapper(e) for e in entries)


def _unit_rejects(unit) -> bool:
  """Whether `unit` (a block, or a helper as a unit) has a `reject`:
  a rule's, its default, or a statement of its function."""
  def walk(stmts) -> bool:
    for s in stmts:
      if isinstance(s, ast.ActionStmt) and s.action == ast.Action.REJECT:
        return True
      if isinstance(s, ast.IfStmt):
        if walk(s.body) or any(walk(b) for _, b in s.elif_branches):
          return True
        if s.else_body is not None and walk(s.else_body):
          return True
    return False

  if any(r.action == ast.Action.REJECT for r in unit.rules):
    return True
  if unit.default is not None and unit.default.action == ast.Action.REJECT:
    return True
  return unit.function is not None and walk(unit.function.body)


def _answer_rejects(programs: str) -> str:
  """`programs` (an object's entry program, or the stages of its
  pipeline) with every program answering what its body rejected: the
  body becomes an inlined function, and the program runs it and turns
  `FWL_REJECT` into the answer (`reject_abi.WRAPPER_TEMPLATE`). Applied
  after `_count_verdicts`, so that the count is of the packet that
  arrived and not of the answer."""
  entries = _PROGRAM_HEAD_RE.findall(programs)
  bodies = _PROGRAM_HEAD_RE.sub(
    rf"static __always_inline int \1{reject_abi.BODY_SUFFIX}"
    r"(struct xdp_md *ctx) {",
    programs)
  return bodies + "\n" + "\n".join(
    reject_abi.wrapper(e) for e in entries)


def _record_events(text: str, rule: int | None, drops: bool,
                   flows: bool) -> str:
  """`text` with drop events and flow records as the zone asks."""
  if drops:
    text = _record_drops(text, rule)
  if flows:
    text = _record_flows(text, rule)
  return text


def source_checked(zp: ast.ZoneProgram,
                   endpoints: list[ast.EndpointsDecl]) -> bool:
  """Whether `zp` is a @tc_ingress block whose zone checks sources."""
  if zp.hook.kind != ast.HOOK_TC_INGRESS:
    return False
  decl = next((e for e in endpoints if e.name == zp.zone_name), None)
  return decl is not None and decl.source_check


def guard_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_ep_guard`, read off the emitted #defines."""
  return {
    int(n): name.lower() for name, n in re.findall(
      r"#define FWL_EP_GUARD_(\w+)\s+(\d+)", c_source)
    if name != "SLOTS"
  }


def endpoint_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_ep_stats`, read off the emitted #defines."""
  return {
    int(n): name.lower() for name, n in re.findall(
      r"#define FWL_EP_STAT_(\w+)\s+(\d+)", c_source)
    if name != "SLOTS"
  }


# --- IP fragments, for the address translations (tc) ------------------
#
# Only a datagram's first fragment carries its transport header; the
# later ones carry payload and nothing else. A translation needs the
# ports (or, for an echo, the ICMP type) to find its flow, so every
# parse of the Services translation and of the masquerade reads them
# through `fwl_frag4` / `fwl_frag6`: a first fragment's are remembered
# in `fwl_frag`, keyed by what every fragment of one datagram carries
# alike -- both addresses, the identification and the protocol -- and a
# later fragment is given its first fragment's. The translation then
# runs as for any packet of the flow, and rewrites what a later
# fragment has: its addresses (and an IPv4 header checksum). The
# transport checksum covers the whole datagram but sits in the first
# fragment, and is updated there, by the same differences.
#
# Each parse remembers under the addresses it reads, before its own
# rewrite, so a datagram's later fragments, which pass every parse in
# the same order as its first, find what the first left at each one.
#
# A later fragment that arrives before its first finds nothing and is
# left alone, as every fragment was before this: dropping it would
# drop the fragments of every flow nothing translates. Its datagram
# cannot be reassembled where it arrives, untranslated, and is lost;
# the sender's retry is what recovers. Linux sends a datagram's
# fragments in order, so this is a matter of reordering on the way.
#
# IPv6: a fragment header straight after the fixed header, and no other
# extension header, is what is read.
#
# The rules of a tc block read a fragment through the same table, in
# entries of their own (`rules` set in the key): whatever admits a first
# fragment whose transport header is whole -- an allow, a delivery, the
# default -- remembers what the rules read of it, under the addresses
# they read it with (`fwl_frag_note`), and the prelude gives a later
# fragment of that datagram those ports, TCP flags or ICMP type and code
# (`fwl_frag_rules4` / `fwl_frag_rules6`). A later fragment whose first
# was not admitted here reads no transport field, which is the
# tiny-fragment rule as it always was: a rule that admits by port drops
# it. Their own entries, because a translation remembers every first
# fragment it reads, admitted or not, and a cut-short one too. An IPv6
# fragment's protocol is its upper layer's in a tc block.
FRAG_MAP = "fwl_frag"
FRAG_MAX = 8192

_FRAG_DECL = f"""\
// IP fragments: the first four transport bytes of each datagram's first
// fragment, for its later fragments, which carry none.
#define FWL_FRAG_V4_L4 (14 + 20)
#define FWL_FRAG_V6_L4 (14 + 40)

struct fwl_frag_key {{
  __be32 saddr[4];
  __be32 daddr[4];
  __be32 id;
  __u8 proto;
  __u8 family;
  // 1: what a tc block's rules admitted; 0: what a translation read.
  __u8 rules;
  __u8 pad;
}};

struct fwl_frag_l4 {{
  __u8 b[4];
  // The TCP flags (byte 13 of the header), in a rules entry.
  __u8 flags;
  __u8 pad[3];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_frag_key);
  __type(value, struct fwl_frag_l4);
  __uint(max_entries, {FRAG_MAX});
}} {FRAG_MAP} SEC(".maps");
"""

_FRAG_HELPERS = """\
// The protocols whose first transport bytes are remembered.
static __always_inline int fwl_frag_proto(__u8 proto) {
  return proto == IPPROTO_TCP || proto == IPPROTO_UDP ||
         proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6;
}

// A fragment's first transport bytes: read at `l4` (the first fragment,
// which also remembers them under `k`), or the first fragment's when
// `later`. The offset of the transport header, 0 for a later fragment
// (it has none), or -1: cut short, or a later fragment whose first was
// not seen.
static __always_inline int fwl_frag_read(struct fwl_frag_key *k, int later,
                                         __u8 *l4, void *data_end, int off,
                                         struct fwl_frag_l4 *h) {
  if (k->family && !fwl_frag_proto(k->proto)) return -1;
  if (later) {
    struct fwl_frag_l4 *got = bpf_map_lookup_elem(&fwl_frag, k);
    if (!got) return -1;
    *h = *got;
    return 0;
  }
  if ((void *)(l4 + 4) > data_end) return -1;
  __builtin_memcpy(h->b, l4, 4);
  if (k->family) bpf_map_update_elem(&fwl_frag, k, h, BPF_ANY);
  return off;
}

// The first four transport bytes of the IPv4 packet at `ip` (no
// options) into `*h`, and the offset of its transport header in the
// frame: FWL_FRAG_V4_L4, 0 for a later fragment, -1 for nothing to read.
static __always_inline int fwl_frag4(struct iphdr *ip, void *data_end,
                                     struct fwl_frag_l4 *h) {
  struct fwl_frag_key k = {};
  __u16 frag = bpf_ntohs(ip->frag_off);
  if (frag & 0x3FFF) {
    k.saddr[0] = ip->saddr;
    k.daddr[0] = ip->daddr;
    k.id = ip->id;
    k.proto = ip->protocol;
    k.family = 4;
  }
  return fwl_frag_read(&k, (frag & 0x1FFF) != 0, (void *)(ip + 1),
                       data_end, FWL_FRAG_V4_L4, h);
}

struct fwl_frag6_hdr {
  __u8 nexthdr;
  __u8 reserved;
  __be16 frag_off;
  __be32 id;
};

// `fwl_frag4` for the IPv6 packet at `ip6`: its upper-layer protocol in
// `*nh` -- the fixed header's next header, or a fragment header's --
// and the offset of its transport header: FWL_FRAG_V6_L4, 8 more after
// a fragment header, 0 for a later fragment, -1 for nothing to read.
static __always_inline int fwl_frag6(struct ipv6hdr *ip6, void *data_end,
                                     __u8 *nh, struct fwl_frag_l4 *h) {
  struct fwl_frag_key k = {};
  __u8 *l4 = (void *)(ip6 + 1);
  int off = FWL_FRAG_V6_L4;
  int later = 0;
  *nh = ip6->nexthdr;
  if (ip6->nexthdr == 44) {
    struct fwl_frag6_hdr *fh = (void *)(ip6 + 1);
    if ((void *)(fh + 1) > data_end) return -1;
    *nh = fh->nexthdr;
    __builtin_memcpy(k.saddr, &ip6->saddr, 16);
    __builtin_memcpy(k.daddr, &ip6->daddr, 16);
    k.id = fh->id;
    k.proto = fh->nexthdr;
    k.family = 6;
    later = (bpf_ntohs(fh->frag_off) & 0xFFF8) != 0;
    l4 = (void *)(fh + 1);
    off += 8;
  }
  return fwl_frag_read(&k, later, l4, data_end, off, h);
}
"""

# The rules' half: a tc block whose prelude reads a transport field.
_FRAG_RULES_HELPERS = """\
// The rules' entry of the later IPv4 fragment at `ip` (no options), or
// NULL: its first fragment was not admitted here.
static __always_inline struct fwl_frag_l4 *fwl_frag_rules4(
    struct iphdr *ip) {
  struct fwl_frag_key k = {};
  k.saddr[0] = ip->saddr;
  k.daddr[0] = ip->daddr;
  k.id = ip->id;
  k.proto = ip->protocol;
  k.family = 4;
  k.rules = 1;
  return bpf_map_lookup_elem(&fwl_frag, &k);
}

// The rules' entry of the later IPv6 fragment at `ip6`, whose fragment
// header is at `fh`, or NULL.
static __always_inline struct fwl_frag_l4 *fwl_frag_rules6(
    struct ipv6hdr *ip6, __u8 *fh) {
  struct fwl_frag_key k = {};
  __builtin_memcpy(k.saddr, &ip6->saddr, 16);
  __builtin_memcpy(k.daddr, &ip6->daddr, 16);
  __builtin_memcpy(&k.id, fh + 4, 4);
  k.proto = fh[0];
  k.family = 6;
  k.rules = 1;
  return bpf_map_lookup_elem(&fwl_frag, &k);
}

// Called by whatever admits a packet, before the return: a first
// fragment -- untagged, IPv4 with no options or IPv6 with a fragment
// header straight after the fixed header -- whose transport header is
// whole (TCP's 20 bytes, at least the ports of the others) is
// remembered for its datagram's later fragments, as the rules read it.
// Anything else is left alone.
static __noinline int fwl_frag_note(struct __sk_buff *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  struct fwl_frag_key k = {};
  struct fwl_frag_l4 v = {};
  __u8 *l4;
  if ((void *)(eth + 1) > data_end) return 0;
  if (eth->h_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end || ip->ihl != 5) return 0;
    __u16 frag = bpf_ntohs(ip->frag_off);
    if (!(frag & 0x2000) || (frag & 0x1FFF)) return 0;
    k.saddr[0] = ip->saddr;
    k.daddr[0] = ip->daddr;
    k.id = ip->id;
    k.proto = ip->protocol;
    k.family = 4;
    l4 = (void *)(ip + 1);
  } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end || ip6->nexthdr != 44) return 0;
    struct fwl_frag6_hdr *fh = (void *)(ip6 + 1);
    if ((void *)(fh + 1) > data_end) return 0;
    if (bpf_ntohs(fh->frag_off) & 0xFFF8) return 0;
    __builtin_memcpy(k.saddr, &ip6->saddr, 16);
    __builtin_memcpy(k.daddr, &ip6->daddr, 16);
    k.id = fh->id;
    k.proto = fh->nexthdr;
    k.family = 6;
    l4 = (void *)(fh + 1);
  } else {
    return 0;
  }
  k.rules = 1;
  if (k.proto == IPPROTO_TCP) {
    if ((void *)(l4 + 20) > data_end) return 0;
    v.flags = l4[13];
  } else if (!fwl_frag_proto(k.proto) || (void *)(l4 + 4) > data_end) {
    return 0;
  }
  __builtin_memcpy(v.b, l4, 4);
  bpf_map_update_elem(&fwl_frag, &k, &v, BPF_ANY);
  return 0;
}
"""

# What precedes the return of whatever admits a packet, in an object
# whose rules read fragments (`_FRAG_RULES_HELPERS`).
FRAG_NOTE_CALL = "fwl_frag_note(ctx);\n    "


# --- Services: translation at the pod's veth --------------------------
#
# An endpoints zone that names `services = <table>` translates a packet
# addressed to a Service frontend to one of the frontend's backends in
# its @tc_ingress program, BEFORE the prelude parses it: every rule,
# conntrack and delivery then read the backend, which is what
# NetworkPolicy is judged on. The replies are translated back in the
# zone's @tc_egress program AFTER the rules have passed them, so the
# rules there read the reply as it travelled (from the backend), which
# is also what conntrack holds. Between a client's socket and its veth
# the Service address exists; everywhere else the flow is the backend.
#
# Selection is a table of FWL_SVC_SLOTS backends per service, filled by
# `fd` from the backend table by rendezvous hashing
# (`fwl/fwl/service_lb.py`, the one definition): the flow hashes to a
# slot, the slot names a backend. A flow's choice is remembered in
# `fwl_svc_fwd` for as long as the backend is still in the backend
# table, so adding a backend moves no established flow; removing one
# moves exactly that backend's flows that are not established TCP
# connections, which reselect on their next packet (an established one
# keeps it while it lives, as kube-proxy's conntrack does: `fwl_svc_keeps`).
# `fwl_svc_rev` holds each translated flow's reply tuple and
# the frontend it came from.
#
# A pod that reaches itself through its Service (hairpin) is translated
# on both sides -- the source becomes the Service address -- and handed
# straight back into the pod with bpf_redirect_peer: the kernel drops a
# packet that arrives from the pod's own address, and the stack would
# route it back through the pod's egress program, which never admitted
# it. A pod talking to itself is not policed, as it is not without
# Services.
#
# Rewrites use the skb helpers, not XDP's direct writes: a pod's packet
# on a veth is usually CHECKSUM_PARTIAL, whose L4 checksum field holds
# only the pseudo-header sum, and `bpf_l4_csum_replace` is what updates
# it correctly for that state and for every other.
SVC_FLOW_MAX = 65536
SVC_FWD_MAP = "fwl_svc_fwd"
SVC_AFF_MAP = "fwl_svc_aff"
SVC6_AFF_MAP = "fwl_svc6_aff"
SVC_REV_MAP = "fwl_svc_rev"
# Each reverse entry's lifetime, under the same reply tuple
# (FWL_V04_SPEC.md § Services, "Flow lifetimes").
SVC_LIFE_MAP = "fwl_svc_life"
SVC6_LIFE_MAP = "fwl_svc6_life"
# A direct flow given another source port, under the flow as the client
# sent it (FWL_V04_SPEC.md § Services, "A 4-tuple two flows would
# share").
SVC_PORT_MAP = "fwl_svc_port"
SVC6_PORT_MAP = "fwl_svc6_port"
SVC_STATS_MAP = "fwl_svc_stats"


def svc_lb_map(table_id: int) -> str:
  """The selection map `fd` derives for frontend table `table_id`."""
  return f"fwl_svclb_{table_id}"


_SVC_DECL_TEMPLATE = """\
// Services. `include/f/services.h` holds the same layouts for fd.
#define FWL_SVC_SLOTS {slots}u
#define FWL_SVC_NUMBER_MASK 0x00FFFFFFu
#define FWL_SVC_AFFINITY 0x80000000u
#define FWL_SVC_REV_HAIRPIN 1
// A direct flow's entry, written when it was given another source port:
// its address and port are the backend's own.
#define FWL_SVC_REV_DIRECT 4

#define FWL_SVC_STAT_TRANSLATED 0
#define FWL_SVC_STAT_SELECTED   1
#define FWL_SVC_STAT_NO_BACKEND 2
#define FWL_SVC_STAT_REVERSED   3
#define FWL_SVC_STAT_HAIRPIN    4
#define FWL_SVC_STAT_ERROR      5
{stat_slots}
struct fwl_svc_key {{
  __be32 vip;
  __be16 port;
  __u8 proto;
  __u8 pad;
}};

struct fwl_be_key {{
  __u32 number;
  __be32 ip;
  __be16 port;
  __u16 pad;
}};

struct fwl_be {{
  __be32 ip;
  __be16 port;
  __u16 pad;
}};

struct fwl_svc_lb {{
  __u32 count;
  __u32 pad;
  struct fwl_be slot[{slots}];
}};

struct fwl_svc_flow {{
  __be32 saddr;
  __be32 daddr;
  __be16 sport;
  __be16 dport;
  __u8 proto;
  __u8 pad[3];
}};

struct fwl_svc_fwd_val {{
  __be32 ip;
  __be16 port;
  __u16 pad;
  __u32 number;
}};

struct fwl_svc_rev_val {{
  __be32 addr;
  __be16 port;
  __u8 flags;
  __u8 pad;
}};

// How long a reverse entry lives (fwl_svc_live): when its flow last
// sent a packet either way (bpf_ktime_get_ns) and what its packets
// showed (FWL_SVC_ST_*), under the same reply tuple in a map beside
// `fwl_svc_rev`. A map of its own, so that the reverse entries a node
// holds keep their layout across an upgrade: an entry with none lives,
// as every entry did before, until its next packet gives it one.
// `seen` comes first: the oracles age an entry there. `cport` is the
// client's own port when its flow leaves with another (the reply
// tuple's), network order, and 0 for one that leaves with its own: what
// was pad, so an entry an older datapath wrote reads 0.
struct fwl_svc_life {{
  __u64 seen;
  __u8 state;
  __u8 pad;
  __be16 cport;
  __u8 pad2[4];
}};

// What a packet shows, added to a lifetime's `state` atomically: each
// end's packets add theirs on the CPU that sees them, at the same
// moment, and a plain `|=` would lose the other's. On the aligned 64
// bits from `state` on, BPF having no atomic on a byte; the bytes after
// it are ORed with 0.
_Static_assert(__builtin_offsetof(struct fwl_svc_life, state) % 8 == 0,
               "the state byte begins an aligned 64-bit word");
static __always_inline void fwl_svc_mark(struct fwl_svc_life *l,
                                         __u8 shows) {{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
  __u64 bits = (__u64)shows << 56;
#else
  __u64 bits = shows;
#endif
  if ((l->state & shows) != shows)
    __sync_fetch_and_or((__u64 *)&l->state, bits);
}}

// A direct flow given another source port (fwl_svc_direct): the port,
// network order, under the flow as the client sent it.
struct fwl_svc_port_val {{
  __be16 port;
  __u16 pad;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct fwl_svc_key);
  __type(value, __u32);
  __uint(max_entries, {svc_max});
}} {svc_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct fwl_be_key);
  __type(value, __u8);
  __uint(max_entries, {be_max});
}} {be_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, struct fwl_svc_lb);
  __uint(max_entries, {svc_max});
}} {lb_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc_flow);
  __type(value, struct fwl_svc_fwd_val);
  __uint(max_entries, {flow_max});
}} {fwd_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc_flow);
  __type(value, struct fwl_svc_rev_val);
  __uint(max_entries, {flow_max});
}} {rev_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc_flow);
  __type(value, struct fwl_svc_life);
  __uint(max_entries, {flow_max});
}} {life_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc_flow);
  __type(value, struct fwl_svc_port_val);
  __uint(max_entries, {flow_max});
}} {port_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_SVC_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
}} {stats_map} SEC(".maps");
{origin_decl}{aff_decl}"""

# The selection, and nothing that reads a packet: the per-packet
# translation (`_SVC_HELPERS_TEMPLATE`) and the socket programs
# (`_SOCK_TEMPLATE`) both choose a backend through these functions, so
# a flow the node's socket and a pod's packet would hash alike lands on
# the same backend by construction, not by two copies agreeing.
_SVC_SELECT_TEMPLATE = """\
// MurmurHash3's finaliser, and the flow hash built from it: the same
// arithmetic as fwl/fwl/service_lb.py, on host-order values.
static __always_inline __u32 fwl_svc_mix(__u32 h) {{
  h ^= h >> 16;
  h *= 0x85EBCA6Bu;
  h ^= h >> 13;
  h *= 0xC2B2AE35u;
  h ^= h >> 16;
  return h;
}}

static __always_inline __u32 fwl_svc_flow_hash(
    const struct fwl_svc_flow *f, int affinity) {{
  __u32 h = fwl_svc_mix(0x9E3779B9u ^ bpf_ntohl(f->saddr));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->daddr));
  __u32 sport = affinity ? 0 : bpf_ntohs(f->sport);
  h = fwl_svc_mix(h ^ ((sport << 16) | bpf_ntohs(f->dport)));
  return fwl_svc_mix(h ^ f->proto);
}}

// Whether `ip:port` is still a backend of service `number`: a flow
// keeps the backend it was given for as long as it is.
static __always_inline int fwl_svc_alive(__u32 number, __be32 ip,
                                         __be16 port) {{
  struct fwl_be_key bk = {{
    .number = number, .ip = ip, .port = port, .pad = 0 }};
  return bpf_map_lookup_elem(&{be_map}, &bk) != 0;
}}

// The backend of a new flow `f` to service `number`: the slot its hash
// names in the selection table `fd` derived from the backend table.
// 0, or -1 when the service has no backend.
static __always_inline int fwl_svc_select(const struct fwl_svc_flow *f,
                                          __u32 number, int affinity,
                                          struct fwl_be *out) {{
  struct fwl_svc_lb *lb = bpf_map_lookup_elem(&{lb_map}, &number);
  if (!lb || lb->count == 0) return -1;
  __u32 idx = fwl_svc_flow_hash(f, affinity) % FWL_SVC_SLOTS;
  // The verifier does not carry a range through `%`, and clang drops
  // a bound it can prove redundant; the empty asm keeps the bound in
  // the program for the verifier to read.
  asm volatile("" : "+r"(idx));
  if (idx >= FWL_SVC_SLOTS) return -1;
  *out = lb->slot[idx];
  return out->ip ? 0 : -1;
}}
"""

_SVC_HELPERS_TEMPLATE = """\
static __always_inline void fwl_svc_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&{stats_map}, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

// How long a reverse entry lives after its flow's last packet, in
// seconds: kube-proxy's conntrack timeouts. A TCP flow not answered
// yet 60, answered 86400, closed -- a FIN each way, or a RST -- 10;
// UDP not answered yet 30, answered 120. A flow that has ended stops
// translating replies, so its reply tuple is free for the next flow
// that takes it. `state` collects what the flow's packets showed.
#define FWL_SVC_ST_REPLIED 0x01
#define FWL_SVC_ST_FIN_OUT 0x02
#define FWL_SVC_ST_FIN_IN  0x04
#define FWL_SVC_ST_RST     0x08
#define FWL_SVC_ST_FINS    (FWL_SVC_ST_FIN_OUT | FWL_SVC_ST_FIN_IN)
#define FWL_SVC_LIFE_TCP_NEW    60ULL
#define FWL_SVC_LIFE_TCP        86400ULL
#define FWL_SVC_LIFE_TCP_CLOSED 10ULL
#define FWL_SVC_LIFE_UDP_NEW    30ULL
#define FWL_SVC_LIFE_UDP        120ULL
#define FWL_SVC_TCP_FIN 0x01
#define FWL_SVC_TCP_SYN 0x02
#define FWL_SVC_TCP_RST 0x04
#define FWL_SVC_TCP_ACK 0x10

static __always_inline int fwl_svc_closed(__u8 proto, __u8 state) {{
  return proto == IPPROTO_TCP &&
         ((state & FWL_SVC_ST_RST) ||
          (state & FWL_SVC_ST_FINS) == FWL_SVC_ST_FINS);
}}

static __always_inline int fwl_svc_live(__u8 proto, __u64 seen, __u8 state,
                                        __u64 now) {{
  __u64 life;
  if (proto == IPPROTO_TCP)
    life = fwl_svc_closed(proto, state) ? FWL_SVC_LIFE_TCP_CLOSED
           : (state & FWL_SVC_ST_REPLIED) ? FWL_SVC_LIFE_TCP
           : FWL_SVC_LIFE_TCP_NEW;
  else
    life = (state & FWL_SVC_ST_REPLIED) ? FWL_SVC_LIFE_UDP
           : FWL_SVC_LIFE_UDP_NEW;
  return now < seen || now - seen <= life * 1000000000ULL;
}}

// What one packet of a flow shows: from the backend (`reply`) that the
// flow is answered, and a FIN or a RST from either side.
static __always_inline __u8 fwl_svc_shows(__u8 proto, __u8 tcp,
                                          int reply) {{
  __u8 st = reply ? FWL_SVC_ST_REPLIED : 0;
  if (proto == IPPROTO_TCP) {{
    if (tcp & FWL_SVC_TCP_RST) st |= FWL_SVC_ST_RST;
    if (tcp & FWL_SVC_TCP_FIN)
      st |= reply ? FWL_SVC_ST_FIN_IN : FWL_SVC_ST_FIN_OUT;
  }}
  return st;
}}

// A TCP packet's flags byte; 0 for anything else, and for a later
// fragment (`l4` 0), which has no transport header.
static __always_inline __u8 fwl_svc_tcp_flags(struct __sk_buff *ctx,
                                              __u8 proto, __u32 l4) {{
  __u8 b = 0;
  if (proto == IPPROTO_TCP && l4) bpf_skb_load_bytes(ctx, l4 + 13, &b, 1);
  return b;
}}

// A SYN without ACK: a connection opened.
static __always_inline int fwl_svc_syn(__u8 tcp) {{
  return (tcp & (FWL_SVC_TCP_SYN | FWL_SVC_TCP_ACK)) == FWL_SVC_TCP_SYN;
}}

// Whether a reverse entry whose lifetime is `l` still lives. An entry
// with none -- written before lifetimes existed -- does.
static __always_inline int fwl_svc_lives(__u8 proto,
                                         const struct fwl_svc_life *l,
                                         __u64 now) {{
  return !l || fwl_svc_live(proto, l->seen, l->state, now);
}}

// A packet of the flow: its lifetime `l` refreshed and given what the
// packet shows, or written under `key` in `map` when it has none.
static __always_inline void fwl_svc_touch(void *map, const void *key,
                                          struct fwl_svc_life *l,
                                          __u8 shows, __u64 now) {{
  if (l) {{
    l->seen = now;
    fwl_svc_mark(l, shows);
    return;
  }}
  struct fwl_svc_life nl = {{ .seen = now, .state = shows }};
  bpf_map_update_elem(map, key, &nl, BPF_ANY);
}}

// A 4-tuple two flows would share at the backend: the newer one leaves
// with another source port, one of FWL_SVC_PORT_SPAN from
// FWL_SVC_PORT_MIN -- above Linux's default ephemeral range, so that a
// pod's own later choice seldom lands on one -- tried in order from the
// flow's hash, FWL_SVC_PORT_TRIES of them (service_lb.move_candidates).
#define FWL_SVC_PORT_MIN   61000
#define FWL_SVC_PORT_SPAN  4536
#define FWL_SVC_PORT_TRIES 4

// Whether a live flow holds a reply tuple whose lifetime is `l`: the
// entry still translates and its flow has not closed. An entry with no
// lifetime does.
static __always_inline int fwl_svc_held(__u8 proto,
                                        const struct fwl_svc_life *l,
                                        __u64 now) {{
  return !l || (fwl_svc_live(proto, l->seen, l->state, now) &&
                !fwl_svc_closed(proto, l->state));
}}

// The `i`th port a flow whose hash is `h` may be given, network order.
static __always_inline __be16 fwl_svc_port_try(__u32 h, __u32 i) {{
  return bpf_htons((__u16)(FWL_SVC_PORT_MIN +
                           (h % FWL_SVC_PORT_SPAN + i) % FWL_SVC_PORT_SPAN));
}}
""" + _SVC_SELECT_TEMPLATE + """{aff_helpers}

// Untagged IPv4 with no options, TCP or UDP: the one shape a frontend
// can be translated in. A fragment is read through `fwl_frag4`, a later
// one with its first fragment's ports. Anything else is left alone and
// meets the policy as it is. Returns the protocol, or 0, and the offset
// of the transport header in `*l4` (0: a later fragment, which has
// none).
static __always_inline __u8 fwl_svc_parse(struct __sk_buff *ctx,
                                          struct fwl_svc_flow *f,
                                          __u32 *l4) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return 0;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return 0;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) return 0;
  if (ip->ihl != 5) return 0;
  if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP) return 0;
  struct fwl_frag_l4 h = {{}};
  int off = fwl_frag4(ip, data_end, &h);
  if (off < 0) return 0;
  __be16 ports[2];
  __builtin_memcpy(ports, h.b, 4);
  f->saddr = ip->saddr;
  f->daddr = ip->daddr;
  f->sport = ports[0];
  f->dport = ports[1];
  f->proto = ip->protocol;
  *l4 = off;
  return ip->protocol;
}}

#define FWL_SVC_IP_OFF  14
#define FWL_SVC_IP_CSUM (FWL_SVC_IP_OFF + 10)
#define FWL_SVC_SADDR   (FWL_SVC_IP_OFF + 12)
#define FWL_SVC_DADDR   (FWL_SVC_IP_OFF + 16)
// The ports, within the transport header.
#define FWL_SVC_SPORT   0
#define FWL_SVC_DPORT   2

// Rewrite one address and its port, fixing the IPv4 header checksum and
// the L4 checksum (pseudo-header for the address, plain for the port).
// The transport header is at `l4`; 0 is a later fragment, which has
// none, so only its address and header checksum change. A UDP checksum
// of 0 means "none" and stays 0 (BPF_F_MARK_MANGLED_0). Invalidates
// every packet pointer. 0, or -1 on a helper failure.
static __always_inline int fwl_svc_rewrite(
    struct __sk_buff *ctx, __u8 proto, __u32 l4, __u32 addr_off,
    __be32 from_a, __be32 to_a, __u32 port_off, __be16 from_p,
    __be16 to_p) {{
  __u32 csum_off = l4 + (proto == IPPROTO_TCP ? 16 : 6);
  __u64 mangled = proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0;
  if (from_a != to_a) {{
    if (l4 && bpf_l4_csum_replace(ctx, csum_off, from_a, to_a,
                                  mangled | BPF_F_PSEUDO_HDR |
                                  sizeof(to_a)))
      return -1;
    if (bpf_l3_csum_replace(ctx, FWL_SVC_IP_CSUM, from_a, to_a,
                            sizeof(to_a)))
      return -1;
    if (bpf_skb_store_bytes(ctx, addr_off, &to_a, sizeof(to_a), 0))
      return -1;
  }}
  if (l4 && from_p != to_p) {{
    if (bpf_l4_csum_replace(ctx, csum_off, from_p, to_p,
                            mangled | sizeof(to_p)))
      return -1;
    if (bpf_skb_store_bytes(ctx, l4 + port_off, &to_p, sizeof(to_p), 0))
      return -1;
  }}
  return 0;
}}

// Hand a hairpinned frame back into the pod it came from, its MACs
// swapped as the node's side of the veth would have addressed it.
static __always_inline int fwl_svc_hairpin(struct __sk_buff *ctx) {{
  __u8 macs[12];
  if (bpf_skb_load_bytes(ctx, 0, macs, sizeof(macs))) return XDP_DROP;
  __u8 swapped[12];
  __builtin_memcpy(swapped, macs + 6, 6);
  __builtin_memcpy(swapped + 6, macs, 6);
  if (bpf_skb_store_bytes(ctx, 0, swapped, sizeof(swapped), 0))
    return XDP_DROP;
  fwl_svc_stat(FWL_SVC_STAT_HAIRPIN);
  return bpf_redirect_peer(ctx->ifindex, 0);
}}

// The checksum of `len` bytes (a multiple of 4) at `buf`, folded.
static __always_inline __u16 fwl_svc_csum(void *buf, __u32 len) {{
  __s64 s = bpf_csum_diff(0, 0, (__be32 *)buf, len, 0);
  if (s < 0) return 0;
  __u32 c = (__u32)s;
  c = (c & 0xFFFF) + (c >> 16);
  c = (c & 0xFFFF) + (c >> 16);
  return (__u16)~c;
}}
"""

# The translation's per-CPU slots (`fwl_svc_scratch`, `fwl_svc6_scratch`):
# the refusal of a frontend with no backend is built there, and the IPv6
# flow being translated is read into it, rather than on the stack. The
# pods' @tc_ingress of a dual-stack node holds both families' whole
# translation and its policy in one frame: 464 bytes with them on the
# stack, which with `fwl_frag_note`'s 48 Linux 6.6 counts as 544 (each
# frame in 32-byte steps) and refused. 352 with them here and the IPv6
# conntrack probe scoped (_CT_PROBE_SCOPE; agent/tests/
# test_stack_budget.py). One packet at a time per CPU, never pinned,
# private to the object.

# A frontend with no backend refuses the packet as kube-proxy's REJECT
# does: the pod gets ICMP port unreachable from the frontend, carrying
# its own IP header and first 8 transport bytes, so its connect() fails
# at once with ECONNREFUSED (and a connected UDP socket learns the
# same) instead of timing out. The frame is rebuilt in place -- MACs
# swapped, 14 + 20 + 8 + 28 bytes -- and handed back into the pod, as
# a hairpin is. Emitted where a zone refuses (`no_backend`); a
# `snat_remote` zone drops instead.
SVC_SCRATCH_MAP = "fwl_svc_scratch"
_SVC_REJECT = f"""\
struct fwl_svc_scratch {{
  __u8 reject[56];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct fwl_svc_scratch);
  __uint(max_entries, 1);
}} {SVC_SCRATCH_MAP} SEC(".maps");

// FWL_SVC_REJECT_LEN is the refusal's frame.
#define FWL_SVC_REJECT_LEN (FWL_SVC_IP_OFF + 20 + 8 + 28)
static __always_inline int fwl_svc_reject(struct __sk_buff *ctx,
                                          const struct fwl_svc_flow *f) {{
  __u32 slot = 0;
  struct fwl_svc_scratch *s = bpf_map_lookup_elem(&{SVC_SCRATCH_MAP}, &slot);
  if (!s) return XDP_DROP;
  // 20 bytes of IP header, 8 of ICMP, 28 of the packet refused.
  __u8 *buf = s->reject;
  __builtin_memset(buf, 0, sizeof(s->reject));
  if (bpf_skb_load_bytes(ctx, FWL_SVC_IP_OFF, buf + 28, 28)) return XDP_DROP;
  __u8 macs[12];
  if (bpf_skb_load_bytes(ctx, 0, macs, sizeof(macs))) return XDP_DROP;
  if (bpf_skb_change_tail(ctx, FWL_SVC_REJECT_LEN, 0)) return XDP_DROP;
  struct iphdr *ip = (struct iphdr *)buf;
  ip->version = 4;
  ip->ihl = 5;
  ip->tot_len = bpf_htons(20 + 8 + 28);
  ip->ttl = 64;
  ip->protocol = IPPROTO_ICMP;
  ip->saddr = f->daddr;
  ip->daddr = f->saddr;
  ip->check = fwl_svc_csum(buf, 20);
  // Destination unreachable (3), port unreachable (3).
  buf[20] = 3;
  buf[21] = 3;
  __u16 icsum = fwl_svc_csum(buf + 20, 36);
  __builtin_memcpy(buf + 22, &icsum, sizeof(icsum));
  if (bpf_skb_store_bytes(ctx, FWL_SVC_IP_OFF, buf, sizeof(s->reject), 0))
    return XDP_DROP;
  __u8 swapped[12];
  __builtin_memcpy(swapped, macs + 6, 6);
  __builtin_memcpy(swapped + 6, macs, 6);
  if (bpf_skb_store_bytes(ctx, 0, swapped, sizeof(swapped), 0))
    return XDP_DROP;
  return bpf_redirect_peer(ctx->ifindex, 0);
}}
"""

_SVC_XLATE_TEMPLATE = """\
{ct_held}{reject}
// Whether reply tuple `rk` is free for a new flow: no live flow holds
// it, neither one a reverse entry records nor a direct one the node's
// conntrack has.
static __always_inline int fwl_svc_free(const struct fwl_svc_flow *rk,
                                        __u64 now) {{
  if (bpf_map_lookup_elem(&{rev_map}, rk) &&
      fwl_svc_held(rk->proto, bpf_map_lookup_elem(&{life_map}, rk), now))
    return 0;
  struct fwl_svc_flow t = {{}};
  t.saddr = rk->daddr;
  t.daddr = rk->saddr;
  t.sport = rk->dport;
  t.dport = rk->sport;
  t.proto = rk->proto;
  return !fwl_svc_ct_held(&t);
}}

// The source port flow `f` (as the client sent it) leaves with when the
// reply tuple `rk` it would have is held: the first free one of
// FWL_SVC_PORT_TRIES from its hash, left in `rk->dport`; 0 when none
// is free.
static __always_inline __be16 fwl_svc_pick(const struct fwl_svc_flow *f,
                                           struct fwl_svc_flow *rk,
                                           __u64 now) {{
  __u32 h = fwl_svc_flow_hash(f, 0);
  for (__u32 i = 0; i < FWL_SVC_PORT_TRIES; i++) {{
    rk->dport = fwl_svc_port_try(h, i);
    if (fwl_svc_free(rk, now)) return rk->dport;
  }}
  return 0;
}}

// A packet of direct flow `f` that leaves with port `rk->dport`: its
// reverse entry refreshed -- `l` is its lifetime when the entry is this
// flow's and has one -- or, for a SYN, an ended entry or another's,
// written anew; and the packet given that port.
static __always_inline int fwl_svc_keep(struct __sk_buff *ctx,
                                        const struct fwl_svc_flow *f,
                                        __u32 l4,
                                        const struct fwl_svc_flow *rk,
                                        struct fwl_svc_life *l, __u8 tcp,
                                        __u64 now) {{
  __u8 shows = fwl_svc_shows(f->proto, tcp, 0);
  if (l && !fwl_svc_syn(tcp) &&
      fwl_svc_live(f->proto, l->seen, l->state, now)) {{
    l->seen = now;
    fwl_svc_mark(l, shows);
  }} else {{
    struct fwl_svc_rev_val rv = {{
      .addr = f->daddr, .port = f->dport, .flags = FWL_SVC_REV_DIRECT,
      .pad = 0 }};
    struct fwl_svc_life nl = {{
      .seen = now, .state = shows, .cport = f->sport }};
    bpf_map_update_elem(&{rev_map}, rk, &rv, BPF_ANY);
    bpf_map_update_elem(&{life_map}, rk, &nl, BPF_ANY);
  }}
  if (fwl_svc_rewrite(ctx, f->proto, l4, FWL_SVC_SADDR, f->saddr,
                      f->saddr, FWL_SVC_SPORT, f->sport, rk->dport)) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  return FWL_CONTINUE;
}}

// A packet from the zone to no frontend. One that opens a flow -- a TCP
// SYN, or a UDP datagram -- on a tuple whose reply another flow
// recorded: the pod now reaches that address and port directly, from
// the port that flow used, which the backend would take for one
// connection. While that flow holds the tuple (it lives and has not
// closed), this one leaves with another source port, as netfilter's NAT
// gives a clashing tuple, and keeps it for its life (`fwl_svc_port`;
// its replies are given their port back at @tc_egress); with no port
// free (`clash`), or once that flow no longer holds it, this flow
// takes the tuple: the other's reverse entry goes. A zone that sends to
// other nodes (`snat_remote`, the uplink) only takes the tuple: a
// direct flow there may be passing through, its replies never back
// through this node to be given a port back. A hairpin's entry is keyed
// by the frontend and never meets a direct flow.
static __always_inline int fwl_svc_direct(struct __sk_buff *ctx,
                                          const struct fwl_svc_flow *f,
                                          __u32 l4, __u8 tcp,
                                          __u64 now) {{
{dsr_direct}  int opens = f->proto != IPPROTO_TCP || fwl_svc_syn(tcp);
  struct fwl_svc_flow rk = {{}};
  rk.saddr = f->daddr;
  rk.daddr = f->saddr;
  rk.sport = f->dport;
  rk.dport = f->sport;
  rk.proto = f->proto;
{move_kept}  if (!opens) return FWL_CONTINUE;
  struct fwl_svc_rev_val *rv = bpf_map_lookup_elem(&{rev_map}, &rk);
  if (!rv || (rv->flags & FWL_SVC_REV_HAIRPIN)) return FWL_CONTINUE;
{move_new}  bpf_map_delete_elem(&{rev_map}, &rk);
  bpf_map_delete_elem(&{life_map}, &rk);
  return FWL_CONTINUE;
}}

// Whether flow `f` keeps backend `ip:port`, the one it was given (from
// port `moved` when it was given one); `alive`: the backend is still in
// the backend table. A backend still there is kept, except by a SYN
// opening a new connection on a tuple whose last connection is over --
// closed, or past its lifetime: such a SYN is a new flow and is chosen
// for afresh, as a new conntrack entry would be. A backend that has
// left is kept by an established TCP connection, as kube-proxy's
// conntrack keeps it: a packet that is no SYN (a client sends one only
// once its connection is open), of a flow whose reverse entry is this
// frontend's and still lives. Anything else -- UDP, whose stale entries
// kube-proxy clears, a SYN, a flow whose entry has ended -- is chosen
// for afresh.
static __always_inline int fwl_svc_keeps(const struct fwl_svc_flow *f,
                                         __be32 ip, __be16 port,
                                         __be16 moved, int alive,
                                         __u8 tcp, __u64 now) {{
  if (f->proto != IPPROTO_TCP) return alive;
  if (alive != fwl_svc_syn(tcp)) return alive;
  struct fwl_svc_flow rk = {{}};
  rk.saddr = ip;
  rk.daddr = ip == f->saddr ? f->daddr : f->saddr;
  rk.sport = port;
  rk.dport = moved && ip != f->saddr ? moved : f->sport;
  rk.proto = f->proto;
  struct fwl_svc_rev_val *rv = bpf_map_lookup_elem(&{rev_map}, &rk);
  struct fwl_svc_life *l = rv ? bpf_map_lookup_elem(&{life_map}, &rk) : 0;
  if (alive)
    return !l || (!fwl_svc_closed(f->proto, l->state) &&
                  fwl_svc_live(f->proto, l->seen, l->state, now));
  return rv && rv->addr == f->daddr && rv->port == f->dport &&
         fwl_svc_lives(f->proto, l, now);
}}

// @tc_ingress: translate a packet to a Service frontend, before the
// policy reads it. FWL_CONTINUE to go on to the rules (translated or
// not); a verdict otherwise.
static __always_inline int fwl_svc_xlate(struct __sk_buff *ctx) {{
{remote_reset}  struct fwl_svc_flow f = {{}};
  __u32 l4 = 0;
  __u8 proto = fwl_svc_parse(ctx, &f, &l4);
  if (!proto) return FWL_CONTINUE;
  __u8 tcp = fwl_svc_tcp_flags(ctx, proto, l4);
  __u64 now = bpf_ktime_get_ns();

  // The reply of a pod that reached itself through its Service.
  struct fwl_svc_rev_val *hr = bpf_map_lookup_elem(&{rev_map}, &f);
  struct fwl_svc_life *hpl =
      hr ? bpf_map_lookup_elem(&{life_map}, &f) : 0;
  if (hr && (hr->flags & FWL_SVC_REV_HAIRPIN) &&
      fwl_svc_lives(proto, hpl, now)) {{
    fwl_svc_touch(&{life_map}, &f, hpl, fwl_svc_shows(proto, tcp, 1),
                  now);
    __be32 vip = hr->addr;
    __be16 vport = hr->port;
    if (fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_SADDR, f.saddr, vip,
                        FWL_SVC_SPORT, f.sport, vport) ||
        fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_DADDR, f.daddr, f.saddr,
                        FWL_SVC_DPORT, f.dport, f.dport)) {{
      fwl_svc_stat(FWL_SVC_STAT_ERROR);
      return XDP_DROP;
    }}
    return fwl_svc_hairpin(ctx);
  }}

  struct fwl_svc_key k = {{
    .vip = f.daddr, .port = f.dport, .proto = proto, .pad = 0 }};
  __u32 *sv = bpf_map_lookup_elem(&{svc_map}, &k);
  if (!sv) return fwl_svc_direct(ctx, &f, l4, tcp, now);
  __u32 number = *sv & FWL_SVC_NUMBER_MASK;
  int affinity = (*sv & FWL_SVC_AFFINITY) != 0;
{aff_front}{origin_check}
  // The backend this flow already has, if it keeps it (still a backend,
  // or an established connection's), and the source port it was given
  // (0: its own).
  struct fwl_be be = {{}};
  int fresh = 1;
  __be16 moved = 0;
  struct fwl_svc_fwd_val *fw = bpf_map_lookup_elem(&{fwd_map}, &f);
  if (fw && fw->number == number &&
      fwl_svc_keeps(&f, fw->ip, fw->port, fw->pad,
                    fwl_svc_alive(number, fw->ip, fw->port), tcp, now)) {{
    be.ip = fw->ip;
    be.port = fw->port;
    moved = fw->pad;
    fresh = 0;
{aff_touch}  }}
  if (fresh) {{
    if ({select}) {{
      fwl_svc_stat(FWL_SVC_STAT_NO_BACKEND);
      // A later fragment has no header to refuse: dropped.
      if (!l4) return XDP_DROP;
      return {no_backend};
    }}
    fwl_svc_stat(FWL_SVC_STAT_SELECTED);
  }}

  // The reply's tuple, and the frontend it is translated back to. The
  // flow leaves from `out`: its own port, or the one it was given.
  int hairpin = be.ip == f.saddr;
  __be16 out = hairpin || !moved ? f.sport : moved;
  __be16 cport = out == f.sport ? 0 : f.sport;
  struct fwl_svc_flow rk = {{}};
  rk.saddr = be.ip;
  rk.daddr = hairpin ? f.daddr : f.saddr;
  rk.sport = be.port;
  rk.dport = out;
  rk.proto = proto;
  // A live entry of this flow is refreshed; a SYN starts the flow's
  // state over, and anything else -- no entry, an ended one, another
  // flow's -- is written anew.
  struct fwl_svc_rev_val want = {{
    .addr = f.daddr, .port = f.dport,
    .flags = hairpin ? FWL_SVC_REV_HAIRPIN : 0, .pad = 0 }};
  __u8 shows = fwl_svc_shows(proto, tcp, 0);
  struct fwl_svc_rev_val *have = bpf_map_lookup_elem(&{rev_map}, &rk);
  struct fwl_svc_life *hl =
      have ? bpf_map_lookup_elem(&{life_map}, &rk) : 0;
  int ours = have && have->addr == want.addr &&
             have->port == want.port && have->flags == want.flags &&
             (hl ? hl->cport : 0) == cport;
  if (ours && !fwl_svc_syn(tcp) && fwl_svc_lives(proto, hl, now)) {{
    fwl_svc_touch(&{life_map}, &rk, hl, shows, now);
  }} else {{
{move_service}    struct fwl_svc_life nl = {{
      .seen = now, .state = shows, .cport = cport }};
    bpf_map_update_elem(&{rev_map}, &rk, &want, BPF_ANY);
    bpf_map_update_elem(&{life_map}, &rk, &nl, BPF_ANY);
  }}
  __be16 nmoved = out == f.sport ? 0 : out;
  if (fresh || nmoved != moved) {{
    struct fwl_svc_fwd_val nv = {{
      .ip = be.ip, .port = be.port, .pad = nmoved, .number = number }};
    bpf_map_update_elem(&{fwd_map}, &f, &nv, BPF_ANY);
  }}

  if (fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_DADDR, f.daddr, be.ip,
                      FWL_SVC_DPORT, f.dport, be.port) ||
      (out != f.sport &&
       fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_SADDR, f.saddr, f.saddr,
                       FWL_SVC_SPORT, f.sport, out))) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  fwl_svc_stat(FWL_SVC_STAT_TRANSLATED);
  if (hairpin) {{
    if (fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_SADDR, f.saddr, f.daddr,
                        FWL_SVC_SPORT, f.sport, f.sport)) {{
      fwl_svc_stat(FWL_SVC_STAT_ERROR);
      return XDP_DROP;
    }}
    return fwl_svc_hairpin(ctx);
  }}
{remote_mark}  return FWL_CONTINUE;
}}
"""

_SVC_OUT_TEMPLATE = """\
// An ICMP error's own checksum, and the datagram it carries: its IPv4
// header after the 8 bytes of the error's own, then its first transport
// bytes.
#define FWL_SVC_ICSUM     (FWL_SVC_IP_OFF + 22)
#define FWL_SVC_IN_IP     (FWL_SVC_IP_OFF + 28)
#define FWL_SVC_IN_CSUM   (FWL_SVC_IN_IP + 10)
#define FWL_SVC_IN_DADDR  (FWL_SVC_IN_IP + 16)
#define FWL_SVC_IN_SPORT  (FWL_SVC_IN_IP + 20)
#define FWL_SVC_IN_DPORT  (FWL_SVC_IN_IP + 22)

// The datagram an ICMP error carries, as far as it must: the 20-byte
// header and the first 8 transport bytes (RFC 792).
struct fwl_svc_inner {{
  struct iphdr ip;
  __be16 sport;
  __be16 dport;
  __u32 rest;
}};

// @tc_egress: an ICMP error (types 3, 4, 5, 11, 12) about a translated
// flow, on its way to the client. The datagram it carries is the one
// the client's packet became -- to the backend -- so that datagram,
// reversed, is the reply tuple `fwl_svc_rev` holds (RFC 5508 § 4.2,
// as the masquerade reads an error). The datagram is given its
// frontend back as its destination, address and port, so the client's
// socket takes it -- fragmentation needed, port unreachable -- and the
// error itself the frontend as its source, as a reply has (whoever
// sent it: a backend or a router between; Linux's NAT does the same).
// A flow that left with another source port gets its own back in the
// datagram; a direct one (FWL_SVC_REV_DIRECT) only that, its error
// keeping the source it has. Anything else goes on untouched: no whole
// embedded header and 8 transport bytes, an embedded header with
// options or a fragment's, an error not sent to the datagram's own
// source, no reply tuple, or a hairpin's.
//
// Checksums: the outer header's for its source; the embedded header's
// for its destination, which absorbs that change exactly, so the ICMP
// checksum moves only for the embedded port. The embedded transport
// checksum is not touched: it covers a payload the error does not
// carry. All are plain replacements in a field (bpf_l3_csum_replace):
// ICMP has no pseudo-header.
static __always_inline int fwl_svc_err(struct __sk_buff *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return XDP_PASS;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) return XDP_PASS;
  if (ip->ihl != 5 || ip->protocol != IPPROTO_ICMP) return XDP_PASS;
  if (ip->frag_off & bpf_htons(0x3FFF)) return XDP_PASS;
  __u8 *ic = (void *)(ip + 1);
  if ((void *)(ic + 1) > data_end) return XDP_PASS;
  if (!FWL_ICMP_IS_ERROR(ic[0])) return XDP_PASS;
  __be32 out_src = ip->saddr;
  __be32 out_dst = ip->daddr;
  struct fwl_svc_inner in = {{}};
  if (bpf_skb_load_bytes(ctx, FWL_SVC_IN_IP, &in, sizeof(in)))
    return XDP_PASS;
  if (in.ip.ihl != 5 || (in.ip.frag_off & bpf_htons(0x1FFF)))
    return XDP_PASS;
  __u8 proto = in.ip.protocol;
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return XDP_PASS;
  if (in.ip.saddr != out_dst) return XDP_PASS;
  struct fwl_svc_flow rk = {{}};
  rk.saddr = in.ip.daddr;
  rk.daddr = in.ip.saddr;
  rk.sport = in.dport;
  rk.dport = in.sport;
  rk.proto = proto;
  struct fwl_svc_rev_val *rv = bpf_map_lookup_elem(&{rev_map}, &rk);
  if (!rv || (rv->flags & FWL_SVC_REV_HAIRPIN)) return XDP_PASS;
  // An error is about a flow, not of it: it refreshes nothing, and one
  // about a flow that has ended is left alone.
  struct fwl_svc_life *el = bpf_map_lookup_elem(&{life_map}, &rk);
  if (!fwl_svc_lives(proto, el, bpf_ktime_get_ns())) return XDP_PASS;
  __be16 cport = el ? el->cport : 0;
  __be32 addr = rv->addr;
  __be16 port = rv->port;
  __be32 be_ip = in.ip.daddr;
  __be16 be_port = in.dport;
  if ((!(rv->flags & FWL_SVC_REV_DIRECT) &&
       (bpf_l3_csum_replace(ctx, FWL_SVC_IN_CSUM, be_ip, addr,
                            sizeof(addr)) ||
        bpf_skb_store_bytes(ctx, FWL_SVC_IN_DADDR, &addr, sizeof(addr),
                            0) ||
        bpf_l3_csum_replace(ctx, FWL_SVC_ICSUM, be_port, port,
                            sizeof(port)) ||
        bpf_skb_store_bytes(ctx, FWL_SVC_IN_DPORT, &port, sizeof(port),
                            0) ||
        bpf_l3_csum_replace(ctx, FWL_SVC_IP_CSUM, out_src, addr,
                            sizeof(addr)) ||
        bpf_skb_store_bytes(ctx, FWL_SVC_SADDR, &addr, sizeof(addr),
                            0))) ||
      (cport &&
       (bpf_l3_csum_replace(ctx, FWL_SVC_ICSUM, in.sport, cport,
                            sizeof(cport)) ||
        bpf_skb_store_bytes(ctx, FWL_SVC_IN_SPORT, &cport, sizeof(cport),
                            0)))) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  fwl_svc_stat(FWL_SVC_STAT_REVERSED);
  return XDP_PASS;
}}

// @tc_egress: translate a reply back to the frontend its flow was
// addressed to, after the policy passed it. Every TC_ACT_OK of this
// program returns through here.
static __always_inline int fwl_svc_out(struct __sk_buff *ctx) {{
  struct fwl_svc_flow f = {{}};
  __u32 l4 = 0;
  __u8 proto = fwl_svc_parse(ctx, &f, &l4);
  if (!proto) return fwl_svc_err(ctx);
  struct fwl_svc_rev_val *rv = bpf_map_lookup_elem(&{rev_map}, &f);
  if (!rv || (rv->flags & FWL_SVC_REV_HAIRPIN)) return XDP_PASS;
  __u64 now = bpf_ktime_get_ns();
  struct fwl_svc_life *l = bpf_map_lookup_elem(&{life_map}, &f);
  if (!fwl_svc_lives(proto, l, now)) {{
    // The flow has ended; its reply tuple may be another flow's now.
    bpf_map_delete_elem(&{rev_map}, &f);
    bpf_map_delete_elem(&{life_map}, &f);
    return XDP_PASS;
  }}
  // A flow that left with another port is given its own back.
  __be16 cport = l ? l->cport : 0;
  fwl_svc_touch(&{life_map}, &f, l,
                fwl_svc_shows(proto, fwl_svc_tcp_flags(ctx, proto, l4), 1),
                now);
  __be32 addr = rv->addr;
  __be16 port = rv->port;
  if (fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_SADDR, f.saddr, addr,
                      FWL_SVC_SPORT, f.sport, port) ||
      (cport &&
       fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_DADDR, f.daddr, f.daddr,
                       FWL_SVC_DPORT, f.dport, cport))) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  fwl_svc_stat(FWL_SVC_STAT_REVERSED);
  return XDP_PASS;
}}

static __always_inline int fwl_svc_out_r(struct __sk_buff *ctx, int r) {{
  return r == XDP_PASS ? fwl_svc_out(ctx) : r;
}}
"""

SVC_XLATE_CALL = (
  "  {\n"
  "    int _svc = fwl_svc_xlate(ctx);\n"
  "    if (_svc != FWL_CONTINUE) return _svc;\n"
  "  }\n"
)

# The same in a zone with `dsr`: a packet whose option was read is the
# frontend's flow already given its backend, and goes on to the rules.
DSR_XLATE_CALL = (
  "  {\n"
  "    int _svc = fwl_dsr_in(ctx);\n"
  "    if (_svc == FWL_CONTINUE) _svc = fwl_svc_xlate(ctx);\n"
  "    else if (_svc == FWL_DSR_TAKEN) _svc = FWL_CONTINUE;\n"
  "    if (_svc != FWL_CONTINUE) return _svc;\n"
  "  }\n"
)


# --- Services over IPv6 (`services6 = <table>`) ------------------------
#
# The same translation for an IPv6 frontend, at the same two places,
# with maps of its own: a `kind = service6` frontend table, its `kind =
# backend6` backend table, the selection map `fd` derives from it
# (`fwl_svclb_<id>`, 20-byte slots), and the flow maps `fwl_svc6_fwd` /
# `fwl_svc6_rev`. They are compiled in only when a zone names
# `services6`, so an IPv4-only bundle is the bytes it always was --
# conntrack6 was added the same way. The IPv4 helpers (the hash mixer,
# the tally, the hairpin hand-back, the checksum folder) are shared:
# `services6` needs `services` in this version.
#
# What differs from IPv4, and why:
#
#   * the parse takes an untagged IPv6 frame whose next header is TCP or
#     UDP. A fragment, or any extension header, has another next header
#     and is left alone, as an IPv4 fragment is;
#   * there is no IP header checksum, and an address is four words: the
#     L4 checksum is fixed with one `bpf_csum_diff` over the 16 bytes
#     and `bpf_l4_csum_replace(.., 0, diff, BPF_F_PSEUDO_HDR)`, the
#     pattern that is right for CHECKSUM_PARTIAL (a pod's packets);
#   * the hash feeds each address as its four words (service_lb.py);
#   * a frontend with no backend answers ICMPv6 destination unreachable,
#     port unreachable (type 1, code 4) from the frontend, carrying the
#     refused packet's IPv6 header and first 8 transport bytes, which a
#     TCP or connected UDP socket reads as ECONNREFUSED.
SVC6_FWD_MAP = "fwl_svc6_fwd"
SVC6_REV_MAP = "fwl_svc6_rev"
# Inside the IPv6 translation of a `snat_remote` zone (the uplink, a
# NodePort): a backend that is not on this node -- no `fwl_ep_addr6`
# entry, so neither a pod here nor the node itself -- is marked, as the
# IPv4 translation marks one, and once the rules pass the packet it is
# given the zone's IPv6 address as its source and sent on by the FIB
# (`fwl_svc6_remote`), so the reply comes back through this node.
SVC6_REMOTE_MARK = """\
  {{
    struct fwl_ep_key6 k6 = {{}};
    __builtin_memcpy(k6.addr, be.ip, 16);
    if (!bpf_map_lookup_elem(&fwl_ep_addr6, &k6))
      ctx->cb[0] = FWL_SVC_CB_REMOTE;
  }}
"""

_SVC6_DECL_TEMPLATE = """\
// Services over IPv6. `include/f/services.h` holds the same layouts.
#define FWL_SVC6_SLOTS {slots}u

struct fwl_svc6_key {{
  __be32 vip[4];
  __be16 port;
  __u8 proto;
  __u8 pad;
}};

struct fwl_be6_key {{
  __u32 number;
  __be32 ip[4];
  __be16 port;
  __u16 pad;
}};

struct fwl_be6 {{
  __be32 ip[4];
  __be16 port;
  __u16 pad;
}};

struct fwl_svc6_lb {{
  __u32 count;
  __u32 pad;
  struct fwl_be6 slot[{slots}];
}};

struct fwl_svc6_flow {{
  __be32 saddr[4];
  __be32 daddr[4];
  __be16 sport;
  __be16 dport;
  __u8 proto;
  __u8 pad[3];
}};

struct fwl_svc6_fwd_val {{
  __be32 ip[4];
  __be16 port;
  __u16 pad;
  __u32 number;
}};

struct fwl_svc6_rev_val {{
  __be32 addr[4];
  __be16 port;
  __u8 flags;
  __u8 pad;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct fwl_svc6_key);
  __type(value, __u32);
  __uint(max_entries, {svc_max});
}} {svc_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct fwl_be6_key);
  __type(value, __u8);
  __uint(max_entries, {be_max});
}} {be_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, struct fwl_svc6_lb);
  __uint(max_entries, {svc_max});
}} {lb_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc6_flow);
  __type(value, struct fwl_svc6_fwd_val);
  __uint(max_entries, {flow_max});
}} {fwd_map} SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc6_flow);
  __type(value, struct fwl_svc6_rev_val);
  __uint(max_entries, {flow_max});
}} {rev_map} SEC(".maps");

// Each IPv6 reverse entry's lifetime, as `fwl_svc_life`'s.
struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc6_flow);
  __type(value, struct fwl_svc_life);
  __uint(max_entries, {flow_max});
}} {life_map} SEC(".maps");

// An IPv6 direct flow given another source port, as `fwl_svc_port`.
struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc6_flow);
  __type(value, struct fwl_svc_port_val);
  __uint(max_entries, {flow_max});
}} {port_map} SEC(".maps");
{origin_decl}{aff_decl}"""

# The IPv6 selection, shared by the per-packet translation and the
# socket programs as the IPv4 one is. Uses `fwl_svc_mix` from
# `_SVC_SELECT_TEMPLATE`, which every object with IPv6 Services also
# has.
_SVC6_SELECT_TEMPLATE = """\
static __always_inline int fwl_svc6_eq(const __be32 *a, const __be32 *b) {{
  return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}}

static __always_inline void fwl_svc6_cpy(__be32 *to, const __be32 *from) {{
  to[0] = from[0];
  to[1] = from[1];
  to[2] = from[2];
  to[3] = from[3];
}}

// fwl/fwl/service_lb.py flow_hash6: each address as its four words.
static __always_inline __u32 fwl_svc6_flow_hash(
    const struct fwl_svc6_flow *f, int affinity) {{
  __u32 h = 0x9E3779B9u;
  h = fwl_svc_mix(h ^ bpf_ntohl(f->saddr[0]));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->saddr[1]));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->saddr[2]));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->saddr[3]));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->daddr[0]));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->daddr[1]));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->daddr[2]));
  h = fwl_svc_mix(h ^ bpf_ntohl(f->daddr[3]));
  __u32 sport = affinity ? 0 : bpf_ntohs(f->sport);
  h = fwl_svc_mix(h ^ ((sport << 16) | bpf_ntohs(f->dport)));
  return fwl_svc_mix(h ^ f->proto);
}}

static __always_inline int fwl_svc6_alive(__u32 number, const __be32 *ip,
                                          __be16 port) {{
  struct fwl_be6_key bk = {{}};
  bk.number = number;
  fwl_svc6_cpy(bk.ip, ip);
  bk.port = port;
  return bpf_map_lookup_elem(&{be_map}, &bk) != 0;
}}

static __always_inline int fwl_svc6_select(const struct fwl_svc6_flow *f,
                                           __u32 number, int affinity,
                                           struct fwl_be6 *out) {{
  struct fwl_svc6_lb *lb = bpf_map_lookup_elem(&{lb_map}, &number);
  if (!lb || lb->count == 0) return -1;
  __u32 idx = fwl_svc6_flow_hash(f, affinity) % FWL_SVC6_SLOTS;
  asm volatile("" : "+r"(idx));
  if (idx >= FWL_SVC6_SLOTS) return -1;
  *out = lb->slot[idx];
  return (out->ip[0] | out->ip[1] | out->ip[2] | out->ip[3]) ? 0 : -1;
}}
"""

_SVC6_HELPERS_TEMPLATE = _SVC6_SELECT_TEMPLATE + """{aff_helpers}
// Untagged IPv6 whose upper-layer protocol is TCP or UDP, with no
// extension header or with a fragment header alone (`fwl_frag6`; a
// later fragment has its first fragment's ports): the one shape an IPv6
// frontend is translated in. The offset of the transport header in
// `*l4`, 0 for a later fragment.
static __always_inline __u8 fwl_svc6_parse(struct __sk_buff *ctx,
                                           struct fwl_svc6_flow *f,
                                           __u32 *l4) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return 0;
  if (eth->h_proto != bpf_htons(ETH_P_IPV6)) return 0;
  struct ipv6hdr *ip6 = (void *)(eth + 1);
  if ((void *)(ip6 + 1) > data_end) return 0;
  __u8 nh = 0;
  struct fwl_frag_l4 h = {{}};
  int off = fwl_frag6(ip6, data_end, &nh, &h);
  if (off < 0) return 0;
  if (nh != IPPROTO_TCP && nh != IPPROTO_UDP) return 0;
  __be16 ports[2];
  __builtin_memcpy(ports, h.b, 4);
  __builtin_memcpy(f->saddr, &ip6->saddr, 16);
  __builtin_memcpy(f->daddr, &ip6->daddr, 16);
  f->sport = ports[0];
  f->dport = ports[1];
  f->proto = nh;
  *l4 = off;
  return nh;
}}

#define FWL_SVC6_IP_OFF 14
#define FWL_SVC6_SADDR  (FWL_SVC6_IP_OFF + 8)
#define FWL_SVC6_DADDR  (FWL_SVC6_IP_OFF + 24)
// The ports, within the transport header.
#define FWL_SVC6_SPORT  0
#define FWL_SVC6_DPORT  2

// Rewrite one IPv6 address and its port, fixing the L4 checksum (the
// address through the pseudo-header, by its difference; the port
// plainly). The transport header is at `l4`; 0 is a later fragment,
// which has none, so only its address changes. There is no IP header
// checksum. Invalidates every packet pointer. 0, or -1 on a helper
// failure.
static __always_inline int fwl_svc6_rewrite(
    struct __sk_buff *ctx, __u8 proto, __u32 l4, __u32 addr_off,
    const __be32 *from_a, const __be32 *to_a, __u32 port_off,
    __be16 from_p, __be16 to_p) {{
  __u32 csum_off = l4 + (proto == IPPROTO_TCP ? 16 : 6);
  __u64 mangled = proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0;
  if (!fwl_svc6_eq(from_a, to_a)) {{
    __be32 from[4], to[4];
    fwl_svc6_cpy(from, from_a);
    fwl_svc6_cpy(to, to_a);
    __s64 diff = bpf_csum_diff(from, 16, to, 16, 0);
    if (diff < 0) return -1;
    if (l4 &&
        bpf_l4_csum_replace(ctx, csum_off, 0, (__u32)diff,
                            mangled | BPF_F_PSEUDO_HDR))
      return -1;
    if (bpf_skb_store_bytes(ctx, addr_off, to, 16, 0)) return -1;
  }}
  if (l4 && from_p != to_p) {{
    if (bpf_l4_csum_replace(ctx, csum_off, from_p, to_p,
                            mangled | sizeof(to_p)))
      return -1;
    if (bpf_skb_store_bytes(ctx, l4 + port_off, &to_p, sizeof(to_p), 0))
      return -1;
  }}
  return 0;
}}
"""

# The IPv6 translation's per-CPU slot (as `_SVC_REJECT`'s): the flow
# being translated, and the refusal.
SVC6_SCRATCH_MAP = "fwl_svc6_scratch"
_SVC6_SCRATCH = f"""\
struct fwl_svc6_scratch {{
  struct fwl_svc6_flow flow;
  __u8 reject[96];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct fwl_svc6_scratch);
  __uint(max_entries, 1);
}} {SVC6_SCRATCH_MAP} SEC(".maps");
"""

# A frontend with no backend: ICMPv6 destination unreachable, port
# unreachable (type 1, code 4) from the frontend, carrying the refused
# packet's IPv6 header and first 8 transport bytes, handed back into
# the pod as a hairpin is. 14 + 40 + 8 + 48 bytes. Emitted where a zone
# refuses, as `_SVC_REJECT`.
_SVC6_REJECT = f"""\
#define FWL_SVC6_REJECT_LEN (FWL_SVC6_IP_OFF + 40 + 8 + 48)
static __always_inline int fwl_svc6_reject(struct __sk_buff *ctx,
                                           const struct fwl_svc6_flow *f) {{
  __u32 slot = 0;
  struct fwl_svc6_scratch *sc =
      bpf_map_lookup_elem(&{SVC6_SCRATCH_MAP}, &slot);
  if (!sc) return XDP_DROP;
  // 40 bytes of IPv6 header, 8 of ICMPv6, 48 of the packet refused.
  __u8 *buf = sc->reject;
  __builtin_memset(buf, 0, sizeof(sc->reject));
  if (bpf_skb_load_bytes(ctx, FWL_SVC6_IP_OFF, buf + 48, 48))
    return XDP_DROP;
  __u8 macs[12];
  if (bpf_skb_load_bytes(ctx, 0, macs, sizeof(macs))) return XDP_DROP;
  if (bpf_skb_change_tail(ctx, FWL_SVC6_REJECT_LEN, 0)) return XDP_DROP;
  struct ipv6hdr *ip6 = (struct ipv6hdr *)buf;
  buf[0] = 0x60;
  ip6->payload_len = bpf_htons(8 + 48);
  ip6->nexthdr = IPPROTO_ICMPV6;
  ip6->hop_limit = 64;
  __builtin_memcpy(&ip6->saddr, f->daddr, 16);
  __builtin_memcpy(&ip6->daddr, f->saddr, 16);
  // Destination unreachable (1), port unreachable (4).
  buf[40] = 1;
  buf[41] = 4;
  // The checksum covers the pseudo-header -- both addresses, the
  // upper-layer length and the next header -- and the message.
  __be32 tail[2] = {{bpf_htonl(8 + 48), bpf_htonl(IPPROTO_ICMPV6)}};
  __s64 s = bpf_csum_diff(0, 0, (__be32 *)(buf + 8), 32, 0);
  if (s < 0) return XDP_DROP;
  s = bpf_csum_diff(0, 0, tail, sizeof(tail), (__u32)s);
  if (s < 0) return XDP_DROP;
  s = bpf_csum_diff(0, 0, (__be32 *)(buf + 40), 56, (__u32)s);
  if (s < 0) return XDP_DROP;
  __u32 c = (__u32)s;
  c = (c & 0xFFFF) + (c >> 16);
  c = (c & 0xFFFF) + (c >> 16);
  __u16 icsum = (__u16)~c;
  __builtin_memcpy(buf + 42, &icsum, sizeof(icsum));
  if (bpf_skb_store_bytes(ctx, FWL_SVC6_IP_OFF, buf, sizeof(sc->reject), 0))
    return XDP_DROP;
  __u8 swapped[12];
  __builtin_memcpy(swapped, macs + 6, 6);
  __builtin_memcpy(swapped + 6, macs, 6);
  if (bpf_skb_store_bytes(ctx, 0, swapped, sizeof(swapped), 0))
    return XDP_DROP;
  return bpf_redirect_peer(ctx->ifindex, 0);
}}
"""

_SVC6_XLATE_TEMPLATE = """\
{scratch}{ct_held}{reject}
// fwl_svc_free over IPv6.
static __always_inline int fwl_svc6_free(const struct fwl_svc6_flow *rk,
                                         __u64 now) {{
  if (bpf_map_lookup_elem(&{rev_map}, rk) &&
      fwl_svc_held(rk->proto, bpf_map_lookup_elem(&{life_map}, rk), now))
    return 0;
  return !fwl_svc6_ct_held(rk->daddr, rk->saddr, rk->dport, rk->sport,
                           rk->proto);
}}

// fwl_svc_pick over IPv6.
static __always_inline __be16 fwl_svc6_pick(const struct fwl_svc6_flow *f,
                                            struct fwl_svc6_flow *rk,
                                            __u64 now) {{
  __u32 h = fwl_svc6_flow_hash(f, 0);
  for (__u32 i = 0; i < FWL_SVC_PORT_TRIES; i++) {{
    rk->dport = fwl_svc_port_try(h, i);
    if (fwl_svc6_free(rk, now)) return rk->dport;
  }}
  return 0;
}}

// fwl_svc_keep over IPv6.
static __always_inline int fwl_svc6_keep(struct __sk_buff *ctx,
                                         const struct fwl_svc6_flow *f,
                                         __u32 l4,
                                         const struct fwl_svc6_flow *rk,
                                         struct fwl_svc_life *l, __u8 tcp,
                                         __u64 now) {{
  __u8 shows = fwl_svc_shows(f->proto, tcp, 0);
  if (l && !fwl_svc_syn(tcp) &&
      fwl_svc_live(f->proto, l->seen, l->state, now)) {{
    l->seen = now;
    fwl_svc_mark(l, shows);
  }} else {{
    struct fwl_svc6_rev_val rv = {{}};
    fwl_svc6_cpy(rv.addr, f->daddr);
    rv.port = f->dport;
    rv.flags = FWL_SVC_REV_DIRECT;
    struct fwl_svc_life nl = {{
      .seen = now, .state = shows, .cport = f->sport }};
    bpf_map_update_elem(&{rev_map}, rk, &rv, BPF_ANY);
    bpf_map_update_elem(&{life_map}, rk, &nl, BPF_ANY);
  }}
  if (fwl_svc6_rewrite(ctx, f->proto, l4, FWL_SVC6_SADDR, f->saddr,
                       f->saddr, FWL_SVC6_SPORT, f->sport, rk->dport)) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  return FWL_CONTINUE;
}}

// fwl_svc_direct over IPv6: a pod reaching an address and port directly
// on a tuple whose reply another IPv6 flow recorded.
static __always_inline int fwl_svc6_direct(struct __sk_buff *ctx,
                                           const struct fwl_svc6_flow *f,
                                           __u32 l4, __u8 tcp,
                                           __u64 now) {{
  int opens = f->proto != IPPROTO_TCP || fwl_svc_syn(tcp);
  struct fwl_svc6_flow rk = {{}};
  fwl_svc6_cpy(rk.saddr, f->daddr);
  fwl_svc6_cpy(rk.daddr, f->saddr);
  rk.sport = f->dport;
  rk.dport = f->sport;
  rk.proto = f->proto;
{move_kept}  if (!opens) return FWL_CONTINUE;
  struct fwl_svc6_rev_val *rv = bpf_map_lookup_elem(&{rev_map}, &rk);
  if (!rv || (rv->flags & FWL_SVC_REV_HAIRPIN)) return FWL_CONTINUE;
{move_new}  bpf_map_delete_elem(&{rev_map}, &rk);
  bpf_map_delete_elem(&{life_map}, &rk);
  return FWL_CONTINUE;
}}

// fwl_svc_keeps over IPv6.
static __always_inline int fwl_svc6_keeps(const struct fwl_svc6_flow *f,
                                          const __be32 *ip, __be16 port,
                                          __be16 moved, int alive,
                                          __u8 tcp, __u64 now) {{
  if (f->proto != IPPROTO_TCP) return alive;
  if (alive != fwl_svc_syn(tcp)) return alive;
  int hairpin = fwl_svc6_eq(ip, f->saddr);
  struct fwl_svc6_flow rk = {{}};
  fwl_svc6_cpy(rk.saddr, ip);
  fwl_svc6_cpy(rk.daddr, hairpin ? f->daddr : f->saddr);
  rk.sport = port;
  rk.dport = moved && !hairpin ? moved : f->sport;
  rk.proto = f->proto;
  struct fwl_svc6_rev_val *rv = bpf_map_lookup_elem(&{rev_map}, &rk);
  struct fwl_svc_life *l = rv ? bpf_map_lookup_elem(&{life_map}, &rk) : 0;
  if (alive)
    return !l || (!fwl_svc_closed(f->proto, l->state) &&
                  fwl_svc_live(f->proto, l->seen, l->state, now));
  return rv && fwl_svc6_eq(rv->addr, f->daddr) && rv->port == f->dport &&
         fwl_svc_lives(f->proto, l, now);
}}

// @tc_ingress: translate a packet to an IPv6 Service frontend, before
// the policy reads it. FWL_CONTINUE to go on to the rules (translated
// or not); a verdict otherwise.
static __always_inline int fwl_svc6_xlate(struct __sk_buff *ctx) {{
  // The flow, in the translation's per-CPU slot (_SVC6_SCRATCH).
  __u32 slot = 0;
  struct fwl_svc6_scratch *sc =
      bpf_map_lookup_elem(&fwl_svc6_scratch, &slot);
  if (!sc) return XDP_DROP;
  struct fwl_svc6_flow *f = &sc->flow;
  __builtin_memset(f, 0, sizeof(*f));
  __u32 l4 = 0;
  __u8 proto = fwl_svc6_parse(ctx, f, &l4);
  if (!proto) return FWL_CONTINUE;
  __u8 tcp = fwl_svc_tcp_flags(ctx, proto, l4);
  __u64 now = bpf_ktime_get_ns();

  // The reply of a pod that reached itself through its Service.
  struct fwl_svc6_rev_val *hr = bpf_map_lookup_elem(&{rev_map}, f);
  struct fwl_svc_life *hpl =
      hr ? bpf_map_lookup_elem(&{life_map}, f) : 0;
  if (hr && (hr->flags & FWL_SVC_REV_HAIRPIN) &&
      fwl_svc_lives(proto, hpl, now)) {{
    fwl_svc_touch(&{life_map}, f, hpl, fwl_svc_shows(proto, tcp, 1),
                  now);
    __be32 vip[4];
    fwl_svc6_cpy(vip, hr->addr);
    __be16 vport = hr->port;
    if (fwl_svc6_rewrite(ctx, proto, l4, FWL_SVC6_SADDR, f->saddr, vip,
                         FWL_SVC6_SPORT, f->sport, vport) ||
        fwl_svc6_rewrite(ctx, proto, l4, FWL_SVC6_DADDR, f->daddr, f->saddr,
                         FWL_SVC6_DPORT, f->dport, f->dport)) {{
      fwl_svc_stat(FWL_SVC_STAT_ERROR);
      return XDP_DROP;
    }}
    return fwl_svc_hairpin(ctx);
  }}

  struct fwl_svc6_key k = {{}};
  fwl_svc6_cpy(k.vip, f->daddr);
  k.port = f->dport;
  k.proto = proto;
  __u32 *sv = bpf_map_lookup_elem(&{svc_map}, &k);
  if (!sv) return fwl_svc6_direct(ctx, f, l4, tcp, now);
  __u32 number = *sv & FWL_SVC_NUMBER_MASK;
  int affinity = (*sv & FWL_SVC_AFFINITY) != 0;
{aff_front}{origin_check}
  // The backend this flow already has, if it keeps it.
  struct fwl_be6 be = {{}};
  int fresh = 1;
  __be16 moved = 0;
  struct fwl_svc6_fwd_val *fw = bpf_map_lookup_elem(&{fwd_map}, f);
  if (fw && fw->number == number &&
      fwl_svc6_keeps(f, fw->ip, fw->port, fw->pad,
                     fwl_svc6_alive(number, fw->ip, fw->port), tcp, now)) {{
    fwl_svc6_cpy(be.ip, fw->ip);
    be.port = fw->port;
    moved = fw->pad;
    fresh = 0;
{aff_touch}  }}
  if (fresh) {{
    if ({select}) {{
      fwl_svc_stat(FWL_SVC_STAT_NO_BACKEND);
      // A fragment is dropped: the refusal would carry the fragment
      // header and no ports, which names no socket.
      if (l4 != FWL_FRAG_V6_L4) return XDP_DROP;
      return {no_backend};
    }}
    fwl_svc_stat(FWL_SVC_STAT_SELECTED);
  }}
{remote_guard}
  // The reply's tuple, and the frontend it is translated back to; the
  // flow leaves from `out`, as IPv4's.
  int hairpin = fwl_svc6_eq(be.ip, f->saddr);
  __be16 out = hairpin || !moved ? f->sport : moved;
  __be16 cport = out == f->sport ? 0 : f->sport;
  struct fwl_svc6_flow rk = {{}};
  fwl_svc6_cpy(rk.saddr, be.ip);
  fwl_svc6_cpy(rk.daddr, hairpin ? f->daddr : f->saddr);
  rk.sport = be.port;
  rk.dport = out;
  rk.proto = proto;
  // As IPv4's: a live entry refreshed, a SYN or anything else anew.
  struct fwl_svc6_rev_val want = {{}};
  fwl_svc6_cpy(want.addr, f->daddr);
  want.port = f->dport;
  want.flags = hairpin ? FWL_SVC_REV_HAIRPIN : 0;
  __u8 shows = fwl_svc_shows(proto, tcp, 0);
  struct fwl_svc6_rev_val *have = bpf_map_lookup_elem(&{rev_map}, &rk);
  struct fwl_svc_life *hl =
      have ? bpf_map_lookup_elem(&{life_map}, &rk) : 0;
  int ours = have && fwl_svc6_eq(have->addr, want.addr) &&
             have->port == want.port && have->flags == want.flags &&
             (hl ? hl->cport : 0) == cport;
  if (ours && !fwl_svc_syn(tcp) && fwl_svc_lives(proto, hl, now)) {{
    fwl_svc_touch(&{life_map}, &rk, hl, shows, now);
  }} else {{
{move_service}    struct fwl_svc_life nl = {{
      .seen = now, .state = shows, .cport = cport }};
    bpf_map_update_elem(&{rev_map}, &rk, &want, BPF_ANY);
    bpf_map_update_elem(&{life_map}, &rk, &nl, BPF_ANY);
  }}
  __be16 nmoved = out == f->sport ? 0 : out;
  if (fresh || nmoved != moved) {{
    struct fwl_svc6_fwd_val nv = {{}};
    fwl_svc6_cpy(nv.ip, be.ip);
    nv.port = be.port;
    nv.pad = nmoved;
    nv.number = number;
    bpf_map_update_elem(&{fwd_map}, f, &nv, BPF_ANY);
  }}

  if (fwl_svc6_rewrite(ctx, proto, l4, FWL_SVC6_DADDR, f->daddr, be.ip,
                       FWL_SVC6_DPORT, f->dport, be.port) ||
      (out != f->sport &&
       fwl_svc6_rewrite(ctx, proto, l4, FWL_SVC6_SADDR, f->saddr, f->saddr,
                        FWL_SVC6_SPORT, f->sport, out))) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  fwl_svc_stat(FWL_SVC_STAT_TRANSLATED);
  if (hairpin) {{
    if (fwl_svc6_rewrite(ctx, proto, l4, FWL_SVC6_SADDR, f->saddr, f->daddr,
                         FWL_SVC6_SPORT, f->sport, f->sport)) {{
      fwl_svc_stat(FWL_SVC_STAT_ERROR);
      return XDP_DROP;
    }}
    return fwl_svc_hairpin(ctx);
  }}
  return FWL_CONTINUE;
}}
"""

_SVC6_OUT_TEMPLATE = """\
// @tc_egress: an IPv6 reply translated back to its frontend.
static __always_inline int fwl_svc6_out(struct __sk_buff *ctx) {{
  struct fwl_svc6_flow f = {{}};
  __u32 l4 = 0;
  __u8 proto = fwl_svc6_parse(ctx, &f, &l4);
  if (!proto) return XDP_PASS;
  struct fwl_svc6_rev_val *rv = bpf_map_lookup_elem(&{rev_map}, &f);
  if (!rv || (rv->flags & FWL_SVC_REV_HAIRPIN)) return XDP_PASS;
  __u64 now = bpf_ktime_get_ns();
  struct fwl_svc_life *l = bpf_map_lookup_elem(&{life_map}, &f);
  if (!fwl_svc_lives(proto, l, now)) {{
    bpf_map_delete_elem(&{rev_map}, &f);
    bpf_map_delete_elem(&{life_map}, &f);
    return XDP_PASS;
  }}
  __be16 cport = l ? l->cport : 0;
  fwl_svc_touch(&{life_map}, &f, l,
                fwl_svc_shows(proto, fwl_svc_tcp_flags(ctx, proto, l4), 1),
                now);
  __be32 addr[4];
  fwl_svc6_cpy(addr, rv->addr);
  __be16 port = rv->port;
  if (fwl_svc6_rewrite(ctx, proto, l4, FWL_SVC6_SADDR, f.saddr, addr,
                       FWL_SVC6_SPORT, f.sport, port) ||
      (cport &&
       fwl_svc6_rewrite(ctx, proto, l4, FWL_SVC6_DADDR, f.daddr, f.daddr,
                        FWL_SVC6_DPORT, f.dport, cport))) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  fwl_svc_stat(FWL_SVC_STAT_REVERSED);
  return XDP_PASS;
}}

// Both families' reverse: every pass of a zone with IPv6 Services.
static __always_inline int fwl_svc_out46(struct __sk_buff *ctx) {{
  int r = fwl_svc_out(ctx);
  if (r != XDP_PASS) return r;
  return fwl_svc6_out(ctx);
}}

static __always_inline int fwl_svc_out46_r(struct __sk_buff *ctx, int r) {{
  return r == XDP_PASS ? fwl_svc_out46(ctx) : r;
}}
"""

SVC6_XLATE_CALL = (
  "  {\n"
  "    int _svc6 = fwl_svc6_xlate(ctx);\n"
  "    if (_svc6 != FWL_CONTINUE) return _svc6;\n"
  "  }\n"
)


def _svc6_format(e: ast.EndpointsDecl,
                 decls: dict[str, ast.TableDecl], ct: bool = False,
                 accel: bool = False) -> dict:
  """The substitutions of the IPv6 Services templates for zone `e`;
  `ct`, the object keeps IPv6 conntrack (`conntrack6`); `accel`, as
  `_svc_format`'s."""
  svc_decl = decls[e.services6.resolved]
  be_decl = decls[e.backends6.resolved]
  names = MapNames()
  return {
    "slots": svc_decl.slots,
    "svc_max": svc_decl.max_entries,
    "be_max": be_decl.max_entries,
    "flow_max": SVC_FLOW_MAX,
    "svc_map": names.table(e.services6.table_id),
    "be_map": names.table(e.backends6.table_id),
    "lb_map": svc_lb_map(e.services6.table_id),
    "fwd_map": SVC6_FWD_MAP,
    "rev_map": SVC6_REV_MAP,
    "life_map": SVC6_LIFE_MAP,
    "port_map": SVC6_PORT_MAP,
    **_svc_move_format(e, ct, v6=True, accel=accel),
    "remote_guard": SVC6_REMOTE_MARK if e.snat_remote else "",
    "no_backend": ("XDP_DROP" if e.snat_remote
                   else "fwl_svc6_reject(ctx, f)"),
    "scratch": _SVC6_SCRATCH,
    "reject": "" if e.snat_remote else _SVC6_REJECT,
    **_svc_origin_format(e.origins6, decls, v6=True),
    **_svc_affinity_format(
      e.affinity6, decls, v6=True,
      declared=e.affinity.name if e.affinity is not None else ""),
  }


def _emit_services6(
  e: ast.EndpointsDecl, decls: dict[str, ast.TableDecl], hook: str,
  pinned: bool, ct: bool = False, accel: bool = False,
) -> tuple[str, str]:
  """(map declarations, helpers) of the IPv6 translation, for a tc
  object of a zone with `services6`; appended after the IPv4 ones.
  `ct`: the object keeps `conntrack6`; `accel`: as `_svc_format`'s."""
  fmt = _svc6_format(e, decls, ct, accel)
  decl = _maybe_pin(_SVC6_DECL_TEMPLATE.format(**fmt), pinned)
  helpers = _SVC6_HELPERS_TEMPLATE.format(**fmt)
  if hook == ast.HOOK_TC_INGRESS:
    helpers += _SVC6_XLATE_TEMPLATE.format(**fmt)
  else:
    helpers += _SVC6_OUT_TEMPLATE.format(**fmt)
  return decl, helpers


def _route_through_svc_out46(text: str) -> str:
  """Every pass of a @tc_egress body, through both families' reverse."""
  text = text.replace("return XDP_PASS;", "return fwl_svc_out46(ctx);")
  return text.replace("return _r;", "return fwl_svc_out46_r(ctx, _r);")


def service_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_svc_stats`, read off the emitted #defines."""
  return {
    int(n): name.lower() for name, n in re.findall(
      r"#define FWL_SVC_STAT_(\w+)\s+(\d+)", c_source)
    if name != "SLOTS"
  }


def _emit_services(
  e: ast.EndpointsDecl, decls: dict[str, ast.TableDecl], hook: str,
  pinned: bool, ct: bool = False, accel: bool = False,
) -> tuple[str, str]:
  """(map declarations, helpers) for a tc object of a Services zone.
  `ct`: the object keeps IPv4 conntrack; `accel`: the source is the XDP
  NodePort object's (`_svc_format`)."""
  fmt = _svc_format(e, decls, ct, accel)
  decl = _maybe_pin(_SVC_DECL_TEMPLATE.format(**fmt), pinned)
  if e.dsr is not None and hook == ast.HOOK_TC_INGRESS:
    decl += _maybe_pin(_DSR_DECL, pinned)
  helpers = _SVC_HELPERS_TEMPLATE.format(**fmt)
  if hook == ast.HOOK_TC_INGRESS:
    helpers += _SVC_XLATE_TEMPLATE.format(**fmt)
    if e.dsr is not None:
      helpers += _DSR_IN_TEMPLATE.format(**fmt)
  else:
    helpers += _SVC_OUT_TEMPLATE.format(**fmt)
  return decl, helpers


# A 4-tuple two flows would share (FWL_V04_SPEC.md § Services): what a
# zone that moves flows -- every Services zone but a `snat_remote` one --
# adds to `fwl_svc_direct` and to the frontend's translation. Formatted
# with the map names, then put into the templates as they are.
#
# A direct flow given another port before keeps it while its entry holds
# the tuple, and for every packet that opens nothing; an opening packet
# on an entry that has ended forgets it and is decided anew.
_SVC_MOVE_KEPT = """\
  struct fwl_svc_port_val *pv = bpf_map_lookup_elem(&{port_map}, f);
  if (pv) {{
    rk.dport = pv->port;
    struct fwl_svc_rev_val *mv = bpf_map_lookup_elem(&{rev_map}, &rk);
    struct fwl_svc_life *ml =
        mv ? bpf_map_lookup_elem(&{life_map}, &rk) : 0;
    int mine = mv && ml && (mv->flags & FWL_SVC_REV_DIRECT) &&
               mv->addr == f->daddr && mv->port == f->dport &&
               ml->cport == f->sport;
    if (!opens || (mine && fwl_svc_held(f->proto, ml, now)))
      return fwl_svc_keep(ctx, f, l4, &rk, mine ? ml : 0, tcp, now);
    bpf_map_delete_elem(&{port_map}, f);
    if (mine) {{
      bpf_map_delete_elem(&{rev_map}, &rk);
      bpf_map_delete_elem(&{life_map}, &rk);
    }}
    rk.dport = f->sport;
  }}
"""

# A direct flow that opens on a tuple a live flow holds: another port.
_SVC_MOVE_NEW = """\
  if (fwl_svc_held(f->proto, bpf_map_lookup_elem(&{life_map}, &rk), now)) {{
    if (fwl_svc_pick(f, &rk, now)) {{
      struct fwl_svc_port_val np = {{ .port = rk.dport, .pad = 0 }};
      bpf_map_update_elem(&{port_map}, f, &np, BPF_ANY);
      fwl_svc_stat(FWL_SVC_STAT_MOVED);
      return fwl_svc_keep(ctx, f, l4, &rk, 0, tcp, now);
    }}
    fwl_svc_stat(FWL_SVC_STAT_CLASH);
    rk.dport = f->sport;
  }}
"""

# A frontend's flow that opens on a tuple another live flow holds -- a
# recorded one, or with no entry at all and a backend just chosen, a
# direct one the node's conntrack has -- leaves with another port.
_SVC_MOVE_SERVICE = """\
    if (!hairpin && (proto != IPPROTO_TCP || fwl_svc_syn(tcp))) {{
      struct fwl_svc_flow t = {{}};
      t.saddr = f.saddr;
      t.daddr = be.ip;
      t.sport = out;
      t.dport = be.port;
      t.proto = proto;
      if (have ? !ours && fwl_svc_held(proto, hl, now)
               : fresh && fwl_svc_ct_held(&t)) {{
        if (fwl_svc_pick(&f, &rk, now)) {{
          out = rk.dport;
          cport = f.sport;
          fwl_svc_stat(FWL_SVC_STAT_MOVED);
        }} else {{
          rk.dport = out;
          fwl_svc_stat(FWL_SVC_STAT_CLASH);
        }}
      }}
    }}
"""

# Whether the node's conntrack holds a flow on `t` -- the client to the
# backend, as it would leave -- that has not closed: a direct flow no
# reverse entry names. Read only where the object declares the map
# (it reads conntrack state); otherwise nothing is known of direct flows
# and the answer is no.
_SVC_CT_HELD = """\
// Whether the node's conntrack holds a flow on `t` -- the client to the
// backend, as it would leave -- that has not closed (both FINs, or a
// reset): a direct flow no reverse entry names.
static __always_inline int fwl_svc_ct_held(const struct fwl_svc_flow *t) {{
  struct fwl_conn_key ck = {{
    .src_addr = t->saddr, .dst_addr = t->daddr,
    .src_port = bpf_ntohs(t->sport), .dst_port = bpf_ntohs(t->dport),
    .proto = t->proto }};
  struct fwl_conn_value *cv = bpf_map_lookup_elem(&conntrack, &ck);
  if (!cv) return 0;
  return t->proto != IPPROTO_TCP ||
         !((cv->state & {reset:#04x}) ||
           (cv->state & {fins:#04x}) == {fins:#04x});
}}

// Whether that flow is a TCP connection its opener has gone on with past
// its SYN (`opening` cleared): an established connection, never a
// Service flow's own SYN sent again.
static __always_inline int fwl_svc_ct_opened(const struct fwl_svc_flow *t) {{
  struct fwl_conn_key ck = {{
    .src_addr = t->saddr, .dst_addr = t->daddr,
    .src_port = bpf_ntohs(t->sport), .dst_port = bpf_ntohs(t->dport),
    .proto = t->proto }};
  struct fwl_conn_value *cv = bpf_map_lookup_elem(&conntrack, &ck);
  return cv && t->proto == IPPROTO_TCP && !(cv->state & {opening:#04x});
}}
"""

_SVC_CT_NONE = """\
// This object keeps no conntrack: no direct flow is known.
static __always_inline int fwl_svc_ct_held(const struct fwl_svc_flow *t) {{
  return 0;
}}

static __always_inline int fwl_svc_ct_opened(const struct fwl_svc_flow *t) {{
  return 0;
}}
"""


# The same for IPv6, over `fwl_svc6_port` and `conntrack6`.
_SVC6_MOVE_KEPT = """\
  struct fwl_svc_port_val *pv = bpf_map_lookup_elem(&{port_map}, f);
  if (pv) {{
    rk.dport = pv->port;
    struct fwl_svc6_rev_val *mv = bpf_map_lookup_elem(&{rev_map}, &rk);
    struct fwl_svc_life *ml =
        mv ? bpf_map_lookup_elem(&{life_map}, &rk) : 0;
    int mine = mv && ml && (mv->flags & FWL_SVC_REV_DIRECT) &&
               fwl_svc6_eq(mv->addr, f->daddr) && mv->port == f->dport &&
               ml->cport == f->sport;
    if (!opens || (mine && fwl_svc_held(f->proto, ml, now)))
      return fwl_svc6_keep(ctx, f, l4, &rk, mine ? ml : 0, tcp, now);
    bpf_map_delete_elem(&{port_map}, f);
    if (mine) {{
      bpf_map_delete_elem(&{rev_map}, &rk);
      bpf_map_delete_elem(&{life_map}, &rk);
    }}
    rk.dport = f->sport;
  }}
"""

_SVC6_MOVE_NEW = """\
  if (fwl_svc_held(f->proto, bpf_map_lookup_elem(&{life_map}, &rk), now)) {{
    if (fwl_svc6_pick(f, &rk, now)) {{
      struct fwl_svc_port_val np = {{ .port = rk.dport, .pad = 0 }};
      bpf_map_update_elem(&{port_map}, f, &np, BPF_ANY);
      fwl_svc_stat(FWL_SVC_STAT_MOVED);
      return fwl_svc6_keep(ctx, f, l4, &rk, 0, tcp, now);
    }}
    fwl_svc_stat(FWL_SVC_STAT_CLASH);
    rk.dport = f->sport;
  }}
"""

_SVC6_MOVE_SERVICE = """\
    if (!hairpin && (proto != IPPROTO_TCP || fwl_svc_syn(tcp))) {{
      if (have ? !ours && fwl_svc_held(proto, hl, now)
               : fresh && fwl_svc6_ct_held(f->saddr, be.ip, out, be.port,
                                           proto)) {{
        if (fwl_svc6_pick(f, &rk, now)) {{
          out = rk.dport;
          cport = f->sport;
          fwl_svc_stat(FWL_SVC_STAT_MOVED);
        }} else {{
          rk.dport = out;
          fwl_svc_stat(FWL_SVC_STAT_CLASH);
        }}
      }}
    }}
"""

_SVC6_CT_HELD = """\
// fwl_svc_ct_held over conntrack6: the flow from `c` port `cp` to `b`
// port `bp`, as it would leave.
static __always_inline int fwl_svc6_ct_held(const __be32 *c, const __be32 *b,
                                            __be16 cp, __be16 bp,
                                            __u8 proto) {{
  struct fwl_conn_key6 ck = {{}};
  __builtin_memcpy(ck.src_addr, c, 16);
  __builtin_memcpy(ck.dst_addr, b, 16);
  ck.src_port = bpf_ntohs(cp);
  ck.dst_port = bpf_ntohs(bp);
  ck.proto = proto;
  struct fwl_conn_value *cv = bpf_map_lookup_elem(&conntrack6, &ck);
  if (!cv) return 0;
  return proto != IPPROTO_TCP ||
         !((cv->state & {reset:#04x}) ||
           (cv->state & {fins:#04x}) == {fins:#04x});
}}

// fwl_svc_ct_opened over conntrack6.
static __always_inline int fwl_svc6_ct_opened(const __be32 *c,
                                              const __be32 *b, __be16 cp,
                                              __be16 bp, __u8 proto) {{
  struct fwl_conn_key6 ck = {{}};
  __builtin_memcpy(ck.src_addr, c, 16);
  __builtin_memcpy(ck.dst_addr, b, 16);
  ck.src_port = bpf_ntohs(cp);
  ck.dst_port = bpf_ntohs(bp);
  ck.proto = proto;
  struct fwl_conn_value *cv = bpf_map_lookup_elem(&conntrack6, &ck);
  return cv && proto == IPPROTO_TCP && !(cv->state & {opening:#04x});
}}
"""

# What a `snat_remote` zone (the uplink), which moves nothing, does
# instead where a 4-tuple would be shared at this node: an address `fd`
# recorded for it (`fwl_ep_addr4`/`6`: the node's own, its pods'), the
# same connection twice to the socket there. The flow that holds the
# tuple keeps it, and the opening packet of the newer one is dropped and
# counted `clash`, as netfilter refuses a conntrack entry whose reply
# tuple another holds. Otherwise the newer SYN would meet the older
# connection's socket, whose challenge ACK the client's newer socket
# answers with a reset that ends the older connection; and the older
# flow's reverse entry would be gone or another's, its replies no longer
# given its frontend. A flow passing through to another address still
# takes the tuple: its replies may never come back through this node.
#
# A direct flow that opens on a tuple a live Service flow holds.
_SVC_HOLD_NEW = """\
  if (bpf_map_lookup_elem(&fwl_ep_addr4, &f->daddr) &&
      fwl_svc_held(f->proto, bpf_map_lookup_elem(&{life_map}, &rk), now)) {{
    fwl_svc_stat(FWL_SVC_STAT_CLASH);
    return XDP_DROP;
  }}
"""

# A Service flow to a backend here that opens on a tuple another live
# flow holds: another frontend's recorded one, or, with no entry, a
# direct one -- one the node's conntrack has, where the object reads
# it, or, for a backend at the node's own address (an address `fd`
# recorded for this zone: the node's, a hostNetwork pod's), a TCP socket
# of the node's that owns the tuple (`fwl_svc_sk_held`), which needs no
# conntrack. Held is any that has not closed for a backend just chosen;
# for a backend the flow kept (its `fwl_svc_fwd` entry outlived its
# reverse entry, which a direct flow took once the flow ended), one
# established past its SYN, as the flow's own SYN sent again never is.
_SVC_HOLD_SERVICE = """\
    struct fwl_ep_addr *hep = 0;
    if (!hairpin && (proto != IPPROTO_TCP || fwl_svc_syn(tcp)))
      hep = bpf_map_lookup_elem(&fwl_ep_addr4, &be.ip);
    if (hep) {{
      struct fwl_svc_flow t = {{}};
      t.saddr = f.saddr;
      t.daddr = be.ip;
      t.sport = out;
      t.dport = be.port;
      t.proto = proto;
      if (have ? !ours && fwl_svc_held(proto, hl, now)
               : (fwl_svc_ct_held(&t) &&
                  (fresh || fwl_svc_ct_opened(&t))){sk_held}) {{
        fwl_svc_stat(FWL_SVC_STAT_CLASH);
        return XDP_DROP;
      }}
    }}
"""

_SVC6_HOLD_NEW = """\
  {{
    struct fwl_ep_key6 hk6 = {{}};
    __builtin_memcpy(hk6.addr, f->daddr, 16);
    if (bpf_map_lookup_elem(&fwl_ep_addr6, &hk6) &&
        fwl_svc_held(f->proto, bpf_map_lookup_elem(&{life_map}, &rk),
                     now)) {{
      fwl_svc_stat(FWL_SVC_STAT_CLASH);
      return XDP_DROP;
    }}
  }}
"""

_SVC6_HOLD_SERVICE = """\
    if (!hairpin && (proto != IPPROTO_TCP || fwl_svc_syn(tcp))) {{
      struct fwl_ep_key6 hk6 = {{}};
      __builtin_memcpy(hk6.addr, be.ip, 16);
      struct fwl_ep_addr *hep = bpf_map_lookup_elem(&fwl_ep_addr6, &hk6);
      if (hep &&
          (have ? !ours && fwl_svc_held(proto, hl, now)
                : (fwl_svc6_ct_held(f->saddr, be.ip, out, be.port, proto) &&
                   (fresh || fwl_svc6_ct_opened(f->saddr, be.ip, out,
                                                be.port, proto))){sk_held})) {{
        fwl_svc_stat(FWL_SVC_STAT_CLASH);
        return XDP_DROP;
      }}
    }}
"""

# Whether a TCP socket of the node's own network namespace owns 4-tuple
# `t` (the client to the backend, as it would arrive): a direct
# connection to the node's own address, which a `snat_remote` zone knows
# of without conntrack. `bpf_skc_lookup_tcp` finds an established socket,
# a request socket (a connection the node is still answering) or a
# TIME_WAIT one, and with none of them, a listener at the address and
# port (Linux 5.2, tc and XDP alike). A listener owns no 4-tuple, a
# TIME_WAIT socket takes a new SYN itself, and one past both FINs is
# over; every other state holds the tuple while its connection lives
# (`fresh`, a backend just chosen), or, for a backend the flow kept, the
# states past the opening (as `fwl_svc_ct_opened`).
_SVC_SK_STATES = """\
#ifndef FWL_SVC_SK_HELD
#define FWL_SVC_SK_OPENED                                          \\
  ((1u << BPF_TCP_ESTABLISHED) | (1u << BPF_TCP_FIN_WAIT1) |       \\
   (1u << BPF_TCP_FIN_WAIT2) | (1u << BPF_TCP_CLOSE_WAIT))
#define FWL_SVC_SK_HELD                                            \\
  (FWL_SVC_SK_OPENED | (1u << BPF_TCP_SYN_SENT) |                  \\
   (1u << BPF_TCP_SYN_RECV) | (1u << BPF_TCP_NEW_SYN_RECV))

// Whether a socket in TCP state `state` holds its 4-tuple against a new
// flow's SYN: `fresh`, any state of a live connection; else past its SYN.
static __always_inline int fwl_svc_sk_state(__u32 state, int fresh) {{
  return state < 32 &&
         (((fresh ? FWL_SVC_SK_HELD : FWL_SVC_SK_OPENED) >> state) & 1);
}}
#endif
"""

_SVC_SK_HELD = _SVC_SK_STATES + """\
// Whether a TCP socket of the node's owns `t`, the client to the
// backend as it would arrive (see FWL_SVC_SK_HELD).
static __always_inline int fwl_svc_sk_held(struct __sk_buff *ctx,
                                           const struct fwl_svc_flow *t,
                                           int fresh) {{
  struct bpf_sock_tuple st = {{}};
  st.ipv4.saddr = t->saddr;
  st.ipv4.daddr = t->daddr;
  st.ipv4.sport = t->sport;
  st.ipv4.dport = t->dport;
  struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &st, sizeof(st.ipv4),
                                           BPF_F_CURRENT_NETNS, 0);
  if (!sk) return 0;
  __u32 state = sk->state;
  bpf_sk_release(sk);
  return fwl_svc_sk_state(state, fresh);
}}
"""

_SVC6_SK_HELD = _SVC_SK_STATES + """\
// fwl_svc_sk_held for IPv6: client `c` port `cp` to backend `b` port
// `bp`.
static __always_inline int fwl_svc6_sk_held(struct __sk_buff *ctx,
                                            const __be32 *c,
                                            const __be32 *b, __be16 cp,
                                            __be16 bp, int fresh) {{
  struct bpf_sock_tuple st = {{}};
  __builtin_memcpy(st.ipv6.saddr, c, 16);
  __builtin_memcpy(st.ipv6.daddr, b, 16);
  st.ipv6.sport = cp;
  st.ipv6.dport = bp;
  struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &st, sizeof(st.ipv6),
                                           BPF_F_CURRENT_NETNS, 0);
  if (!sk) return 0;
  __u32 state = sk->state;
  bpf_sk_release(sk);
  return fwl_svc_sk_state(state, fresh);
}}
"""

# The socket lookup's clause of the three tests above, for a backend at
# the node's own address: the tc objects' alone. The XDP NodePort object
# (`accel`) takes no flow to a local backend -- it leaves every one to
# tc -- so it would carry the lookup and never run it.
_SVC_SK_CLAUSE = """ ||
                 (proto == IPPROTO_TCP && hep->zone == 0x{zone_id:08X}u &&
                  fwl_svc_sk_held(ctx, &t, fresh))"""
_SVC6_SK_CLAUSE = """ ||
                  (proto == IPPROTO_TCP && hep->zone == 0x{zone_id:08X}u &&
                   fwl_svc6_sk_held(ctx, f->saddr, be.ip, out, be.port,
                                    fresh))"""
_DSR_SK_CLAUSE = """ ||
               (proto == IPPROTO_TCP && dep &&
                dep->zone == 0x{zone_id:08X}u &&
                fwl_svc_sk_held(ctx, &t, 1))"""

_SVC6_CT_NONE = """\
// This object keeps no IPv6 conntrack: no direct flow is known.
static __always_inline int fwl_svc6_ct_held(const __be32 *c, const __be32 *b,
                                            __be16 cp, __be16 bp,
                                            __u8 proto) {{
  return 0;
}}

static __always_inline int fwl_svc6_ct_opened(const __be32 *c,
                                              const __be32 *b, __be16 cp,
                                              __be16 bp, __u8 proto) {{
  return 0;
}}
"""


def _svc_move_format(e: ast.EndpointsDecl, ct: bool, v6: bool,
                     accel: bool = False) -> dict:
  """`ct_held`, `move_kept`, `move_new` and `move_service` for zone
  `e`'s IPv4 templates (`v6` False) or IPv6 ones: empty moves in a
  `snat_remote` zone; the conntrack read only where `ct`, the object
  keeping the family's conntrack; the node's sockets looked up except
  in the XDP NodePort object (`accel`, `_SVC_SK_CLAUSE`)."""
  zone_id = log_abi.zone_id(e.name)
  clause = _SVC6_SK_CLAUSE if v6 else _SVC_SK_CLAUSE
  names = {
    "port_map": SVC6_PORT_MAP if v6 else SVC_PORT_MAP,
    "rev_map": SVC6_REV_MAP if v6 else SVC_REV_MAP,
    "life_map": SVC6_LIFE_MAP if v6 else SVC_LIFE_MAP,
    "zone_id": zone_id,
    "sk_held": "" if accel else clause.format(zone_id=zone_id),
  }
  fins = CT_FIN_FORWARD | CT_FIN_REVERSE
  if v6:
    held = (_SVC6_CT_HELD.format(reset=CT_RESET, fins=fins,
                                 opening=CT_OPENING) if ct
            else _SVC6_CT_NONE.format())
    kept, new, service = _SVC6_MOVE_KEPT, _SVC6_MOVE_NEW, _SVC6_MOVE_SERVICE
  else:
    held = (_SVC_CT_HELD.format(reset=CT_RESET, fins=fins,
                                opening=CT_OPENING) if ct
            else _SVC_CT_NONE.format())
    kept, new, service = _SVC_MOVE_KEPT, _SVC_MOVE_NEW, _SVC_MOVE_SERVICE
  if e.snat_remote:
    hold_new, hold_service = ((_SVC6_HOLD_NEW, _SVC6_HOLD_SERVICE) if v6
                              else (_SVC_HOLD_NEW, _SVC_HOLD_SERVICE))
    if not accel:
      held += (_SVC6_SK_HELD if v6 else _SVC_SK_HELD).format()
    return {"ct_held": held, "move_kept": "",
            "move_new": hold_new.format(**names),
            "move_service": hold_service.format(**names)}
  return {"ct_held": held, "move_kept": kept.format(**names),
          "move_new": new.format(**names),
          "move_service": service.format(**names)}


def _svc_format(e: ast.EndpointsDecl,
                decls: dict[str, ast.TableDecl], ct: bool = False,
                accel: bool = False) -> dict:
  """The substitutions of the Services templates for zone `e`; `ct`, the
  object keeps IPv4 conntrack, which a flow's move reads; `accel`, the
  zone's XDP NodePort object, which looks no socket up."""
  svc_decl = decls[e.services.resolved]
  be_decl = decls[e.backends.resolved]
  names = MapNames()
  return {
    "slots": svc_decl.slots,
    "svc_max": svc_decl.max_entries,
    "be_max": be_decl.max_entries,
    "flow_max": SVC_FLOW_MAX,
    "svc_map": names.table(e.services.table_id),
    "be_map": names.table(e.backends.table_id),
    "lb_map": svc_lb_map(e.services.table_id),
    "fwd_map": SVC_FWD_MAP,
    "rev_map": SVC_REV_MAP,
    "life_map": SVC_LIFE_MAP,
    "port_map": SVC_PORT_MAP,
    "stats_map": SVC_STATS_MAP,
    **_svc_move_format(e, ct, v6=False, accel=accel),
    "remote_reset": SVC_CB_RESET if e.snat_remote else "",
    "remote_mark": (SVC_REMOTE_MARK + (SVC_DSR_MARK if e.dsr else "")
                    if e.snat_remote else ""),
    "dsr_direct": SVC_DSR_DIRECT if e.dsr is not None else "",
    # The zone's own addresses are the node's: `fwl_dsr_in` looks a
    # socket up there only.
    "zone_id": log_abi.zone_id(e.name),
    "dsr_sk_held": ("" if accel else
                    _DSR_SK_CLAUSE.format(zone_id=log_abi.zone_id(e.name))),
    # A pod is refused with ICMP, handed back into it. The uplink (a
    # NodePort, `snat_remote`) still drops: there is no peer to hand a
    # frame to, and sending one out would meet the uplink's egress.
    "no_backend": ("XDP_DROP" if e.snat_remote
                   else "fwl_svc_reject(ctx, &f)"),
    "reject": "" if e.snat_remote else _SVC_REJECT,
    "stat_slots": _svc_stat_slots(decls),
    **_svc_origin_format(e.origins, decls, v6=False),
    **_svc_affinity_format(e.affinity, decls, v6=False),
  }


# --- Origins: a frontend's sources classified (`origins = <table>`) ---
#
# A frontend table may name an origin table (`kind = origin`, `origin6`
# for `service6`), an LPM trie keyed by a service number and a source
# prefix -- `{__u32 prefixlen; __u32 number; address}`, the number's 32
# bits always matched -- and valued with a service number. A frontend
# whose value carries `+origins` is translated only for a source some
# prefix of its number covers, and to the backends of the number the
# longest one gives; any other source is dropped (`filtered`). That is
# kube-proxy's firewall and its short circuit in one lookup: a
# LoadBalancer's `loadBalancerSourceRanges` are the prefixes there
# are, and `externalTrafficPolicy: Local` maps the cluster's own
# sources to the number of every backend and the rest to the number of
# this node's. A frontend without the flag never reads the table, and
# a policy whose frontend tables name no origins emits exactly what it
# did before origins existed: both are held to that byte for byte.
SVC_ORIGINS_FLAG = 0x40000000

# `filtered` is counted only where a frontend names origins, but its
# slot is always there: `fd` names the slots by position, and `moved`
# and `clash` (a flow given another source port, and one that found
# none free) follow it in every bundle.
_SVC_STAT_SLOTS = """\
#define FWL_SVC_STAT_FILTERED   6
#define FWL_SVC_STAT_MOVED      7
#define FWL_SVC_STAT_CLASH      8
#define FWL_SVC_STAT_SLOTS      9
"""
_SVC_STAT_SLOTS_ORIGINS = _SVC_STAT_SLOTS + """\
#define FWL_SVC_ORIGINS 0x40000000u
"""

_SVC_ORIGIN_DECL = """
struct fwl_svc_origin_key {{
  __u32 prefixlen;
  __u32 number;
  __be32 addr;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct fwl_svc_origin_key);
  __type(value, __u32);
  __uint(max_entries, {origin_max});
  __uint(map_flags, BPF_F_NO_PREALLOC);
}} {origin_map} SEC(".maps");
"""

_SVC6_ORIGIN_DECL = """
struct fwl_svc6_origin_key {{
  __u32 prefixlen;
  __u32 number;
  __be32 addr[4];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct fwl_svc6_origin_key);
  __type(value, __u32);
  __uint(max_entries, {origin_max});
  __uint(map_flags, BPF_F_NO_PREALLOC);
}} {origin_map} SEC(".maps");
"""

_SVC_ORIGIN_CHECK = """\
  // Origins: the source decides. One no prefix of this number covers
  // is refused; a covered one reaches the backends of the number its
  // longest prefix gives.
  if (*sv & FWL_SVC_ORIGINS) {{
    struct fwl_svc_origin_key ok = {{
      .prefixlen = 64, .number = number, .addr = f.saddr }};
    __u32 *on = bpf_map_lookup_elem(&{origin_map}, &ok);
    if (!on) {{
      fwl_svc_stat(FWL_SVC_STAT_FILTERED);
      return XDP_DROP;
    }}
    number = *on & FWL_SVC_NUMBER_MASK;
  }}
"""

_SVC6_ORIGIN_CHECK = """\
  // Origins, as for IPv4 (fwl_svc_xlate).
  if (*sv & FWL_SVC_ORIGINS) {{
    struct fwl_svc6_origin_key ok = {{}};
    ok.prefixlen = 160;
    ok.number = number;
    fwl_svc6_cpy(ok.addr, f->saddr);
    __u32 *on = bpf_map_lookup_elem(&{origin_map}, &ok);
    if (!on) {{
      fwl_svc_stat(FWL_SVC_STAT_FILTERED);
      return XDP_DROP;
    }}
    number = *on & FWL_SVC_NUMBER_MASK;
  }}
"""


def _svc_stat_slots(decls: dict[str, ast.TableDecl]) -> str:
  """`fwl_svc_stats`' slot definitions: with `filtered` when some
  frontend table of the unit names origins. One answer for the whole
  bundle, because every object declares the one shared map."""
  if any(d.origins for d in decls.values()
         if d.kind in ast.TABLE_FRONTEND_KINDS):
    return _SVC_STAT_SLOTS_ORIGINS
  return _SVC_STAT_SLOTS


def _svc_origin_format(ref, decls: dict[str, ast.TableDecl],
                       v6: bool) -> dict:
  """`origin_decl` and `origin_check` for a frontend table's origins,
  both empty when it names none."""
  if ref is None or not ref.name:
    return {"origin_decl": "", "origin_check": ""}
  sub = {"origin_map": MapNames().table(ref.table_id),
         "origin_max": decls[ref.resolved].max_entries}
  decl = _SVC6_ORIGIN_DECL if v6 else _SVC_ORIGIN_DECL
  check = _SVC6_ORIGIN_CHECK if v6 else _SVC_ORIGIN_CHECK
  return {"origin_decl": decl.format(**sub),
          "origin_check": check.format(**sub)}


# --- Affinity timeouts (`affinity = <table>`) ------------------------
#
# ClientIP session affinity without a timeout is a hash: the flow hash
# with the source port left out, so every connection of one client
# lands on one slot. Kubernetes' `timeoutSeconds` needs state. A
# frontend table may name an affinity table (`kind = affinity`, a hash
# of service number -> seconds); a frontend marked `+affinity` whose
# own number has an entry there chooses through `fwl_svc_choose`:
#
#   * `fwl_svc_aff` (LRU, 65,536; `fwl_svc6_aff` for IPv6) remembers,
#     per (number chosen from, client address), the backend, the
#     generation it was chosen at and when the client was last seen;
#   * a new flow of a client seen within the timeout whose backend is
#     still a backend gets that backend, and the entry is refreshed;
#   * a client silent for longer is chosen again with the generation
#     one higher standing in for the source port in the flow hash, so
#     the backend may change -- all kube-proxy promises -- and every
#     oracle can say which one it is; generation 0 is the stateless
#     hash exactly, so a first choice is what it always was;
#   * a remembered backend that has left is chosen again at the same
#     generation: the backend the hash now gives, never a black hole;
#   * every packet of a flow that already has that backend refreshes
#     the entry (`fwl_svc_aff_touch`): a client sticks while it keeps
#     using the Service, not merely while it keeps opening connections.
#
# A frontend without the flag, or whose number has no entry, chooses
# exactly as before, and a policy whose frontend tables name no
# affinity table emits exactly what it did before this existed. The
# socket programs choose through the same function over the same maps,
# so a node socket and a pod packet from one client address agree.
_SVC_AFF_DECL = """
struct fwl_svc_aff_key {{
  __u32 number;
  __be32 client;
}};

struct fwl_svc_aff_val {{
  __u64 seen;
  __be32 ip;
  __be16 port;
  __u16 gen;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc_aff_key);
  __type(value, struct fwl_svc_aff_val);
  __uint(max_entries, {flow_max});
}} fwl_svc_aff SEC(".maps");
"""

_SVC6_AFF_DECL = """
struct fwl_svc6_aff_key {{
  __u32 number;
  __be32 client[4];
}};

struct fwl_svc6_aff_val {{
  __u64 seen;
  __be32 ip[4];
  __be16 port;
  __u16 gen;
  __u32 pad;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_svc6_aff_key);
  __type(value, struct fwl_svc6_aff_val);
  __uint(max_entries, {flow_max});
}} fwl_svc6_aff SEC(".maps");
"""

# The affinity table: a frontend's number -> its timeout in seconds.
_SVC_AFF_TABLE_DECL = """
struct {{
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, {aff_max});
}} {aff_map} SEC(".maps");
"""

_SVC_AFF_HELPERS = """
#ifndef FWL_SVC_AFF_NS
#define FWL_SVC_AFF_NS 1000000000ull
#endif

// A packet of a flow that already has backend ip:port: its client is
// still using it, so the client's affinity entry is refreshed if it
// names that backend.
static __always_inline void fwl_svc_aff_touch(__be32 client,
                                              __u32 number, __be32 ip,
                                              __be16 port) {{
  struct fwl_svc_aff_key ak = {{ .number = number, .client = client }};
  struct fwl_svc_aff_val *a = bpf_map_lookup_elem(&fwl_svc_aff, &ak);
  if (a && a->ip == ip && a->port == port) a->seen = bpf_ktime_get_ns();
}}

// The backend of a new flow `f` to service `number` of the frontend
// numbered `front`. Under ClientIP affinity with a timeout (`front` has
// an entry in the affinity table) the client keeps its remembered
// backend while it is seen within the timeout and that backend lives;
// otherwise it is chosen again, at the next generation once the
// timeout has passed. 0, or -1 when the service has no backend.
static __always_inline int fwl_svc_choose(const struct fwl_svc_flow *f,
                                          __u32 front, __u32 number,
                                          int affinity,
                                          struct fwl_be *out) {{
  if (!affinity) return fwl_svc_select(f, number, 0, out);
  __u32 *secs = bpf_map_lookup_elem(&{aff_map}, &front);
  if (!secs) return fwl_svc_select(f, number, 1, out);
  struct fwl_svc_aff_key ak = {{ .number = number, .client = f->saddr }};
  __u64 now = bpf_ktime_get_ns();
  __u16 gen = 0;
  struct fwl_svc_aff_val *a = bpf_map_lookup_elem(&fwl_svc_aff, &ak);
  if (a) {{
    if (now - a->seen <= (__u64)*secs * FWL_SVC_AFF_NS) {{
      if (fwl_svc_alive(number, a->ip, a->port)) {{
        out->ip = a->ip;
        out->port = a->port;
        out->pad = 0;
        a->seen = now;
        return 0;
      }}
      gen = a->gen;
    }} else {{
      gen = a->gen + 1;
    }}
  }}
  // The generation stands in for the source port affinity leaves out:
  // generation 0 is the stateless affinity hash.
  struct fwl_svc_flow g = *f;
  g.sport = bpf_htons(gen);
  if (fwl_svc_select(&g, number, 0, out)) return -1;
  struct fwl_svc_aff_val nv = {{
    .seen = now, .ip = out->ip, .port = out->port, .gen = gen }};
  bpf_map_update_elem(&fwl_svc_aff, &ak, &nv, BPF_ANY);
  return 0;
}}
"""

_SVC6_AFF_HELPERS = """
// Defined by the IPv4 helpers too, when the IPv4 frontend table also
// names an affinity table.
#ifndef FWL_SVC_AFF_NS
#define FWL_SVC_AFF_NS 1000000000ull
#endif

// fwl_svc_aff_touch, for an IPv6 client.
static __always_inline void fwl_svc6_aff_touch(const __be32 *client,
                                               __u32 number,
                                               const __be32 *ip,
                                               __be16 port) {{
  struct fwl_svc6_aff_key ak = {{}};
  ak.number = number;
  fwl_svc6_cpy(ak.client, client);
  struct fwl_svc6_aff_val *a = bpf_map_lookup_elem(&fwl_svc6_aff, &ak);
  if (a && fwl_svc6_eq(a->ip, ip) && a->port == port)
    a->seen = bpf_ktime_get_ns();
}}

// fwl_svc_choose, for an IPv6 flow.
static __always_inline int fwl_svc6_choose(const struct fwl_svc6_flow *f,
                                           __u32 front, __u32 number,
                                           int affinity,
                                           struct fwl_be6 *out) {{
  if (!affinity) return fwl_svc6_select(f, number, 0, out);
  __u32 *secs = bpf_map_lookup_elem(&{aff_map}, &front);
  if (!secs) return fwl_svc6_select(f, number, 1, out);
  struct fwl_svc6_aff_key ak = {{}};
  ak.number = number;
  fwl_svc6_cpy(ak.client, f->saddr);
  __u64 now = bpf_ktime_get_ns();
  __u16 gen = 0;
  struct fwl_svc6_aff_val *a = bpf_map_lookup_elem(&fwl_svc6_aff, &ak);
  if (a) {{
    if (now - a->seen <= (__u64)*secs * FWL_SVC_AFF_NS) {{
      if (fwl_svc6_alive(number, a->ip, a->port)) {{
        fwl_svc6_cpy(out->ip, a->ip);
        out->port = a->port;
        out->pad = 0;
        a->seen = now;
        return 0;
      }}
      gen = a->gen;
    }} else {{
      gen = a->gen + 1;
    }}
  }}
  struct fwl_svc6_flow g = *f;
  g.sport = bpf_htons(gen);
  if (fwl_svc6_select(&g, number, 0, out)) return -1;
  struct fwl_svc6_aff_val nv = {{}};
  nv.seen = now;
  fwl_svc6_cpy(nv.ip, out->ip);
  nv.port = out->port;
  nv.gen = gen;
  bpf_map_update_elem(&fwl_svc6_aff, &ak, &nv, BPF_ANY);
  return 0;
}}
"""

_SVC_AFF_SOCK_TOUCH = """    if (affinity) {{
      struct fwl_svc_flow tf = {{}};
      fwl_sock_flow(ctx, src, cookie, proto, &tf);
      fwl_svc_aff_touch(tf.saddr, number, be.ip, be.port);
    }}
"""

_SVC6_AFF_SOCK_TOUCH = """    if (affinity) {{
      struct fwl_svc6_flow tf = {{}};
      fwl_sock6_flow(ctx, src, cookie, proto, &tf);
      fwl_svc6_aff_touch(tf.saddr, number, be.ip, be.port);
    }}
"""


def _svc_affinity_format(ref, decls: dict[str, ast.TableDecl], v6: bool,
                         declared: str = "") -> dict:
  """The affinity-timeout substitutions of a frontend table: the maps,
  the helpers, and the choice and refresh at each call site; the
  stateless selection, exactly as before, when it names no affinity
  table. `declared` is a table the IPv4 declarations already hold (an
  IPv6 frontend table naming the IPv4 one's affinity table)."""
  fn = "fwl_svc6" if v6 else "fwl_svc"
  # The flow the translation reads: IPv6's is a pointer into its per-CPU
  # slot (_SVC6_SCRATCH), IPv4's a local; the socket programs' a local.
  flow = "f" if v6 else "&f"
  if ref is None or not ref.name:
    return {
      "aff_decl": "", "aff_helpers": "", "aff_front": "",
      "aff_touch": "",
      "select": f"{fn}_select({flow}, number, affinity, &be)",
      "sock_aff_touch": "",
      "sock_select": f"{fn}_select(&f, number, affinity, &be)",
    }
  sub = {"aff_map": MapNames().table(ref.table_id),
         "aff_max": decls[ref.resolved].max_entries,
         "flow_max": SVC_FLOW_MAX}
  decl = (_SVC6_AFF_DECL if v6 else _SVC_AFF_DECL).format(**sub)
  if ref.resolved != declared:
    decl += _SVC_AFF_TABLE_DECL.format(**sub)
  touch = ("    if (affinity) fwl_svc6_aff_touch(f->saddr, number, be.ip, "
           "be.port);\n" if v6 else
           "    if (affinity) fwl_svc_aff_touch(f.saddr, number, be.ip, "
           "be.port);\n")
  return {
    "aff_decl": decl,
    "aff_helpers": (_SVC6_AFF_HELPERS if v6
                    else _SVC_AFF_HELPERS).format(**sub),
    # The frontend's own number: the timeout is the frontend's, read
    # before an origin may send the flow to another number's backends.
    "aff_front": "  __u32 front = number;\n",
    "aff_touch": touch,
    "select": f"{fn}_choose({flow}, front, number, affinity, &be)",
    "sock_aff_touch": (_SVC6_AFF_SOCK_TOUCH if v6
                       else _SVC_AFF_SOCK_TOUCH).format(),
    # The socket programs read the frontend's own number: no origins.
    "sock_select": f"{fn}_choose(&f, number, number, affinity, &be)",
  }


def _route_through_svc_out(text: str) -> str:
  """Every pass of a @tc_egress body, through the reverse translation."""
  text = text.replace("return XDP_PASS;", "return fwl_svc_out(ctx);")
  return text.replace("return _r;", "return fwl_svc_out_r(ctx, _r);")


# --- Socket-level Services (cgroup sock_addr) --------------------------
#
# `endpoints <zone> { services = <table> sockets = host }` also
# translates the zone's frontends for the node's OWN sockets: processes
# on the node and hostNetwork pods, whose packets never cross a pod's
# veth and so never meet the per-packet translation. One object per
# bundle, `fwl_sock.bpf.o`, with four cgroup programs `fd` attaches to a
# cgroup v2 directory (the node's root):
#
#   * connect4 / sendmsg4: a destination that is a frontend becomes one
#     of its backends BEFORE the kernel routes anything, so every packet
#     of the flow leaves addressed to the backend. The per-packet
#     translation at a veth then sees a backend and not a frontend, and
#     leaves it alone: a flow chosen at the socket is never translated
#     twice. Nothing is rewritten per packet, and NetworkPolicy at the
#     backend reads the node's own address, as for any connection the
#     node makes to a pod.
#   * recvmsg4 / getpeername4: the backend reads as the frontend again,
#     so a UDP client checking where its answer came from (a resolver)
#     and an application asking for its peer see what they asked for.
#
# The backend is chosen by the very functions the per-packet path uses
# (`_SVC_SELECT_TEMPLATE`: the flow hash, the slot, the liveness check)
# over the same pinned maps. The one difference is what the flow IS at
# the hook: the kernel picks an unbound socket's address and port only
# after connect4 has run, so the socket path hashes the tuple as the
# socket knows it -- its bound address and port, a sendmsg's source,
# and for a port the kernel has not chosen yet a stand-in drawn from the
# socket's cookie. For a socket bound before it connects, and for every
# UDP socket past its first send, that IS the 5-tuple, and the choice is
# exactly the per-packet path's for it. Each socket keeps its backend
# (`fwl_sock_fwd`, keyed by its cookie and the frontend) for as long as
# that backend lives, as a flow does in `fwl_svc_fwd`.
#
# Only sockets in the network namespace `fd` runs in are translated:
# `fd` writes that namespace's cookie into `fwl_sock_cfg` before the
# programs go on. A pod's socket is in the pod's namespace and is left
# to the pod's veth, where its NetworkPolicy is judged on the backend
# with the pod's identity; until `fd` has written a cookie nothing is
# translated.
SOCK_SOURCE = "fwl_sock.bpf.c"
SOCK_CFG_MAP = "fwl_sock_cfg"
SOCK_STATS_MAP = "fwl_sock_stats"
SOCK_FWD_MAP = "fwl_sock_fwd"
SOCK_REV_MAP = "fwl_sock_rev"
SOCK6_FWD_MAP = "fwl_sock6_fwd"
SOCK6_REV_MAP = "fwl_sock6_rev"
# Attach type (as `fd` and the oracle name it) -> entry program.
SOCK_PROGRAMS = {
  "connect4": "fwl_sock_conn4",
  "sendmsg4": "fwl_sock_send4",
  "recvmsg4": "fwl_sock_recv4",
  "getpeername4": "fwl_sock_peer4",
}

_SOCK_CFG_DECL = """\
// Written by fd at every load, before the programs go on: the cookie
// of the network namespace whose sockets are translated (fd's own).
struct fwl_sock_cfg {
  __u64 netns;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_sock_cfg);
} fwl_sock_cfg SEC(".maps");
"""

_SOCK_DECL_TEMPLATE = """\
#define FWL_SOCK_STAT_CONNECT     0
#define FWL_SOCK_STAT_SENDMSG     1
#define FWL_SOCK_STAT_SELECTED    2
#define FWL_SOCK_STAT_NO_BACKEND  3
#define FWL_SOCK_STAT_REVERSED    4
#define FWL_SOCK_STAT_OTHER_NETNS 5
#define FWL_SOCK_STAT_SLOTS       6

// A socket and an address it was translated from (fwl_sock_fwd: the
// frontend) or to (fwl_sock_rev: the backend).
struct fwl_sock_key {{
  __u64 cookie;
  __be32 addr;
  __be16 port;
  __u8 proto;
  __u8 pad;
}};

struct fwl_sock_rev_val {{
  __be32 vip;
  __be16 port;
  __u16 pad;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_sock_key);
  __type(value, struct fwl_svc_fwd_val);
  __uint(max_entries, {flow_max});
}} fwl_sock_fwd SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_sock_key);
  __type(value, struct fwl_sock_rev_val);
  __uint(max_entries, {flow_max});
}} fwl_sock_rev SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_SOCK_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
}} fwl_sock_stats SEC(".maps");
"""

_SOCK_TEMPLATE = """\
static __always_inline void fwl_sock_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_sock_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

// Whether the socket lives in the namespace fd runs in -- the node's.
static __always_inline int fwl_sock_in_host(struct bpf_sock_addr *ctx) {{
  __u32 zero = 0;
  struct fwl_sock_cfg *c = bpf_map_lookup_elem(&fwl_sock_cfg, &zero);
  if (!c || !c->netns) return 0;
  return bpf_get_netns_cookie(ctx) == c->netns;
}}

// IPPROTO_TCP for a stream socket, IPPROTO_UDP for a datagram one, 0 for
// anything else (ping sockets, SCTP, raw), which is left alone.
static __always_inline __u8 fwl_sock_proto(struct bpf_sock_addr *ctx) {{
  __u32 p = ctx->protocol;
  // SOCK_STREAM is 1 and SOCK_DGRAM 2; <linux/net.h> does not compile
  // under `clang -target bpf`.
  if (p == IPPROTO_TCP && ctx->type == 1) return IPPROTO_TCP;
  if (p == IPPROTO_UDP && ctx->type == 2) return IPPROTO_UDP;
  return 0;
}}

// The flow as the socket knows it at the hook: its bound address (or a
// sendmsg's `src`) and its bound port; a port the kernel has not chosen
// yet is a stand-in drawn from the socket's cookie.
static __always_inline void fwl_sock_flow(struct bpf_sock_addr *ctx,
                                          __be32 src, __u64 cookie,
                                          __u8 proto,
                                          struct fwl_svc_flow *f) {{
  struct bpf_sock *sk = ctx->sk;
  __be32 saddr = src;
  __u32 sport = 0;
  if (sk) {{
    if (!saddr) saddr = sk->src_ip4;
    sport = sk->src_port;
  }}
  if (!sport)
    sport = fwl_svc_mix((__u32)cookie ^ (__u32)(cookie >> 32)) & 0xFFFFu;
  f->saddr = saddr;
  f->daddr = ctx->user_ip4;
  f->sport = bpf_htons((__u16)sport);
  f->dport = (__be16)ctx->user_port;
  f->proto = proto;
}}

// connect (`send` 0) or sendmsg (`send` 1) to a frontend: the address
// becomes one of its backends. 1 lets the call go on; 0 refuses it
// (EPERM) -- a frontend with no backend, as the per-packet path drops.
static __always_inline int fwl_sock_xlate(struct bpf_sock_addr *ctx,
                                          __be32 src, int send) {{
  __u8 proto = fwl_sock_proto(ctx);
  if (!proto) return 1;
  struct fwl_svc_key k = {{
    .vip = ctx->user_ip4, .port = (__be16)ctx->user_port,
    .proto = proto, .pad = 0 }};
  __u32 *sv = bpf_map_lookup_elem(&{svc_map}, &k);
  if (!sv) return 1;
  if (!fwl_sock_in_host(ctx)) {{
    fwl_sock_stat(FWL_SOCK_STAT_OTHER_NETNS);
    return 1;
  }}
  __u32 number = *sv & FWL_SVC_NUMBER_MASK;
  int affinity = (*sv & FWL_SVC_AFFINITY) != 0;
  __u64 cookie = bpf_get_socket_cookie(ctx);

  // The backend this socket already has for this frontend, if it is
  // still a backend; else a new choice.
  struct fwl_sock_key fk = {{
    .cookie = cookie, .addr = k.vip, .port = k.port, .proto = proto,
    .pad = 0 }};
  struct fwl_be be = {{}};
  struct fwl_svc_fwd_val *fw = bpf_map_lookup_elem(&fwl_sock_fwd, &fk);
  if (fw && fw->number == number &&
      fwl_svc_alive(number, fw->ip, fw->port)) {{
    be.ip = fw->ip;
    be.port = fw->port;
{sock_aff_touch}  }} else {{
    struct fwl_svc_flow f = {{}};
    fwl_sock_flow(ctx, src, cookie, proto, &f);
    if ({sock_select}) {{
      fwl_sock_stat(FWL_SOCK_STAT_NO_BACKEND);
      return 0;
    }}
    struct fwl_svc_fwd_val nv = {{
      .ip = be.ip, .port = be.port, .pad = 0, .number = number }};
    bpf_map_update_elem(&fwl_sock_fwd, &fk, &nv, BPF_ANY);
    fwl_sock_stat(FWL_SOCK_STAT_SELECTED);
  }}

  // What the backend reads as when the socket asks (recvmsg,
  // getpeername).
  struct fwl_sock_key rk = {{
    .cookie = cookie, .addr = be.ip, .port = be.port, .proto = proto,
    .pad = 0 }};
  struct fwl_sock_rev_val want = {{
    .vip = k.vip, .port = k.port, .pad = 0 }};
  struct fwl_sock_rev_val *have = bpf_map_lookup_elem(&fwl_sock_rev, &rk);
  if (!have || have->vip != want.vip || have->port != want.port)
    bpf_map_update_elem(&fwl_sock_rev, &rk, &want, BPF_ANY);

  ctx->user_ip4 = be.ip;
  ctx->user_port = be.port;
  fwl_sock_stat(send ? FWL_SOCK_STAT_SENDMSG : FWL_SOCK_STAT_CONNECT);
  return 1;
}}

// recvmsg / getpeername: a backend this socket was translated to reads
// as the frontend it asked for.
static __always_inline void fwl_sock_unxlate(struct bpf_sock_addr *ctx) {{
  __u8 proto = fwl_sock_proto(ctx);
  if (!proto) return;
  struct fwl_sock_key rk = {{
    .cookie = bpf_get_socket_cookie(ctx), .addr = ctx->user_ip4,
    .port = (__be16)ctx->user_port, .proto = proto, .pad = 0 }};
  struct fwl_sock_rev_val *rv = bpf_map_lookup_elem(&fwl_sock_rev, &rk);
  if (!rv) return;
  ctx->user_ip4 = rv->vip;
  ctx->user_port = rv->port;
  fwl_sock_stat(FWL_SOCK_STAT_REVERSED);
}}

SEC("cgroup/connect4")
int fwl_sock_conn4(struct bpf_sock_addr *ctx) {{
  return fwl_sock_xlate(ctx, 0, 0);
}}

SEC("cgroup/sendmsg4")
int fwl_sock_send4(struct bpf_sock_addr *ctx) {{
  return fwl_sock_xlate(ctx, ctx->msg_src_ip4, 1);
}}

SEC("cgroup/recvmsg4")
int fwl_sock_recv4(struct bpf_sock_addr *ctx) {{
  fwl_sock_unxlate(ctx);
  return 1;
}}

SEC("cgroup/getpeername4")
int fwl_sock_peer4(struct bpf_sock_addr *ctx) {{
  fwl_sock_unxlate(ctx);
  return 1;
}}

char _license[] SEC("license") = "GPL";
"""


# The IPv6 socket programs: connect6 / sendmsg6 / recvmsg6 /
# getpeername6, the IPv4 four over the zone's `services6` tables, with
# the IPv6 selection and their own socket maps. Appended to the socket
# object only when the zone names `services6`; the IPv4 helpers (the
# tally, the namespace check, the protocol) are the object's already.
SOCK6_PROGRAMS = {
  "connect6": "fwl_sock_conn6",
  "sendmsg6": "fwl_sock_send6",
  "recvmsg6": "fwl_sock_recv6",
  "getpeername6": "fwl_sock_peer6",
}

_SOCK6_DECL_TEMPLATE = """\
// A socket and an IPv6 address it was translated from (fwl_sock6_fwd:
// the frontend) or to (fwl_sock6_rev: the backend). 32 bytes, no
// padding the compiler could leave unwritten.
struct fwl_sock6_key {{
  __u64 cookie;
  __be32 addr[4];
  __be16 port;
  __u8 proto;
  __u8 pad;
  __u32 pad2;
}};

struct fwl_sock6_rev_val {{
  __be32 vip[4];
  __be16 port;
  __u16 pad;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_sock6_key);
  __type(value, struct fwl_svc6_fwd_val);
  __uint(max_entries, {flow_max});
}} fwl_sock6_fwd SEC(".maps");

struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_sock6_key);
  __type(value, struct fwl_sock6_rev_val);
  __uint(max_entries, {flow_max});
}} fwl_sock6_rev SEC(".maps");
"""

_SOCK6_TEMPLATE = """\
// The IPv6 flow as the socket knows it at the hook, as fwl_sock_flow.
static __always_inline void fwl_sock6_flow(struct bpf_sock_addr *ctx,
                                           const __be32 *src, __u64 cookie,
                                           __u8 proto,
                                           struct fwl_svc6_flow *f) {{
  struct bpf_sock *sk = ctx->sk;
  __u32 sport = 0;
  fwl_svc6_cpy(f->saddr, src);
  if (sk) {{
    if (!(src[0] | src[1] | src[2] | src[3])) {{
      f->saddr[0] = sk->src_ip6[0];
      f->saddr[1] = sk->src_ip6[1];
      f->saddr[2] = sk->src_ip6[2];
      f->saddr[3] = sk->src_ip6[3];
    }}
    sport = sk->src_port;
  }}
  if (!sport)
    sport = fwl_svc_mix((__u32)cookie ^ (__u32)(cookie >> 32)) & 0xFFFFu;
  f->daddr[0] = ctx->user_ip6[0];
  f->daddr[1] = ctx->user_ip6[1];
  f->daddr[2] = ctx->user_ip6[2];
  f->daddr[3] = ctx->user_ip6[3];
  f->sport = bpf_htons((__u16)sport);
  f->dport = (__be16)ctx->user_port;
  f->proto = proto;
}}

// connect6 (`send` 0) or sendmsg6 (`send` 1) to an IPv6 frontend: the
// address becomes one of its backends; 0 refuses the call (EPERM).
static __always_inline int fwl_sock6_xlate(struct bpf_sock_addr *ctx,
                                           const __be32 *src, int send) {{
  __u8 proto = fwl_sock_proto(ctx);
  if (!proto) return 1;
  struct fwl_svc6_key k = {{}};
  k.vip[0] = ctx->user_ip6[0];
  k.vip[1] = ctx->user_ip6[1];
  k.vip[2] = ctx->user_ip6[2];
  k.vip[3] = ctx->user_ip6[3];
  k.port = (__be16)ctx->user_port;
  k.proto = proto;
  __u32 *sv = bpf_map_lookup_elem(&{svc_map}, &k);
  if (!sv) return 1;
  if (!fwl_sock_in_host(ctx)) {{
    fwl_sock_stat(FWL_SOCK_STAT_OTHER_NETNS);
    return 1;
  }}
  __u32 number = *sv & FWL_SVC_NUMBER_MASK;
  int affinity = (*sv & FWL_SVC_AFFINITY) != 0;
  __u64 cookie = bpf_get_socket_cookie(ctx);

  struct fwl_sock6_key fk = {{}};
  fk.cookie = cookie;
  fwl_svc6_cpy(fk.addr, k.vip);
  fk.port = k.port;
  fk.proto = proto;
  struct fwl_be6 be = {{}};
  struct fwl_svc6_fwd_val *fw = bpf_map_lookup_elem(&fwl_sock6_fwd, &fk);
  if (fw && fw->number == number &&
      fwl_svc6_alive(number, fw->ip, fw->port)) {{
    fwl_svc6_cpy(be.ip, fw->ip);
    be.port = fw->port;
{sock_aff_touch}  }} else {{
    struct fwl_svc6_flow f = {{}};
    fwl_sock6_flow(ctx, src, cookie, proto, &f);
    if ({sock_select}) {{
      fwl_sock_stat(FWL_SOCK_STAT_NO_BACKEND);
      return 0;
    }}
    struct fwl_svc6_fwd_val nv = {{}};
    fwl_svc6_cpy(nv.ip, be.ip);
    nv.port = be.port;
    nv.number = number;
    bpf_map_update_elem(&fwl_sock6_fwd, &fk, &nv, BPF_ANY);
    fwl_sock_stat(FWL_SOCK_STAT_SELECTED);
  }}

  struct fwl_sock6_key rk = {{}};
  rk.cookie = cookie;
  fwl_svc6_cpy(rk.addr, be.ip);
  rk.port = be.port;
  rk.proto = proto;
  struct fwl_sock6_rev_val want = {{}};
  fwl_svc6_cpy(want.vip, k.vip);
  want.port = k.port;
  struct fwl_sock6_rev_val *have =
      bpf_map_lookup_elem(&fwl_sock6_rev, &rk);
  if (!have || !fwl_svc6_eq(have->vip, want.vip) ||
      have->port != want.port)
    bpf_map_update_elem(&fwl_sock6_rev, &rk, &want, BPF_ANY);

  ctx->user_ip6[0] = be.ip[0];
  ctx->user_ip6[1] = be.ip[1];
  ctx->user_ip6[2] = be.ip[2];
  ctx->user_ip6[3] = be.ip[3];
  ctx->user_port = be.port;
  fwl_sock_stat(send ? FWL_SOCK_STAT_SENDMSG : FWL_SOCK_STAT_CONNECT);
  return 1;
}}

// recvmsg6 / getpeername6: an IPv6 backend this socket was translated
// to reads as the frontend it asked for.
static __always_inline void fwl_sock6_unxlate(struct bpf_sock_addr *ctx) {{
  __u8 proto = fwl_sock_proto(ctx);
  if (!proto) return;
  struct fwl_sock6_key rk = {{}};
  rk.cookie = bpf_get_socket_cookie(ctx);
  rk.addr[0] = ctx->user_ip6[0];
  rk.addr[1] = ctx->user_ip6[1];
  rk.addr[2] = ctx->user_ip6[2];
  rk.addr[3] = ctx->user_ip6[3];
  rk.port = (__be16)ctx->user_port;
  rk.proto = proto;
  struct fwl_sock6_rev_val *rv = bpf_map_lookup_elem(&fwl_sock6_rev, &rk);
  if (!rv) return;
  ctx->user_ip6[0] = rv->vip[0];
  ctx->user_ip6[1] = rv->vip[1];
  ctx->user_ip6[2] = rv->vip[2];
  ctx->user_ip6[3] = rv->vip[3];
  ctx->user_port = rv->port;
  fwl_sock_stat(FWL_SOCK_STAT_REVERSED);
}}

SEC("cgroup/connect6")
int fwl_sock_conn6(struct bpf_sock_addr *ctx) {{
  __be32 none[4] = {{}};
  return fwl_sock6_xlate(ctx, none, 0);
}}

SEC("cgroup/sendmsg6")
int fwl_sock_send6(struct bpf_sock_addr *ctx) {{
  __be32 src[4] = {{ctx->msg_src_ip6[0], ctx->msg_src_ip6[1],
                   ctx->msg_src_ip6[2], ctx->msg_src_ip6[3]}};
  return fwl_sock6_xlate(ctx, src, 1);
}}

SEC("cgroup/recvmsg6")
int fwl_sock_recv6(struct bpf_sock_addr *ctx) {{
  fwl_sock6_unxlate(ctx);
  return 1;
}}

SEC("cgroup/getpeername6")
int fwl_sock_peer6(struct bpf_sock_addr *ctx) {{
  fwl_sock6_unxlate(ctx);
  return 1;
}}
"""


def sock_programs(program: ast.Program) -> dict[str, str]:
  """Attach type -> entry program of the bundle's socket object: the
  IPv4 four, and the IPv6 four when the zone names `services6`."""
  out = dict(SOCK_PROGRAMS)
  e = analyzer.socket_zone(program)
  if e is not None and e.services6 is not None:
    out.update(SOCK6_PROGRAMS)
  return out


def sock_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_sock_stats`, read off the emitted #defines."""
  return {
    int(n): name.lower() for name, n in re.findall(
      r"#define FWL_SOCK_STAT_(\w+)\s+(\d+)", c_source)
    if name != "SLOTS"
  }


def emit_socket_object(program: ast.Program,
                       pinned: bool = True) -> str | None:
  """The bundle's socket object (`fwl_sock.bpf.c`), or None when no
  endpoints zone has `sockets = host`.

  Its Services maps are the per-packet translation's, declared from the
  same template and pinned by name, so `fd`'s one table write and one
  selection-map derivation serve both paths; `_check_bundle_pinned_maps`
  holds the declarations identical across the bundle. `pinned` False is
  the oracle's single object, which seeds its own maps.
  """
  e = analyzer.socket_zone(program)
  if e is None:
    return None
  fmt = _svc_format(e, table_decls_by_name(program))
  src = (
    f"{_HEADER}\n"
    f"// Services, as the zone '{e.name}' translates them per packet.\n"
    f"{_maybe_pin(_SVC_DECL_TEMPLATE.format(**fmt), pinned)}\n"
    f"{_SOCK_CFG_DECL}\n"
    f"{_maybe_pin(_SOCK_DECL_TEMPLATE.format(**fmt), pinned)}\n"
    f"{_SVC_SELECT_TEMPLATE.format(**fmt)}{fmt['aff_helpers']}\n"
    f"{_SOCK_TEMPLATE.format(**fmt)}"
  )
  if e.services6 is not None:
    # IPv6: its own frontend, backend and selection maps (pinned by the
    # tc objects' names), its own socket maps and four more programs.
    fmt6 = _svc6_format(e, table_decls_by_name(program))
    src += (
      f"\n// IPv6 Services, as the zone '{e.name}' translates them.\n"
      f"{_maybe_pin(_SVC6_DECL_TEMPLATE.format(**fmt6), pinned)}\n"
      f"{_maybe_pin(_SOCK6_DECL_TEMPLATE.format(**fmt6), pinned)}\n"
      f"{_SVC6_SELECT_TEMPLATE.format(**fmt6)}{fmt6['aff_helpers']}\n"
      f"{_SOCK6_TEMPLATE.format(**fmt6)}"
    )
  _check_map_scopes(src, MapNames(zone="fwl_sock" if pinned else None))
  return src


# --- Masquerade and SNAT to a remote backend (tc) ---------------------
#
# An endpoints zone on the node's uplink translates sources, in two
# cases, with the one reply-mapping table the XDP NAT keeps (`fwl_nat`,
# its key, its value, its collector in `fd`):
#
#   * `masquerade = <table>`: at the zone's @tc_egress, after the rules
#     and after the Services reverse, a packet whose source is a local
#     endpoint of ANOTHER zone (a pod: `fwl_ep_addr4`) and whose
#     destination is outside the table (the cluster's own ranges) leaves
#     with the zone's address as its source. NetworkPolicy has long
#     since judged it, at the pod's own veth, on the pod's address.
#   * `snat_remote = on`: at the zone's @tc_ingress, a Service flow
#     translated to a backend that is not on this node (no
#     `fwl_ep_addr4` entry) is given the zone's address as its source
#     after the rules passed it, and sent on by a FIB lookup -- the
#     node's stack would drop a packet arriving with its own address as
#     the source. That is NodePort with `externalTrafficPolicy:
#     Cluster`.
#
# Both replies arrive at the zone's @tc_ingress addressed to the node,
# and are translated back before anything else reads them. A reply
# whose destination is then not a local endpoint is a remote backend's,
# and is sent back out by the same FIB lookup, where the zone's
# @tc_egress gives it its frontend; a masqueraded pod's reply goes on
# to the stack, which routes it to the pod.
#
# The zone's address is slot 0 of its `fwl_nat_cfg_<zone>`, which `fd`
# writes from the IPv4 address recorded for the endpoint attached to
# the zone (`endpoint attach <uplink> ... ip <node address>`).
#
# Ports. The translated port is never the original: it is always taken
# from FWL_MASQ_PORT_BASE + 0..FWL_MASQ_PORT_MASK, a range above the
# kernel's default ephemeral range (32768-60999), so a masqueraded flow
# cannot take a tuple the node's own sockets are using -- the replies of
# both arrive addressed to the node. The ports are probed from the XDP
# NAT's hash of the flow, so a later packet of a flow walks to the port
# it was given, but not by its probe: every flow of every pod on the
# node to one address and port is drawn from the same 4,096, and a
# retransmitted SYN probes the same ports as the first, so a refusal is
# a connection that never opens. The XDP NAT steps every flow by one
# stride, which on 4,096 ports is a single cycle that every flow walks
# a stretch of: linear probing, whose held ports gather in runs. With
# its 8 tries a pod's rapid connections to one server found all 8 taken
# once the range was about half full (0.1 to 1% of them timed out). So
# each flow steps by a stride of its own, odd and so still a full
# cycle, taken from the hash's high half (double hashing), up to
# FWL_MASQ_ALLOC_TRIES (64) ports: replayed on the pod's ports of a
# bench run, no refusal up to 88% of the range held, 3 in 3,900 flows
# at 95%; one stride with 64 tries refused at 77%. Each probe is a
# lookup first, so a later packet of a flow pays one lookup a port it
# walks past, not a refused insert and a lookup.
# ICMP has no port: an echo request is translated by address only, its
# mapping keyed on ports 0, and a second pod pinging the same address
# at once is refused (dropped, counted) rather than given the first
# one's replies.
#
# Rewrites use the skb helpers, as the Services translation does: on a
# veth a packet is usually CHECKSUM_PARTIAL, whose L4 checksum field
# holds only the pseudo-header sum, which XDP's incremental update
# would corrupt.
MASQ_STATS_MAP = "fwl_masq_stats"

# The ports a masquerade's claim walks at most (FWL_MASQ_ALLOC_TRIES);
# the interpreter's `_MASQ_ALLOC_TRIES` must equal it.
MASQ_ALLOC_TRIES = 64

_MASQ_DECL = """\
#define FWL_MASQ_PORT_BASE 61440u
#define FWL_MASQ_PORT_MASK 0x0fffu
#define FWL_MASQ_ALLOC_TRIES """ + str(MASQ_ALLOC_TRIES) + """

#define FWL_MASQ_STAT_MASQUERADED     0
#define FWL_MASQ_STAT_FORWARDED       1
#define FWL_MASQ_STAT_REPLY_FORWARDED 2
#define FWL_MASQ_STAT_NO_ROUTE        3
#define FWL_MASQ_STAT_NO_ADDRESS      4
#define FWL_MASQ_STAT_SLOTS           5

// Set in ctx->cb[0] by the Services translation when it chose a backend
// that is not on this node; read when the rules pass the packet.
#define FWL_SVC_CB_REMOTE 0x52454d31u

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_MASQ_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} fwl_masq_stats SEC(".maps");
"""

_MASQ_HELPERS_TEMPLATE = """\
static __always_inline void fwl_masq_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_masq_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

static __always_inline void fwl_nat_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_nat_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

// The XDP NAT's port spread (`fwl_nat_hash`), the same arithmetic, so
// the interpreter recomputes one sequence for both.
static __always_inline __u32 fwl_nat_hash(
    __be32 a, __be32 b, __u16 p, __u16 q) {{
  __u32 h = 2166136261u;
  h = (h ^ bpf_ntohl(a)) * 16777619u;
  h = (h ^ bpf_ntohl(b)) * 16777619u;
  h = (h ^ (__u32)p) * 16777619u;
  h = (h ^ (__u32)q) * 16777619u;
  h ^= h >> 15;
  return h;
}}

struct fwl_masq_pkt {{
  __be32 saddr;
  __be32 daddr;
  __be16 sport;
  __be16 dport;
  __u8 proto;
  __u8 icmp_type;
  // The offset of the transport header; 0 for a later fragment.
  __u16 l4;
}};

// The TCP flags of the segment whose header is at `l4` (byte 13 of it),
// read where the anchor's marks are made rather than in the parse: a
// helper's byte in the parse, at the head of every program, kept every
// way on apart, and the uplink's @tc_ingress verified two and a half
// times the instructions (Linux 6.12). 0 for anything else, and for a
// later fragment (`l4` 0), which carries no header; the helper zeroes
// the byte when it cannot read it.
static __always_inline __u8 fwl_masq_tcp_fl(struct __sk_buff *ctx,
                                            __u8 proto, __u32 l4) {{
  __u8 fl = 0;
  if (proto == IPPROTO_TCP && l4)
    bpf_skb_load_bytes(ctx, l4 + 13, &fl, 1);
  return fl;
}}

// A flow's stride through the masquerade's ports, from the high half of
// its hash (the low bits are where it starts): odd, so a full cycle of
// the 4,096, and one of 2,048, so two flows that start near each other
// seldom walk the same ports after.
static __always_inline __u32 fwl_masq_step(__u32 h) {{
  return (h >> 16) | 1;
}}

// The `state` marks a TCP segment of a masqueraded flow leaves on its
// anchor, as `fwl_ct_anchor_marks` leaves them on the XDP NAT's: the
// end of `opening` at the pod's first segment without SYN, each end's
// FIN (the pod's 0x10, the server's 0x20, `reply`), a RST. Without
// them the anchor read `established` for good, and the mapping it
// holds, with its port, was freed only after a day.
static __always_inline __u8 fwl_masq_marks(__u8 state, __u8 proto,
                                           __u8 tcp_fl, int reply) {{
  if (proto != IPPROTO_TCP) return state;
  if (!reply && !(tcp_fl & 0x02)) state &= ~0x80;
  if (tcp_fl & 0x01) state |= reply ? 0x20 : 0x10;
  if (tcp_fl & 0x04) state |= 0x04;
  return state;
}}

// An anchor after the pod's segment with flags `tcp_fl`: its marks
// (`fwl_masq_marks`), each set atomically (`fwl_ct_mark_opener`: the
// server's are set on another CPU at once), but a SYN alone on an
// anchor that reads closed is a new connection on the tuple (the pod
// reused its port while the old one's anchor waited for the
// collector), and the anchor starts again as a SYN's does: left
// closed, a quiet new connection's anchor, and then its mapping and
// port, would go in seconds.
static __always_inline void fwl_masq_seen(struct fwl_conn_value *cv,
                                          __u8 proto, __u8 tcp_fl) {{
  if (proto != IPPROTO_TCP) return;
  __u8 state = cv->state;
  if ((tcp_fl & 0x12) == 0x02 &&
      ((state & 0x30) == 0x30 || (state & 0x04))) {{
    cv->state = 0x81;
    return;
  }}
  fwl_ct_mark_opener(cv, tcp_fl);
}}

// Untagged IPv4 with no options: TCP and UDP with their ports, ICMP
// with its type, a later fragment's from its first fragment
// (`fwl_frag4`). An ICMP error that is a fragment is not read. Anything
// else is not translated. Returns the protocol, or 0.
static __always_inline __u8 fwl_masq_parse(struct __sk_buff *ctx,
                                           struct fwl_masq_pkt *p) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return 0;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return 0;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) return 0;
  if (ip->ihl != 5) return 0;
  if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP &&
      ip->protocol != IPPROTO_ICMP)
    return 0;
  struct fwl_frag_l4 h = {{}};
  int off = fwl_frag4(ip, data_end, &h);
  if (off < 0) return 0;
  if (ip->protocol == IPPROTO_ICMP) {{
    p->icmp_type = h.b[0];
    if (FWL_ICMP_IS_ERROR(h.b[0]) && (ip->frag_off & bpf_htons(0x3FFF)))
      return 0;
  }} else {{
    __be16 ports[2];
    __builtin_memcpy(ports, h.b, 4);
    p->sport = ports[0];
    p->dport = ports[1];
  }}
  p->saddr = ip->saddr;
  p->daddr = ip->daddr;
  p->proto = ip->protocol;
  p->l4 = off;
  return ip->protocol;
}}

#define FWL_MASQ_IP_OFF  14
#define FWL_MASQ_IP_CSUM (FWL_MASQ_IP_OFF + 10)
#define FWL_MASQ_TTL     (FWL_MASQ_IP_OFF + 8)
#define FWL_MASQ_SADDR   (FWL_MASQ_IP_OFF + 12)
#define FWL_MASQ_DADDR   (FWL_MASQ_IP_OFF + 16)
// The ports, within the transport header.
#define FWL_MASQ_SPORT   0
#define FWL_MASQ_DPORT   2

// Rewrite one address and, for TCP and UDP, its port, fixing the IPv4
// header checksum and the L4 checksum (pseudo-header for the address,
// plain for the port; ICMP's covers neither). The transport header is
// at `l4`; 0 is a later fragment, which has none, so only its address
// and header checksum change. A UDP checksum of 0 means "none" and
// stays 0. Invalidates every packet pointer. 0, or -1.
static __always_inline int fwl_masq_rewrite(
    struct __sk_buff *ctx, __u8 proto, __u32 l4, __u32 addr_off,
    __be32 from_a, __be32 to_a, __u32 port_off, __be16 from_p,
    __be16 to_p) {{
  int ports = l4 && (proto == IPPROTO_TCP || proto == IPPROTO_UDP);
  __u32 csum_off = l4 + (proto == IPPROTO_TCP ? 16 : 6);
  __u64 mangled = proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0;
  if (from_a != to_a) {{
    if (ports && bpf_l4_csum_replace(ctx, csum_off, from_a, to_a,
                                     mangled | BPF_F_PSEUDO_HDR |
                                     sizeof(to_a)))
      return -1;
    if (bpf_l3_csum_replace(ctx, FWL_MASQ_IP_CSUM, from_a, to_a,
                            sizeof(to_a)))
      return -1;
    if (bpf_skb_store_bytes(ctx, addr_off, &to_a, sizeof(to_a), 0))
      return -1;
  }}
  if (ports && from_p != to_p) {{
    if (bpf_l4_csum_replace(ctx, csum_off, from_p, to_p,
                            mangled | sizeof(to_p)))
      return -1;
    if (bpf_skb_store_bytes(ctx, l4 + port_off, &to_p, sizeof(to_p), 0))
      return -1;
  }}
  return 0;
}}

// How a masquerade's walk of its ports ended (`fwl_masq_walk`), in bits
// 16 and up of what it returns, the port in the low 16.
#define FWL_MASQ_INSTALLED 0
#define FWL_MASQ_OWN       1
#define FWL_MASQ_REFUSED   2
#define FWL_MASQ_FULL      3

// What a claim's walk comes to, counted: 0 and the port in `*got` for
// a port installed or the flow's own, else -1. Both families'.
static __always_inline int fwl_masq_claimed(int walked, __u16 *got) {{
  int how = walked >> 16;
  if (how == FWL_MASQ_INSTALLED) fwl_nat_stat(FWL_NAT_STAT_INSTALLED);
  if (how == FWL_MASQ_INSTALLED || how == FWL_MASQ_OWN) {{
    *got = (__u16)walked;
    return 0;
  }}
  if (how == FWL_MASQ_FULL) fwl_nat_stat(FWL_NAT_STAT_TABLE_FULL);
  fwl_nat_stat(FWL_NAT_STAT_REFUSED);
  return -1;
}}

// The walk of a flow's ports for its reply mapping `rk` -> `rv`, from
// its hash `h`: up to FWL_MASQ_ALLOC_TRIES ports, from the hash's low
// bits by a stride of the flow's own (`fwl_masq_step`). Returns how it
// ended (FWL_MASQ_*) << 16 | the port. `rk->dst_port` is left on the
// last port tried.
//
// The flow's own mapping is looked for on every port before a port is
// claimed, the first free one: a flow that took a later port because
// the earlier ones were held keeps it when one of those is freed. Taking
// the first free port at every packet moved such a flow to it in the
// middle of its connection, and the server, which knows no connection
// on the new port, reset it (seen once the collector freed mappings).
// Two packets of one new flow, or two flows, may race for the first
// free port on two CPUs; the loser is refused, and the client sends
// again.
//
// A function of its own (global, so the verifier walks it once): the
// loop inlined was walked 64 times on every path into the masquerade,
// and more than doubled the instructions the uplink's programs verified
// (Linux 6.12; on 6.6 the widest @tc_egress would have passed the
// limit). The pointers are the caller's stack, never null; the check is
// for the verifier, which takes a global function's pointers as maybe
// null.
__attribute__((noinline)) int fwl_masq_walk(struct fwl_nat_key *rk,
                                            struct fwl_nat_value *rv,
                                            __u32 h) {{
  if (!rk || !rv) return FWL_MASQ_REFUSED << 16;
  __u32 step = fwl_masq_step(h);
  __u16 free = 0;
  for (int i = 0; i < FWL_MASQ_ALLOC_TRIES; i++) {{
    __u16 cand = (__u16)(FWL_MASQ_PORT_BASE
                         + ((h + (__u32)i * step) & FWL_MASQ_PORT_MASK));
    rk->dst_port = cand;
    struct fwl_nat_value *cx = bpf_map_lookup_elem(&fwl_nat, rk);
    if (!cx) {{
      if (!free) free = cand;
      continue;
    }}
    // Our own earlier claim: a later packet of this flow.
    if (cx->new_addr == rv->new_addr && cx->new_port == rv->new_port &&
        cx->nat_type == rv->nat_type) {{
      cx->last_seen_ns = rv->last_seen_ns;
      return (FWL_MASQ_OWN << 16) | cand;
    }}
  }}
  if (!free) return FWL_MASQ_REFUSED << 16;
  rk->dst_port = free;
  long rc = bpf_map_update_elem(&fwl_nat, rk, rv, BPF_NOEXIST);
  if (rc == 0) return (FWL_MASQ_INSTALLED << 16) | free;
  if (rc == -7) return FWL_MASQ_FULL << 16;
  // Another CPU claimed it between the lookup and the insert: this
  // flow's other packet, or another flow.
  struct fwl_nat_value *cx = bpf_map_lookup_elem(&fwl_nat, rk);
  if (cx && cx->new_addr == rv->new_addr && cx->new_port == rv->new_port &&
      cx->nat_type == rv->nat_type)
    return (FWL_MASQ_OWN << 16) | free;
  return FWL_MASQ_REFUSED << 16;
}}

// Claim a reply mapping. With ports, on a port from the masquerade
// range: from the XDP NAT's hash of the flow, by a stride of the
// flow's own (`fwl_masq_step`), up to FWL_MASQ_ALLOC_TRIES ports, each
// looked up before it is claimed; `rk->dst_port` holds the original
// source port on entry and the claimed one after. Without (ICMP), on
// its ports-0 key or not at all. 0 and the port in `*got`, or -1 with
// nothing installed.
static __always_inline int fwl_masq_claim(
    struct fwl_nat_key *rk, struct fwl_nat_value *rv, int has_ports,
    __u16 *got) {{
  __u16 want = rk->dst_port;
  if (!has_ports) {{
    long rc = bpf_map_update_elem(&fwl_nat, rk, rv, BPF_NOEXIST);
    if (rc == 0) {{
      *got = 0;
      fwl_nat_stat(FWL_NAT_STAT_INSTALLED);
      return 0;
    }}
    if (rc == -7) {{
      fwl_nat_stat(FWL_NAT_STAT_TABLE_FULL);
      fwl_nat_stat(FWL_NAT_STAT_REFUSED);
      return -1;
    }}
    struct fwl_nat_value *ex = bpf_map_lookup_elem(&fwl_nat, rk);
    if (ex && ex->new_addr == rv->new_addr &&
        ex->new_port == rv->new_port && ex->nat_type == rv->nat_type) {{
      ex->last_seen_ns = rv->last_seen_ns;
      *got = 0;
      return 0;
    }}
    fwl_nat_stat(FWL_NAT_STAT_REFUSED);
    return -1;
  }}
  __u32 h = fwl_nat_hash(rv->new_addr, rk->src_addr, want, rk->src_port);
  int r = fwl_masq_claimed(fwl_masq_walk(rk, rv, h), got);
  rk->dst_port = r ? want : *got;
  return r;
}}

// The translated flow `ck`, tracked in conntrack: the mapping's anchor,
// which `fd`'s collector asks before it frees the mapping. Every packet
// here is the pod's, on the anchor's own key: its marks are made here
// (`fwl_masq_seen`), `opening` from a SYN that makes the anchor; the
// server's at `fwl_masq_in`. A later fragment (`l4` 0) has no TCP
// header, and leaves none. Global, so the verifier walks it once, and
// given the key, which the caller is done with (`fwl_masq_mark_reply`).
__attribute__((noinline)) int fwl_masq_anchor(struct __sk_buff *ctx,
                                              struct fwl_conn_key *ck,
                                              __u32 l4, __u64 now) {{
  if (!ck) return 0;
  __u8 proto = ck->proto;
  __u8 fl = fwl_masq_tcp_fl(ctx, proto, l4);
  struct fwl_conn_value *cv = bpf_map_lookup_elem(&conntrack, ck);
  if (cv) {{
    cv->last_seen_ns = now;
    cv->packets += 1;
    if (l4) fwl_masq_seen(cv, proto, fl);
    return 0;
  }}
  struct fwl_conn_value nv = {{
    .last_seen_ns = now, .packets = 1,
    .state = fwl_masq_marks((fl & 0x02) ? 0x81 : 0x01, proto, fl, 0),
  }};
  bpf_map_update_elem(&conntrack, ck, &nv, BPF_NOEXIST);
  return 0;
}}

// Give packet `p` the source `me`: claim the reply mapping, track the
// translated flow in conntrack (`fwl_masq_anchor`), and rewrite. 0, or
// -1 when no mapping could be claimed and nothing was touched.
static __always_inline int fwl_masq_snat(struct __sk_buff *ctx,
                                         const struct fwl_masq_pkt *p,
                                         __be32 me) {{
  int has_ports = p->proto != IPPROTO_ICMP;
  __u64 now = bpf_ktime_get_ns();
  struct fwl_nat_key rk = {{
    .src_addr = p->daddr, .dst_addr = me,
    .src_port = bpf_ntohs(p->dport), .dst_port = bpf_ntohs(p->sport),
    .proto = p->proto,
  }};
  struct fwl_nat_value rv = {{
    .last_seen_ns = now, .new_addr = p->saddr,
    .new_port = bpf_ntohs(p->sport), .nat_type = FWL_NAT_DNAT,
  }};
  __u16 got = 0;
  if (fwl_masq_claim(&rk, &rv, has_ports, &got) != 0) return -1;
  struct fwl_conn_key ck = {{
    .src_addr = me, .dst_addr = p->daddr,
    .src_port = got, .dst_port = bpf_ntohs(p->dport), .proto = p->proto,
  }};
  fwl_masq_anchor(ctx, &ck, p->l4, now);
  __be16 new_sport = has_ports ? bpf_htons(got) : p->sport;
  return fwl_masq_rewrite(ctx, p->proto, p->l4, FWL_MASQ_SADDR, p->saddr,
                          me, FWL_MASQ_SPORT, p->sport, new_sport);
}}

// This zone's own address, or 0.
static __always_inline __be32 fwl_masq_addr(void) {{
  __u32 k = 0;
  struct fwl_nat_cfg *cfg = bpf_map_lookup_elem(&{cfg_map}, &k);
  return cfg ? cfg->masq_addr : 0;
}}

// Send a translated packet on as a router would, past the node's stack:
// the route and the next hop from the FIB, the TTL one less (RFC 1141,
// so the header checksum stays right), the MACs of the hop. `slot` is
// counted when it is sent. With no route -- forwarding off, no entry,
// a TTL that would expire -- the packet is the stack's, counted.
static __always_inline int fwl_masq_fib(struct __sk_buff *ctx, __u32 slot) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct iphdr *ip = data + FWL_MASQ_IP_OFF;
  if ((void *)(ip + 1) > data_end) return XDP_DROP;
  struct bpf_fib_lookup fib = {{}};
  fib.family = AF_INET;
  fib.tos = ip->tos;
  fib.l4_protocol = ip->protocol;
  fib.tot_len = bpf_ntohs(ip->tot_len);
  fib.ipv4_src = ip->saddr;
  fib.ipv4_dst = ip->daddr;
  fib.ifindex = ctx->ifindex;
  __u8 ttl = ip->ttl;
  if (ttl <= 1) {{
    fwl_masq_stat(FWL_MASQ_STAT_NO_ROUTE);
    return XDP_PASS;
  }}
  long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
  if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH) {{
    fwl_masq_stat(FWL_MASQ_STAT_NO_ROUTE);
    return XDP_PASS;
  }}
  __be16 old_w = 0, new_w = 0;
  if (bpf_skb_load_bytes(ctx, FWL_MASQ_TTL, &old_w, sizeof(old_w)))
    return XDP_DROP;
  new_w = old_w;
  ((__u8 *)&new_w)[0] = ttl - 1;
  if (bpf_l3_csum_replace(ctx, FWL_MASQ_IP_CSUM, old_w, new_w,
                          sizeof(new_w)) ||
      bpf_skb_store_bytes(ctx, FWL_MASQ_TTL, &new_w, sizeof(new_w), 0))
    return XDP_DROP;
  fwl_masq_stat(slot);
  if (rc == BPF_FIB_LKUP_RET_NO_NEIGH) {{
    struct bpf_redir_neigh nh = {{
      .nh_family = AF_INET, .ipv4_nh = fib.ipv4_dst }};
    return bpf_redirect_neigh(fib.ifindex, &nh, sizeof(nh), 0);
  }}
  __u8 macs[12];
  __builtin_memcpy(macs, fib.dmac, 6);
  __builtin_memcpy(macs + 6, fib.smac, 6);
  if (bpf_skb_store_bytes(ctx, 0, macs, sizeof(macs), 0)) return XDP_DROP;
  return bpf_redirect(fib.ifindex, 0);
}}
"""

# @tc_ingress, before the Services translation: the reply of a
# translated flow, or an ICMP error about one, translated back.
_MASQ_IN_TEMPLATE = """\
// An ICMP error's own checksum, and the datagram it carries: its IPv4
// header after the 8 bytes of the error's own, then its first transport
// bytes.
#define FWL_MASQ_ICSUM     (FWL_MASQ_IP_OFF + 22)
#define FWL_MASQ_IN_IP     (FWL_MASQ_IP_OFF + 28)
#define FWL_MASQ_IN_CSUM   (FWL_MASQ_IN_IP + 10)
#define FWL_MASQ_IN_SADDR  (FWL_MASQ_IN_IP + 12)
#define FWL_MASQ_IN_SPORT  (FWL_MASQ_IN_IP + 20)

// The datagram an ICMP error carries, as far as it must: the 20-byte
// header and the first 8 transport bytes (RFC 792).
struct fwl_masq_inner {{
  struct iphdr ip;
  __be16 sport;
  __be16 dport;
  __u32 rest;
}};

// An ICMP error (types 3, 4, 5, 11, 12) about a flow this zone
// translated, sent to the zone's address: the datagram it carries is
// the translated one (from the zone's address and port), so its
// reversed tuple is the mapping's key (RFC 5508 § 4.2). The error is
// given the pod as its destination, and the datagram the pod's own
// address and port, so the pod's socket takes it -- fragmentation
// needed above all, which is how a pod behind the node learns a
// smaller path MTU. An echo request was translated by address only,
// keyed on ports 0. Anything else goes on untouched: no whole embedded
// header and 8 transport bytes, an embedded header with options or a
// fragment's, no mapping, or -- in a zone without `snat_remote` -- a
// mapping to no local endpoint. With `snat_remote`, an error for a
// NodePort flow's client is sent back out by the FIB, as its reply is,
// and its egress hook gives it the frontend.
//
// Checksums: the outer header's for its destination; the embedded
// header's for its source, which absorbs that change exactly, so the
// ICMP checksum moves only for the embedded port. The embedded
// transport checksum is not touched: it covers a payload the error
// does not carry, and no receiver reads it. All three are plain
// replacements in a field (bpf_l3_csum_replace): ICMP has no
// pseudo-header, so the skb's checksum state does not matter.
static __always_inline int fwl_masq_err(struct __sk_buff *ctx,
                                        const struct fwl_masq_pkt *p) {{
  struct fwl_masq_inner in = {{}};
  if (bpf_skb_load_bytes(ctx, FWL_MASQ_IN_IP, &in, sizeof(in)))
    return FWL_CONTINUE;
  if (in.ip.ihl != 5 || (in.ip.frag_off & bpf_htons(0x1FFF)))
    return FWL_CONTINUE;
  __u8 in_proto = in.ip.protocol;
  __be16 in_sport = 0, in_dport = 0;
  if (in_proto == IPPROTO_TCP || in_proto == IPPROTO_UDP) {{
    in_sport = in.sport;
    in_dport = in.dport;
  }} else if (in_proto != IPPROTO_ICMP || ((__u8 *)&in.sport)[0] != 8) {{
    return FWL_CONTINUE;
  }}
  __be32 in_src = in.ip.saddr;
  if (in_src != p->daddr) return FWL_CONTINUE;
  struct fwl_nat_key k = {{
    .src_addr = in.ip.daddr, .dst_addr = in_src,
    .src_port = bpf_ntohs(in_dport), .dst_port = bpf_ntohs(in_sport),
    .proto = in_proto,
  }};
  struct fwl_nat_value *v = bpf_map_lookup_elem(&fwl_nat, &k);
  if (!v || v->nat_type != FWL_NAT_DNAT) return FWL_CONTINUE;
  __be32 pod = v->new_addr;
  int local = bpf_map_lookup_elem(&fwl_ep_addr4, &pod) != 0;
{err_not_local}  __be16 pod_port =
      in_proto == IPPROTO_ICMP ? 0 : bpf_htons(v->new_port);
  v->last_seen_ns = bpf_ktime_get_ns();
  fwl_nat_stat(FWL_NAT_STAT_DENAT);
  fwl_nat_stat(FWL_NAT_STAT_ICMPERR);
  if (fwl_masq_rewrite(ctx, IPPROTO_ICMP, p->l4, FWL_MASQ_DADDR, p->daddr,
                       pod, 0, 0, 0))
    return XDP_DROP;
  if (bpf_l3_csum_replace(ctx, FWL_MASQ_IN_CSUM, in_src, pod, sizeof(pod)) ||
      bpf_skb_store_bytes(ctx, FWL_MASQ_IN_SADDR, &pod, sizeof(pod), 0))
    return XDP_DROP;
  if (in_sport != pod_port) {{
    if (bpf_l3_csum_replace(ctx, FWL_MASQ_ICSUM, in_sport, pod_port,
                            sizeof(pod_port)) ||
        bpf_skb_store_bytes(ctx, FWL_MASQ_IN_SPORT, &pod_port,
                            sizeof(pod_port), 0))
      return XDP_DROP;
  }}
{err_forward}  return FWL_CONTINUE;
}}

// The server's FIN or RST in a reply to a masqueraded flow, its mapping
// found under `k` and its transport header at `l4`, marked on the
// flow's anchor (`k` turned round): with the pod's FIN, the flow reads
// closed, and the collector frees its mapping and port within a minute.
//
// Global, so the verifier walks it once, and given the mapping's key,
// which the caller is done with: the verifier forgets what a global
// function's pointer points at, and given the parsed packet, which the
// caller goes on reading, it walked the rest of the program on both
// sides of the call. `k` is the caller's stack, never null.
__attribute__((noinline)) int fwl_masq_mark_reply(struct __sk_buff *ctx,
                                                  struct fwl_nat_key *k,
                                                  __u32 l4) {{
  if (!k || k->proto != IPPROTO_TCP) return 0;
  __u8 fl = fwl_masq_tcp_fl(ctx, IPPROTO_TCP, l4);
  if (!(fl & 0x05)) return 0;
  struct fwl_conn_key ak = {{
    .src_addr = k->dst_addr, .dst_addr = k->src_addr,
    .src_port = k->dst_port, .dst_port = k->src_port,
    .proto = IPPROTO_TCP,
  }};
  struct fwl_conn_value *a = bpf_map_lookup_elem(&conntrack, &ak);
  if (a) fwl_ct_mark_answer(a, fl);
  return 0;
}}

// @tc_ingress: a reply to a masqueraded or source-translated flow gets
// its original destination back, before anything reads it. FWL_CONTINUE
// to go on (translated or not); a verdict otherwise.
static __always_inline int fwl_masq_in(struct __sk_buff *ctx) {{
  struct fwl_masq_pkt p = {{}};
  __u8 proto = fwl_masq_parse(ctx, &p);
  if (!proto) return FWL_CONTINUE;
  // An error is about the datagram it carries, never its own ports-0
  // key, which would read as an echo's. An echo reply is the only other
  // ICMP a mapping is installed for.
  if (proto == IPPROTO_ICMP) {{
    if (FWL_ICMP_IS_ERROR(p.icmp_type)) return fwl_masq_err(ctx, &p);
    if (p.icmp_type != 0) return FWL_CONTINUE;
  }}
  struct fwl_nat_key k = {{
    .src_addr = p.saddr, .dst_addr = p.daddr,
    .src_port = bpf_ntohs(p.sport), .dst_port = bpf_ntohs(p.dport),
    .proto = proto,
  }};
  struct fwl_nat_value *v = bpf_map_lookup_elem(&fwl_nat, &k);
  if (!v) return FWL_CONTINUE;
  v->last_seen_ns = bpf_ktime_get_ns();
  fwl_nat_stat(FWL_NAT_STAT_DENAT);
  if (v->nat_type == FWL_NAT_DNAT) fwl_masq_mark_reply(ctx, &k, p.l4);
  __be32 addr = v->new_addr;
  __be16 port = proto == IPPROTO_ICMP ? 0 : bpf_htons(v->new_port);
  if (v->nat_type == FWL_NAT_DNAT) {{
    if (fwl_masq_rewrite(ctx, proto, p.l4, FWL_MASQ_DADDR, p.daddr, addr,
                         FWL_MASQ_DPORT, p.dport, port))
      return XDP_DROP;
{reply_forward}  }} else if (v->nat_type == FWL_NAT_SNAT) {{
    if (fwl_masq_rewrite(ctx, proto, p.l4, FWL_MASQ_SADDR, p.saddr, addr,
                         FWL_MASQ_SPORT, p.sport, port))
      return XDP_DROP;
  }}
  return FWL_CONTINUE;
}}
"""

# Inside `fwl_masq_in`, for a zone with `snat_remote`: the reply of a
# flow sent on to another node's backend goes back the way it came.
_MASQ_REPLY_FORWARD = """\
    // Not a local endpoint's: the reply of a flow this node sent on to
    // another node's backend, which goes back out the same way.
    if (!bpf_map_lookup_elem(&fwl_ep_addr4, &addr))
      return fwl_masq_fib(ctx, FWL_MASQ_STAT_REPLY_FORWARDED);
"""

# Inside `fwl_masq_err`. A zone without `snat_remote` translates an
# error only for a pod of this node, as IPv6 does; one with it sends an
# error for a NodePort flow's client back out, as it sends the reply.
_MASQ_ERR_LOCAL_ONLY = "  if (!local) return FWL_CONTINUE;\n"
_MASQ_ERR_FORWARD = (
  "  if (!local) return fwl_masq_fib(ctx, FWL_MASQ_STAT_REPLY_FORWARDED);\n")

_MASQ_IN_CALL = (
  "  {\n"
  "    int _nat = fwl_masq_in(ctx);\n"
  "    if (_nat != FWL_CONTINUE) return _nat;\n"
  "  }\n"
)

_MASQ_OUT_TEMPLATE = """\
// @tc_egress, after the rules and the Services reverse: a local
// endpoint's packet to outside the cluster leaves from this zone's
// address.
static __always_inline int fwl_masq_out(struct __sk_buff *ctx) {{
  struct fwl_masq_pkt p = {{}};
  __u8 proto = fwl_masq_parse(ctx, &p);
  if (!proto) return XDP_PASS;
  if (proto == IPPROTO_ICMP && p.icmp_type != 8) return XDP_PASS;
  struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr4, &p.saddr);
  if (!ep || ep->zone == 0x{zone_id:08X}u) return XDP_PASS;
  if (fwl_tbl_{table_id}_v4(bpf_ntohl(p.daddr))) return XDP_PASS;
  __be32 me = fwl_masq_addr();
  if (!me) {{
    fwl_masq_stat(FWL_MASQ_STAT_NO_ADDRESS);
    return XDP_PASS;
  }}
  if (fwl_masq_snat(ctx, &p, me)) return XDP_DROP;
  fwl_masq_stat(FWL_MASQ_STAT_MASQUERADED);
  return XDP_PASS;
}}
"""

# @tc_ingress of a `snat_remote` zone: every pass of the policy goes
# through this, which sends a Service flow on to another node's backend.
_SVC_REMOTE_TEMPLATE = """\
// @tc_ingress, after the rules passed a packet the Services translation
// gave a backend on another node: the source becomes this zone's
// address, so the reply comes back here, and it is sent on.
static __always_inline int fwl_svc_remote(struct __sk_buff *ctx) {{
  if (ctx->cb[0] != FWL_SVC_CB_REMOTE) return XDP_PASS;
  ctx->cb[0] = 0;
  struct fwl_masq_pkt p = {{}};
  __u8 proto = fwl_masq_parse(ctx, &p);
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return {not_v4};
{dsr_send}  __be32 me = fwl_masq_addr();
  if (!me) {{
    fwl_masq_stat(FWL_MASQ_STAT_NO_ADDRESS);
    return XDP_PASS;
  }}
  if (fwl_masq_snat(ctx, &p, me)) return XDP_DROP;
  return fwl_masq_fib(ctx, FWL_MASQ_STAT_FORWARDED);
}}

static __always_inline int fwl_svc_remote_r(struct __sk_buff *ctx, int r) {{
  return r == XDP_PASS ? fwl_svc_remote(ctx) : r;
}}
"""

# @tc_egress of a masquerading zone: every pass goes through the
# Services reverse (when the zone has Services), then the masquerade.
_ZONE_OUT_TEMPLATE = """\
static __always_inline int fwl_zone_out(struct __sk_buff *ctx) {{
{svc}  return fwl_masq_out(ctx);
}}

static __always_inline int fwl_zone_out_r(struct __sk_buff *ctx, int r) {{
  return r == XDP_PASS ? fwl_zone_out(ctx) : r;
}}
"""

# Inside the Services translation of a `snat_remote` zone.
SVC_CB_RESET = "  ctx->cb[0] = 0;\n"
SVC_REMOTE_MARK = (
  "  if (!bpf_map_lookup_elem(&fwl_ep_addr4, &be.ip))\n"
  "    ctx->cb[0] = FWL_SVC_CB_REMOTE;\n"
)

# --- Direct server return (`dsr = <cidr4 set>`, FWL_V04_SPEC.md § Direct
# server return) --------------------------------------------------------
#
# A Service flow the uplink sends on to another node's backend leaves
# with the client's own address rather than the node's (snat_remote),
# when the backend's address is in the zone's `dsr` set: its node is
# one that reads the option below. The flow's first packet -- a TCP SYN,
# and every UDP datagram, since nothing of a datagram flow says which
# is first -- carries the frontend it was addressed to in an IPv4
# option of 8 bytes after the fixed header: type FWL_DSR_OPT_TYPE (RFC
# 4727's experimental number 30, copied into fragments), length 8, the
# frontend's port and address in network order. The backend's node
# reads it at its own uplink, before anything else: a packet whose
# frontend is one of that node's own frontends and whose destination
# is one of that frontend's backends on that node records the reverse
# entry that gives the reply its frontend (`fwl_svc_rev`, flagged
# FWL_SVC_REV_DSR), and loses the option. The reply then leaves the
# backend's node from the frontend, straight to the client.
#
# Why an option, and not encapsulation: the frontend is all the
# backend's node needs, and a SYN or a datagram that fits the path with
# 8 more bytes carries it with no tunnel to make, no MTU taken from
# every flow, and no new device. Where it does not fit, a datagram goes
# the snat_remote way (its reply comes back through this node, as
# before), and a SYN is dropped and counted: TCP's own SYNs are small,
# and only one carrying data (Fast Open) can be too big.
#
# A fragment of a datagram goes the snat_remote way too, first and
# later alike: the fragments of one datagram must all take one way,
# and a later fragment has no ports for the other node to read.
_DSR_DECL = """\
// Direct server return: the option a flow's first packet carries to
// the backend's node, and what reading and writing it counted.
#define FWL_DSR_OPT_TYPE 0x9E
#define FWL_DSR_OPT_LEN  8
#define FWL_SVC_REV_DSR  2
#define FWL_DSR_TAKEN    (-2)

#define FWL_DSR_STAT_SENT     0
#define FWL_DSR_STAT_OPTION   1
#define FWL_DSR_STAT_SNAT     2
#define FWL_DSR_STAT_DROPPED  3
#define FWL_DSR_STAT_ACCEPTED 4
#define FWL_DSR_STAT_REFUSED  5
#define FWL_DSR_STAT_SLOTS    6

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_DSR_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} fwl_dsr_stats SEC(".maps");

static __always_inline void fwl_dsr_stat(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_dsr_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}
"""

# Inside the Services translation of a zone with `dsr`: the frontend a
# flow sent on to another node was addressed to, for its option.
SVC_DSR_MARK = (
  "  ctx->cb[1] = f.daddr;\n"
  "  ctx->cb[2] = f.dport;\n"
)

# Inside `fwl_svc_direct` of a zone with `dsr`: a packet of a flow
# another node sent here directly that opens nothing (a TCP segment
# after its SYN) is a packet of that flow, and refreshes its reverse
# entry with what it shows -- the client's FIN or RST -- as the
# frontend's node's translation would have.
SVC_DSR_DIRECT = (
  "  if (f->proto == IPPROTO_TCP && !fwl_svc_syn(tcp)) {\n"
  "    struct fwl_svc_flow dk = {};\n"
  "    dk.saddr = f->daddr;\n"
  "    dk.daddr = f->saddr;\n"
  "    dk.sport = f->dport;\n"
  "    dk.dport = f->sport;\n"
  "    dk.proto = f->proto;\n"
  f"    struct fwl_svc_rev_val *dv = bpf_map_lookup_elem(&{SVC_REV_MAP}, "
  "&dk);\n"
  "    if (dv && (dv->flags & FWL_SVC_REV_DSR)) {\n"
  "      __u64 dnow = bpf_ktime_get_ns();\n"
  f"      struct fwl_svc_life *dl = bpf_map_lookup_elem(&{SVC_LIFE_MAP}, "
  "&dk);\n"
  "      if (fwl_svc_lives(f->proto, dl, dnow))\n"
  f"        fwl_svc_touch(&{SVC_LIFE_MAP}, &dk, dl,\n"
  "                      fwl_svc_shows(f->proto, tcp, 0), dnow);\n"
  "    }\n"
  "  }\n"
)

# @tc_ingress of a zone with `dsr`, before the Services translation: an
# option from the wire.
_DSR_IN_TEMPLATE = """\
// Remove the option this zone reads, leaving the packet as it was sent:
// a 20-byte header, its length and checksum fixed. The skb's checksum
// state follows (the removal and BPF_F_RECOMPUTE_CSUM), for the stack
// that delivers it. 0, or -1.
static __always_inline int fwl_dsr_pop(struct __sk_buff *ctx) {{
  struct iphdr ip;
  if (bpf_skb_load_bytes(ctx, FWL_SVC_IP_OFF, &ip, sizeof(ip))) return -1;
  if (bpf_skb_adjust_room(ctx, -FWL_DSR_OPT_LEN, BPF_ADJ_ROOM_NET, 0))
    return -1;
  ip.ihl = 5;
  ip.tot_len = bpf_htons(bpf_ntohs(ip.tot_len) - FWL_DSR_OPT_LEN);
  ip.check = 0;
  ip.check = fwl_svc_csum(&ip, sizeof(ip));
  return bpf_skb_store_bytes(ctx, FWL_SVC_IP_OFF, &ip, sizeof(ip),
                             BPF_F_RECOMPUTE_CSUM) ? -1 : 0;
}}

// A packet another node sent on to a backend here, its frontend in the
// option after a 20-byte header. Accepted only when the frontend is one
// of this node's own (the same Service's address and port), its origins
// admit the client as they would here, and the destination is a backend
// of that frontend on this node: so a forged option can make a backend
// answer only as its own Service. The reply's reverse entry is written
// (a SYN begins it again; a live one of this frontend is refreshed),
// the option removed, and the packet goes on to the rules as the
// frontend's flow translated: FWL_DSR_TAKEN. Anything else that carries
// the option is dropped and counted; a packet without it is
// FWL_CONTINUE.
static __always_inline int fwl_dsr_in(struct __sk_buff *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return FWL_CONTINUE;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return FWL_CONTINUE;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) return FWL_CONTINUE;
  if (ip->ihl != 5 + FWL_DSR_OPT_LEN / 4) return FWL_CONTINUE;
  __u8 *opt = (void *)(ip + 1);
  if ((void *)(opt + FWL_DSR_OPT_LEN) > data_end) return FWL_CONTINUE;
  if (opt[0] != FWL_DSR_OPT_TYPE || opt[1] != FWL_DSR_OPT_LEN)
    return FWL_CONTINUE;
  __be16 vport;
  __be32 vip;
  __builtin_memcpy(&vport, opt + 2, sizeof(vport));
  __builtin_memcpy(&vip, opt + 4, sizeof(vip));
  __u8 proto = ip->protocol;
  __be16 *ports = (void *)(opt + FWL_DSR_OPT_LEN);
  // Only a whole TCP or UDP packet is ever given the option.
  if ((proto != IPPROTO_TCP && proto != IPPROTO_UDP) ||
      (ip->frag_off & bpf_htons(0x3FFF)) ||
      (void *)(ports + 2) > data_end) {{
    fwl_dsr_stat(FWL_DSR_STAT_REFUSED);
    return XDP_DROP;
  }}
  struct fwl_svc_flow f = {{}};
  f.saddr = ip->saddr;
  f.daddr = ip->daddr;
  f.sport = ports[0];
  f.dport = ports[1];
  f.proto = proto;
  __u8 tcp = fwl_svc_tcp_flags(ctx, proto,
                               FWL_SVC_IP_OFF + 20 + FWL_DSR_OPT_LEN);
  struct fwl_svc_key k = {{
    .vip = vip, .port = vport, .proto = proto, .pad = 0 }};
  __u32 *sv = bpf_map_lookup_elem(&{svc_map}, &k);
  if (!sv) {{
    fwl_dsr_stat(FWL_DSR_STAT_REFUSED);
    return XDP_DROP;
  }}
  __u32 number = *sv & FWL_SVC_NUMBER_MASK;
{origin_check}
  struct fwl_ep_addr *dep = bpf_map_lookup_elem(&fwl_ep_addr4, &f.daddr);
  if (!dep) {{
    fwl_dsr_stat(FWL_DSR_STAT_REFUSED);
    return XDP_DROP;
  }}
  __u64 now = bpf_ktime_get_ns();
  struct fwl_svc_flow rk = {{}};
  rk.saddr = f.daddr;
  rk.daddr = f.saddr;
  rk.sport = f.dport;
  rk.dport = f.sport;
  rk.proto = proto;
  struct fwl_svc_rev_val want = {{
    .addr = vip, .port = vport, .flags = FWL_SVC_REV_DSR, .pad = 0 }};
  __u8 shows = fwl_svc_shows(proto, tcp, 0);
  struct fwl_svc_rev_val *have = bpf_map_lookup_elem(&{rev_map}, &rk);
  struct fwl_svc_life *hl =
      have ? bpf_map_lookup_elem(&{life_map}, &rk) : 0;
  int live = have && have->addr == want.addr && have->port == want.port &&
             have->flags == want.flags && !fwl_svc_syn(tcp) &&
             fwl_svc_lives(proto, hl, now);
  // A backend that has left this frontend is still reached by an
  // established TCP connection's later packets, as the sending node
  // keeps it there (fwl_svc_keeps); anything else is refused.
  if (!fwl_svc_alive(number, f.daddr, f.dport) &&
      !(live && proto == IPPROTO_TCP)) {{
    fwl_dsr_stat(FWL_DSR_STAT_REFUSED);
    return XDP_DROP;
  }}
  // A flow that opens (a SYN, a datagram) on a 4-tuple another live
  // flow holds here is dropped, counted `clash`, and the older keeps it,
  // as at the frontend's own uplink: another frontend's live entry, or
  // with no entry, a direct connection -- conntrack's, where the object
  // reads it, or a TCP socket of the node's at its own address.
  if (!live && (proto != IPPROTO_TCP || fwl_svc_syn(tcp))) {{
    int ours = have && have->addr == want.addr &&
               have->port == want.port && have->flags == want.flags;
    struct fwl_svc_flow t = {{}};
    t.saddr = f.saddr;
    t.daddr = f.daddr;
    t.sport = f.sport;
    t.dport = f.dport;
    t.proto = proto;
    if (have ? !ours && fwl_svc_held(proto, hl, now)
             : fwl_svc_ct_held(&t){dsr_sk_held}) {{
      fwl_svc_stat(FWL_SVC_STAT_CLASH);
      return XDP_DROP;
    }}
  }}
  if (live) {{
    fwl_svc_touch(&{life_map}, &rk, hl, shows, now);
  }} else {{
    struct fwl_svc_life nl = {{ .seen = now, .state = shows }};
    bpf_map_update_elem(&{rev_map}, &rk, &want, BPF_ANY);
    bpf_map_update_elem(&{life_map}, &rk, &nl, BPF_ANY);
  }}
  if (fwl_dsr_pop(ctx)) {{
    fwl_svc_stat(FWL_SVC_STAT_ERROR);
    return XDP_DROP;
  }}
  fwl_dsr_stat(FWL_DSR_STAT_ACCEPTED);
  return FWL_DSR_TAKEN;
}}
"""

# @tc_ingress of a zone with `dsr`, inside `fwl_svc_remote`: the send.
_DSR_SEND_TEMPLATE = """\
// Whether a packet 8 bytes longer still fits the route to its
// destination: -1 when the FIB says it would need fragmenting, 0
// otherwise (it fits, or the FIB has no answer, which the send asks
// again and leaves to the stack).
static __always_inline int fwl_dsr_fits(struct __sk_buff *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct iphdr *ip = data + FWL_MASQ_IP_OFF;
  if ((void *)(ip + 1) > data_end) return -1;
  struct bpf_fib_lookup fib = {{}};
  fib.family = AF_INET;
  fib.tos = ip->tos;
  fib.l4_protocol = ip->protocol;
  fib.tot_len = bpf_ntohs(ip->tot_len) + FWL_DSR_OPT_LEN;
  fib.ipv4_src = ip->saddr;
  fib.ipv4_dst = ip->daddr;
  fib.ifindex = ctx->ifindex;
  return bpf_fib_lookup(ctx, &fib, sizeof(fib), 0) ==
         BPF_FIB_LKUP_RET_FRAG_NEEDED ? -1 : 0;
}}

// Insert the option naming frontend `vip:vport` after the fixed IPv4
// header, and fix the header's length and checksum. The transport
// checksum covers none of it. 0, or -1 with the packet as it was.
static __always_inline int fwl_dsr_push(struct __sk_buff *ctx, __be32 vip,
                                        __be16 vport) {{
  struct iphdr ip;
  if (bpf_skb_load_bytes(ctx, FWL_MASQ_IP_OFF, &ip, sizeof(ip))) return -1;
  if (bpf_skb_adjust_room(ctx, FWL_DSR_OPT_LEN, BPF_ADJ_ROOM_NET, 0))
    return -1;
  __u8 hdr[20 + FWL_DSR_OPT_LEN];
  ip.ihl = 5 + FWL_DSR_OPT_LEN / 4;
  ip.tot_len = bpf_htons(bpf_ntohs(ip.tot_len) + FWL_DSR_OPT_LEN);
  ip.check = 0;
  __builtin_memcpy(hdr, &ip, sizeof(ip));
  hdr[20] = FWL_DSR_OPT_TYPE;
  hdr[21] = FWL_DSR_OPT_LEN;
  __builtin_memcpy(hdr + 22, &vport, sizeof(vport));
  __builtin_memcpy(hdr + 24, &vip, sizeof(vip));
  __u16 c = fwl_svc_csum(hdr, sizeof(hdr));
  __builtin_memcpy(hdr + 10, &c, sizeof(c));
  return bpf_skb_store_bytes(ctx, FWL_MASQ_IP_OFF, hdr, sizeof(hdr),
                             BPF_F_RECOMPUTE_CSUM) ? -1 : 0;
}}

// A Service flow's packet the rules passed, for a backend on another
// node: when that backend is in the zone's `dsr` set, sent on with the
// client's address, its first packet carrying the frontend. FWL_CONTINUE
// for the snat_remote way; a verdict otherwise.
static __always_inline int fwl_dsr_send(struct __sk_buff *ctx,
                                        const struct fwl_masq_pkt *p) {{
  if (!fwl_tbl_{table_id}_v4(bpf_ntohl(p->daddr))) return FWL_CONTINUE;
  __be32 vip = ctx->cb[1];
  __be16 vport = (__be16)ctx->cb[2];
  int opt;
  if (p->proto == IPPROTO_UDP) {{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct iphdr *ip = data + FWL_MASQ_IP_OFF;
    if ((void *)(ip + 1) > data_end) return XDP_DROP;
    if (ip->frag_off & bpf_htons(0x3FFF)) {{
      fwl_dsr_stat(FWL_DSR_STAT_SNAT);
      return FWL_CONTINUE;
    }}
    opt = 1;
  }} else {{
    opt = fwl_svc_syn(fwl_svc_tcp_flags(ctx, p->proto, p->l4));
  }}
  if (opt) {{
    if (fwl_dsr_fits(ctx) || fwl_dsr_push(ctx, vip, vport)) {{
      if (p->proto == IPPROTO_UDP) {{
        fwl_dsr_stat(FWL_DSR_STAT_SNAT);
        return FWL_CONTINUE;
      }}
      fwl_dsr_stat(FWL_DSR_STAT_DROPPED);
      return XDP_DROP;
    }}
    fwl_dsr_stat(FWL_DSR_STAT_OPTION);
  }}
  fwl_dsr_stat(FWL_DSR_STAT_SENT);
  return fwl_masq_fib(ctx, FWL_MASQ_STAT_FORWARDED);
}}
"""

DSR_SEND_CALL = (
  "  {\n"
  "    int _dsr = fwl_dsr_send(ctx, &p);\n"
  "    if (_dsr != FWL_CONTINUE) return _dsr;\n"
  "  }\n"
)


def dsr_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_dsr_stats`, read off the emitted #defines."""
  return {
    int(n): name.lower() for name, n in re.findall(
      r"#define FWL_DSR_STAT_(\w+)\s+(\d+)", c_source)
    if name != "SLOTS"
  }


# --- IPv6 source NAT: masquerade6 and snat_remote over services6 --------
#
# The IPv4 translation above, for IPv6, with maps of its own: `fwl_nat6`
# (the reply mappings, 16-byte addresses; `fd`'s collector sweeps it
# against `conntrack6` as it sweeps `fwl_nat` against `conntrack`) and
# the zone's IPv6 address in slot 0 of `fwl_nat6_cfg_<zone>`, which `fd`
# writes from the IPv6 address recorded for the zone's endpoint. Both
# are compiled in only when a zone translates IPv6 -- `masquerade6 =
# <cidr6 set>`, or `snat_remote = on` with `services6` -- so an
# IPv4-only bundle is the bytes it always was. The stats are IPv4's
# (`fwl_masq_stats`, `fwl_nat_stats`): one tally for the uplink.
#
# What differs from IPv4, and why:
#
#   * the parse takes an untagged IPv6 frame whose next header is TCP,
#     UDP or ICMPv6: a fragment or an extension header has another next
#     header and is left alone, as an IPv4 fragment is;
#   * there is no IP header checksum, but TCP's, UDP's and ICMPv6's
#     cover the pseudo-header, so an address rewrite fixes the L4
#     checksum by one `bpf_csum_diff` over the 16 bytes with
#     BPF_F_PSEUDO_HDR -- ICMPv6's too, which ICMPv4's never needed;
#   * an echo request (128) is translated by address only, its mapping
#     keyed on ports 0 and its reply (129) translated back, as IPv4's;
#   * an ICMPv6 error (types 1-4: destination unreachable, packet too
#     big, time exceeded, parameter problem) about a masqueraded flow is
#     translated back to the pod off the datagram it carries: the outer
#     destination and the embedded source and port. IPv6 routers never
#     fragment, so without this a pod behind the node could never learn
#     a smaller path MTU;
#   * never masqueraded: a destination in the `cidr6` set, link-local
#     (fe80::/10) or multicast (ff00::/8);
#   * the FIB send decrements the hop limit, which no checksum covers.
NAT6_MAP = "fwl_nat6"

_MASQ6_DECL = """\
#ifndef AF_INET6
#define AF_INET6 10
#endif

// The IPv6 reply mappings. `include/f/types.h` FwlNat6Key / FwlNat6Value
// are the same 40 and 32 bytes.
struct fwl_nat6_key {
  __u32 src_addr[4];
  __u32 dst_addr[4];
  __u16 src_port;
  __u16 dst_port;
  __u8  proto;
  __u8  pad[3];
};

struct fwl_nat6_value {
  __u64 last_seen_ns;
  __u32 new_addr[4];
  __u16 new_port;
  __u8  nat_type;
  __u8  pad[5];
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct fwl_nat6_key);
  __type(value, struct fwl_nat6_value);
} fwl_nat6 SEC(".maps");

struct fwl_nat6_cfg {
  __u32 masq_addr[4];
};
"""

_NAT6_CFG_DECL_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_nat6_cfg);
}} {name} SEC(".maps");
"""

_MASQ6_HELPERS_TEMPLATE = """\
static __always_inline int fwl_masq6_eq(const __be32 *a, const __be32 *b) {{
  return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}}

static __always_inline void fwl_masq6_cpy(__be32 *to, const __be32 *from) {{
  to[0] = from[0];
  to[1] = from[1];
  to[2] = from[2];
  to[3] = from[3];
}}

// `fwl_nat_hash` over IPv6: each address as its four words, most
// significant first. fwl/fwl/interpreter.py `_nat6_hash` is the same.
static __always_inline __u32 fwl_nat6_hash(
    const __be32 *a, const __be32 *b, __u16 p, __u16 q) {{
  __u32 h = 2166136261u;
  for (int i = 0; i < 4; i++) h = (h ^ bpf_ntohl(a[i])) * 16777619u;
  for (int i = 0; i < 4; i++) h = (h ^ bpf_ntohl(b[i])) * 16777619u;
  h = (h ^ (__u32)p) * 16777619u;
  h = (h ^ (__u32)q) * 16777619u;
  h ^= h >> 15;
  return h;
}}

struct fwl_masq6_pkt {{
  __be32 saddr[4];
  __be32 daddr[4];
  __be16 sport;
  __be16 dport;
  __u8 proto;
  __u8 icmp_type;
  // The offset of the transport header; 0 for a later fragment.
  __u16 l4;
}};

// Untagged IPv6 whose upper-layer protocol is TCP or UDP (with their
// ports) or ICMPv6 (with its type), with no extension header or with a
// fragment header alone (`fwl_frag6`; a later fragment has its first
// fragment's). An ICMPv6 error that is a fragment is not read. Returns
// the upper-layer protocol, or 0.
static __always_inline __u8 fwl_masq6_parse(struct __sk_buff *ctx,
                                            struct fwl_masq6_pkt *p) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return 0;
  if (eth->h_proto != bpf_htons(ETH_P_IPV6)) return 0;
  struct ipv6hdr *ip6 = (void *)(eth + 1);
  if ((void *)(ip6 + 1) > data_end) return 0;
  __u8 nh = 0;
  struct fwl_frag_l4 h = {{}};
  int off = fwl_frag6(ip6, data_end, &nh, &h);
  if (off < 0) return 0;
  if (nh == IPPROTO_TCP || nh == IPPROTO_UDP) {{
    __be16 ports[2];
    __builtin_memcpy(ports, h.b, 4);
    p->sport = ports[0];
    p->dport = ports[1];
  }} else if (nh == IPPROTO_ICMPV6) {{
    p->icmp_type = h.b[0];
    if (h.b[0] < 128 && off != FWL_FRAG_V6_L4) return 0;
  }} else {{
    return 0;
  }}
  __builtin_memcpy(p->saddr, &ip6->saddr, 16);
  __builtin_memcpy(p->daddr, &ip6->daddr, 16);
  p->proto = nh;
  p->l4 = off;
  return nh;
}}

#define FWL_MASQ6_IP_OFF  14
#define FWL_MASQ6_HOP     (FWL_MASQ6_IP_OFF + 7)
#define FWL_MASQ6_SADDR   (FWL_MASQ6_IP_OFF + 8)
#define FWL_MASQ6_DADDR   (FWL_MASQ6_IP_OFF + 24)
// The ports, within the transport header.
#define FWL_MASQ6_SPORT   0
#define FWL_MASQ6_DPORT   2
#define FWL_MASQ6_ICSUM   (FWL_MASQ6_IP_OFF + 42)
// An ICMPv6 error's embedded datagram: its IPv6 header after the 8
// bytes of the error's own, then its first transport bytes.
#define FWL_MASQ6_IN_IP   (FWL_MASQ6_IP_OFF + 48)
#define FWL_MASQ6_IN_NH   (FWL_MASQ6_IN_IP + 6)
#define FWL_MASQ6_IN_SADDR (FWL_MASQ6_IN_IP + 8)
#define FWL_MASQ6_IN_DADDR (FWL_MASQ6_IN_IP + 24)
#define FWL_MASQ6_IN_SPORT (FWL_MASQ6_IN_IP + 40)

// Rewrite one IPv6 address and, for TCP and UDP, its port, fixing the
// L4 checksum -- the address through the pseudo-header, by its
// difference, for ICMPv6 as for TCP and UDP; the port plainly. The
// transport header is at `l4`; 0 is a later fragment, which has none,
// so only its address changes. A UDP checksum the helpers mark mangled
// stays valid. Invalidates every packet pointer. 0, or -1.
static __always_inline int fwl_masq6_rewrite(
    struct __sk_buff *ctx, __u8 proto, __u32 l4, __u32 addr_off,
    const __be32 *from_a, const __be32 *to_a, __u32 port_off,
    __be16 from_p, __be16 to_p) {{
  int ports = l4 && (proto == IPPROTO_TCP || proto == IPPROTO_UDP);
  __u32 csum_off = l4 + (proto == IPPROTO_TCP ? 16 :
                         proto == IPPROTO_UDP ? 6 : 2);
  __u64 mangled = proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0;
  if (!fwl_masq6_eq(from_a, to_a)) {{
    __be32 from[4], to[4];
    fwl_masq6_cpy(from, from_a);
    fwl_masq6_cpy(to, to_a);
    __s64 diff = bpf_csum_diff(from, 16, to, 16, 0);
    if (diff < 0) return -1;
    if (l4 && bpf_l4_csum_replace(ctx, csum_off, 0, (__u32)diff,
                                  mangled | BPF_F_PSEUDO_HDR))
      return -1;
    if (bpf_skb_store_bytes(ctx, addr_off, to, 16, 0)) return -1;
  }}
  if (ports && from_p != to_p) {{
    if (bpf_l4_csum_replace(ctx, csum_off, from_p, to_p,
                            mangled | sizeof(to_p)))
      return -1;
    if (bpf_skb_store_bytes(ctx, l4 + port_off, &to_p, sizeof(to_p), 0))
      return -1;
  }}
  return 0;
}}

static __always_inline int fwl_nat6_same(const struct fwl_nat6_value *a,
                                         const struct fwl_nat6_value *b) {{
  return fwl_masq6_eq(a->new_addr, b->new_addr) &&
         a->new_port == b->new_port && a->nat_type == b->nat_type;
}}

// `fwl_masq_walk` for an IPv6 flow's reply mapping, global for the same
// reason.
__attribute__((noinline)) int fwl_masq6_walk(struct fwl_nat6_key *rk,
                                             struct fwl_nat6_value *rv,
                                             __u32 h) {{
  if (!rk || !rv) return FWL_MASQ_REFUSED << 16;
  __u32 step = fwl_masq_step(h);
  __u16 free = 0;
  for (int i = 0; i < FWL_MASQ_ALLOC_TRIES; i++) {{
    __u16 cand = (__u16)(FWL_MASQ_PORT_BASE
                         + ((h + (__u32)i * step) & FWL_MASQ_PORT_MASK));
    rk->dst_port = cand;
    struct fwl_nat6_value *cx = bpf_map_lookup_elem(&fwl_nat6, rk);
    if (!cx) {{
      if (!free) free = cand;
      continue;
    }}
    // Our own earlier claim: a later packet of this flow.
    if (fwl_nat6_same(cx, rv)) {{
      cx->last_seen_ns = rv->last_seen_ns;
      return (FWL_MASQ_OWN << 16) | cand;
    }}
  }}
  if (!free) return FWL_MASQ_REFUSED << 16;
  rk->dst_port = free;
  long rc = bpf_map_update_elem(&fwl_nat6, rk, rv, BPF_NOEXIST);
  if (rc == 0) return (FWL_MASQ_INSTALLED << 16) | free;
  if (rc == -7) return FWL_MASQ_FULL << 16;
  // Another CPU claimed it between the lookup and the insert.
  struct fwl_nat6_value *cx = bpf_map_lookup_elem(&fwl_nat6, rk);
  if (cx && fwl_nat6_same(cx, rv)) return (FWL_MASQ_OWN << 16) | free;
  return FWL_MASQ_REFUSED << 16;
}}

// `fwl_masq_claim` for IPv6: a port from the masquerade range by the
// same probe (`fwl_masq6_walk`),
// or for an echo request (no ports) its ports-0 key or nothing. 0 and
// the port in `*got`, or -1 with nothing installed.
static __always_inline int fwl_masq6_claim(
    struct fwl_nat6_key *rk, struct fwl_nat6_value *rv, int has_ports,
    __u16 *got) {{
  __u16 want = rk->dst_port;
  if (!has_ports) {{
    long rc = bpf_map_update_elem(&fwl_nat6, rk, rv, BPF_NOEXIST);
    if (rc == 0) {{
      *got = 0;
      fwl_nat_stat(FWL_NAT_STAT_INSTALLED);
      return 0;
    }}
    if (rc == -7) {{
      fwl_nat_stat(FWL_NAT_STAT_TABLE_FULL);
      fwl_nat_stat(FWL_NAT_STAT_REFUSED);
      return -1;
    }}
    struct fwl_nat6_value *ex = bpf_map_lookup_elem(&fwl_nat6, rk);
    if (ex && fwl_nat6_same(ex, rv)) {{
      ex->last_seen_ns = rv->last_seen_ns;
      *got = 0;
      return 0;
    }}
    fwl_nat_stat(FWL_NAT_STAT_REFUSED);
    return -1;
  }}
  __u32 h = fwl_nat6_hash(rv->new_addr, rk->src_addr, want, rk->src_port);
  int r = fwl_masq_claimed(fwl_masq6_walk(rk, rv, h), got);
  rk->dst_port = r ? want : *got;
  return r;
}}

// `fwl_masq_anchor` for an IPv6 flow, in conntrack6.
__attribute__((noinline)) int fwl_masq6_anchor(struct __sk_buff *ctx,
                                               struct fwl_conn_key6 *ck,
                                               __u32 l4, __u64 now) {{
  if (!ck) return 0;
  __u8 proto = ck->proto;
  __u8 fl = fwl_masq_tcp_fl(ctx, proto, l4);
  struct fwl_conn_value *cv = bpf_map_lookup_elem(&conntrack6, ck);
  if (cv) {{
    cv->last_seen_ns = now;
    cv->packets += 1;
    if (l4) fwl_masq_seen(cv, proto, fl);
    return 0;
  }}
  struct fwl_conn_value nv = {{
    .last_seen_ns = now, .packets = 1,
    .state = fwl_masq_marks((fl & 0x02) ? 0x81 : 0x01, proto, fl, 0),
  }};
  bpf_map_update_elem(&conntrack6, ck, &nv, BPF_NOEXIST);
  return 0;
}}

// Give packet `p` the source `me`: claim the reply mapping, track the
// translated flow in conntrack6 (the mapping's anchor, which `fd`'s
// collector asks before it frees the mapping), and rewrite. 0, or -1
// when no mapping could be claimed and nothing was touched.
static __always_inline int fwl_masq6_snat(struct __sk_buff *ctx,
                                          const struct fwl_masq6_pkt *p,
                                          const __be32 *me) {{
  int has_ports = p->proto != IPPROTO_ICMPV6;
  __u64 now = bpf_ktime_get_ns();
  struct fwl_nat6_key rk = {{}};
  fwl_masq6_cpy(rk.src_addr, p->daddr);
  fwl_masq6_cpy(rk.dst_addr, me);
  rk.src_port = bpf_ntohs(p->dport);
  rk.dst_port = bpf_ntohs(p->sport);
  rk.proto = p->proto;
  struct fwl_nat6_value rv = {{}};
  rv.last_seen_ns = now;
  fwl_masq6_cpy(rv.new_addr, p->saddr);
  rv.new_port = bpf_ntohs(p->sport);
  rv.nat_type = FWL_NAT_DNAT;
  __u16 got = 0;
  if (fwl_masq6_claim(&rk, &rv, has_ports, &got) != 0) return -1;
  struct fwl_conn_key6 ck = {{}};
  fwl_masq6_cpy(ck.src_addr, me);
  fwl_masq6_cpy(ck.dst_addr, p->daddr);
  ck.src_port = got;
  ck.dst_port = bpf_ntohs(p->dport);
  ck.proto = p->proto;
  fwl_masq6_anchor(ctx, &ck, p->l4, now);
  __be16 new_sport = has_ports ? bpf_htons(got) : p->sport;
  return fwl_masq6_rewrite(ctx, p->proto, p->l4, FWL_MASQ6_SADDR,
                           p->saddr, me, FWL_MASQ6_SPORT, p->sport,
                           new_sport);
}}

// This zone's own IPv6 address into `out`: 1, or 0 for none.
static __always_inline int fwl_masq6_addr(__be32 *out) {{
  __u32 k = 0;
  struct fwl_nat6_cfg *cfg = bpf_map_lookup_elem(&{cfg6_map}, &k);
  if (!cfg) return 0;
  fwl_masq6_cpy(out, cfg->masq_addr);
  return (out[0] | out[1] | out[2] | out[3]) != 0;
}}

// `fwl_masq_fib` for IPv6: the route and the next hop from the FIB, the
// hop limit one less (no checksum covers it), the hop's MACs. With no
// route -- forwarding off, no entry, a hop limit that would expire --
// the packet is the stack's, counted.
static __always_inline int fwl_masq6_fib(struct __sk_buff *ctx,
                                         __u32 slot) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ipv6hdr *ip6 = data + FWL_MASQ6_IP_OFF;
  if ((void *)(ip6 + 1) > data_end) return XDP_DROP;
  struct bpf_fib_lookup fib = {{}};
  fib.family = AF_INET6;
  fib.flowinfo = *(__be32 *)ip6 & bpf_htonl(0x0FFFFFFF);
  fib.l4_protocol = ip6->nexthdr;
  fib.tot_len = bpf_ntohs(ip6->payload_len) + 40;
  __builtin_memcpy(fib.ipv6_src, &ip6->saddr, 16);
  __builtin_memcpy(fib.ipv6_dst, &ip6->daddr, 16);
  fib.ifindex = ctx->ifindex;
  __u8 hop = ip6->hop_limit;
  if (hop <= 1) {{
    fwl_masq_stat(FWL_MASQ_STAT_NO_ROUTE);
    return XDP_PASS;
  }}
  long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
  if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH) {{
    fwl_masq_stat(FWL_MASQ_STAT_NO_ROUTE);
    return XDP_PASS;
  }}
  __u8 next = hop - 1;
  if (bpf_skb_store_bytes(ctx, FWL_MASQ6_HOP, &next, sizeof(next), 0))
    return XDP_DROP;
  fwl_masq_stat(slot);
  if (rc == BPF_FIB_LKUP_RET_NO_NEIGH) {{
    struct bpf_redir_neigh nh = {{ .nh_family = AF_INET6 }};
    __builtin_memcpy(nh.ipv6_nh, fib.ipv6_dst, 16);
    return bpf_redirect_neigh(fib.ifindex, &nh, sizeof(nh), 0);
  }}
  __u8 macs[12];
  __builtin_memcpy(macs, fib.dmac, 6);
  __builtin_memcpy(macs + 6, fib.smac, 6);
  if (bpf_skb_store_bytes(ctx, 0, macs, sizeof(macs), 0)) return XDP_DROP;
  return bpf_redirect(fib.ifindex, 0);
}}
"""

# @tc_ingress, after the IPv4 reverse and before the Services
# translation: an IPv6 reply, or an ICMPv6 error about a translated
# flow, translated back.
_MASQ6_IN_TEMPLATE = """\
// An ICMPv6 error (types 1-4) about a flow this zone translated, sent
// to the zone's address: the datagram it carries is the translated one
// (from the zone's address and port), so its reversed tuple is the
// mapping's key. The error is given the pod as its destination, and
// the datagram the pod's own address and port, so the pod's socket
// takes it -- packet too big above all, which is how a pod behind the
// node learns a smaller path MTU. Only for a mapping back to a local
// endpoint; anything else goes on untouched.
static __always_inline int fwl_masq6_err(struct __sk_buff *ctx,
                                         const struct fwl_masq6_pkt *p) {{
  __u8 in_nh = 0;
  if (bpf_skb_load_bytes(ctx, FWL_MASQ6_IN_NH, &in_nh, 1))
    return FWL_CONTINUE;
  if (in_nh != IPPROTO_TCP && in_nh != IPPROTO_UDP &&
      in_nh != IPPROTO_ICMPV6)
    return FWL_CONTINUE;
  __be32 in_src[4], in_dst[4];
  __be16 in_ports[2] = {{0, 0}};
  if (bpf_skb_load_bytes(ctx, FWL_MASQ6_IN_SADDR, in_src, 16) ||
      bpf_skb_load_bytes(ctx, FWL_MASQ6_IN_DADDR, in_dst, 16) ||
      bpf_skb_load_bytes(ctx, FWL_MASQ6_IN_SPORT, in_ports, 4))
    return FWL_CONTINUE;
  // An echo request was translated by address only, keyed on ports 0.
  if (in_nh == IPPROTO_ICMPV6) {{
    if (((__u8 *)in_ports)[0] != 128) return FWL_CONTINUE;
    in_ports[0] = 0;
    in_ports[1] = 0;
  }}
  if (!fwl_masq6_eq(in_src, p->daddr)) return FWL_CONTINUE;
  struct fwl_nat6_key k = {{}};
  fwl_masq6_cpy(k.src_addr, in_dst);
  fwl_masq6_cpy(k.dst_addr, in_src);
  k.src_port = bpf_ntohs(in_ports[1]);
  k.dst_port = bpf_ntohs(in_ports[0]);
  k.proto = in_nh;
  struct fwl_nat6_value *v = bpf_map_lookup_elem(&fwl_nat6, &k);
  if (!v || v->nat_type != FWL_NAT_DNAT) return FWL_CONTINUE;
  struct fwl_ep_key6 ek = {{}};
  __builtin_memcpy(ek.addr, v->new_addr, 16);
  if (!bpf_map_lookup_elem(&fwl_ep_addr6, &ek)) return FWL_CONTINUE;
  __be32 pod[4];
  fwl_masq6_cpy(pod, v->new_addr);
  __be16 pod_port = in_nh == IPPROTO_ICMPV6 ? 0 : bpf_htons(v->new_port);
  v->last_seen_ns = bpf_ktime_get_ns();
  fwl_nat_stat(FWL_NAT_STAT_DENAT);
  fwl_nat_stat(FWL_NAT_STAT_ICMPERR);
  // The outer destination: through the pseudo-header.
  if (fwl_masq6_rewrite(ctx, IPPROTO_ICMPV6, p->l4, FWL_MASQ6_DADDR,
                        p->daddr, pod, 0, 0, 0))
    return XDP_DROP;
  // The embedded source and port: plain bytes of the ICMPv6 message.
  __s64 diff = bpf_csum_diff(in_src, 16, pod, 16, 0);
  if (diff < 0) return XDP_DROP;
  if (bpf_l4_csum_replace(ctx, FWL_MASQ6_ICSUM, 0, (__u32)diff, 0) ||
      bpf_skb_store_bytes(ctx, FWL_MASQ6_IN_SADDR, pod, 16, 0))
    return XDP_DROP;
  if (in_nh != IPPROTO_ICMPV6 && in_ports[0] != pod_port) {{
    if (bpf_l4_csum_replace(ctx, FWL_MASQ6_ICSUM, in_ports[0], pod_port,
                            sizeof(pod_port)) ||
        bpf_skb_store_bytes(ctx, FWL_MASQ6_IN_SPORT, &pod_port,
                            sizeof(pod_port), 0))
      return XDP_DROP;
  }}
  return FWL_CONTINUE;
}}

// `fwl_masq_mark_reply` for an IPv6 reply, global for the same reason.
__attribute__((noinline)) int fwl_masq6_mark_reply(struct __sk_buff *ctx,
                                                   struct fwl_nat6_key *k,
                                                   __u32 l4) {{
  if (!k || k->proto != IPPROTO_TCP) return 0;
  __u8 fl = fwl_masq_tcp_fl(ctx, IPPROTO_TCP, l4);
  if (!(fl & 0x05)) return 0;
  struct fwl_conn_key6 ak = {{}};
  fwl_masq6_cpy(ak.src_addr, k->dst_addr);
  fwl_masq6_cpy(ak.dst_addr, k->src_addr);
  ak.src_port = k->dst_port;
  ak.dst_port = k->src_port;
  ak.proto = IPPROTO_TCP;
  struct fwl_conn_value *a = bpf_map_lookup_elem(&conntrack6, &ak);
  if (a) fwl_ct_mark_answer(a, fl);
  return 0;
}}

// @tc_ingress: an IPv6 reply to a masqueraded or source-translated flow
// gets its original destination back, before anything reads it.
// FWL_CONTINUE to go on (translated or not); a verdict otherwise.
static __always_inline int fwl_masq6_in(struct __sk_buff *ctx) {{
  struct fwl_masq6_pkt p = {{}};
  __u8 proto = fwl_masq6_parse(ctx, &p);
  if (!proto) return FWL_CONTINUE;
  if (proto == IPPROTO_ICMPV6) {{
    if (p.icmp_type >= 1 && p.icmp_type <= 4)
      return fwl_masq6_err(ctx, &p);
    // An echo reply is the only other ICMPv6 a mapping is for.
    if (p.icmp_type != 129) return FWL_CONTINUE;
  }}
  struct fwl_nat6_key k = {{}};
  fwl_masq6_cpy(k.src_addr, p.saddr);
  fwl_masq6_cpy(k.dst_addr, p.daddr);
  k.src_port = bpf_ntohs(p.sport);
  k.dst_port = bpf_ntohs(p.dport);
  k.proto = proto;
  struct fwl_nat6_value *v = bpf_map_lookup_elem(&fwl_nat6, &k);
  if (!v || v->nat_type != FWL_NAT_DNAT) return FWL_CONTINUE;
  v->last_seen_ns = bpf_ktime_get_ns();
  fwl_nat_stat(FWL_NAT_STAT_DENAT);
  fwl_masq6_mark_reply(ctx, &k, p.l4);
  __be32 addr[4];
  fwl_masq6_cpy(addr, v->new_addr);
  __be16 port = proto == IPPROTO_ICMPV6 ? 0 : bpf_htons(v->new_port);
  if (fwl_masq6_rewrite(ctx, proto, p.l4, FWL_MASQ6_DADDR, p.daddr, addr,
                        FWL_MASQ6_DPORT, p.dport, port))
    return XDP_DROP;
{reply_forward}  return FWL_CONTINUE;
}}
"""

# Inside `fwl_masq6_in`, for a zone with `snat_remote`.
_MASQ6_REPLY_FORWARD = """\
  // Not a local endpoint's: the reply of a flow this node sent on to
  // another node's backend, which goes back out the same way.
  {
    struct fwl_ep_key6 ek = {};
    __builtin_memcpy(ek.addr, addr, 16);
    if (!bpf_map_lookup_elem(&fwl_ep_addr6, &ek))
      return fwl_masq6_fib(ctx, FWL_MASQ_STAT_REPLY_FORWARDED);
  }
"""

_MASQ6_IN_CALL = (
  "  {\n"
  "    int _nat6 = fwl_masq6_in(ctx);\n"
  "    if (_nat6 != FWL_CONTINUE) return _nat6;\n"
  "  }\n"
)

_MASQ6_OUT_TEMPLATE = """\
// @tc_egress, after the rules and the Services reverse: a local
// endpoint's IPv6 packet to outside the cluster -- not in the cluster's
// set, not link-local, not multicast -- leaves from this zone's IPv6
// address.
static __always_inline int fwl_masq6_out(struct __sk_buff *ctx) {{
  struct fwl_masq6_pkt p = {{}};
  __u8 proto = fwl_masq6_parse(ctx, &p);
  if (!proto) return XDP_PASS;
  if (proto == IPPROTO_ICMPV6 && p.icmp_type != 128) return XDP_PASS;
  struct fwl_ep_key6 k6 = {{}};
  __builtin_memcpy(k6.addr, p.saddr, 16);
  struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr6, &k6);
  if (!ep || ep->zone == 0x{zone_id:08X}u) return XDP_PASS;
  __u32 d0 = bpf_ntohl(p.daddr[0]);
  if ((d0 & 0xFFC00000u) == 0xFE800000u || (d0 >> 24) == 0xFFu)
    return XDP_PASS;
  __u64 hi = ((__u64)d0 << 32) | bpf_ntohl(p.daddr[1]);
  __u64 lo = ((__u64)bpf_ntohl(p.daddr[2]) << 32) | bpf_ntohl(p.daddr[3]);
  if (fwl_tbl_{table_id}_v6(hi, lo)) return XDP_PASS;
  __be32 me[4];
  if (!fwl_masq6_addr(me)) {{
    fwl_masq_stat(FWL_MASQ_STAT_NO_ADDRESS);
    return XDP_PASS;
  }}
  if (fwl_masq6_snat(ctx, &p, me)) return XDP_DROP;
  fwl_masq_stat(FWL_MASQ_STAT_MASQUERADED);
  return XDP_PASS;
}}
"""

# @tc_ingress of a `snat_remote` zone with IPv6 Services: what
# `fwl_svc_remote` does when the packet is not IPv4.
_SVC6_REMOTE_TEMPLATE = """\
// @tc_ingress, after the rules passed an IPv6 packet the Services
// translation gave a backend on another node: the zone's IPv6 address
// as its source, and sent on.
static __always_inline int fwl_svc6_remote(struct __sk_buff *ctx) {
  struct fwl_masq6_pkt p = {};
  __u8 proto = fwl_masq6_parse(ctx, &p);
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return XDP_PASS;
  __be32 me[4];
  if (!fwl_masq6_addr(me)) {
    fwl_masq_stat(FWL_MASQ_STAT_NO_ADDRESS);
    return XDP_PASS;
  }
  if (fwl_masq6_snat(ctx, &p, me)) return XDP_DROP;
  return fwl_masq6_fib(ctx, FWL_MASQ_STAT_FORWARDED);
}

"""

# @tc_egress of a zone that masquerades both families.
_ZONE_OUT46_TEMPLATE = """\
static __always_inline int fwl_zone_out(struct __sk_buff *ctx) {{
{svc}{v4}  return fwl_masq6_out(ctx);
}}

static __always_inline int fwl_zone_out_r(struct __sk_buff *ctx, int r) {{
  return r == XDP_PASS ? fwl_zone_out(ctx) : r;
}}
"""


def masq_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_masq_stats`, read off the emitted #defines."""
  return {
    int(n): name.lower() for name, n in re.findall(
      r"#define FWL_MASQ_STAT_(\w+)\s+(\d+)", c_source)
    if name != "SLOTS"
  }


def _emit_masquerade(
  e: ast.EndpointsDecl, hook: str, cfg_map: str, cfg6_map: str = "",
) -> tuple[str, str]:
  """(declarations, helpers) for a tc object of a translating zone.

  The declarations are this file's own stats map; `fwl_nat`, the zone's
  address slot, conntrack and the endpoint address maps are declared by
  the caller, which shares them with the rest of the bundle.
  """
  helpers = _MASQ_HELPERS_TEMPLATE.format(cfg_map=cfg_map)
  v6 = e.translates6
  if v6:
    helpers += _MASQ6_HELPERS_TEMPLATE.format(cfg6_map=cfg6_map)
  if hook == ast.HOOK_TC_INGRESS:
    helpers += _MASQ_IN_TEMPLATE.format(
      reply_forward=_MASQ_REPLY_FORWARD if e.snat_remote else "",
      err_not_local="" if e.snat_remote else _MASQ_ERR_LOCAL_ONLY,
      err_forward=_MASQ_ERR_FORWARD if e.snat_remote else "")
    if v6:
      helpers += _MASQ6_IN_TEMPLATE.format(
        reply_forward=_MASQ6_REPLY_FORWARD if e.snat_remote else "")
    if e.snat_remote:
      if e.services6 is not None:
        helpers += _SVC6_REMOTE_TEMPLATE
      if e.dsr is not None:
        helpers += _DSR_SEND_TEMPLATE.format(table_id=e.dsr.table_id)
      helpers += _SVC_REMOTE_TEMPLATE.format(
        not_v4=("fwl_svc6_remote(ctx)" if e.services6 is not None
                else "XDP_PASS"),
        dsr_send=DSR_SEND_CALL if e.dsr is not None else "")
  else:
    if e.masquerade is not None:
      helpers += _MASQ_OUT_TEMPLATE.format(
        zone_id=log_abi.zone_id(e.name), table_id=e.masquerade.table_id)
    if e.masquerade6 is not None:
      helpers += _MASQ6_OUT_TEMPLATE.format(
        zone_id=log_abi.zone_id(e.name), table_id=e.masquerade6.table_id)
  decl = _MASQ_DECL + (_MASQ6_DECL if v6 else "")
  return decl, helpers


# --- Encapsulation: a tunnel zone (FWL_V04_SPEC.md § Encapsulation) ---
#
# `endpoints overlay { tunnel = nodes }` puts the zone's programs on a
# collect_md tunnel device (`ip link add f_vxlan type vxlan external`):
# the kernel does the UDP/IP encapsulation, GSO and checksums, and the
# program only says where each packet goes and what it carries.
#
# - @tc_egress, behind every pass of the rules: the stack routed a packet
#   for another node's pod (or address) into the device. The node map
#   gives the node holding the destination; the sender's identity is its
#   endpoint's (`fwl_ep_addr4`, which the pods' source check vouches for)
#   or, for an address the node map files under itself -- a node's own --
#   REMOTE_NODE, which is what the receiving node calls this one. The
#   key is set with `bpf_skb_set_tunnel_key`: the remote node as the
#   outer destination, the identity as the VXLAN network identifier.
#   Anything else is dropped and counted: a collect_md device drops a
#   packet with no key anyway, and a packet the receiver would refuse
#   should not cross the network.
# - @tc_ingress, before the rules: the device decapsulated a packet. Its
#   key names the node it came from and the identity it carried. The
#   inner source must be an address the node map files under that very
#   node -- a node vouches for its own pods and nothing else -- and the
#   identity may not be HOST, which is the receiving node's own. The
#   identity is then stamped on the skb's mark, where every later tc
#   program on this node reads it (`ident(pkt.src_ip, t, tunnel)`), and
#   the frame is made PACKET_HOST: its destination MAC is the sending
#   node's device's, and the stack would drop it as another host's.
#
# The stamp: bits 8-11 hold FWL_TUN_MARK_MAGIC, bits 16-31 the low 16
# bits of the identity and bits 0-7 the high 8. Bits 12-15 are left
# alone, because kube-proxy's iptables marks (0x4000, 0x8000) live there.
# A mark never survives into a pod: crossing a veth into another
# namespace scrubs it.
TUN_STATS_MAP = "fwl_tun_stats"
TUN_MARK_MAGIC = 0x00000A00
TUN_MARK_MASK = 0x00000F00


def tunnel_mark(ident: int) -> int:
  """The skb mark a decapsulation stamps for `ident` (24 bits)."""
  return (((ident & 0xFFFF) << 16) | TUN_MARK_MAGIC
          | ((ident >> 16) & 0xFF))


_TUN_MARK_DECL = f"""\
#define FWL_TUN_MARK_MAGIC 0x{TUN_MARK_MAGIC:08X}u
#define FWL_TUN_MARK_MASK  0x{TUN_MARK_MASK:08X}u
#define FWL_TUN_IDENT_MAX  0x{ast.TUNNEL_IDENT_MAX:06X}u

static __always_inline __u32 fwl_tun_mark(__u32 id) {{
  return ((id & 0xFFFFu) << 16) | FWL_TUN_MARK_MAGIC | ((id >> 16) & 0xFFu);
}}

// 1 and the identity a tunnel carried, when this skb was decapsulated
// on this node and stamped; 0 otherwise.
static __always_inline int fwl_tun_carried(struct __sk_buff *ctx,
                                           __u32 *id) {{
  __u32 m = fwl_ctx_mark(ctx);
  if ((m & FWL_TUN_MARK_MASK) != FWL_TUN_MARK_MAGIC) return 0;
  *id = (m >> 16) | ((m & 0xFFu) << 16);
  return 1;
}}
"""

_TUN_DECL = """\
#define FWL_TUN_STAT_ENCAPSULATED 0
#define FWL_TUN_STAT_DECAPSULATED 1
#define FWL_TUN_STAT_NO_NODE      2
#define FWL_TUN_STAT_NO_SOURCE    3
#define FWL_TUN_STAT_LOCAL        4
#define FWL_TUN_STAT_NO_KEY       5
#define FWL_TUN_STAT_BAD_SOURCE   6
#define FWL_TUN_STAT_BAD_IDENT    7
#define FWL_TUN_STAT_NOT_IP       8
#define FWL_TUN_STAT_ERROR        9
#define FWL_TUN_STAT_SLOTS        10

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_TUN_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} fwl_tun_stats SEC(".maps");
"""

_TUN_HELPERS_TEMPLATE = """\
static __always_inline int fwl_tun_drop(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_tun_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
  return XDP_DROP;
}}

static __always_inline void fwl_tun_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_tun_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

// The node map: the tunnel endpoint (host order) of the node that holds
// `addr` (host order), or 0.
static __always_inline __u32 fwl_tun_node(__u32 addr) {{
  return fwl_tbl_{table_id}_ident_v4(addr);
}}
"""

_TUN_OUT_TEMPLATE = """\
// @tc_egress of the tunnel zone, behind every pass of its rules: give
// the packet the key the device encapsulates it with.
static __always_inline int fwl_tun_out(struct __sk_buff *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end || ctx->vlan_present ||
      eth->h_proto != bpf_htons(ETH_P_IP))
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end)
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  __u32 src = bpf_ntohl(ip->saddr);
  __u32 node = fwl_tun_node(bpf_ntohl(ip->daddr));
  if (!node) return fwl_tun_drop(FWL_TUN_STAT_NO_NODE);
  __u32 snode = fwl_tun_node(src);
  __u32 id;
  if (snode && snode == src) {{
    // A node's own address: this node, as the receiver will call it.
    id = {remote_node}u;
  }} else {{
    __be32 s4 = ip->saddr;
    struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr4, &s4);
    if (!ep) return fwl_tun_drop(FWL_TUN_STAT_NO_SOURCE);
    id = ep->ident;
  }}
  // Into the tunnel and back to this very node: a route that should
  // not exist, and a loop if it did.
  if (snode && snode == node) return fwl_tun_drop(FWL_TUN_STAT_LOCAL);
  if (id == 0 || id > FWL_TUN_IDENT_MAX)
    return fwl_tun_drop(FWL_TUN_STAT_BAD_IDENT);
  struct bpf_tunnel_key key = {{}};
  key.remote_ipv4 = node;
  key.tunnel_id = id;
  key.tunnel_ttl = 64;
  if (bpf_skb_set_tunnel_key(ctx, &key, sizeof(key), 0))
    return fwl_tun_drop(FWL_TUN_STAT_ERROR);
  fwl_tun_stat(FWL_TUN_STAT_ENCAPSULATED);
  return XDP_PASS;
}}

static __always_inline int fwl_tun_out_r(struct __sk_buff *ctx, int r) {{
  return r == XDP_PASS ? fwl_tun_out(ctx) : r;
}}
"""

_TUN_IN_TEMPLATE = """\
// @tc_ingress of the tunnel zone, before its rules: check what the
// device decapsulated and stamp the identity it carried.
static __always_inline int fwl_tun_in(struct __sk_buff *ctx) {{
  // Nothing from before the decapsulation speaks for the inner packet.
  ctx->mark = 0;
  struct bpf_tunnel_key key = {{}};
  if (bpf_skb_get_tunnel_key(ctx, &key, sizeof(key), 0))
    return fwl_tun_drop(FWL_TUN_STAT_NO_KEY);
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end || ctx->vlan_present ||
      eth->h_proto != bpf_htons(ETH_P_IP))
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end)
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  // A node speaks for its own pods and its own address, nothing else.
  __u32 snode = fwl_tun_node(bpf_ntohl(ip->saddr));
  if (!snode || snode != key.remote_ipv4)
    return fwl_tun_drop(FWL_TUN_STAT_BAD_SOURCE);
  __u32 id = key.tunnel_id;
  if (id == 0 || id == {host}u || id > FWL_TUN_IDENT_MAX)
    return fwl_tun_drop(FWL_TUN_STAT_BAD_IDENT);
  ctx->mark = fwl_tun_mark(id);
  // The inner destination MAC is the sending node's device's.
  bpf_skb_change_type(ctx, 0 /* PACKET_HOST */);
  fwl_tun_stat(FWL_TUN_STAT_DECAPSULATED);
  return FWL_CONTINUE;
}}
"""

_TUN_IN_CALL = (
  "  {\n"
  "    int _tun = fwl_tun_in(ctx);\n"
  "    if (_tun != FWL_CONTINUE) return _tun;\n"
  "  }\n"
)

# Whether the packet is a TCP segment with RST set, IPv4 with no options
# or IPv6 with no extension header: what the park's fail-closed reset to
# the box's socket is (`l7park`'s `fwl_l7_reset`, which refuses any
# other). Read where `fwl_l3_of` says the IP header is: an Ethernet
# frame's, or an L3 device's packet's.
_OWN_RST_SEG_HELPER = """\
static __always_inline int fwl_l7_rst_seg(struct __sk_buff *ctx) {
  __u64 l2 = fwl_l3_of(ctx);
  __u16 proto = (__u16)(l2 >> 16);
  __u32 off = l2 & 0x1F;
  if (proto == bpf_htons(ETH_P_IP)) {
    struct iphdr ip;
    if (bpf_skb_load_bytes(ctx, off, &ip, sizeof(ip)) ||
        ip.protocol != IPPROTO_TCP || ip.ihl != 5 ||
        (ip.frag_off & bpf_htons(0x3FFF)))
      return 0;
    off += sizeof(ip);
  } else if (proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr ip6;
    if (bpf_skb_load_bytes(ctx, off, &ip6, sizeof(ip6)) ||
        ip6.nexthdr != IPPROTO_TCP)
      return 0;
    off += sizeof(ip6);
  } else {
    return 0;
  }
  __u8 flags = 0;
  if (bpf_skb_load_bytes(ctx, off + 13, &flags, 1)) return 0;
  return (flags & 0x04) != 0;
}

// Whether the packet carries f-l7's mark (fd.yaml `l7.mark`).
static __always_inline int fwl_l7_own_mark(struct __sk_buff *ctx) {
  __u32 k = FWL_L7_CFG_MARK;
  __u64 *m = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  return m && *m && (ctx->mark & (__u32)*m) == (__u32)*m;
}
"""

# A tunnel zone whose @tc_egress holds the box's own flows: the park's
# fail-closed RST to the box's socket (`l7park`'s `fwl_l7_reset`) is put
# into this device's ingress, as the server's own would arrive, and has
# no key, which `fwl_tun_in` refuses (`no_key`). It carries f-l7's mark,
# and only f does: every packet from the wire was decapsulated by the
# device, which gave it a key. It is a TCP RST, and nothing else the
# park puts there is: anything else with the mark and no key is refused
# as before. It goes on to the stack, before the decapsulation's checks
# and their stamp, which speak for a packet from another node.
_TUN_RST_HELPER = """\
static __always_inline int fwl_tun_own_rst(struct __sk_buff *ctx) {
  if (!fwl_l7_own_mark(ctx) || !fwl_l7_rst_seg(ctx)) return 0;
  struct bpf_tunnel_key key = {};
  return bpf_skb_get_tunnel_key(ctx, &key, sizeof(key), 0) != 0;
}
"""

_TUN_RST_CALL = "  if (fwl_tun_own_rst(ctx)) return TC_ACT_OK;\n"

# The link guard's bit off a marked packet at a tunnel's @tc_egress
# (`l7park`'s link guard, fd.yaml `l7.link_mark` in `fwl_l7_cfg`).
_TUN_UNLINK_HELPER = f"""\
static __always_inline void fwl_tun_unlink(struct __sk_buff *ctx) {{
  __u32 k = {l7_abi.CFG_LINK_MARK};
  __u64 *m = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
  if (m && *m) ctx->mark &= ~(__u32)*m;
}}
"""


def tun_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_tun_stats`, read off the emitted #defines."""
  return {
    int(n): name.lower() for name, n in re.findall(
      r"#define FWL_TUN_STAT_(\w+)\s+(\d+)", c_source)
    if name != "SLOTS"
  }


# IPv6 over the tunnel (`tunnel6 = <table>`): the IPv6 node map is a
# cidr6/ipv6 table valued with the node's IPv4 tunnel endpoint, so the
# key is built exactly as for IPv4. A zone with `tunnel6` gets the
# helpers below, one branch per family it names; a zone with `tunnel`
# alone keeps the templates above, byte for byte.
_TUN_NODE6_TEMPLATE = """\
// The IPv6 node map: the tunnel endpoint (host order) of the node that
// holds IPv6 address `a`, or 0.
static __always_inline __u32 fwl_tun_node6(const struct in6_addr *a) {{
  __u64 hi = ((__u64)bpf_ntohl(a->s6_addr32[0]) << 32) |
             bpf_ntohl(a->s6_addr32[1]);
  __u64 lo = ((__u64)bpf_ntohl(a->s6_addr32[2]) << 32) |
             bpf_ntohl(a->s6_addr32[3]);
  return fwl_tbl_{table_id}_ident_v6(hi, lo);
}}
"""

_TUN_OUT46_HEAD = """\
// @tc_egress of the tunnel zone, behind every pass of its rules: give
// the packet the key the device encapsulates it with.
static __always_inline int fwl_tun_out(struct __sk_buff *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end || ctx->vlan_present)
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  __u32 node;
  __u32 snode;
  __u32 id;
"""

_TUN_OUT46_V4 = """\
  if (eth->h_proto == bpf_htons(ETH_P_IP)) {{
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
      return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
    __u32 src = bpf_ntohl(ip->saddr);
    node = fwl_tun_node(bpf_ntohl(ip->daddr));
    if (!node) return fwl_tun_drop(FWL_TUN_STAT_NO_NODE);
    snode = fwl_tun_node(src);
    if (snode && snode == src) {{
      // A node's own address: this node, as the receiver will call it.
      id = {remote_node}u;
    }} else {{
      __be32 s4 = ip->saddr;
      struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr4, &s4);
      if (!ep) return fwl_tun_drop(FWL_TUN_STAT_NO_SOURCE);
      id = ep->ident;
    }}
  }} else """

_TUN_OUT46_V6 = """\
  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {{
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end)
      return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
    node = fwl_tun_node6(&ip6->daddr);
    if (!node) return fwl_tun_drop(FWL_TUN_STAT_NO_NODE);
    snode = fwl_tun_node6(&ip6->saddr);
    struct fwl_ep_key6 k6 = {{}};
    __builtin_memcpy(k6.addr, &ip6->saddr, 16);
    struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr6, &k6);
    if (ep && ep->ident != {host}u) {{
      id = ep->ident;
    }} else if (snode) {{
      // A node's own address (the uplink records it as host, or not at
      // all): this node, as the receiver will call it. The value is the
      // node's IPv4 endpoint, so IPv4's "maps to itself" cannot say it.
      id = {remote_node}u;
    }} else {{
      return fwl_tun_drop(FWL_TUN_STAT_NO_SOURCE);
    }}
  }} else """

_TUN_OUT46_TAIL = """\
  {{
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  }}
  // Into the tunnel and back to this very node: a route that should
  // not exist, and a loop if it did.
  if (snode && snode == node) return fwl_tun_drop(FWL_TUN_STAT_LOCAL);
  if (id == 0 || id > FWL_TUN_IDENT_MAX)
    return fwl_tun_drop(FWL_TUN_STAT_BAD_IDENT);
  struct bpf_tunnel_key key = {{}};
  key.remote_ipv4 = node;
  key.tunnel_id = id;
  key.tunnel_ttl = 64;
  if (bpf_skb_set_tunnel_key(ctx, &key, sizeof(key), 0))
    return fwl_tun_drop(FWL_TUN_STAT_ERROR);
  fwl_tun_stat(FWL_TUN_STAT_ENCAPSULATED);
  return XDP_PASS;
}}

static __always_inline int fwl_tun_out_r(struct __sk_buff *ctx, int r) {{
  return r == XDP_PASS ? fwl_tun_out(ctx) : r;
}}
"""

_TUN_IN46_HEAD = """\
// @tc_ingress of the tunnel zone, before its rules: check what the
// device decapsulated and stamp the identity it carried.
static __always_inline int fwl_tun_in(struct __sk_buff *ctx) {
  // Nothing from before the decapsulation speaks for the inner packet.
  ctx->mark = 0;
  struct bpf_tunnel_key key = {};
  if (bpf_skb_get_tunnel_key(ctx, &key, sizeof(key), 0))
    return fwl_tun_drop(FWL_TUN_STAT_NO_KEY);
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end || ctx->vlan_present)
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  // A node speaks for its own pods and its own address, nothing else.
  __u32 snode;
"""

_TUN_IN46_V4 = """\
  if (eth->h_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
      return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
    snode = fwl_tun_node(bpf_ntohl(ip->saddr));
  } else """

_TUN_IN46_V6 = """\
  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ip6 = (void *)(eth + 1);
    if ((void *)(ip6 + 1) > data_end)
      return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
    snode = fwl_tun_node6(&ip6->saddr);
  } else """

_TUN_IN46_TAIL = """\
  {{
    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);
  }}
  if (!snode || snode != key.remote_ipv4)
    return fwl_tun_drop(FWL_TUN_STAT_BAD_SOURCE);
  __u32 id = key.tunnel_id;
  if (id == 0 || id == {host}u || id > FWL_TUN_IDENT_MAX)
    return fwl_tun_drop(FWL_TUN_STAT_BAD_IDENT);
  ctx->mark = fwl_tun_mark(id);
  // The inner destination MAC is the sending node's device's.
  bpf_skb_change_type(ctx, 0 /* PACKET_HOST */);
  fwl_tun_stat(FWL_TUN_STAT_DECAPSULATED);
  return FWL_CONTINUE;
}}
"""


def _tun_helpers46(e: ast.EndpointsDecl) -> str:
  """The stats helpers and node map readers of a zone with `tunnel6`."""
  helpers = _TUN_HELPERS_TEMPLATE.format(
    table_id=e.tunnel.table_id if e.tunnel is not None else 0)
  if e.tunnel is None:
    # No IPv4 node map: keep the stats helpers, drop its reader.
    helpers = helpers[:helpers.index("// The node map:")].rstrip() + "\n"
  return helpers + "\n" + _TUN_NODE6_TEMPLATE.format(
    table_id=e.tunnel6.table_id)


def _emit_tunnel(e: ast.EndpointsDecl, hook: str) -> tuple[str, str]:
  """(declarations, helpers) for a tc object of a tunnel zone."""
  if e.tunnel6 is None:
    helpers = _TUN_HELPERS_TEMPLATE.format(table_id=e.tunnel.table_id)
    if hook == ast.HOOK_TC_INGRESS:
      helpers += _TUN_IN_TEMPLATE.format(host=ast.IDENT_HOST)
    else:
      helpers += _TUN_OUT_TEMPLATE.format(
        remote_node=ast.IDENT_REMOTE_NODE)
    return _TUN_DECL, helpers
  helpers = _tun_helpers46(e) + "\n"
  v4 = e.tunnel is not None
  if hook == ast.HOOK_TC_INGRESS:
    head = _TUN_IN46_HEAD
    branches = ([_TUN_IN46_V4] if v4 else []) + [
      _TUN_IN46_V6, _TUN_IN46_TAIL.format(host=ast.IDENT_HOST)]
  else:
    fmt = {"remote_node": ast.IDENT_REMOTE_NODE, "host": ast.IDENT_HOST}
    head = _TUN_OUT46_HEAD
    branches = ([_TUN_OUT46_V4.format(**fmt)] if v4 else []) + [
      _TUN_OUT46_V6.format(**fmt), _TUN_OUT46_TAIL.format()]
  # One `if ... else if ... else` chain: each branch after the first
  # continues the line its predecessor's `else ` left open.
  helpers += head + branches[0] + "".join(b[2:] for b in branches[1:])
  return _TUN_DECL, helpers


def _route_through_tun_out(text: str) -> str:
  """Every pass of a tunnel zone's @tc_egress body, through the key
  (`fwl_tun_out`)."""
  text = text.replace("return XDP_PASS;", "return fwl_tun_out(ctx);")
  return text.replace("return _r;", "return fwl_tun_out_r(ctx, _r);")


def _route_through_zone_out(text: str) -> str:
  """Every pass of a masquerading @tc_egress body, through the Services
  reverse and the masquerade (`fwl_zone_out`)."""
  text = text.replace("return XDP_PASS;", "return fwl_zone_out(ctx);")
  return text.replace("return _r;", "return fwl_zone_out_r(ctx, _r);")


def _route_through_svc_remote(text: str) -> str:
  """Every pass of a `snat_remote` @tc_ingress body, through the send
  to a remote backend (`fwl_svc_remote`)."""
  text = text.replace("return XDP_PASS;", "return fwl_svc_remote(ctx);")
  return text.replace("return _r;", "return fwl_svc_remote_r(ctx, _r);")


# --- Handoff: replies that arrive on an L3 device (§ Handoff) ----------
#
# `endpoints wg { handoff = uplink }` puts the zone's one program on an
# L3 device -- the node's WireGuard device -- whose packets carry no
# Ethernet header: at its tc ingress the skb's data starts at the IP
# header. A NodePort flow this node sent on to a backend on another
# node left with the uplink's address as its source (`snat_remote`),
# and with encryption the backend's node sends the reply back through
# WireGuard: it arrives here, addressed to the uplink's own address at
# a masquerade port, past the uplink's @tc_ingress, which alone holds
# the translation back. The stack would deliver it locally, to no
# socket.
#
# So this program hands such a reply to the uplink: it gives it an
# Ethernet header addressed to the uplink's own MAC (from the address
# map entry `fd` wrote for the uplink's endpoint) and redirects it into
# the uplink's ingress (`bpf_redirect` with BPF_F_INGRESS), where the
# uplink's program runs on it as on any frame from the wire, and the
# translation already verified there applies unchanged.
#
# Handed: a bare IPv4 packet (version 4, no options, its total length
# the skb's) whose destination `fd` recorded for the endpoint of the
# named zone, and for which `fwl_nat` holds a mapping that gives it its
# destination back -- TCP or UDP by its 5-tuple (a later fragment's
# ports from its first fragment, `fwl_frag4`), an echo reply on ports
# 0, an ICMP error (not a fragment) by the reversed tuple of the
# datagram it carries, as the uplink's own reverse reads each. With a
# named zone that translates IPv6, the same for IPv6 off `fwl_nat6`:
# TCP, UDP and an echo reply (129). Everything else -- the device's
# ordinary traffic -- goes on to the stack untouched. Only a mapping
# makes a packet the uplink's: a pod's connection to a port at or above
# 61440 on this node arrives the same way and stays here, where the
# uplink's reverse-path filter would otherwise judge a source it
# routes through the device.
HANDOFF_STATS_MAP = "fwl_handoff_stats"

_HANDOFF_DECL = """\
#ifndef TC_ACT_REDIRECT
#define TC_ACT_REDIRECT 7
#endif

#define FWL_HANDOFF_STAT_HANDED 0
#define FWL_HANDOFF_STAT_FAILED 1
#define FWL_HANDOFF_STAT_SLOTS  2

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_HANDOFF_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} fwl_handoff_stats SEC(".maps");
"""

_HANDOFF_HELPERS_TEMPLATE = """\
static __always_inline void fwl_handoff_stat(__u32 slot) {{
  __u64 *c = bpf_map_lookup_elem(&fwl_handoff_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}}

// Give the bare IP packet at the head of the skb an Ethernet header from
// the endpoint's address map entry -- its interface's own MAC as the
// destination, so the stack there takes the frame as its own -- and
// redirect it into that interface's ingress. When the header cannot be
// added the packet is the stack's here, counted.
static __always_inline int fwl_handoff_to(struct __sk_buff *ctx,
                                          const struct fwl_ep_addr *ep,
                                          __be16 proto) {{
  __u32 ifindex = ep->ifindex;
  struct ethhdr eth = {{}};
  __builtin_memcpy(eth.h_dest, ep->host_mac, ETH_ALEN);
  __builtin_memcpy(eth.h_source, ep->mac, ETH_ALEN);
  eth.h_proto = proto;
  if (bpf_skb_change_head(ctx, sizeof(eth), 0) ||
      bpf_skb_store_bytes(ctx, 0, &eth, sizeof(eth), 0)) {{
    fwl_handoff_stat(FWL_HANDOFF_STAT_FAILED);
    return {failed};
  }}
  fwl_handoff_stat(FWL_HANDOFF_STAT_HANDED);
  return bpf_redirect(ifindex, BPF_F_INGRESS);
}}

// The datagram an ICMP error carries, behind the error's own 8 bytes:
// its 20-byte header and first 8 transport bytes (RFC 792).
struct fwl_handoff_inner {{
  struct iphdr ip;
  __be16 sport;
  __be16 dport;
  __u32 rest;
}};

static __always_inline int fwl_handoff4(struct __sk_buff *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct iphdr *ip = data;
  if ((void *)(ip + 1) > data_end) return TC_ACT_OK;
  if (ip->version != 4 || ip->ihl != 5) return TC_ACT_OK;
  if (bpf_ntohs(ip->tot_len) != ctx->len) return TC_ACT_OK;
  __be32 daddr = ip->daddr;
  struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr4, &daddr);
  if (!ep || ep->zone != 0x{zone_id:08X}u) return TC_ACT_OK;
  __u8 proto = ip->protocol;
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP &&
      proto != IPPROTO_ICMP)
    return TC_ACT_OK;
  struct fwl_frag_l4 h = {{}};
  int off = fwl_frag4(ip, data_end, &h);
  if (off < 0) return TC_ACT_OK;
  struct fwl_nat_key k = {{
    .src_addr = ip->saddr, .dst_addr = daddr, .proto = proto,
  }};
  if (proto == IPPROTO_ICMP) {{
    if (FWL_ICMP_IS_ERROR(h.b[0])) {{
      // An error names its flow by the datagram it carries, from this
      // address: that datagram's reversed tuple is the mapping's key.
      if (ip->frag_off & bpf_htons(0x3FFF)) return TC_ACT_OK;
      struct fwl_handoff_inner in = {{}};
      if (bpf_skb_load_bytes(ctx, 28, &in, sizeof(in))) return TC_ACT_OK;
      if (in.ip.ihl != 5 || (in.ip.frag_off & bpf_htons(0x1FFF)))
        return TC_ACT_OK;
      if (in.ip.saddr != daddr) return TC_ACT_OK;
      k.proto = in.ip.protocol;
      if (k.proto == IPPROTO_TCP || k.proto == IPPROTO_UDP) {{
        k.src_port = bpf_ntohs(in.dport);
        k.dst_port = bpf_ntohs(in.sport);
      }} else if (k.proto != IPPROTO_ICMP ||
                 ((__u8 *)&in.sport)[0] != 8) {{
        return TC_ACT_OK;
      }}
      k.src_addr = in.ip.daddr;
      k.dst_addr = in.ip.saddr;
    }} else if (h.b[0] != 0) {{
      // An echo reply is the only other ICMP a mapping is for.
      return TC_ACT_OK;
    }}
  }} else {{
    __be16 ports[2];
    __builtin_memcpy(ports, h.b, 4);
    k.src_port = bpf_ntohs(ports[0]);
    k.dst_port = bpf_ntohs(ports[1]);
  }}
  struct fwl_nat_value *v = bpf_map_lookup_elem(&fwl_nat, &k);
  if (!v || v->nat_type != FWL_NAT_DNAT) return TC_ACT_OK;
  return fwl_handoff_to(ctx, ep, bpf_htons(ETH_P_IP));
}}
"""

_HANDOFF6_HELPERS_TEMPLATE = """\
static __always_inline int fwl_handoff6(struct __sk_buff *ctx) {{
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ipv6hdr *ip6 = data;
  if ((void *)(ip6 + 1) > data_end) return TC_ACT_OK;
  if (ip6->version != 6) return TC_ACT_OK;
  if (bpf_ntohs(ip6->payload_len) + 40u != ctx->len) return TC_ACT_OK;
  struct fwl_ep_key6 ek = {{}};
  __builtin_memcpy(ek.addr, &ip6->daddr, 16);
  struct fwl_ep_addr *ep = bpf_map_lookup_elem(&fwl_ep_addr6, &ek);
  if (!ep || ep->zone != 0x{zone_id:08X}u) return TC_ACT_OK;
  __u8 nh = 0;
  struct fwl_frag_l4 h = {{}};
  int off = fwl_frag6(ip6, data_end, &nh, &h);
  if (off < 0) return TC_ACT_OK;
  struct fwl_nat6_key k = {{}};
  __builtin_memcpy(k.src_addr, &ip6->saddr, 16);
  __builtin_memcpy(k.dst_addr, ek.addr, 16);
  k.proto = nh;
  if (nh == IPPROTO_TCP || nh == IPPROTO_UDP) {{
    __be16 ports[2];
    __builtin_memcpy(ports, h.b, 4);
    k.src_port = bpf_ntohs(ports[0]);
    k.dst_port = bpf_ntohs(ports[1]);
  }} else if (nh != IPPROTO_ICMPV6 || h.b[0] != 129) {{
    // An echo reply is the only ICMPv6 a mapping is for; the uplink
    // translates no error about a flow it sent on.
    return TC_ACT_OK;
  }}
  struct fwl_nat6_value *v = bpf_map_lookup_elem(&fwl_nat6, &k);
  if (!v || v->nat_type != FWL_NAT_DNAT) return TC_ACT_OK;
  return fwl_handoff_to(ctx, ep, bpf_htons(ETH_P_IPV6));
}}
"""

_HANDOFF_PROG_TEMPLATE = """\
SEC("tc")
int {entry}(struct __sk_buff *ctx) {{
  fwl_tc_linearize(ctx);
  if (ctx->protocol == bpf_htons(ETH_P_IP)) return fwl_handoff4(ctx);
{v6}  return TC_ACT_OK;
}}

char _license[] SEC("license") = "GPL";
"""


def handoff_stat_names(c_source: str) -> dict[int, str]:
  """`fwl_handoff_stats` slot -> lower-case name, from the source."""
  return {
    int(m.group(2)): m.group(1).lower()
    for m in re.finditer(r"#define FWL_HANDOFF_STAT_([A-Z_]+)\s+(\d+)",
                         c_source)
    if m.group(1) != "SLOTS"
  }


def _emit_handoff_source(zp: ast.ZoneProgram, e: ast.EndpointsDecl,
                         target_zone: ast.EndpointsDecl,
                         pinned_shared: bool, names: "MapNames") -> str:
  """The fixed @tc_ingress object of handoff zone `e` (§ Handoff).

  Shares with the bundle, under their bundle-global names and identical
  declarations: the endpoint address maps, `fwl_nat` (and `fwl_nat6`
  when `target_zone` translates IPv6) and `fwl_frag`; its own is the
  `fwl_handoff_stats` tally.
  """
  v6 = target_zone.translates6
  zone_id = log_abi.zone_id(target_zone.name)
  maps = (
    _maybe_pin(_EP_ADDR_DECL, pinned_shared) + "\n"
    + _maybe_pin(_NAT_DECL, pinned_shared) + "\n"
    + (_maybe_pin(_MASQ6_DECL, pinned_shared) + "\n" if v6 else "")
    + _maybe_pin(_FRAG_DECL, pinned_shared) + "\n"
    + _maybe_pin(_HANDOFF_DECL, pinned_shared)
  )
  helpers = (_FRAG_HELPERS
             + _HANDOFF_HELPERS_TEMPLATE.format(zone_id=zone_id,
                                                failed="TC_ACT_OK")
             + (_HANDOFF6_HELPERS_TEMPLATE.format(zone_id=zone_id)
                if v6 else ""))
  prog = _HANDOFF_PROG_TEMPLATE.format(
    entry=TC_TARGETS[ast.HOOK_TC_INGRESS].entry,
    v6=("  if (ctx->protocol == bpf_htons(ETH_P_IPV6)) "
        "return fwl_handoff6(ctx);\n" if v6 else ""))
  src = f"""{_HEADER}{_TC_DECL}
// Handoff zone '{e.name}': its endpoint is an L3 device, and replies the
// reverse translation of zone '{target_zone.name}' holds a mapping for
// are handed to the ingress of that zone's endpoint (FWL_V04_SPEC.md
// § Handoff).

{maps}
{helpers}
{prog}"""
  _check_map_scopes(src, names)
  return src


_RL_FIELD_TO_C = {
  "src_ip": "src_ip",
  "dst_ip": "dst_ip",
  "src_port": "src_port",
  "dst_port": "dst_port",
}


# Map the per= field name to the AST field name so _referenced_fields
# can include modifier-keyed fields in its parse-prelude analysis.
_RL_FIELD_TO_AST = {
  "src_ip": ast.FIELD_SRC_IP,
  "dst_ip": ast.FIELD_DST_IP,
  "src_port": ast.FIELD_SRC_PORT,
  "dst_port": ast.FIELD_DST_PORT,
}


_TERMINAL_ACTION_TO_RETURN = {
  ast.Action.ALLOW: "XDP_PASS",
  ast.Action.DROP: "XDP_DROP",
  # No XDP action: the entry program answers (`_answer_rejects`).
  ast.Action.REJECT: reject_abi.RETURN,
}


# Numeric encoding of conntrack states in the emitted C. NEW is 0 so an
# unparsed (non-IP / IPv6) frame's zero-initialized `ct_state` reads as
# NEW for free. ESTABLISHED/RELATED/INVALID follow. RELATED is produced
# by `fwl_ct_icmp_related`: an ICMP error whose EMBEDDED datagram names
# a tracked flow. Until that existed no packet was ever classified 2,
# so `in [established, related]` was a longer spelling of
# `== established` and path-MTU discovery had no rule that could admit
# it (measured on the rig, l11_05).
_CT_STATE_TO_INT = {
  ast.CtState.NEW: 0,
  ast.CtState.ESTABLISHED: 1,
  ast.CtState.RELATED: 2,
  ast.CtState.INVALID: 3,
}


# The conntrack map's key/value structs and the map declaration. The
# layout MUST byte-match include/f/types.h (struct ConnKey / ConnValue)
# so the emitted program references the daemon's pinned `conntrack` map.
# Addresses are network byte order (raw ip->saddr); ports are host byte
# order (the prelude's bpf_ntohs'd src_port/dst_port). Emitted only when
# the program reads conntrack(pkt).state.
#
# The value's L7 half is the Layer 7 park's (`l7_abi.py`): `packets`
# was a u64 whose high half no flow reached, and that half is
# `l7_base` now, so the value keeps its 24 bytes and a pinned map an
# older datapath made is adopted with every entry reading L7_NONE.
_CONNTRACK_DECL = """\
struct fwl_conn_key {
  __u32 src_addr;
  __u32 dst_addr;
  __u16 src_port;
  __u16 dst_port;
  __u8  proto;
  __u8  pad[3];
};

struct fwl_conn_value {
  __u64 last_seen_ns;
  __u32 packets;
  __u32 l7_base;
  __u8  state;
  __u8  l7_state;
  __u16 l7_guard;
  __u8  l7_copies;
  __u8  l7_rule;
  __u16 l7_released;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct fwl_conn_key);
  __type(value, struct fwl_conn_value);
} conntrack SEC(".maps");

// The marks in an entry's `state` byte are written from both ends of
// the flow at once: the opener's segments on the CPU that sends them,
// the other side's on the CPU that receives them. A plain `|=` or `&=`
// reads the byte, changes it and writes it back, and a mark the other
// CPU set in between is lost: a FIN lost so leaves a closed flow
// reading open. These set and clear marks atomically, on the aligned
// 64 bits from `state` on (`state`, `l7_state`, `l7_guard`,
// `l7_copies`, `l7_rule`, `l7_released`), BPF having no atomic on a
// byte; the other seven bytes are left as they are (an OR of 0, an AND
// of all ones). A mark already as it should be costs no atomic.
_Static_assert(__builtin_offsetof(struct fwl_conn_value, state) % 8 == 0,
               "the state byte begins an aligned 64-bit word");
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define FWL_CT_STATE_SHIFT 56
#else
#define FWL_CT_STATE_SHIFT 0
#endif
static __always_inline void fwl_ct_mark(struct fwl_conn_value *v,
                                        __u8 bits) {
  if ((v->state & bits) != bits)
    __sync_fetch_and_or((__u64 *)&v->state,
                        (__u64)bits << FWL_CT_STATE_SHIFT);
}

static __always_inline void fwl_ct_unmark(struct fwl_conn_value *v,
                                          __u8 bits) {
  if (v->state & bits)
    __sync_fetch_and_and((__u64 *)&v->state,
                         ~((__u64)bits << FWL_CT_STATE_SHIFT));
}

// The marks the opener's segment with flags `tcp_fl` leaves on a TCP
// entry, each atomic (`fwl_ct_mark`): `opening` (0x80) ends with its
// first segment without SYN, its FIN (0x10) and a RST (0x04) are set.
static __always_inline void fwl_ct_mark_opener(struct fwl_conn_value *v,
                                               __u8 tcp_fl) {
  if (!(tcp_fl & 0x02)) fwl_ct_unmark(v, 0x80);
  if (tcp_fl & 0x01) fwl_ct_mark(v, 0x10);
  if (tcp_fl & 0x04) fwl_ct_mark(v, 0x04);
}

// The marks the other side's segment leaves: its FIN (0x20), a RST.
static __always_inline void fwl_ct_mark_answer(struct fwl_conn_value *v,
                                               __u8 tcp_fl) {
  if (tcp_fl & 0x01) fwl_ct_mark(v, 0x20);
  if (tcp_fl & 0x04) fwl_ct_mark(v, 0x04);
}
"""


# IPv6 conntrack. A map of its own rather than a wider key for both
# families: the IPv4 key is the daemon's `ConnKey`, pinned and adopted
# across reloads by its definition, and every IPv4-only policy keeps
# exactly the map (and the emitted C) it had. Declared only by a unit
# that reads conntrack state AND has the IPv6 parse path
# (`_tracks_v6`): a program that never parses IPv6 cannot key an IPv6
# flow, and its IPv6 frames read NEW as they always did. The layout
# MUST byte-match include/f/types.h `ConnKey6` (40 bytes): the
# addresses as the 16 bytes on the wire, ports host order, as for IPv4.
# The value is the IPv4 map's, so the daemon ages both with one rule.
CONNTRACK6_MAP = "conntrack6"

_CONNTRACK6_DECL = """\
struct fwl_conn_key6 {
  __u32 src_addr[4];
  __u32 dst_addr[4];
  __u16 src_port;
  __u16 dst_port;
  __u8  proto;
  __u8  pad[3];
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct fwl_conn_key6);
  __type(value, struct fwl_conn_value);
} conntrack6 SEC(".maps");
"""


# RELATED for IPv6: an ICMPv6 error (RFC 4443 types 1-4: destination
# unreachable, packet too big, time exceeded, parameter problem) names
# its flow in the datagram it carries, as an ICMPv4 error does. The
# embedded IPv6 header is read at its fixed offset; one whose next
# header is not TCP, UDP or ICMPv6 (an extension header) names nothing
# this map could hold. Packet too big is the one that matters: IPv6
# routers never fragment, so path-MTU discovery is how a flow survives
# a smaller link at all.
_CONNTRACK6_HELPERS = """\
// The ICMPv6 header at `l4`, where the prelude's chain walk ended.
static __always_inline int fwl_ct6_icmp_related(
    void *l4, void *data_end) {
  struct fwl_icmp_err *ic = l4;
  if ((void *)(ic + 1) > data_end) return 0;
  if (ic->type < 1 || ic->type > 4) return 0;
  struct ipv6hdr *in6 = (void *)(ic + 1);
  if ((void *)(in6 + 1) > data_end) return 0;
  __u8 in_proto = in6->nexthdr;
  if (in_proto != IPPROTO_TCP && in_proto != IPPROTO_UDP &&
      in_proto != IPPROTO_ICMPV6)
    return 0;
  // The 8 transport bytes an error must carry, read for the ports of
  // TCP and UDP; an embedded ICMPv6 echo keys with ports 0, as its own
  // flow does.
  struct fwl_inner_l4 *in_l4 = (void *)(in6 + 1);
  if ((void *)(in_l4 + 1) > data_end) return 0;
  __u16 sp = 0, dp = 0;
  if (in_proto != IPPROTO_ICMPV6) {
    sp = bpf_ntohs(in_l4->source);
    dp = bpf_ntohs(in_l4->dest);
  }
  struct fwl_conn_key6 _f = {
    .src_port = sp, .dst_port = dp, .proto = in_proto,
  };
  __builtin_memcpy(_f.src_addr, &in6->saddr, 16);
  __builtin_memcpy(_f.dst_addr, &in6->daddr, 16);
  if (bpf_map_lookup_elem(&conntrack6, &_f)) return 1;
  struct fwl_conn_key6 _r = {
    .src_port = dp, .dst_port = sp, .proto = in_proto,
  };
  __builtin_memcpy(_r.src_addr, &in6->daddr, 16);
  __builtin_memcpy(_r.dst_addr, &in6->saddr, 16);
  return bpf_map_lookup_elem(&conntrack6, &_r) != 0;
}
"""


def _tracks_v6(zp: ast.Program | ast.ZoneProgram) -> bool:
  """Whether `zp`'s object tracks IPv6 flows in `conntrack6`.

  Exactly when it reads conntrack state and has the IPv6 parse path:
  the two things an IPv6 key is made of. The interpreter's
  `_tracks_v6` decides the same thing separately.
  """
  return _program_uses_conntrack(zp) and _is_v6_active(zp)


# The RELATED classifier. Emitted with the conntrack map (it is a
# conntrack property, not a NAT one — a policy with no NAT anywhere
# still has to admit the errors its own outbound flows provoke).
_CONNTRACK_HELPERS = """\
// RELATED (FWL_V04_SPEC.md § 4.3): an ICMP error carries no ports of
// its own, so the 5-tuple probe above finds nothing and the packet
// reads NEW — which a `default drop` policy drops, before any NAT gets
// the chance to translate it. That is not a policy mistake to be
// worked around: `conntrack(pkt).state == established` CANNOT match an
// ICMP error, and the only rule that admits one is
// `allow if pkt.proto == icmp`, which admits every ICMP from anywhere.
//
// An error names its flow in the datagram it carries. Probe conntrack
// with that inner tuple, forward and reverse, so an error is RELATED
// whichever end of the flow provoked it. For a translated flow the
// embedded packet is the POST-NAT one, which is the tuple conntrack
// was keyed on — this runs in the prelude, BEFORE de-NAT rewrites it,
// and that ordering is what makes the key match.
//
// Nothing is created and nothing is refreshed: an error is evidence
// ABOUT a flow, not traffic belonging to one, so a flood of them must
// not be able to hold a dead entry open.
static __always_inline int fwl_ct_icmp_related(
    struct iphdr *ip, void *data_end) {
  // A non-first fragment carries no ICMP header, only payload — the
  // same tiny-fragment reasoning the L4 parse is gated on.
  if ((bpf_ntohs(ip->frag_off) & 0x1FFF) != 0) return 0;
  __u32 hlen = ip->ihl * 4;
  if (hlen < sizeof(struct iphdr)) return 0;
  struct fwl_icmp_err *ic = (void *)ip + hlen;
  if ((void *)(ic + 1) > data_end) return 0;
  if (!FWL_ICMP_IS_ERROR(ic->type)) return 0;
  struct iphdr *in_ip = (void *)(ic + 1);
  if ((void *)(in_ip + 1) > data_end) return 0;
  if (in_ip->ihl != 5) return 0;
  struct fwl_inner_l4 *in_l4 = (void *)(in_ip + 1);
  if ((void *)(in_l4 + 1) > data_end) return 0;
  __u16 sp = 0, dp = 0;
  if (in_ip->protocol == IPPROTO_TCP ||
      in_ip->protocol == IPPROTO_UDP) {
    sp = bpf_ntohs(in_l4->source);
    dp = bpf_ntohs(in_l4->dest);
  }
  struct fwl_conn_key _f = {
    .src_addr = in_ip->saddr, .dst_addr = in_ip->daddr,
    .src_port = sp, .dst_port = dp, .proto = in_ip->protocol,
  };
  if (bpf_map_lookup_elem(&conntrack, &_f)) return 1;
  struct fwl_conn_key _r = {
    .src_addr = in_ip->daddr, .dst_addr = in_ip->saddr,
    .src_port = dp, .dst_port = sp, .proto = in_ip->protocol,
  };
  return bpf_map_lookup_elem(&conntrack, &_r) != 0;
}
"""


# Phase 5 NAT mapping table + masquerade config. The key byte-matches
# the conntrack 5-tuple (network-order addresses, host-order ports). The
# value records what a *return* packet must rewrite: FWL_NAT_DNAT
# rewrites the destination back (reply of an egress SNAT/masquerade),
# FWL_NAT_SNAT rewrites the source back (reply of an inbound DNAT).
# Emitted (and bpffs-pinned in a bundle) only when the program uses NAT
# — or, for a bundle, when any zone does, so return traffic de-NATs on
# whichever zone it lands.
#
# `last_seen_ns` is what makes the table collectable. Every datapath
# touch of a mapping stamps it — the egress rewrite that keeps using it
# and the de-NAT of its replies — so the daemon can age it on exactly
# conntrack's rule (idle longer than `timeout_s`, swept every
# `gc_interval_s`) instead of a second policy of its own. Without it
# the map is monotone: 65536 entries is a LIFETIME budget of translated
# flows rather than a concurrency budget, measured on the rig at
# 3613 entries/h from ~1 new flow/s (l11_02).
#
# `fwl_nat_stats` is the visibility half. Every failure this table can
# produce used to be silent — a refused allocation, a full table, a
# reallocated port — which is why a 48 h soak, a NAT soak and 1434
# corpus cases all passed over a defect that breaks a network in a day.
# Slot numbering is fixed HERE, by this header, not by the policy: slot
# i means the same thing under every compilation, which is what lets
# `fctl status` name them.
#
# NAT_ALLOC_TRIES is how many of the NAT-owned ports a source NAT whose
# own port is held probes at most (FWL_NAT_ALLOC_TRIES); the
# interpreter's `_NAT_ALLOC_TRIES` must equal it.
NAT_ALLOC_TRIES = 64

_NAT_DECL = """\
#define FWL_NAT_SNAT 1
#define FWL_NAT_DNAT 2

#define FWL_NAT_STAT_INSTALLED  0
#define FWL_NAT_STAT_REALLOC    1
#define FWL_NAT_STAT_REFUSED    2
#define FWL_NAT_STAT_TABLE_FULL 3
#define FWL_NAT_STAT_DENAT      4
#define FWL_NAT_STAT_ICMPERR    5
#define FWL_NAT_STAT_SLOTS      6

// The port range the NAT owns. A source port is reallocated out of it
// only when the port the guest chose is already spoken for by a
// DIFFERENT flow toward the same peer; the preference is still to
// preserve. RFC 6335 dynamic range, 16384 ports, masked rather than
// divided so the selection is a single AND. FWL_NAT_ALLOC_TRIES of
// them are probed (`fwl_nat_walk`).
#define FWL_NAT_PORT_BASE   49152u
#define FWL_NAT_PORT_MASK   0x3fffu
#define FWL_NAT_ALLOC_TRIES """ + str(NAT_ALLOC_TRIES) + """

struct fwl_nat_key {
  __u32 src_addr;
  __u32 dst_addr;
  __u16 src_port;
  __u16 dst_port;
  __u8  proto;
  __u8  pad[3];
};

// `flags`: FWL_NAT_F_CHAIN marks a mapping a packet that another
// translation had already rewritten installed (a port forward reached
// from its own segment: a destination and a source NAT on one
// connection). A reply undone through it is looked up once more, by
// the tuple it now has, and undone through the first translation too.
#define FWL_NAT_F_CHAIN 1

struct fwl_nat_value {
  __u64 last_seen_ns;
  __u32 new_addr;
  __u16 new_port;
  __u8  nat_type;
  __u8  flags;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct fwl_nat_key);
  __type(value, struct fwl_nat_value);
} fwl_nat SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_NAT_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} fwl_nat_stats SEC(".maps");

struct fwl_nat_cfg {
  __u32 masq_addr;
};
"""


# The masquerade source address slot, ONE PER ZONE OBJECT.
#
# `masquerade` means "translate to the address of the zone this one
# redirects to", and that destination is a property of the zone, not of
# the bundle: `deploy/firstboot` gives every non-uplink zone its own
# `masquerade` + `redirect to <uplink>`, and nothing says the uplink has
# to be the same one. While this map kept the bundle-global name
# `fwl_nat_cfg` it was ONE kernel map with one slot 0, written once per
# masquerading zone by `LoadZoneBundle`, so the last zone loaded decided
# what every masquerading program in the bundle translated to — measured
# on the rig as `zone 'ina' masquerade address 10.99.210.2` followed by
# `zone 'inb' masquerade address 10.99.31.1`, after which neither zone
# forwarded.
#
# The name carries the zone for that reason (`_MAP_KINDS`), and the
# declaration takes it from `MapNames` so the registry decides it rather
# than this string. `{name}` is what makes a half-fix impossible: a
# hardcoded `fwl_nat_cfg` here fails `_check_map_scopes` rule (2) on
# every bundle compile.
_NAT_CFG_DECL_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_nat_cfg);
}} {name} SEC(".maps");
"""


# NAT rewrite + checksum helpers. XDP has no bpf_l3/l4_csum_replace (skb
# only), so checksums are updated with bpf_csum_diff: the IP header is
# recomputed over its fixed 20 bytes, or updated incrementally (RFC
# 1624) when it carries options; L4 checksums are updated incrementally
# for the changed pseudo-header fields. The packet is found as every
# prelude finds it (FWL_V04_SPEC.md § Parse-through): through an 802.1Q
# or 802.1ad tag and an 802.1Q tag behind it, and past IPv4 options, so
# what the rules matched is what is translated. Only an ICMP error's
# embedded header must have no options.
_NAT_HELPERS = """\
static __always_inline __u16 fwl_csum_fold(__u64 sum) {
  sum = (sum & 0xffffffff) + (sum >> 32);
  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  return (__u16)sum;
}

// The IPv4 header `l2 & 0x1F` bytes into the frame, and in `*l4` where
// its transport header starts, past IPv4 options; 0 when the frame is
// too short or the header length below 20, which is not translated.
// Read from `ctx` again after a helper call rather than kept across it.
static __always_inline struct iphdr *fwl_ipv4_at(
    struct xdp_md *ctx, __u64 l2, void **l4) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  // One pointer, checked and read, and the offset masked where it is
  // added (the verifier of Linux 6.6 does not carry a bound across a
  // spill).
  struct iphdr *ip = data + (l2 & 0x1F);
  asm volatile("" : "+r"(ip));
  if ((void *)(ip + 1) > data_end) return 0;
  __u32 hl = ip->ihl * 4;
  if (hl < sizeof(struct iphdr)) return 0;
  void *p = (void *)ip + hl;
  asm volatile("" : "+r"(p));
  *l4 = p;
  return ip;
}

// The IPv4 header a translation reads and rewrites, and in `*l4` where
// its transport header starts: through an 802.1Q or 802.1ad tag and an
// 802.1Q tag behind it (`fwl_l3_of`, as every prelude reads), and past
// IPv4 options. A header length below 20 is not translated. `*l3` is
// where the header starts, for `fwl_ipv4_at`.
static __always_inline struct iphdr *fwl_find_ipv4(
    struct xdp_md *ctx, void **l4, __u32 *l3) {
  __u64 l2 = fwl_l3_of(ctx);
  if ((__u16)(l2 >> 16) != bpf_htons(ETH_P_IP)) return 0;
  *l3 = (__u32)(l2 & 0x1F);
  return fwl_ipv4_at(ctx, l2, l4);
}

static __always_inline void fwl_fix_ip_csum(struct iphdr *ip) {
  ip->check = 0;
  __u64 sum = bpf_csum_diff(0, 0, (__be32 *)ip, sizeof(struct iphdr), 0);
  ip->check = ~fwl_csum_fold(sum);
}

// Update a TCP/UDP checksum after an address and/or port rewrite,
// incrementally (RFC 1624). All operands are read in native byte order
// exactly as the checksum field is read/written, so the ones-complement
// update stays self-consistent regardless of host endianness. Unchanged
// fields pass old == new (zero delta).
static __always_inline __u16 fwl_l4_fix(
    __u16 check, __be32 old_a, __be32 new_a,
    __be16 old_p, __be16 new_p) {
  __u16 *ow = (__u16 *)&old_a;
  __u16 *nw = (__u16 *)&new_a;
  __u32 sum = (__u16)~check;
  sum += (__u16)~ow[0];
  sum += (__u16)~ow[1];
  sum += nw[0];
  sum += nw[1];
  if (old_p != new_p) {
    sum += (__u16)~old_p;
    sum += new_p;
  }
  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  return ~sum;
}

// Incremental ones-complement arithmetic (RFC 1624), split into a
// delta accumulator and a single application. `fwl_l4_fix` folds one
// address+port pair, which is all a TCP/UDP rewrite ever changes; an
// ICMP error's checksum covers FOUR changed words at once — the two
// halves of the embedded address, the embedded port, and the embedded
// IP header's own checksum — so the parts are separated here and
// folded once at the end.
static __always_inline __u32 fwl_csum_delta16(__be16 old_w, __be16 new_w) {
  return (__u32)(__u16)~old_w + (__u32)(__u16)new_w;
}

static __always_inline __u32 fwl_csum_delta32(__be32 old_w, __be32 new_w) {
  __u16 *o = (__u16 *)&old_w;
  __u16 *n = (__u16 *)&new_w;
  return fwl_csum_delta16(o[0], n[0]) + fwl_csum_delta16(o[1], n[1]);
}

// Two folds are enough: the accumulated delta of five 16-bit words
// cannot exceed 6 * 0xffff, so the first fold leaves at most 0x10000.
static __always_inline __u16 fwl_csum_apply(__u16 check, __u32 delta) {
  __u32 sum = (__u32)(__u16)~check + delta;
  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  return ~sum;
}

// The IPv4 header checksum after its address `from` became `to`:
// recomputed over the fixed header when there are no options, as it
// always was, and updated by the difference (RFC 1624) when there are,
// whose length is not one the checksum helper can be handed.
static __always_inline void fwl_fix_ip_csum4(struct iphdr *ip, __be32 from,
                                             __be32 to) {
  if (ip->ihl == 5) {
    fwl_fix_ip_csum(ip);
    return;
  }
  ip->check = fwl_csum_apply(ip->check, fwl_csum_delta32(from, to));
}

static __always_inline void fwl_nat_stat(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_nat_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}

// Spread a flow over the NAT-owned port range. Only ever used to pick a
// REPLACEMENT port, so the requirement is that two flows colliding on
// one guest port diverge immediately, not that the sequence be
// unguessable. FNV-1a-ish mix over the parts of the tuple that differ
// between the colliding flows.
//
// The addresses are bpf_ntohl'd first so the sequence is a function of
// the ADDRESS and not of the machine's byte order: the interpreter
// oracle recomputes this exact sequence from host-order integers, and
// both oracles assert the translated port that reaches the wire.
static __always_inline __u32 fwl_nat_hash(
    __be32 a, __be32 b, __u16 p, __u16 q) {
  __u32 h = 2166136261u;
  h = (h ^ bpf_ntohl(a)) * 16777619u;
  h = (h ^ bpf_ntohl(b)) * 16777619u;
  h = (h ^ (__u32)p) * 16777619u;
  h = (h ^ (__u32)q) * 16777619u;
  h ^= h >> 15;
  return h;
}

// How a walk of the NAT-owned ports ended (`fwl_nat_walk`), in bits 16
// and up of what it returns, the port in the low 16.
#define FWL_NAT_WALK_INSTALLED 0
#define FWL_NAT_WALK_OWN       1
#define FWL_NAT_WALK_REFUSED   2
#define FWL_NAT_WALK_FULL      3

// Whether the mapping `a` is the one `b` would install: the same flow.
static __always_inline int fwl_nat_same(const struct fwl_nat_value *a,
                                        const struct fwl_nat_value *b) {
  return a->new_addr == b->new_addr && a->new_port == b->new_port &&
         a->nat_type == b->nat_type;
}

// A source NAT's claim when its own port (`rk->dst_port`) is not the
// flow's: free (`want_free`), or held by another flow. The flow's
// mapping `rk` -> `rv` is looked for on FWL_NAT_ALLOC_TRIES of the
// NAT-owned ports, from the flow's hash by a stride of its own, odd
// and so a full cycle of the range (double hashing); only then is a
// port claimed, its own if free, else the first free one of the walk.
// Returns how it ended (FWL_NAT_WALK_*) << 16 | the port, and leaves
// `rk->dst_port` on the last port tried.
//
// Looking first is what keeps a moved flow on its port. A flow whose
// own port another client held was moved to one of the walk's; once
// that client's mapping was freed, its own port read free again, and a
// claim that took the first free port moved it back in the middle of
// its connection, where the server, which knows no connection on that
// port, reset it. One stride for every flow, as this had, walked one
// cycle of the range that every flow shared: the held ports gathered in
// runs (linear probing), and with 8 tries a claim was refused, a few in
// a hundred, once about half the range was held toward one server.
//
// Global (the verifier walks it once): inlined, the walk would be
// walked on every path into a translation. The pointers are the
// caller's stack, never null; the check is for the verifier, which
// takes a global function's pointers as maybe null.
__attribute__((noinline)) int fwl_nat_walk(struct fwl_nat_key *rk,
                                           struct fwl_nat_value *rv,
                                           __u32 want_free) {
  if (!rk || !rv) return FWL_NAT_WALK_REFUSED << 16;
  __u16 free = rk->dst_port;
  int have = want_free != 0;
  __u32 h = fwl_nat_hash(rv->new_addr, rk->src_addr, rv->new_port,
                         rk->src_port);
  __u32 step = (h >> 16) | 1;
  for (int i = 0; i < FWL_NAT_ALLOC_TRIES; i++) {
    __u16 cand = (__u16)(FWL_NAT_PORT_BASE
                         + ((h + (__u32)i * step) & FWL_NAT_PORT_MASK));
    rk->dst_port = cand;
    struct fwl_nat_value *cx = bpf_map_lookup_elem(&fwl_nat, rk);
    if (!cx) {
      if (!have) {
        have = 1;
        free = cand;
      }
      continue;
    }
    // Our own earlier claim: a later packet of a moved flow.
    if (fwl_nat_same(cx, rv)) {
      cx->last_seen_ns = rv->last_seen_ns;
      return (FWL_NAT_WALK_OWN << 16) | cand;
    }
  }
  if (!have) return FWL_NAT_WALK_REFUSED << 16;
  rk->dst_port = free;
  long rc = bpf_map_update_elem(&fwl_nat, rk, rv, BPF_NOEXIST);
  if (rc == 0) return (FWL_NAT_WALK_INSTALLED << 16) | free;
  if (rc == -7) return FWL_NAT_WALK_FULL << 16;
  // Another CPU claimed it between the lookup and the insert: this
  // flow's other packet, or another flow, which the client's next
  // packet walks past.
  struct fwl_nat_value *cx = bpf_map_lookup_elem(&fwl_nat, rk);
  if (cx && fwl_nat_same(cx, rv)) return (FWL_NAT_WALK_OWN << 16) | free;
  return FWL_NAT_WALK_REFUSED << 16;
}

// Claim a reply mapping for one translated flow.
//
// `rk` carries the mapping key with the PREFERRED translated port
// already in `dst_port`; `rv` the value a reply must be rewritten to.
// On success the port actually claimed is written to `*got` (host
// order), and left in `rk->dst_port`, and 1 is returned when this
// packet installed the mapping, 0 when the flow's own was already
// there; on refusal nothing is installed, `rk->dst_port` is the
// preferred port again, and -1 is returned so the caller can drop the
// packet instead of translating it into someone else's mapping.
//
// A flow's own mapping on its preferred port is one lookup, as every
// later packet of a flow that kept its port finds it. Anything else of
// a source NAT is `fwl_nat_walk`'s, but a TCP SYN without ACK (`syn`)
// whose own port is free: a new connection, which takes its own port
// with no walk. The walk, 64 lookups, made every new connection's SYN
// cost three times what it did (0.5 to 1.7 us, BPF_PROG_TEST_RUN);
// the only flow it can find there is one moved off this port whose
// SYN is sent again after the port was freed, and that one then opens
// on its own port, which the server answers as the new connection it
// is (its later segments find that mapping first).
//
// v0.4 installed with BPF_ANY and ignored the result, which made a
// collision an OVERWRITE: two guests picking the same ephemeral port
// toward one destination produced one key, and the second guest's
// egress packet silently redirected the first guest's inbound TCP
// payload to itself (l11_01, measured on the wire 20/20 each way).
// BPF_NOEXIST turns that into a detection: the insert either claims
// the key or tells us somebody else holds it.
static __always_inline int fwl_nat_claim(
    struct fwl_nat_key *rk, struct fwl_nat_value *rv,
    int may_realloc, int syn, __u16 *got) {
  __u16 want = rk->dst_port;
  struct fwl_nat_value *ex = bpf_map_lookup_elem(&fwl_nat, rk);
  if (ex && fwl_nat_same(ex, rv)) {
    ex->last_seen_ns = rv->last_seen_ns;
    *got = want;
    return 0;
  }
  // A source port is ours to choose: the walk finds the flow's own
  // mapping or a port. `dnat to <ip>:<port>` names its port, so moving
  // it would translate to an endpoint the operator never wrote, and a
  // frame with no ports has none to move: those take their own port or
  // nothing.
  if (may_realloc && (ex || !syn)) {
    int w = fwl_nat_walk(rk, rv, ex == 0);
    int how = w >> 16;
    if (how == FWL_NAT_WALK_INSTALLED || how == FWL_NAT_WALK_OWN) {
      *got = (__u16)w;
      rk->dst_port = *got;
      if (how == FWL_NAT_WALK_OWN) return 0;
      fwl_nat_stat(FWL_NAT_STAT_INSTALLED);
      if (*got != want) fwl_nat_stat(FWL_NAT_STAT_REALLOC);
      return 1;
    }
    if (how == FWL_NAT_WALK_FULL) fwl_nat_stat(FWL_NAT_STAT_TABLE_FULL);
    rk->dst_port = want;
    fwl_nat_stat(FWL_NAT_STAT_REFUSED);
    return -1;
  }
  if (!ex) {
    long rc = bpf_map_update_elem(&fwl_nat, rk, rv, BPF_NOEXIST);
    if (rc == 0) {
      *got = want;
      fwl_nat_stat(FWL_NAT_STAT_INSTALLED);
      return 1;
    }
    // -E2BIG: the table is at max_entries.
    if (rc == -7) {
      fwl_nat_stat(FWL_NAT_STAT_TABLE_FULL);
      fwl_nat_stat(FWL_NAT_STAT_REFUSED);
      return -1;
    }
    // Claimed on another CPU between the lookup and the insert.
    ex = bpf_map_lookup_elem(&fwl_nat, rk);
    if (ex && fwl_nat_same(ex, rv)) {
      ex->last_seen_ns = rv->last_seen_ns;
      *got = want;
      return 0;
    }
  }
  fwl_nat_stat(FWL_NAT_STAT_REFUSED);
  return -1;
}

// Mark the mapping a packet has just installed chained
// (FWL_NAT_F_CHAIN) when another translation rewrote the packet before
// this one: that translation left a mapping keyed by the reverse of
// the tuple the packet has now, which is how it is known here, in
// whichever helper or rule the first one ran. Only a port forward
// reached from its own segment does that (a `dnat` and a `snat` or
// `masquerade` on one packet, in either order). Any other packet's
// reverse tuple names no mapping: a flow that held one would be this
// packet's own tuple on the wire, from another connection.
static __always_inline void fwl_nat_mark_chain(
    struct fwl_nat_key *rk, __be32 saddr, __be32 daddr,
    __be16 sport, __be16 dport, __u8 proto) {
  struct fwl_nat_key back = {
    .src_addr = daddr, .dst_addr = saddr,
    .src_port = bpf_ntohs(dport), .dst_port = bpf_ntohs(sport),
    .proto = proto,
  };
  if (!bpf_map_lookup_elem(&fwl_nat, &back)) return;
  struct fwl_nat_value *v = bpf_map_lookup_elem(&fwl_nat, rk);
  if (v) v->flags |= FWL_NAT_F_CHAIN;
}

// The `state` byte of a NAT anchor, which no rule's conntrack probe
// may ever see a forward packet of (a zone that only translates and
// redirects reads no state). A TCP anchor a SYN makes is `opening`
// (0x80) until the opener sends a segment without SYN, which it does
// only once the other side has answered; its FIN (0x10) and a RST
// (0x04) are marked as a probe marks them. Without these an anchor
// read `established` from its SYN, and a connection closed from both
// ends read half closed for the whole idle timeout.
static __always_inline __u8 fwl_ct_anchor_marks(__u8 state, __u8 proto,
                                                __u8 tcp_fl) {
  if (proto != IPPROTO_TCP) return state;
  if (!(tcp_fl & 0x02)) state &= ~0x80;
  if (tcp_fl & 0x01) state |= 0x10;
  if (tcp_fl & 0x04) state |= 0x04;
  return state;
}

// A new anchor: `opening` when a SYN makes it, and the packet's own
// FIN or RST marked on it at once. The last matters for a segment of
// a connection nobody tracks any more (its entry timed out, or was
// flushed): a stray FIN must not make an entry that reads established
// and holds its slot, and its NAT mapping, for a day.
static __always_inline __u8 fwl_ct_anchor_new(__u8 proto, __u8 tcp_fl) {
  __u8 state = 1 | ((proto == IPPROTO_TCP && (tcp_fl & 0x02)) ? 0x80 : 0);
  return fwl_ct_anchor_marks(state, proto, tcp_fl);
}

// An anchor after the opener's segment with flags `tcp_fl`: its marks
// (`fwl_ct_anchor_marks`), each set atomically (`fwl_ct_mark_opener`:
// the other side's are set on another CPU at once), but a SYN alone on
// an anchor that reads closed (a FIN each way, or a RST) is a new
// connection on the tuple, the client's port used again before the
// collector took the old one's anchor, and the anchor starts again as
// a SYN's does: left closed, a quiet new connection's anchor, and then
// its mapping and port, would go in seconds. That reset is the
// anchor's alone: where the Layer 7 park keeps a verdict on the same
// key, the park reads the SYN itself, and the new connection is never
// given the old one's verdict.
// What a Layer 7 park after the rewrite is told of the flow's anchor
// (`FWL_L7_ANCHORED`, which l7park.py defines): whether this packet
// made it, or found it as only a segment without SYN had left it (one
// packet, not `opening`), and is itself such a segment. Either is the
// anchor of a flow conntrack lost, an orphan to the park, which is
// told here rather than reading it off the anchor once this packet has
// counted on it: another CPU's packet, or a store made late through a
// pointer to an element the map has since given this anchor, may have
// counted on it or marked it by then (FWL_V04_SPEC.md, "Conntrack
// entries are changed in place"). A block without a park is told
// nothing, and its rewrite reads nothing more.
#ifndef FWL_L7_ANCHORED
#define FWL_L7_ANCHORED(k, orphan) ((void)(k), (void)(orphan))
#endif

static __always_inline int fwl_ct_anchor_segment(__u8 proto, __u8 tcp_fl) {
  return proto == IPPROTO_TCP && !(tcp_fl & 0x02);
}

static __always_inline int fwl_ct_anchor_lone(
    const struct fwl_conn_value *v, __u8 proto, __u8 tcp_fl) {
  return fwl_ct_anchor_segment(proto, tcp_fl) && v->packets == 1 &&
         !(v->state & 0x80);
}

static __always_inline void fwl_ct_anchor_seen(struct fwl_conn_value *v,
                                               __u8 proto, __u8 tcp_fl) {
  if (proto != IPPROTO_TCP) return;
  __u8 state = v->state;
  if ((tcp_fl & 0x12) == 0x02 &&
      ((state & 0x30) == 0x30 || (state & 0x04))) {
    v->state = 0x81;
    return;
  }
  fwl_ct_mark_opener(v, tcp_fl);
}

// SNAT/masquerade egress: rewrite source -> new_saddr, fix L3 + L4
// checksums, install the reply mapping so return traffic de-NATs the
// destination back to the original source.
//
// The translated port is the original whenever that is free; when it is
// not, one is taken from the NAT-owned range and the source port is
// rewritten with it. Returns -1 when no mapping could be claimed, and
// then nothing in the frame has been touched: the caller drops. There
// is no third outcome — a translated packet always has a mapping.
static __always_inline int fwl_snat_egress(
    struct xdp_md *ctx, __be32 new_saddr) {
  void *l4 = 0;
  __u32 l3 = 0;
  struct iphdr *ip = fwl_find_ipv4(ctx, &l4, &l3);
  if (!ip) return 0;
  __be32 old_saddr = ip->saddr;
  if (old_saddr == new_saddr) return 0;
  __be32 daddr = ip->daddr;
  __u8 proto = ip->protocol;
  void *data_end = (void *)(long)ctx->data_end;
  __be16 sport = 0, dport = 0;
  int has_ports = 0;
  __u8 tcp_fl = 0;
  if (proto == IPPROTO_TCP) {
    struct tcphdr *t = l4;
    if ((void *)(t + 1) > data_end) return 0;
    sport = t->source; dport = t->dest; has_ports = 1;
    tcp_fl = ((__u8 *)t)[13];
  } else if (proto == IPPROTO_UDP) {
    struct udphdr *u = l4;
    if ((void *)(u + 1) > data_end) return 0;
    sport = u->source; dport = u->dest; has_ports = 1;
  }
  __u64 now = bpf_ktime_get_ns();
  struct fwl_nat_key rk = {
    .src_addr = daddr, .dst_addr = new_saddr,
    .src_port = bpf_ntohs(dport), .dst_port = bpf_ntohs(sport),
    .proto = proto,
  };
  struct fwl_nat_value rv = {
    .last_seen_ns = now,
    .new_addr = old_saddr, .new_port = bpf_ntohs(sport),
    .nat_type = FWL_NAT_DNAT,
  };
  __u16 got = 0;
  // A frame with no L4 ports (ICMP, anything else) has no port to
  // reallocate: its mapping is keyed on ports 0 and the only honest
  // answer to a collision is to refuse it. `tcp_fl` is a TCP segment's
  // flags, 0 for anything else.
  int claimed = fwl_nat_claim(&rk, &rv, has_ports,
                              (tcp_fl & 0x12) == 0x02, &got);
  if (claimed < 0) return -1;
  if (claimed) fwl_nat_mark_chain(&rk, old_saddr, daddr, sport, dport, proto);
  __be16 new_sport = has_ports ? bpf_htons(got) : sport;
  // Track the flow: insert the post-NAT forward 5-tuple so the reply
  // (its reverse 5-tuple) reads `established`, letting a stateful WAN
  // program redirect return traffic back in. On a packet of a flow
  // already tracked, refresh the stamp instead — an entry the GC ages
  // on `last_seen_ns` must actually see the traffic that keeps it
  // alive, or a busy flow is collected out from under itself at
  // `timeout_s` after its FIRST packet.
  struct fwl_conn_key _ct_nk = {
    .src_addr = new_saddr, .dst_addr = daddr,
    .src_port = got, .dst_port = bpf_ntohs(dport),
    .proto = proto,
  };
  struct fwl_conn_value *_ct_ev = bpf_map_lookup_elem(&conntrack, &_ct_nk);
  if (_ct_ev) {
    // Read before this packet counts on it (`fwl_ct_anchor_lone`).
    FWL_L7_ANCHORED(&_ct_nk, fwl_ct_anchor_lone(_ct_ev, proto, tcp_fl));
    _ct_ev->last_seen_ns = now;
    _ct_ev->packets += 1;
    // Every packet here is the opener's, on the anchor's own key, so
    // this is where its marks are made (fwl_ct_anchor_seen).
    fwl_ct_anchor_seen(_ct_ev, proto, tcp_fl);
  } else {
    struct fwl_conn_value _ct_nv = {
      .last_seen_ns = now, .packets = 1,
      .state = fwl_ct_anchor_new(proto, tcp_fl),
    };
    long _ct_made =
        bpf_map_update_elem(&conntrack, &_ct_nk, &_ct_nv, BPF_NOEXIST);
    FWL_L7_ANCHORED(&_ct_nk, _ct_made == 0 &&
                    fwl_ct_anchor_segment(proto, tcp_fl));
  }
  ip->saddr = new_saddr;
  fwl_fix_ip_csum4(ip, old_saddr, new_saddr);
  if (proto == IPPROTO_TCP) {
    struct tcphdr *t = l4;
    if ((void *)(t + 1) <= data_end) {
      t->check = fwl_l4_fix(t->check, old_saddr, new_saddr,
                            sport, new_sport);
      t->source = new_sport;
    }
  } else if (proto == IPPROTO_UDP) {
    struct udphdr *u = l4;
    if ((void *)(u + 1) <= data_end) {
      if (u->check != 0) {
        __u16 c = fwl_l4_fix(u->check, old_saddr, new_saddr,
                             sport, new_sport);
        u->check = c ? c : 0xffff;
      }
      u->source = new_sport;
    }
  }
  return 0;
}

// The masquerade source is named for THIS zone: its slot 0 holds the
// address of the zone this one redirects to, and two masquerading
// zones need not redirect to the same place.
static __always_inline int fwl_masquerade(struct xdp_md *ctx) {
  __u32 k = 0;
  struct fwl_nat_cfg *cfg = bpf_map_lookup_elem(&FWL_NAT_CFG_MAP, &k);
  if (cfg && cfg->masq_addr) return fwl_snat_egress(ctx, cfg->masq_addr);
  return 0;
}

// DNAT ingress: rewrite destination -> new_daddr:new_dport, fix L3 + L4
// checksums, install the reply mapping so return traffic de-NATs the
// source back to the original (public) destination. Returns -1 (and
// leaves the frame untouched) when no mapping could be claimed.
static __always_inline int fwl_dnat_ingress(
    struct xdp_md *ctx, __be32 new_daddr, __be16 new_dport) {
  void *l4 = 0;
  __u32 l3 = 0;
  struct iphdr *ip = fwl_find_ipv4(ctx, &l4, &l3);
  if (!ip) return 0;
  __be32 old_daddr = ip->daddr;
  __be32 saddr = ip->saddr;
  __u8 proto = ip->protocol;
  void *data_end = (void *)(long)ctx->data_end;
  __be16 sport = 0, old_dport = 0;
  __u8 tcp_fl = 0;
  if (proto == IPPROTO_TCP) {
    struct tcphdr *t = l4;
    if ((void *)(t + 1) > data_end) return 0;
    sport = t->source; old_dport = t->dest;
    tcp_fl = ((__u8 *)t)[13];
  } else if (proto == IPPROTO_UDP) {
    struct udphdr *u = l4;
    if ((void *)(u + 1) > data_end) return 0;
    sport = u->source; old_dport = u->dest;
  } else {
    return 0;
  }
  __u64 now = bpf_ktime_get_ns();
  struct fwl_nat_key rk = {
    .src_addr = new_daddr, .dst_addr = saddr,
    .src_port = bpf_ntohs(new_dport), .dst_port = bpf_ntohs(sport),
    .proto = proto,
  };
  struct fwl_nat_value rv = {
    .last_seen_ns = now,
    .new_addr = old_daddr, .new_port = bpf_ntohs(old_dport),
    .nat_type = FWL_NAT_SNAT,
  };
  __u16 got = 0;
  // No reallocation for a destination NAT: the key's free field is the
  // CLIENT's source port, which belongs to the client, not to us.
  int claimed = fwl_nat_claim(&rk, &rv, 0, 0, &got);
  if (claimed < 0) return -1;
  if (claimed)
    fwl_nat_mark_chain(&rk, saddr, old_daddr, sport, old_dport, proto);
  // Track the post-NAT forward tuple, exactly as the source-NAT side
  // does, so the internal server's reply reads `established` on the way
  // back out. Without it a stateful inside zone drops every reply to a
  // port-forwarded connection — the l11_04 defect in its DNAT form.
  struct fwl_conn_key _ct_nk = {
    .src_addr = saddr, .dst_addr = new_daddr,
    .src_port = bpf_ntohs(sport), .dst_port = bpf_ntohs(new_dport),
    .proto = proto,
  };
  struct fwl_conn_value *_ct_ev = bpf_map_lookup_elem(&conntrack, &_ct_nk);
  if (_ct_ev) {
    // Read before this packet counts on it (`fwl_ct_anchor_lone`).
    FWL_L7_ANCHORED(&_ct_nk, fwl_ct_anchor_lone(_ct_ev, proto, tcp_fl));
    _ct_ev->last_seen_ns = now;
    _ct_ev->packets += 1;
    // Every packet here is the opener's, on the anchor's own key, so
    // this is where its marks are made (fwl_ct_anchor_seen).
    fwl_ct_anchor_seen(_ct_ev, proto, tcp_fl);
  } else {
    struct fwl_conn_value _ct_nv = {
      .last_seen_ns = now, .packets = 1,
      .state = fwl_ct_anchor_new(proto, tcp_fl),
    };
    long _ct_made =
        bpf_map_update_elem(&conntrack, &_ct_nk, &_ct_nv, BPF_NOEXIST);
    FWL_L7_ANCHORED(&_ct_nk, _ct_made == 0 &&
                    fwl_ct_anchor_segment(proto, tcp_fl));
  }
  ip->daddr = new_daddr;
  fwl_fix_ip_csum4(ip, old_daddr, new_daddr);
  if (proto == IPPROTO_TCP) {
    struct tcphdr *t = l4;
    if ((void *)(t + 1) <= data_end) {
      t->check = fwl_l4_fix(t->check, old_daddr, new_daddr,
                            old_dport, new_dport);
      t->dest = new_dport;
    }
  } else if (proto == IPPROTO_UDP) {
    struct udphdr *u = l4;
    if ((void *)(u + 1) <= data_end) {
      if (u->check != 0) {
        __u16 c = fwl_l4_fix(u->check, old_daddr, new_daddr,
                             old_dport, new_dport);
        u->check = c ? c : 0xffff;
      }
      u->dest = new_dport;
    }
  }
  return 0;
}

// RFC 5508 § 4.2: an ICMP error is translated off the datagram embedded
// in it (`fwl_nat_icmp_find`, `fwl_nat_icmp_undo`). When it is not an
// ICMP error, is truncated below the embedded datagram, or names a flow
// this NAT holds no mapping for, the ordinary lookup has its turn.
//
// An ICMP error carries no ports of its own, so its flow identity is
// the header of the packet that provoked it. For a translated flow
// that embedded packet is what THIS NAT put on the wire, so reversing
// its tuple yields the reply mapping's own key — the same key the
// flow's TCP reply would use. No new state and no second table: the
// mapping that de-NATs the reply de-NATs the error about it.
//
// The rewrite happens in two places at once, and either alone is
// useless. The outer destination is re-addressed to the host behind
// the NAT — without it the error stops at the firewall. The embedded
// header is put back the way that host sent it — without it the error
// arrives describing a connection the host never opened, and every
// stack on earth discards it in silence, which is the same black hole
// as never delivering it at all.
//
// The embedded TRANSPORT checksum is deliberately not touched. Only 8
// bytes of that header travel, so its checksum covers a payload the
// error does not carry: no receiver can validate it, and neither can
// an oracle. A rewrite nothing can check is a rewrite nothing holds to
// account. Linux's nf_nat skips it for the same reason — for TCP the
// checksum field is not even among the 8 bytes.
//
// The mapping an ICMP error's embedded datagram names: its tuple
// reversed, which is how the mapping is keyed. 0 when the frame at `l3`
// is not an ICMP error, is cut short of the embedded datagram, or names
// no flow this NAT translated.
static __always_inline struct fwl_nat_value *fwl_nat_icmp_find(
    struct xdp_md *ctx, __u32 l3) {
  void *l4 = 0;
  struct iphdr *ip = fwl_ipv4_at(ctx, l3, &l4);
  if (!ip) return 0;
  void *data_end = (void *)(long)ctx->data_end;
  struct fwl_icmp_err *ic = l4;
  if ((void *)(ic + 1) > data_end) return 0;
  if (!FWL_ICMP_IS_ERROR(ic->type)) return 0;
  struct iphdr *in_ip = (void *)(ic + 1);
  if ((void *)(in_ip + 1) > data_end) return 0;
  // An embedded header with options would move the ports, and nothing
  // here would find them (the outer header may have options).
  if (in_ip->ihl != 5) return 0;
  struct fwl_inner_l4 *in_l4 = (void *)(in_ip + 1);
  if ((void *)(in_l4 + 1) > data_end) return 0;
  __u8 in_proto = in_ip->protocol;
  int ports = in_proto == IPPROTO_TCP || in_proto == IPPROTO_UDP;
  struct fwl_nat_key k = {
    .src_addr = in_ip->daddr, .dst_addr = in_ip->saddr,
    .src_port = ports ? bpf_ntohs(in_l4->dest) : 0,
    .dst_port = ports ? bpf_ntohs(in_l4->source) : 0,
    .proto = in_proto,
  };
  return bpf_map_lookup_elem(&fwl_nat, &k);
}

// Undo one translation on the ICMP error at `l3`, in both places.
// FWL_NAT_DNAT (`back`): the error is coming back to a masqueraded
// host, and the embedded packet is the one it SENT, so its source is
// the translated one; the outer destination is re-addressed to it.
// FWL_NAT_SNAT: the error is heading out to a client of a port forward,
// and the embedded packet is the one the CLIENT sent, so its
// destination is the translated one; the outer source becomes the
// mapping's public address whatever it was (an error about a forwarded
// connection may come from the server or from a router inside, and the
// client can only accept the peer it is talking to: any other address
// leaks an inside one and is discarded at the far end anyway).
static __always_inline void fwl_nat_icmp_undo(
    struct xdp_md *ctx, __u32 l3, __be32 new_a, __be16 new_p, int back) {
  void *l4 = 0;
  struct iphdr *ip = fwl_ipv4_at(ctx, l3, &l4);
  if (!ip) return;
  void *data_end = (void *)(long)ctx->data_end;
  struct fwl_icmp_err *ic = l4;
  if ((void *)(ic + 1) > data_end) return;
  struct iphdr *in_ip = (void *)(ic + 1);
  if ((void *)(in_ip + 1) > data_end) return;
  struct fwl_inner_l4 *in_l4 = (void *)(in_ip + 1);
  if ((void *)(in_l4 + 1) > data_end) return;
  __u8 in_proto = in_ip->protocol;
  int ports = in_proto == IPPROTO_TCP || in_proto == IPPROTO_UDP;
  __be32 old_in = back ? in_ip->saddr : in_ip->daddr;
  if (back)
    in_ip->saddr = new_a;
  else
    in_ip->daddr = new_a;
  __u32 d = fwl_csum_delta32(old_in, new_a);
  if (ports && back) {
    d += fwl_csum_delta16(in_l4->source, new_p);
    in_l4->source = new_p;
  } else if (ports) {
    d += fwl_csum_delta16(in_l4->dest, new_p);
    in_l4->dest = new_p;
  }
  __be16 old_ck = in_ip->check;
  in_ip->check = fwl_csum_apply(old_ck, fwl_csum_delta32(old_in, new_a));
  // The embedded IP header's checksum is itself inside the ICMP
  // checksum, so its change folds in too.
  d += fwl_csum_delta16(old_ck, in_ip->check);
  ic->check = fwl_csum_apply(ic->check, d);
  __be32 old_out = back ? ip->daddr : ip->saddr;
  if (back)
    ip->daddr = new_a;
  else
    ip->saddr = new_a;
  fwl_fix_ip_csum4(ip, old_out, new_a);
}

// The mapping the frame at `l3` is the reply of, by its own tuple. A
// frame with no L4 ports still has a mapping — fwl_snat_egress installs
// one keyed on ports 0 — and its reply (an echo reply) is translated
// by address alone.
static __always_inline struct fwl_nat_value *fwl_nat_find(
    struct xdp_md *ctx, __u32 l3) {
  void *l4 = 0;
  struct iphdr *ip = fwl_ipv4_at(ctx, l3, &l4);
  if (!ip) return 0;
  void *data_end = (void *)(long)ctx->data_end;
  __u8 proto = ip->protocol;
  __be16 sport = 0, dport = 0;
  if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
    // The ports sit at the same offsets in both.
    struct udphdr *u = l4;
    if ((void *)(u + 1) > data_end) return 0;
    sport = u->source; dport = u->dest;
  }
  struct fwl_nat_key k = {
    .src_addr = ip->saddr, .dst_addr = ip->daddr,
    .src_port = bpf_ntohs(sport), .dst_port = bpf_ntohs(dport),
    .proto = proto,
  };
  return bpf_map_lookup_elem(&fwl_nat, &k);
}

// Undo one translation on the frame at `l3`: the destination back for
// FWL_NAT_DNAT (`back`, the reply of a source NAT), the source for
// FWL_NAT_SNAT (the reply of a port forward), with both checksums. Only
// the address of a frame without ports; ICMP's checksum does not cover
// the IP header, so nothing else has to change.
static __always_inline void fwl_nat_undo(
    struct xdp_md *ctx, __u32 l3, __be32 new_a, __be16 new_p, int back) {
  void *l4 = 0;
  struct iphdr *ip = fwl_ipv4_at(ctx, l3, &l4);
  if (!ip) return;
  void *data_end = (void *)(long)ctx->data_end;
  __u8 proto = ip->protocol;
  __be32 old_a = back ? ip->daddr : ip->saddr;
  if (back)
    ip->daddr = new_a;
  else
    ip->saddr = new_a;
  fwl_fix_ip_csum4(ip, old_a, new_a);
  if (proto == IPPROTO_TCP) {
    struct tcphdr *t = l4;
    if ((void *)(t + 1) > data_end) return;
    __be16 old_p = back ? t->dest : t->source;
    t->check = fwl_l4_fix(t->check, old_a, new_a, old_p, new_p);
    if (back)
      t->dest = new_p;
    else
      t->source = new_p;
  } else if (proto == IPPROTO_UDP) {
    struct udphdr *u = l4;
    if ((void *)(u + 1) > data_end) return;
    __be16 old_p = back ? u->dest : u->source;
    if (u->check != 0) {
      __u16 c = fwl_l4_fix(u->check, old_a, new_a, old_p, new_p);
      u->check = c ? c : 0xffff;
    }
    if (back)
      u->dest = new_p;
    else
      u->source = new_p;
  }
}

// The reply at `l3`, before it is translated back: its FIN (the other
// end's, 0x20) and a RST (0x04) marked on the flow's anchor, the
// reply's tuple turned round, whatever the mapping's kind (the server's
// answer to a masqueraded flow, or a port forward's server's). With
// the opener's FIN, made where the anchor is written, the anchor reads
// closed, and the collector frees the mapping and its port within a
// minute of the connection's end. A rule's conntrack probe on the reply
// makes the same marks, but only in a block that reads conntrack: in
// one that does not, a finished connection's anchor read half closed,
// and held its mapping and port for `tcp_closing` (5 minutes). A later
// fragment carries no TCP header, and marks nothing.
//
// Global, so the verifier walks it once, and given only `ctx` and
// `l3`: the header is read again here, as every helper of the de-NAT
// reads it.
__attribute__((noinline)) int fwl_nat_mark_reply(struct xdp_md *ctx,
                                                 __u32 l3) {
  void *l4 = 0;
  struct iphdr *ip = fwl_ipv4_at(ctx, l3, &l4);
  if (!ip || ip->protocol != IPPROTO_TCP) return 0;
  if (ip->frag_off & bpf_htons(0x1fff)) return 0;
  void *data_end = (void *)(long)ctx->data_end;
  struct tcphdr *t = l4;
  if ((void *)(t + 1) > data_end) return 0;
  __u8 fl = ((__u8 *)t)[13];
  if (!(fl & 0x05)) return 0;
  struct fwl_conn_key ak = {
    .src_addr = ip->daddr, .dst_addr = ip->saddr,
    .src_port = bpf_ntohs(t->dest), .dst_port = bpf_ntohs(t->source),
    .proto = IPPROTO_TCP,
  };
  struct fwl_conn_value *a = bpf_map_lookup_elem(&conntrack, &ak);
  if (!a) return 0;
  fwl_ct_mark_answer(a, fl);
  return 0;
}

// One translation undone on the frame at `l3`: off the ICMP error's
// embedded datagram when `icmp`, off the frame's own tuple otherwise.
// 0 when no mapping applies, 1 when one was undone, 2 when it was
// chained (FWL_NAT_F_CHAIN), so another is to be undone after it.
//
// Every datapath touch of a mapping stamps it. Stamping a reply is what
// makes the daemon's sweep an IDLE timeout rather than a lifetime cap:
// a flow that is still carrying traffic keeps its mapping, and one that
// stopped loses it at `timeout_s`; a flow whose errors are arriving has
// not gone idle either. A chained reply stamps both of its mappings, so
// the two age, and are reclaimed, together.
//
// The header is found again from `ctx` after each helper call, and
// nothing but `ctx`, `l3` and the mapping is kept across one, so the
// function needs little stack wherever it is.
static __always_inline int fwl_nat_step(struct xdp_md *ctx, __u32 l3,
                                        int icmp) {
  struct fwl_nat_value *v =
      icmp ? fwl_nat_icmp_find(ctx, l3) : fwl_nat_find(ctx, l3);
  if (!v) return 0;
  if (v->nat_type != FWL_NAT_DNAT && v->nat_type != FWL_NAT_SNAT) return 0;
  v->last_seen_ns = bpf_ktime_get_ns();
  fwl_nat_stat(FWL_NAT_STAT_DENAT);
  __be32 new_a = v->new_addr;
  __be16 new_p = bpf_htons(v->new_port);
  int back = v->nat_type == FWL_NAT_DNAT;
  int chained = v->flags & FWL_NAT_F_CHAIN;
  if (icmp) {
    fwl_nat_icmp_undo(ctx, l3, new_a, new_p, back);
  } else {
    fwl_nat_mark_reply(ctx, l3);
    fwl_nat_undo(ctx, l3, new_a, new_p, back);
  }
  return chained ? 2 : 1;
}

// The second translation of a chained reply (FWL_NAT_F_CHAIN: a port
// forward reached from its own segment, a destination and a source NAT
// on one connection): looked up by the tuple the first undoing left,
// and undone. Two at most; a chained mapping met here is not followed.
//
// A function of its own (global, so the verifier walks it once), not
// inlined into every program: the second lookup inlined after the
// first doubled the ways out of the de-NAT, and the verifier walked the
// rules after it once for each, raising the instructions a NAT program
// verified by two thirds (the median, Linux 6.12). It reads the header
// from `ctx` and `l3` and calls no function, so its frame is the only
// one it adds to a program's chain, no deeper than `fwl_l3_of`'s.
__attribute__((noinline)) int fwl_nat_chain(struct xdp_md *ctx, __u32 l3,
                                            __u32 icmp) {
  if (icmp)
    fwl_nat_step(ctx, l3, 1);
  else
    fwl_nat_step(ctx, l3, 0);
  return 0;
}

// Return-traffic de-NAT, run before any rule: if this packet matches an
// installed reply mapping, rewrite the recorded side back to the
// original endpoint. A chained mapping's reply is undone through the
// other translation too (`fwl_nat_chain`): the server's reply to the
// box's address goes back to the client, from the public address the
// client connected to.
static __always_inline void fwl_nat_denat(struct xdp_md *ctx) {
  void *l4 = 0;
  __u32 l3 = 0;
  struct iphdr *ip = fwl_find_ipv4(ctx, &l4, &l3);
  if (!ip) return;
  // An ICMP error is tried against its EMBEDDED datagram first. It has
  // no ports of its own, so the outer key reads (router, firewall, 0,
  // 0, icmp) — a key belonging to a ping the guest may have sent to the
  // router, not to the flow the error is about. Which header identifies
  // the flow is not a preference: for an error it is the inner one, and
  // only when there is no mapping for it does the outer tuple (a plain
  // echo reply) get its turn.
  __u32 icmp = 0;
  int done = 0;
  if (ip->protocol == IPPROTO_ICMP) {
    done = fwl_nat_step(ctx, l3, 1);
    if (done) {
      icmp = 1;
      fwl_nat_stat(FWL_NAT_STAT_ICMPERR);
    }
  }
  if (!done) done = fwl_nat_step(ctx, l3, 0);
  if (done == 2) fwl_nat_chain(ctx, l3, icmp);
}
"""


# Routed-forward state (v0.4 § 6.3). Declared by any program that can
# `redirect to <zone>`, whether or not it also translates addresses.
#
# A redirect used to be one `bpf_redirect_map()`, which forwards the
# frame with the Ethernet header it arrived with. That is correct for a
# zone-to-zone hop on ONE L2 segment and wrong for every hop that
# crosses a subnet boundary: the destination MAC is still the firewall's
# own, so the next hop's NIC reports PACKET_OTHERHOST and its IP stack
# discards the frame before any socket sees it. Masquerade toward an
# upstream gateway is that second case by definition — you cannot
# translate the source to your own address and then hand the frame to a
# MAC you never addressed — so it never worked, and a promiscuous
# AF_PACKET witness could not tell (it counts frames a real stack
# drops).
_ROUTE_DECL = """\
#define FWL_ROUTE_STAT_ROUTED    0
#define FWL_ROUTE_STAT_BRIDGED   1
#define FWL_ROUTE_STAT_NO_ROUTE  2
#define FWL_ROUTE_STAT_NO_NEIGH  3
#define FWL_ROUTE_STAT_TTL       4
#define FWL_ROUTE_STAT_OFF_ZONE  5
#define FWL_ROUTE_STAT_SLOTS     6

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_ROUTE_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} fwl_route_stats SEC(".maps");

// The next hop a forward could not be addressed to, so that something
// with a socket can ask the kernel to resolve it.
//
// A counter says a frame was lost; it cannot say WHICH next hop was
// missing, and that is the whole difficulty. XDP hands an unresolvable
// frame to the stack precisely so the stack will ARP for it, and on a
// SOURCE-TRANSLATED frame the stack never gets that far —
// `fib_validate_source` discards it as a martian because its source is
// now one of this box's own addresses, before anything asks for a
// neighbour. So no ARP is sent, the table stays empty, and every frame
// after it meets the same empty table. Measured under qemu on
// 2026-08-15: seven forwarded frames spanning a TCP client's entire
// retry window, `routed` 0, nothing on the far wire, and afterwards NO
// neighbour entry of ANY state for that next hop.
//
// `bpf_fib_lookup` has already computed the answer by the time it
// returns NO_NEIGH — `fib.ipv4_dst` holds the next hop (the gateway for
// a via route, the destination itself when it is on-link) and
// `fib.ifindex` the egress device — so the address costs nothing to
// record and cannot be got any other way. `fd` drains this map and asks
// the KERNEL to resolve what is in it; it puts no IP packet on the wire
// of its own (src/neigh_mgr.cc).
//
// Bounded on purpose. A hash of at most FWL_NEIGH_WANTED_MAX entries,
// written only from the NO_NEIGH branch and only for a next hop out of
// the interface the policy's own redirect named — so the set of
// addresses this box can ever be made to ARP for is the set its
// datapath demonstrably tried to forward to, and nothing else. An
// update that does not fit is dropped silently; the counter above is
// what says a frame was lost, and it is not conditional on this.
#define FWL_NEIGH_WANTED_MAX 64

struct fwl_nexthop {
  __u32 ifindex;
  __be32 addr;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, FWL_NEIGH_WANTED_MAX);
  __type(key, struct fwl_nexthop);
  __type(value, __u64);
} fwl_neigh_wanted SEC(".maps");
"""


# `fwl_route_l2` returns this when the box does not route this packet
# out this zone, and the caller forwards the frame unchanged — exactly
# what a redirect did before routing existed. That fallback is what
# keeps a genuine L2 zone hop (and every bridged test, and the corpus,
# where no devmap is populated at all) behaving as it always has.
_ROUTE_HELPERS = """\
#define FWL_ROUTE_BRIDGE (-1)

static __always_inline void fwl_route_stat(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_route_stats, &slot);
  if (c) __sync_fetch_and_add(c, 1);
}

// Record a next hop this box has no neighbour entry for, with the time
// the datapath last wanted it. The timestamp is what lets `fd` stop
// soliciting an address nothing is routing to any more: a stale entry
// is one the datapath has not re-recorded, and an entry nobody deletes
// would have this daemon ARPing for a dead gateway forever.
//
// The failure to insert is deliberately silent. This map is an aid to
// resolution, not the accounting — FWL_ROUTE_STAT_NO_NEIGH is
// incremented before this is called and whether or not it succeeds, so
// a full table makes the box slower to heal and never makes the loss
// invisible.
static __always_inline void fwl_want_neigh(__u32 ifindex, __be32 addr) {
  struct fwl_nexthop k = {};
  k.ifindex = ifindex;
  k.addr = addr;
  __u64 now = bpf_ktime_get_ns();
  bpf_map_update_elem(&fwl_neigh_wanted, &k, &now, BPF_ANY);
}

// RFC 1141 incremental checksum update for a TTL decrement. Written out
// rather than recomputed with bpf_csum_diff because the route helpers
// are emitted for programs that carry no NAT, where fwl_fix_ip_csum
// does not exist.
static __always_inline void fwl_ip_decrease_ttl(struct iphdr *ip) {
  __u32 check = (__u32)ip->check;
  check += (__u32)bpf_htons(0x0100);
  ip->check = (__u16)(check + (check >= 0xFFFF));
  ip->ttl--;
}

// The devmap slot that holds `ifindex`, or -1 when `ifindex` is not one
// of the destination zone's interfaces.
//
// The daemon fills slots 0..n-1 with the zone's ifindexes, in the order
// the zone declares them and skipping any this host does not have, so a
// slot number says nothing about WHICH interface it is. Membership is
// therefore a match on the value, never on the position. `devmap` and
// `nslots` are compile-time constants at every call site (this is
// always inlined from a per-zone `fwl_redirect_<zone>`), which is what
// lets the verifier see a map pointer here at all.
static __always_inline int fwl_zone_slot(void *devmap, __u32 nslots,
                                         __u32 ifindex) {
  for (__u32 i = 0; i < nslots; i++) {
    __u32 k = i;
    __u32 *v = bpf_map_lookup_elem(devmap, &k);
    if (v && *v == ifindex) return (int)i;
  }
  return -1;
}

// `fwl_route_l2` for an untagged IPv6 frame: the FIB's IPv6 answer, the
// hop limit one less (no checksum covers it), the hop's MACs. Without
// this an IPv6 frame was bridged: it left with the MACs it came with,
// so a next hop on another segment discarded it as not its own, and
// the hop limit stayed as it was.
//
// What the stack does better is the stack's: a next hop with no
// neighbour entry yet (the kernel solicits it while forwarding this
// frame; IPv6 here is never translated, so its source is not one of
// ours and nothing discards it as a martian), a hop limit that would
// expire (time exceeded) and a frame too big for the route (packet too
// big), all XDP_PASS. The three a routing table answers no to drop, as
// for IPv4. Anything else (forwarding off, no route) is not routed by
// this box and goes on bridged, as before.
static __always_inline int fwl_route_l2_v6(struct xdp_md *ctx,
                                           void *devmap, __u32 nslots,
                                           __u32 *slot) {
  // The protocol the FIB is asked about is the one the extension-header
  // walk ends on (parse_through.py), as the rules read it, and as the
  // kernel's own forwarding dissects it for a rule that selects by
  // protocol (`ip -6 rule ... ipproto`); the first next header would be
  // a hop-by-hop or routing header's. Asked before any packet pointer
  // is taken.
  __u64 fwl_rch = fwl_ip6_chain(ctx, sizeof(struct ethhdr));
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  struct ipv6hdr *ip6 = (void *)(eth + 1);
  if ((void *)(ip6 + 1) > data_end) return FWL_ROUTE_BRIDGE;

  struct bpf_fib_lookup fib = {};
  fib.family = 10;
  fib.flowinfo = *(__be32 *)ip6 & bpf_htonl(0x0FFFFFFF);
  fib.l4_protocol = (fwl_rch >> 16) & 0xFF;
  fib.tot_len = bpf_ntohs(ip6->payload_len) + sizeof(struct ipv6hdr);
  __builtin_memcpy(fib.ipv6_src, &ip6->saddr, 16);
  __builtin_memcpy(fib.ipv6_dst, &ip6->daddr, 16);
  fib.ifindex = ctx->ingress_ifindex;

  long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
  if (rc != BPF_FIB_LKUP_RET_SUCCESS) {
    if (rc == BPF_FIB_LKUP_RET_BLACKHOLE ||
        rc == BPF_FIB_LKUP_RET_UNREACHABLE ||
        rc == BPF_FIB_LKUP_RET_PROHIBIT) {
      fwl_route_stat(FWL_ROUTE_STAT_NO_ROUTE);
      return XDP_DROP;
    }
    if (rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
      fwl_route_stat(FWL_ROUTE_STAT_NO_NEIGH);
      return XDP_PASS;
    }
    if (rc == BPF_FIB_LKUP_RET_FRAG_NEEDED) {
      fwl_route_stat(FWL_ROUTE_STAT_NO_ROUTE);
      return XDP_PASS;
    }
    return FWL_ROUTE_BRIDGE;
  }

  int s = fwl_zone_slot(devmap, nslots, fib.ifindex);
  if (s < 0) {
    fwl_route_stat(FWL_ROUTE_STAT_OFF_ZONE);
    return FWL_ROUTE_BRIDGE;
  }
  *slot = (__u32)s;

  data = (void *)(long)ctx->data;
  data_end = (void *)(long)ctx->data_end;
  eth = data;
  ip6 = (void *)(eth + 1);
  if ((void *)(ip6 + 1) > data_end) return FWL_ROUTE_BRIDGE;
  if (ip6->hop_limit <= 1) {
    fwl_route_stat(FWL_ROUTE_STAT_TTL);
    return XDP_PASS;
  }
  ip6->hop_limit--;
  __builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);
  __builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
  return XDP_REDIRECT;
}

// Resolve the next hop for an IPv4 frame and address the frame to it.
//
// `devmap` is the destination zone's devmap and `nslots` the number of
// interfaces the zone declares. The FIB's answer is only usable when
// its egress interface is one of the zone's: a box with a default route
// resolves EVERY destination, so without this check a zone-to-zone hop
// on an unrouted segment would be stamped with the MACs of the default
// gateway — which sits on a different interface entirely. Route through
// the zone the policy named, or do not route. On XDP_REDIRECT, `*slot`
// is the devmap slot of the interface the FIB chose, and the frame must
// leave through THAT slot: its MACs were written for that segment.
//
// Returns an XDP action, or FWL_ROUTE_BRIDGE for "this box does not
// route this packet out this zone" — the caller then forwards the frame
// with the header it arrived with, which is what a redirect has always
// done.
static __always_inline int fwl_route_l2(struct xdp_md *ctx, void *devmap,
                                        __u32 nslots, __u32 *slot) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) return FWL_ROUTE_BRIDGE;
  // A tagged frame's next hop is a property of its VLAN, and rewriting
  // the MACs without touching the tag addresses the right host on the
  // wrong segment. Untagged IPv4 and IPv6 are routed; everything else
  // keeps the L2-adjacent behaviour.
  if (eth->h_proto == bpf_htons(ETH_P_IPV6))
    return fwl_route_l2_v6(ctx, devmap, nslots, slot);
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return FWL_ROUTE_BRIDGE;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) return FWL_ROUTE_BRIDGE;

  struct bpf_fib_lookup fib = {};
  fib.family = AF_INET;
  fib.l4_protocol = ip->protocol;
  fib.tot_len = bpf_ntohs(ip->tot_len);
  fib.ipv4_src = ip->saddr;
  fib.ipv4_dst = ip->daddr;
  fib.ifindex = ctx->ingress_ifindex;

  long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
  if (rc != BPF_FIB_LKUP_RET_SUCCESS) {
    // The three the kernel documents as droppable: a routing table
    // exists, was consulted, and said no. Everything else means "this
    // box is not routing this packet" (no route, forwarding disabled,
    // an encapsulating route, a bad argument) and falls back to the
    // L2-adjacent forward.
    if (rc == BPF_FIB_LKUP_RET_BLACKHOLE ||
        rc == BPF_FIB_LKUP_RET_UNREACHABLE ||
        rc == BPF_FIB_LKUP_RET_PROHIBIT) {
      fwl_route_stat(FWL_ROUTE_STAT_NO_ROUTE);
      return XDP_DROP;
    }
    // The route is known and the next hop's MAC is not. XDP cannot
    // resolve it, so the frame goes to the stack, which is the only
    // thing here that can — and on a SOURCE-TRANSLATED frame it does
    // not: the source is one of our own addresses, fib_validate_source
    // throws it out as a martian BEFORE anything asks for a neighbour,
    // and no ARP is sent. So this frame is lost whatever happens next.
    //
    // Measured under qemu on 2026-08-15, twice, on a box that had just
    // rebooted: 7 forwarded frames spanning a TCP client's entire retry
    // window all counted here, `routed` stayed 0, nothing reached the
    // far side's wire, and afterwards the box's neighbour table STILL
    // held no entry of any state for that next hop. One ping from the
    // box's own stack and the identical flow crossed. A box in this
    // state reads healthy everywhere else, which is why fd escalates
    // the report when routed is 0 (src/route_mgr.cc, adapter.cc).
    //
    // What the record below changes is only the SECOND frame's chances:
    // the address goes into fwl_neigh_wanted, `fd` asks the kernel to
    // resolve it, and the client's own retransmit finds a neighbour. It
    // is written ONLY for a next hop out of one of the interfaces of the
    // zone the policy's redirect named — the same test `off_zone` makes
    // one branch down — because that is the only case where resolving
    // it would let this forward succeed, and because it is what bounds
    // the set of addresses `fd` can be made to ARP for to the ones a
    // policy in the packet path routes to. The management port is not
    // in that set on any box: nothing redirects to it, so no XDP
    // program names it.
    if (rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
      fwl_route_stat(FWL_ROUTE_STAT_NO_NEIGH);
      if (fwl_zone_slot(devmap, nslots, fib.ifindex) >= 0) {
        fwl_want_neigh(fib.ifindex, fib.ipv4_dst);
      }
      return XDP_PASS;
    }
    return FWL_ROUTE_BRIDGE;
  }

  int s = fwl_zone_slot(devmap, nslots, fib.ifindex);
  if (s < 0) {
    fwl_route_stat(FWL_ROUTE_STAT_OFF_ZONE);
    return FWL_ROUTE_BRIDGE;
  }
  *slot = (__u32)s;

  // Re-derive the packet pointers before touching the frame. The
  // verifier accepts the originals here (bpf_fib_lookup does not move
  // the packet), so this is belt and braces rather than a requirement —
  // but a rewrite through a stale pointer is the kind of bug that shows
  // up as one corrupted frame in a million, and nothing above this line
  // depends on the pointers surviving.
  data = (void *)(long)ctx->data;
  data_end = (void *)(long)ctx->data_end;
  eth = data;
  if ((void *)(eth + 1) > data_end) return FWL_ROUTE_BRIDGE;
  ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) return FWL_ROUTE_BRIDGE;

  // A router decrements. Below 2 the packet dies here and the ICMP
  // time-exceeded that says so is the stack's job, not ours.
  if (ip->ttl <= 1) {
    fwl_route_stat(FWL_ROUTE_STAT_TTL);
    return XDP_PASS;
  }

  fwl_ip_decrease_ttl(ip);
  __builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);
  __builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
  return XDP_REDIRECT;
}
"""


# One per redirect-destination zone: the devmap name has to be a
# compile-time constant at the bpf_redirect_map() call site, so the
# zone's redirect is a function of its own rather than an argument.
#
# A routed frame leaves through the slot the FIB chose. A bridged frame
# has no FIB answer to say which of the zone's interfaces it belongs
# on, and `{bridge_flags}` is what `_bridge_flags` decides for that.
_ROUTE_ZONE_TEMPLATE = """\
static __always_inline int fwl_redirect_{zone}(struct xdp_md *ctx) {{
  // An empty slot 0 means nothing is known about this zone (no
  // interface on this host, or the unpopulated devmap the .pkt corpus
  // runs against): forward as the frame arrived, without asking the
  // FIB, which is what a redirect did before routing existed.
  __u32 _rk = 0;
  __u32 _rs = 0;
  int _ra = bpf_map_lookup_elem(&fwl_devmap_{zone}, &_rk)
      ? fwl_route_l2(ctx, &fwl_devmap_{zone}, {nslots}, &_rs)
      : FWL_ROUTE_BRIDGE;
  if (_ra == XDP_REDIRECT) {{
    fwl_route_stat(FWL_ROUTE_STAT_ROUTED);
    return bpf_redirect_map(&fwl_devmap_{zone}, _rs, 0);
  }}
  if (_ra != FWL_ROUTE_BRIDGE) return _ra;
  fwl_route_stat(FWL_ROUTE_STAT_BRIDGED);
  return bpf_redirect_map(&fwl_devmap_{zone}, 0, {bridge_flags});
}}
"""


# A devmap holds at most this many interfaces, so a destination zone
# may declare no more: the daemon cannot write the 65th into it, and
# the compiler is the place to say so, naming the zone.
# `_emit_devmaps` spells the 64 out literally rather than through this
# name: `tests/system/hw/sweep_registry.py` (devmap-pinned-again) and
# hone's mutations anchor on the declaration text, and
# `test_zone_egress` checks the two agree.
_DEVMAP_MAX_ENTRIES = 64


def _bridge_flags(n_ifaces: int) -> str:
  """The `bpf_redirect_map` flags for a BRIDGED frame into a zone.

  A bridged frame is one the FIB did not route out this zone (no route,
  forwarding off, IPv6, a VLAN tag, or a route out of some other zone),
  so nothing says which of the zone's interfaces its destination is on.

  One interface: there is no choice, and the frame goes to slot 0 —
  including back out the interface it arrived on, which is the hairpin
  v0.4 § 6.3 permits.

  More than one: the frame is flooded to every interface of the zone
  except the one it arrived on (`BPF_F_BROADCAST |
  BPF_F_EXCLUDE_INGRESS`), which is what an Ethernet bridge does with a
  frame whose destination it has not learned. Picking one port instead
  is the defect this replaced: every bridged frame left through the
  first declared interface, and the destinations behind the others
  never saw it. Refusing the redirect at compile time is not available,
  because whether a frame is bridged is the kernel FIB's answer for that
  packet, not a property of the rule — the same rule routes an IPv4
  frame and bridges a tagged one. The flood never leaves the zone the
  policy named, and puts at most one copy on each of its links.
  """
  if n_ifaces <= 1:
    return "0"
  return "BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS"


# The record layout is `log_abi`'s, not the emitter's: its Python
# consumers unpack the same bytes, and one definition is the only way
# the two stay in step.
_LOG_EVENT_DECL = log_abi.C_DECL


_COUNTER_MAP_DECL_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, {n_slots});
}} {name} SEC(".maps");
"""


_LOG_SAMPLE_MAP_DECL_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, {n_rules});
}} {name} SEC(".maps");
"""


def _walk(node) -> list:
  """Yield all sub-conditions of `node` in pre-order."""
  if node is None:
    return []
  out = [node]
  if isinstance(node, ast.NotOp):
    out.extend(_walk(node.inner))
  elif isinstance(node, (ast.AndOp, ast.OrOp)):
    for child in node.operands:
      out.extend(_walk(child))
  elif isinstance(node, ast.PairIn):
    # Its reads are identity reads like any `ident(...)` comparison's
    # left side: what the prelude parses and the tables it reads.
    out.extend(node.reads)
  return out


def _program_uses_flow(program) -> bool:
  """Does any rule or statement read `flow.<field>`?"""
  for rule in getattr(program, "rules", ()):
    for node in _walk(rule.condition):
      if (isinstance(node, ast.Comparison)
          and isinstance(node.operand, ast.FlowField)):
        return True
  return False


# The per-flow record. Key is the forward 5-tuple; value is what the
# FIRST packet of that flow carried. LRU because a flow table is
# unbounded by construction and the same argument applies as for a
# written table: a flood should cost the attacker their entries, not
# cost the policy its ability to record anything.
_FLOW_DECL = """\
struct fwl_flow_key {
  __u32 src_addr;
  __u32 dst_addr;
  __u16 src_port;
  __u16 dst_port;
  __u8  proto;
  __u8  pad[3];
};

struct fwl_flow_value {
  __u64 first_seen_ns;
  __u8  ttl;
  __u8  pad[7];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct fwl_flow_key);
  __type(value, struct fwl_flow_value);
} fwl_flow SEC(".maps");
"""


def _referenced_fields(program: ast.Program) -> set[str]:
  """Set of pkt.* field names mentioned anywhere in the program.

  Includes fields used in conditions, rate_limit bucket keys, AND log
  events (the log_event struct carries every L4 field). Any program
  with a `log` rule (or a Tier 2 `log` statement) needs the full
  prelude. Tier 2 statement-position field reads (assignment RHS or
  inner-condition reads) are also collected.
  """
  fields: set[str] = set()
  has_log = False

  def read(condition) -> None:
    for n in _walk(condition):
      if isinstance(n, ast.Comparison):
        if isinstance(n.field, ast.FieldRef):
          fields.add(n.field.name)
          fields.update(_dns_client_field(n))
        if isinstance(n.operand, ast.FieldRef):
          fields.add(n.operand.name)
      elif isinstance(n, ast.PairIn):
        fields.update(_PAIR_FIELDS)
      elif isinstance(n, ast.BoolField):
        fields.update(_bool_field_reads(n.field.name))

  for rule in program.rules:
    read(rule.condition)
    if rule.modifier is not None:
      fields.add(_RL_FIELD_TO_AST[rule.modifier.per_field])
    # A remembered key is read from the packet exactly like a compared
    # one. Without this the prelude never extracts it and the emitted
    # C names a variable that was never declared -- which clang catches,
    # but only because the field happens to be unused elsewhere. A
    # policy that compared the same field first would have compiled and
    # silently worked, hiding the omission until a policy that did not.
    if rule.action == ast.Action.REMEMBER:
      fields.add(rule.remember_key.name)
    for node in _walk(rule.condition):
      if (isinstance(node, ast.Comparison)
          and isinstance(node.operand, ast.FlowField)):
        # The record is keyed by the 5-tuple and holds the source
        # field, so all six have to be extracted whether or not the
        # policy compares them. Leaving any out emits C naming a
        # variable nothing declared -- the same way `remember` did.
        fields.update({
          ast.FIELD_SRC_IP, ast.FIELD_DST_IP,
          ast.FIELD_SRC_PORT, ast.FIELD_DST_PORT, ast.FIELD_PROTO,
          ast.FLOW_FIELD_SOURCE[node.operand.name],
        })
    if rule.action == ast.Action.LOG:
      has_log = True
  # The hold predicate is read like a rule's condition, twice: before
  # the rules and at the park.
  park = getattr(program, "l7_park", None)
  if park is not None:
    read(park.hold)
  if program.function is not None:
    log_in_func = _collect_tier2_field_refs(
      program.function.body, fields
    )
    if log_in_func:
      has_log = True
  if has_log:
    fields.update({
      ast.FIELD_SRC_IP, ast.FIELD_DST_IP,
      ast.FIELD_SRC_PORT, ast.FIELD_DST_PORT,
      ast.FIELD_TCP_SYN, ast.FIELD_TCP_ACK,
    })
  # Conntrack builds its 5-tuple from the L4 ports and tests the SYN
  # flag for the `invalid` classification, so reading conntrack(pkt)
  # forces those reads into the prelude even when no rule names them.
  # FIN and RST are forced for the same reason: they are how a
  # connection ENDS, and without them an entry created by the first
  # packet of a flow lives until the idle timeout no matter what
  # happened to the conversation.
  if _program_uses_conntrack(program):
    fields.update({
      ast.FIELD_SRC_PORT, ast.FIELD_DST_PORT, ast.FIELD_TCP_SYN,
      ast.FIELD_TCP_FIN, ast.FIELD_TCP_RST,
    })
  return fields


def _program_uses_conntrack(program: ast.Program) -> bool:
  """True iff any rule or Tier 2 statement reads conntrack(pkt).state.

  Mirrors interpreter._program_uses_conntrack; kept separate per the
  oracle-independence rule (the emitter and interpreter do not share
  analysis code), exactly as _is_v6_active mirrors the interpreter's
  _program_touches_v6_surface.
  """
  for rule in program.rules:
    if _cond_uses_conntrack(rule.condition):
      return True
  if program.function is not None:
    if _stmts_use_conntrack(program.function.body):
      return True
  return False


def _stmts_use_conntrack(stmts) -> bool:
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      if _cond_uses_conntrack(s.rhs):
        return True
    elif isinstance(s, ast.IfStmt):
      if _cond_uses_conntrack(s.cond):
        return True
      if _stmts_use_conntrack(s.body):
        return True
      for cond, body in s.elif_branches:
        if _cond_uses_conntrack(cond):
          return True
        if _stmts_use_conntrack(body):
          return True
      if s.else_body is not None and _stmts_use_conntrack(s.else_body):
        return True
  return False


def _cond_uses_conntrack(node) -> bool:
  if isinstance(node, ast.ConntrackStateCompare):
    return True
  if isinstance(node, ast.NotOp):
    return _cond_uses_conntrack(node.inner)
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    return any(_cond_uses_conntrack(c) for c in node.operands)
  return False


def _collect_tier2_field_refs(stmts, fields: set[str]) -> bool:
  """Walk Tier 2 stmts collecting referenced field names. Returns
  True iff a `log` statement is present (caller widens the field set
  to cover the log_event struct)."""
  has_log = False
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      for n in _walk_with_compares(s.rhs):
        _add_field_refs_from_node(n, fields)
    elif isinstance(s, ast.IfStmt):
      for n in _walk_with_compares(s.cond):
        _add_field_refs_from_node(n, fields)
      if _collect_tier2_field_refs(s.body, fields):
        has_log = True
      for cond, body in s.elif_branches:
        for n in _walk_with_compares(cond):
          _add_field_refs_from_node(n, fields)
        if _collect_tier2_field_refs(body, fields):
          has_log = True
      if s.else_body is not None:
        if _collect_tier2_field_refs(s.else_body, fields):
          has_log = True
    elif isinstance(s, ast.ActionStmt):
      if s.action == ast.Action.LOG:
        has_log = True
      if s.action == ast.Action.COUNT:
        # COUNT side-effect uses no field reads.
        pass
  return has_log


def _walk_with_compares(node):
  """Walk a condition/scalar_expr yielding every Comparison and BoolField.

  A pair is yielded itself and then its two reads.
  """
  if node is None:
    return
  if isinstance(node, ast.Comparison):
    yield node
    return
  if isinstance(node, ast.PairIn):
    yield node
    yield from node.reads
    return
  if isinstance(node, ast.BoolField):
    yield node
    return
  if isinstance(node, ast.FieldRef):
    yield node
    return
  if isinstance(node, ast.NotOp):
    yield from _walk_with_compares(node.inner)
    return
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    for c in node.operands:
      yield from _walk_with_compares(c)


def _dns_client_field(cmp: ast.Comparison) -> tuple[str, ...]:
  """The field a client-keyed DNS read asks with as the client: the
  packet's other address (`_DNS_CLIENT_OF`); none for any other read."""
  if (isinstance(cmp.lookup, ast.TableRef) and cmp.lookup.dns_client
      and isinstance(cmp.field, ast.FieldRef)
      and cmp.field.name in _DNS_CLIENT_OF):
    return (_DNS_CLIENT_OF[cmp.field.name],)
  return ()


def _add_field_refs_from_node(node, fields: set[str]) -> None:
  """Add every field name reached by `node` to `fields`."""
  if isinstance(node, ast.Comparison):
    if isinstance(node.field, ast.FieldRef):
      fields.add(node.field.name)
      fields.update(_dns_client_field(node))
    if isinstance(node.operand, ast.FieldRef):
      fields.add(node.operand.name)
  elif isinstance(node, ast.PairIn):
    fields.update(_PAIR_FIELDS)
  elif isinstance(node, ast.BoolField):
    fields.update(_bool_field_reads(node.field.name))
  elif isinstance(node, ast.FieldRef):
    fields.add(node.name)


def _bool_field_reads(name: str) -> set[str]:
  """The fields a bool field's read makes the prelude extract: the
  field itself, and for `pkt.to_box` the destination of either family,
  which it looks up in the box's own addresses."""
  if name == ast.FIELD_TO_BOX:
    return {name} | ast.TO_BOX_READS
  return {name}


def reads_to_box(zp) -> bool:
  """True when the block's rules, Tier 2 body or hold predicate read
  `pkt.to_box`, so its object declares the box's address maps."""
  return ast.FIELD_TO_BOX in _referenced_fields(zp)


def bundle_reads_to_box(program: ast.Program) -> bool:
  """True when some block of the unit, or a helper one reaches, reads
  `pkt.to_box`: the bundle then declares the box's address maps
  (`l7_abi.LOCAL_MAPS`), which `fd` writes."""
  for zp in program.programs:
    units = [zp] + [_synth_unit(zp, h) for h in
                    _reachable_helpers(zp, program.helpers or [])]
    if any(reads_to_box(u) for u in units):
      return True
  return False


# What a pair reads from the packet besides its two identities: the
# protocol and the destination port its table's entries are keyed by.
_PAIR_FIELDS = frozenset({ast.FIELD_PROTO, ast.FIELD_DST_PORT})


# (field constant, C variable name, struct tcphdr bitfield name) for
# all 8 TCP flags. The prelude declares/reads a var per referenced
# flag; both the v4 and v6 TCP branches reuse this table.
_TCP_FLAG_VARS = (
  (ast.FIELD_TCP_SYN, "tcp_syn", "syn"),
  (ast.FIELD_TCP_ACK, "tcp_ack", "ack"),
  (ast.FIELD_TCP_FIN, "tcp_fin", "fin"),
  (ast.FIELD_TCP_RST, "tcp_rst", "rst"),
  (ast.FIELD_TCP_PSH, "tcp_psh", "psh"),
  (ast.FIELD_TCP_URG, "tcp_urg", "urg"),
  (ast.FIELD_TCP_ECE, "tcp_ece", "ece"),
  (ast.FIELD_TCP_CWR, "tcp_cwr", "cwr"),
)


def _parses_transport(program: ast.Program) -> bool:
  """Whether `program`'s prelude parses a transport header: it reads a
  port, a TCP flag or an ICMP or ICMPv6 field (conntrack reads ports)."""
  fields = _referenced_fields(program)
  return (_needs_l4(fields) or _needs_icmp(fields)
          or _needs_icmp6(fields))


def _needs_l4(fields: set[str]) -> bool:
  """True iff any port or TCP-flag field is referenced."""
  return bool(fields & (ast.PORT_FIELDS | ast.TCP_FLAG_FIELDS))


def _needs_tcp(fields: set[str]) -> bool:
  """True iff any TCP-flag field is referenced."""
  return bool(fields & ast.TCP_FLAG_FIELDS)


def _needs_icmp(fields: set[str]) -> bool:
  """True iff any IPv4 ICMP type/code field is referenced."""
  return bool(fields & ast.ICMP_FIELDS)


def _needs_icmp6(fields: set[str]) -> bool:
  """True iff any ICMPv6 type/code field is referenced."""
  return bool(fields & ast.ICMP6_FIELDS)


def _is_v6_active(program: ast.Program) -> bool:
  """True iff the program touches any IPv6 surface (v0.2).

  Per FWL_V02_SPEC.md "Compilation" section, a program activates the
  v6 parse path when it mentions `pkt.src_ip6`/`pkt.dst_ip6`, an
  IPv6 literal, an IPv6 CIDR, or the `icmp6` proto keyword. v0.1-
  shaped programs (no v6 surface) get v0.1's IPv4-only parse and
  preserve strict-superset semantics.

  Tier 2: walk the function body's conditions and assignment RHSs.

  A block with a Layer 7 park parses IPv6 whatever its rules name: its
  hold predicate must see an IPv6 flow to hold it, and a flow it does
  not see goes on to the rules after the park undecided.
  """
  if getattr(program, "l7_park", None) is not None:
    return True
  for rule in program.rules:
    for n in _walk(rule.condition):
      if _node_activates_v6(n):
        return True
  if program.function is not None:
    if _stmts_activate_v6(program.function.body):
      return True
  return False


def _node_activates_v6(n) -> bool:
  if isinstance(n, ast.Comparison):
    if isinstance(n.field, ast.FieldRef) and n.field.name in ast.IP6_FIELDS:
      return True
    if isinstance(n.operand, ast.FieldRef) and n.operand.name in ast.IP6_FIELDS:
      return True
    op = n.operand
    if isinstance(op, (ast.Ipv6Literal, ast.Ipv6CidrLiteral,
                       ast.Ipv6CidrListLiteral)):
      return True
    if isinstance(op, ast.ProtoLiteral) and op.proto == ast.Proto.ICMP6:
      return True
    if isinstance(op, ast.ListLiteral):
      for item in op.items:
        if isinstance(item, ast.Ipv6Literal):
          return True
  if isinstance(n, ast.FieldRef) and n.name in ast.IP6_FIELDS:
    return True
  # Not `pkt.to_box`: it reads the destination of whichever family the
  # block parses, and a block that names nothing of IPv6 still parses
  # IPv4 alone, its IPv6 frames meeting the default as before.
  return False


def _stmts_activate_v6(stmts) -> bool:
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      for n in _walk_with_compares(s.rhs):
        if _node_activates_v6(n):
          return True
    elif isinstance(s, ast.IfStmt):
      for n in _walk_with_compares(s.cond):
        if _node_activates_v6(n):
          return True
      if _stmts_activate_v6(s.body):
        return True
      for cond, body in s.elif_branches:
        for n in _walk_with_compares(cond):
          if _node_activates_v6(n):
            return True
        if _stmts_activate_v6(body):
          return True
      if s.else_body is not None and _stmts_activate_v6(s.else_body):
        return True
  return False


# TCP flags by their bit in byte 13 of the header, for a later fragment
# given its first fragment's (`fwl_frag_note`'s `flags`).
_TCP_FLAG_BITS = {
  "fin": 0, "syn": 1, "rst": 2, "psh": 3,
  "ack": 4, "urg": 5, "ece": 6, "cwr": 7,
}


def _frag_rules_reads(fields: set[str], proto: str, indent: str,
                      v6: bool = False) -> list[str]:
  """The reads a later fragment is given from its first fragment's rules
  entry (`fwl_fr`), for `proto` ("tcp", "udp" or "icmp"): the same
  locals, gated the same way, as the transport header's own parse."""
  out: list[str] = []
  if proto in ("tcp", "udp"):
    reads = []
    if ast.FIELD_SRC_PORT in fields:
      reads.append("src_port = ((__u16)fwl_fr->b[0] << 8) | fwl_fr->b[1];")
    if ast.FIELD_DST_PORT in fields:
      reads.append("dst_port = ((__u16)fwl_fr->b[2] << 8) | fwl_fr->b[3];")
    if proto == "tcp":
      for field_const, c_var, bit in _TCP_FLAG_VARS:
        if field_const in fields:
          reads.append(
            f"{c_var} = (fwl_fr->flags >> {_TCP_FLAG_BITS[bit]}) & 1;")
    if not reads:
      return []
    name = "IPPROTO_TCP" if proto == "tcp" else "IPPROTO_UDP"
    out.append(f"{indent}if (proto == {name}) {{")
    out.append(f"{indent}  l4_ok = 1;")
  else:
    fam = "icmp6" if v6 else "icmp"
    reads = []
    if (ast.FIELD_ICMP6_TYPE if v6 else ast.FIELD_ICMP_TYPE) in fields:
      reads.append(f"{fam}_type = fwl_fr->b[0];")
    if (ast.FIELD_ICMP6_CODE if v6 else ast.FIELD_ICMP_CODE) in fields:
      reads.append(f"{fam}_code = fwl_fr->b[1];")
    name = "IPPROTO_ICMPV6" if v6 else "IPPROTO_ICMP"
    out.append(f"{indent}if (proto == {name}) {{")
    out.append(f"{indent}  {fam}_ok = 1;")
  out += [f"{indent}  {r}" for r in reads]
  out.append(f"{indent}}}")
  return out


def _emit_parse_prelude(
  program: ast.Program, early_out: str = "XDP_PASS",
  ct6: bool | None = None, frag_rules: bool = False,
) -> str:
  """Emit the packet-parsing prelude.

  `early_out` is the value returned when the frame is non-IP (and not a
  tagged frame the program matches on): XDP_PASS in the top-level
  program, or FWL_CONTINUE inside a `static __noinline` helper so the
  caller keeps evaluating (v0.4 § 6.5 multi-def).

  Initializes all referenced fields to 0 and overwrites them only
  when each parse step succeeds. Truncated or non-IPv4 packets fall
  through to subsequent rules (and the default) per
  FWL_V01_SPEC.md:185-191.

  v0.2: when the program touches an IPv6 surface (FWL_V02_SPEC.md
  "Compilation" section), the prelude branches on EtherType — v4
  frames take the existing IPv4 path; v6 frames read the IPv6
  fixed header and the same L4 fields, populating the same
  variables (proto, src_port, ...) plus src_ip6_hi/lo and
  dst_ip6_hi/lo. The two paths share variable storage so the
  rule-emission code can reference them uniformly.

  `ct6` is whether the object tracks IPv6 flows (`_tracks_v6` of the
  zone, which a helper's own prelude is told rather than re-deriving:
  its locals must exist wherever the zone's entry creation names them).
  None derives it from `program`.

  `frag_rules`: a tc block, whose rules read IP fragments through
  `fwl_frag` (FWL_V04_SPEC.md § IP fragments, "The rules"): a later
  fragment is given its first fragment's transport fields when that was
  admitted here, and an IPv6 fragment is read through its fragment
  header. The object then declares the table and `_FRAG_RULES_HELPERS`
  whenever this prelude parses a transport header.

  Every prelude parses through an 802.1Q or 802.1ad tag and an 802.1Q
  tag behind it, IPv4 options, and the IPv6 extension-header chain
  (`parse_through.py`, FWL_V04_SPEC.md § Parse-through).
  """
  fields = _referenced_fields(program)
  if not fields:
    # No referenced fields still gets the non-IP early-out. FWL has
    # no L2 fields, so no construct can meaningfully act on ARP, STP,
    # LLDP, or other L2 control frames — and a program built from
    # unconditional actions otherwise WOULD act on them: an
    # unconditional `redirect` re-emits the switch's own BPDUs out
    # another port, which real switch fabric answers by blocking the
    # port (loop protection). Found on the EX2300 by the hardware
    # storm_shield test; veth-based tests cannot see it.
    outer = (f"fwl_l3p == bpf_htons(ETH_P_8021Q) ||\n"
             f"        fwl_l3p == bpf_htons(0x{pt.ETH_P_8021AD:04X})")
    inner = f"""
      if (fwl_l3p == bpf_htons(ETH_P_8021Q)) {{
        struct fwl_vlanhdr *vi = (void *)(vh + 1);
        if ((void *)(vi + 1) > data_end) return {early_out};
        fwl_l3p = vi->inner_proto;
      }}"""
    return f"""\
  {{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return {early_out};
    __u16 fwl_l3p = eth->h_proto;
    if ({outer}) {{
      struct fwl_vlanhdr *vh = (void *)(eth + 1);
      if ((void *)(vh + 1) > data_end) return {early_out};
      fwl_l3p = vh->inner_proto;{inner}
    }}
    if (fwl_l3p != bpf_htons(ETH_P_IP) &&
        fwl_l3p != bpf_htons(ETH_P_IPV6)) return {early_out};
  }}
"""

  needs_l4 = _needs_l4(fields)
  needs_tcp = _needs_tcp(fields)
  needs_icmp = _needs_icmp(fields)
  needs_icmp6 = _needs_icmp6(fields)
  v6_active = _is_v6_active(program)
  uses_ct = _program_uses_conntrack(program)
  uses_flow = _program_uses_flow(program)
  if ct6 is None:
    ct6 = _tracks_v6(program)
  # A @tc_egress block reads a flow no @tc_egress has delivered yet as
  # new (`_ct_delivers`).
  delivers = uses_ct and _ct_delivers(program)

  decls: list[str] = ["__u8 proto = 0;"]
  # v4_ok gates every v4-field comparison so that v6-packet (or non-IP
  # frame) zeros don't spuriously match `pkt.src_ip == 0.0.0.0`,
  # `pkt.src_ip in [0.0.0.0/0]`, or `pkt.dst_port == 0`. Set to 1 only
  # inside the IPv4 branch after the fixed-header bounds check
  # succeeds, mirroring the v6_ok pattern.
  decls.append("__u8 v4_ok = 0;")
  # Records "this frame is IPv6" independently of whether the v6
  # parse path was generated. The non-IP early-out must not swallow
  # IPv6 frames: FWL_V02_SPEC.md:937 requires that in a v0.1-shaped
  # program they "fall through every rule ... and reach the default
  # action". Passing them instead makes `default drop` forward all
  # IPv6 traffic.
  decls.append("__u8 is_v6_frame = 0;")
  # l4_ok gates port and TCP-flag reads. Set to 1 only inside the
  # TCP/UDP guard blocks after the L4 bounds check succeeds.
  if _needs_l4(fields):
    decls.append("__u8 l4_ok = 0;")
  if ast.FIELD_TTL in fields:
    decls.append("__u8 ttl = 0;")
  # flow_ok is 0 on the first packet of a flow, which is what makes
  # that packet the one that DEFINES the baseline rather than the
  # one that trips every rule written against it.
  if uses_flow:
    decls.append("__u8 flow_ok = 0;")
    decls.append("__u8 flow_ttl = 0;")
  if ast.FIELD_SRC_IP in fields:
    decls.append("__u32 src_ip = 0;")
  if ast.FIELD_DST_IP in fields:
    decls.append("__u32 dst_ip = 0;")
  # v6_ok gates every IPv6 comparison so that v4-packet zeros don't
  # spuriously match `pkt.src_ip6 == ::` or `pkt.src_ip6 != <non-zero>`.
  # Set to 1 only inside the v6 branch after the 40-byte fixed-header
  # bounds check succeeds. Always declared so `(v4_ok || v6_ok)` is a
  # well-formed L3-gate expression even in v0.1-shaped programs (where
  # v6_ok stays 0 and the OR degrades to v4_ok).
  decls.append("__u8 v6_ok = 0;")
  if ast.FIELD_SRC_IP6 in fields:
    decls.append("__u64 src_ip6_hi = 0, src_ip6_lo = 0;")
  if ast.FIELD_DST_IP6 in fields:
    decls.append("__u64 dst_ip6_hi = 0, dst_ip6_lo = 0;")
  if ast.FIELD_SRC_PORT in fields:
    decls.append("__u16 src_port = 0;")
  if ast.FIELD_DST_PORT in fields:
    decls.append("__u16 dst_port = 0;")
  for field_const, c_var, _bit in _TCP_FLAG_VARS:
    if field_const in fields:
      decls.append(f"__u8 {c_var} = 0;")
  # icmp_ok / icmp6_ok gate ICMP type/code reads, mirroring l4_ok.
  # Set to 1 only inside the ICMP/ICMPv6 guard blocks after the header
  # bounds check succeeds.
  if needs_icmp:
    decls.append("__u8 icmp_ok = 0;")
    if ast.FIELD_ICMP_TYPE in fields:
      decls.append("__u8 icmp_type = 0;")
    if ast.FIELD_ICMP_CODE in fields:
      decls.append("__u8 icmp_code = 0;")
  if needs_icmp6:
    decls.append("__u8 icmp6_ok = 0;")
    if ast.FIELD_ICMP6_TYPE in fields:
      decls.append("__u8 icmp6_type = 0;")
    if ast.FIELD_ICMP6_CODE in fields:
      decls.append("__u8 icmp6_code = 0;")
  # v0.4 VLAN. vlan_ok gates vlan-field comparisons so an untagged
  # frame (where the tag never parsed) cannot spuriously match
  # `pkt.vlan_id == 0`, mirroring the v4_ok/v6_ok/l4_ok pattern. Only
  # declared when a vlan field is referenced; the tag-skip dispatch
  # itself runs in every prelude (so IP rules see through the tag).
  needs_vlan_id = ast.FIELD_VLAN_ID in fields
  needs_vlan_priority = ast.FIELD_VLAN_PRIORITY in fields
  needs_vlan = needs_vlan_id or needs_vlan_priority
  if needs_vlan:
    decls.append("__u8 vlan_ok = 0;")
  if needs_vlan_id:
    decls.append("__u16 vlan_id = 0;")
  if needs_vlan_priority:
    decls.append("__u8 vlan_priority = 0;")
  # v0.4 conntrack scratch. ct_state defaults 0 (NEW) so a non-IP or
  # IPv6 frame — where the v4 ct lookup never runs — reads NEW for
  # free. ct_v4 gates entry creation to IPv4 packets; the ct_k_*
  # fields stash the forward 5-tuple so an allow can recreate the key
  # at the function tail (where `ip` is out of scope).
  if uses_ct:
    decls.append("__u8 ct_state = 0;")
    decls.append("__u8 ct_v4 = 0;")
    decls.append("__u32 ct_k_src = 0, ct_k_dst = 0;")
    decls.append("__u16 ct_k_sport = 0, ct_k_dport = 0;")
    decls.append("__u8 ct_k_proto = 0;")
  # The forward entry this @tc_egress block read as new because it is
  # undelivered: what its admission delivers instead of inserting.
  if delivers:
    decls.append("__u8 ct_pend = 0;")
  # The IPv6 key, for an object that tracks IPv6: the addresses as the
  # bytes on the wire, in two u64 halves each (a split pipeline's
  # scratch holds scalars), and ct_v6 gating creation as ct_v4 does.
  # The ports and protocol are the shared ct_k_* above.
  if ct6:
    decls.append("__u8 ct_v6 = 0;")
    decls.append("__u64 ct_k6_s0 = 0, ct_k6_s1 = 0;")
    decls.append("__u64 ct_k6_d0 = 0, ct_k6_d1 = 0;")

  decl_block = "\n".join("  " + d for d in decls)

  ip_reads = []
  if ast.FIELD_SRC_IP in fields:
    ip_reads.append("        src_ip = bpf_ntohl(ip->saddr);")
  if ast.FIELD_DST_IP in fields:
    ip_reads.append("        dst_ip = bpf_ntohl(ip->daddr);")
  if ast.FIELD_TTL in fields:
    # One octet at a fixed offset in the fixed part of the header, so
    # it needs no IHL walk and no second bounds check: the enclosing
    # `(void *)(ip + 1) <= data_end` already covers it.
    ip_reads.append("        ttl = ip->ttl;")
  ip_read_block = "\n".join(ip_reads)
  if ip_read_block:
    ip_read_block = "\n" + ip_read_block

  # IPv4 L4 parse — variable IHL. The ip_hlen-guarded block is emitted
  # when any L4 (port/TCP-flag) OR IPv4 ICMP field is referenced; the
  # TCP/UDP/ICMP sub-branches are each emitted only when relevant.
  l4_block = ""
  if needs_l4 or needs_icmp:
    port_reads_tcp = []
    port_reads_udp = []
    if ast.FIELD_SRC_PORT in fields:
      port_reads_tcp.append(
        "              src_port = bpf_ntohs(tcp->source);"
      )
      port_reads_udp.append(
        "              src_port = bpf_ntohs(udp->source);"
      )
    if ast.FIELD_DST_PORT in fields:
      port_reads_tcp.append(
        "              dst_port = bpf_ntohs(tcp->dest);"
      )
      port_reads_udp.append(
        "              dst_port = bpf_ntohs(udp->dest);"
      )
    tcp_flag_reads = []
    if needs_tcp:
      for field_const, c_var, bit in _TCP_FLAG_VARS:
        if field_const in fields:
          tcp_flag_reads.append(f"              {c_var} = tcp->{bit};")
    tcp_branch = "\n".join(port_reads_tcp + tcp_flag_reads)
    udp_branch = "\n".join(port_reads_udp)

    tcp_block = ""
    if tcp_branch:
      tcp_block = f"""
          if (proto == IPPROTO_TCP) {{
            struct tcphdr *tcp = (void *)ip + ip_hlen;
            if ((void *)(tcp + 1) <= data_end) {{
              l4_ok = 1;
{tcp_branch}
            }}
          }}"""

    udp_block = ""
    if udp_branch:
      udp_block = f"""
          if (proto == IPPROTO_UDP) {{
            struct udphdr *udp = (void *)ip + ip_hlen;
            if ((void *)(udp + 1) <= data_end) {{
              l4_ok = 1;
{udp_branch}
            }}
          }}"""

    icmp_block = ""
    if needs_icmp:
      icmp_reads = []
      if ast.FIELD_ICMP_TYPE in fields:
        icmp_reads.append("              icmp_type = icmp->type;")
      if ast.FIELD_ICMP_CODE in fields:
        icmp_reads.append("              icmp_code = icmp->code;")
      icmp_read_block = "\n".join(icmp_reads)
      icmp_block = f"""
          if (proto == IPPROTO_ICMP) {{
            struct fwl_icmphdr *icmp = (void *)ip + ip_hlen;
            if ((void *)(icmp + 1) <= data_end) {{
              icmp_ok = 1;
{icmp_read_block}
            }}
          }}"""

    # A non-first fragment (offset != 0) carries no L4 header — the
    # bytes at ip_hlen are ordinary payload. Reading them as ports or
    # flags lets an attacker choose what the filter sees, which is the
    # classic tiny-fragment bypass: payload crafted to mimic an
    # allowed port walks through a `default drop` policy. Verified on
    # hardware before this guard existed (tests/system/hw/
    # l6_01_fragments.sh: 50/50 such fragments passed).
    #
    # Gating the whole L4 parse block leaves l4_ok/icmp_ok at 0, so
    # every port, TCP-flag, and ICMP type/code guard fails closed,
    # while pkt.proto / src_ip / dst_ip (read outside this block)
    # still match — exactly what FWL_V01_SPEC:204 specifies.
    later_block = ""
    if frag_rules:
      # A later fragment whose first fragment was admitted here reads
      # that one's transport fields (`fwl_frag_note`); untagged and with
      # no options, as the translations read fragments.
      lines = []
      if tcp_branch:
        lines += _frag_rules_reads(fields, "tcp", "            ")
      if udp_branch:
        lines += _frag_rules_reads(fields, "udp", "            ")
      if needs_icmp:
        lines += _frag_rules_reads(fields, "icmp", "            ")
      if lines:
        later = "\n".join(lines)
        later_block = f""" else if (!fwl_first_frag &&
                   ip_hlen == sizeof(struct iphdr) &&
                   l3 == (void *)(eth + 1)) {{
          struct fwl_frag_l4 *fwl_fr = fwl_frag_rules4(ip);
          if (fwl_fr) {{
{later}
          }}
        }}"""
    l4_block = f"""
        __u32 ip_hlen = ip->ihl * 4;
        __u8 fwl_first_frag =
            (bpf_ntohs(ip->frag_off) & 0x1FFF) == 0;
        if (fwl_first_frag && ip_hlen >= sizeof(struct iphdr) &&
            (void *)ip + ip_hlen <= data_end) \
{{{tcp_block}{udp_block}{icmp_block}
        }}{later_block}"""

  # v0.4 conntrack lookup, emitted inside the IPv4 branch where `ip` is
  # in scope. Builds the forward + reverse 5-tuple keys from the
  # network-order addresses (raw ip->saddr/daddr — NOT the host-order
  # src_ip var) and the host-order ports, probes the conntrack map
  # forward-then-reverse, and classifies the state: a hit (either
  # direction) is ESTABLISHED; a SYN-less TCP miss is INVALID; anything
  # else stays NEW. v0.4 tracks IPv4 only, so the v6 branch leaves
  # ct_state at its NEW default.
  flow_block = ""
  if uses_flow:
    # Lookup FIRST, insert only on a miss. That ordering is the whole
    # semantics: the packet that creates the record must not also be
    # judged against it, or every flow's opening packet would compare
    # itself to itself and no rule written on flow.<field> could ever
    # be true for the case it exists to catch.
    flow_block = """
        struct fwl_flow_key _fk = {
          .src_addr = ip->saddr, .dst_addr = ip->daddr,
          .src_port = src_port, .dst_port = dst_port, .proto = proto,
        };
        struct fwl_flow_value *_fv =
            bpf_map_lookup_elem(&fwl_flow, &_fk);
        if (_fv) {
          flow_ok = 1;
          flow_ttl = _fv->ttl;
        } else {
          struct fwl_flow_value _fnew = {
            .first_seen_ns = bpf_ktime_get_ns(),
            .ttl = ip->ttl,
          };
          bpf_map_update_elem(&fwl_flow, &_fk, &_fnew, BPF_NOEXIST);
        }"""

  ct_block = ""
  if uses_ct:
    ct_block = """
        ct_v4 = 1;
        ct_k_src = ip->saddr;
        ct_k_dst = ip->daddr;
        ct_k_sport = src_port;
        ct_k_dport = dst_port;
        ct_k_proto = proto;
        struct fwl_conn_key _ct_f = {
          .src_addr = ip->saddr, .dst_addr = ip->daddr,
          .src_port = src_port, .dst_port = dst_port, .proto = proto,
        };
        struct fwl_conn_key _ct_r = {
          .src_addr = ip->daddr, .dst_addr = ip->saddr,
          .src_port = dst_port, .dst_port = src_port, .proto = proto,
        };
        __u8 _ct_rev = 0;
        struct fwl_conn_value *_ct_v =
          bpf_map_lookup_elem(&conntrack, &_ct_f);{undelivered}
        if (!_ct_v) {
          _ct_v = bpf_map_lookup_elem(&conntrack, &_ct_r);
          _ct_rev = 1;
        }
        if (_ct_v) {
          ct_state = 1;
          _ct_v->last_seen_ns = bpf_ktime_get_ns();
          _ct_v->packets += 1;
          // What the idle timeout is chosen by (fd's GC): a reply ends
          // `unreplied` (0x40, a UDP flow seen one way), and a segment
          // without SYN from the side that opened a TCP flow ends
          // `opening` (0x80) -- it sends one only once the other side
          // has answered its SYN.
          //
          // Every mark here is set or cleared atomically
          // (`fwl_ct_mark`): the other side's packets mark the same
          // entry on another CPU at the same moment.
          if (_ct_rev)
            fwl_ct_unmark(_ct_v, 0x40);
          else if (proto == IPPROTO_TCP && !tcp_syn)
            fwl_ct_unmark(_ct_v, 0x80);
          // Teardown. `ct_state` is set to ESTABLISHED first and on
          // purpose: a RST and a FIN belong to the conversation they
          // end, so a rule admitting established traffic must admit
          // them. What changes is what is left behind afterwards.
          if (proto == IPPROTO_TCP) {
            if (tcp_fin) {
              // One bit per direction (CT_FIN_FORWARD/REVERSE). Both
              // set means each end has said it is done, which is what
              // the daemon's GC reads to reap the entry in seconds
              // instead of holding it for the full idle timeout. Not
              // 0x01/0x02: 0x01 is set on every entry when it is made.
              fwl_ct_mark(_ct_v, _ct_rev ? 0x20 : 0x10);
            }
            if (tcp_rst) {
              // Marked, NOT deleted, and the difference is a
              // security property rather than a nicety.
              //
              // This datapath does no sequence validation, so an
              // off-path attacker who guesses only the 4-tuple can
              // put a RST on the wire. Deleting here would evict the
              // entry, the next legitimate segment would read
              // INVALID (TCP, no SYN) and a stateful policy would
              // drop it — turning a blind RST that used to do
              // nothing into a way to kill any flow through the
              // firewall. Linux conntrack is protected from this by
              // checking the sequence number; we have no such check,
              // so we must not act as if we did.
              //
              // Marking instead means a spoofed RST costs a flag on
              // an entry whose `last_seen_ns` real traffic keeps
              // refreshing. The GC reaps it only once it is ALSO
              // idle, so a connection that is still running survives
              // and a connection that really was reset goes in
              // seconds.
              fwl_ct_mark(_ct_v, 0x04);
            }
          }
        } else if (proto == IPPROTO_ICMP) {
          ct_state = fwl_ct_icmp_related(ip, data_end) ? 2 : 0;
        } else if (proto == IPPROTO_TCP && !tcp_syn) {
          ct_state = 3;
        }"""
    ct_block = ct_block.replace(
      "{undelivered}", _CT_UNDELIVERED_PROBE.format(v="_ct_v")
      if delivers else "")

  v6_branch = ""
  if v6_active:
    v6_branch = _emit_v6_branch(fields, needs_l4, needs_tcp, needs_icmp6,
                                ct6=ct6 and uses_ct, frag_rules=frag_rules,
                                delivers=delivers)

  # The tag dispatch, emitted in EVERY prelude (not just programs that
  # read vlan fields) so an IPv4/IPv6 rule matches a tagged frame:
  # through an 802.1Q or 802.1ad outer tag and an 802.1Q tag behind it.
  # Where L3 starts and its EtherType come from `fwl_l3_of`: one unknown
  # offset for the verifier, not one walk of the rest per tag count. The
  # VLAN fields are the outer tag's, read where it is; vlan_ok and the
  # reads are emitted only when a vlan field is referenced.
  vlan_reads: list[str] = []
  if needs_vlan:
    vlan_reads.append("        vlan_ok = 1;")
  if needs_vlan_id:
    vlan_reads.append(
      "        vlan_id = bpf_ntohs(vh->tci) & 0x0FFF;"
    )
  if needs_vlan_priority:
    vlan_reads.append(
      "        vlan_priority = (bpf_ntohs(vh->tci) >> 13) & 0x7;"
    )
  vlan_read_block = "\n".join(vlan_reads)
  if vlan_read_block:
    vlan_read_block += "\n"
  tag = ""
  if vlan_read_block:
    tag = f"""
    if ((fwl_l2 & 0x1F) > sizeof(struct ethhdr)) {{
      struct fwl_vlanhdr *vh = (void *)(eth + 1);
      if ((void *)(vh + 1) <= data_end) {{
{vlan_read_block}      }}
    }}"""
  vlan_block = f"""
    __u64 fwl_l2 = fwl_l3_of(ctx);{tag}
    l3_proto = (__u16)(fwl_l2 >> 16);
    l3 = data + (fwl_l2 & 0x1F);
    asm volatile("" : "+r"(l3));"""

  # Non-IP frame early-out. Any program that references an IP-aware
  # field (and therefore generates this prelude) cannot meaningfully
  # filter on ARP, NDP, LLDP, or any other L2 control protocol — its
  # rule guards are all gated on v4_ok / v6_ok. Without this gate,
  # an explicit `drop` action (Tier 1 `default drop` or a Tier 2
  # trailing `drop` statement) compiles to `return XDP_DROP;` at the
  # function tail and silently drops ARP, killing the management
  # plane within minutes of going live. Surfaced by the v0.2 dogfood
  # soak (planning/SOAK_INCIDENTS.md Incident #3, 2026-05-02). Treated
  # as an intentional v0.2 semantic improvement, following the v4_ok/l4_ok
  # precedent.
  #
  # v0.4: when the program reads vlan fields, vlan_ok joins the gate
  # so a tagged non-IP frame (or a tagged frame truncated before L3)
  # still reaches the vlan-matching rules instead of early-passing.
  # ...but an IPv6 frame is IP, and the spec requires it to reach the
  # default action even when the v6 parse path was not generated.
  # Excluding it from the early-out is what makes `default drop`
  # actually deny IPv6 (verified on wire:
  # tests/system/hw/l1_13_ipv6_activation.sh).
  vlan_gate = " && !vlan_ok" if needs_vlan else ""
  vlan_gate += " && !is_v6_frame"
  return f"""\
{decl_block}
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) <= data_end) {{
    __u16 l3_proto = eth->h_proto;
    void *l3 = (void *)(eth + 1);{vlan_block}
    if (l3_proto == bpf_htons(ETH_P_IPV6)) {{
      is_v6_frame = 1;
    }}
    if (l3_proto == bpf_htons(ETH_P_IP)) {{
      struct iphdr *ip = l3;
      if ((void *)(ip + 1) <= data_end) {{
        v4_ok = 1;
        proto = ip->protocol;{ip_read_block}{l4_block}{ct_block}{flow_block}
      }}
    }}{v6_branch}
  }}
  if (!v4_ok && !v6_ok{vlan_gate}) return {early_out};

"""


def _emit_ct6_block(delivers: bool = False) -> str:
  """The IPv6 branch's conntrack probe: the IPv4 one, over `conntrack6`.

  Same classification (a hit either way is ESTABLISHED, a SYN-less TCP
  miss INVALID, an ICMPv6 error naming a tracked flow RELATED), same
  refresh and teardown marks, so the daemon's GC reads both maps with
  one rule. The protocol and ports are the L4 parse's, where the chain
  walk ended (`parse_through.py`): a frame behind a chain the walk did
  not get past keys with ports 0 and the header it stopped at, and so
  never matches a TCP or UDP flow. An ICMPv6 error is read there too,
  and never in a later fragment.

  `delivers`: a @tc_egress block, which reads an undelivered forward
  entry as new (`_ct_delivers`).
  """
  block = """
        ct_v6 = 1;
        __builtin_memcpy(&ct_k6_s0, (__u8 *)&ip6->saddr, 8);
        __builtin_memcpy(&ct_k6_s1, (__u8 *)&ip6->saddr + 8, 8);
        __builtin_memcpy(&ct_k6_d0, (__u8 *)&ip6->daddr, 8);
        __builtin_memcpy(&ct_k6_d1, (__u8 *)&ip6->daddr + 8, 8);
        ct_k_sport = src_port;
        ct_k_dport = dst_port;
        ct_k_proto = proto;
        __u8 _ct6_rev = 0;
        struct fwl_conn_value *_ct6_v;
        // The keys live for the two lookups alone (_CT_PROBE_SCOPE).
        {
          struct fwl_conn_key6 _ct6_f = {
            .src_port = src_port, .dst_port = dst_port, .proto = proto,
          };
          __builtin_memcpy(_ct6_f.src_addr, &ct_k6_s0, 8);
          __builtin_memcpy((__u8 *)_ct6_f.src_addr + 8, &ct_k6_s1, 8);
          __builtin_memcpy(_ct6_f.dst_addr, &ct_k6_d0, 8);
          __builtin_memcpy((__u8 *)_ct6_f.dst_addr + 8, &ct_k6_d1, 8);
          struct fwl_conn_key6 _ct6_r = {
            .src_port = dst_port, .dst_port = src_port, .proto = proto,
          };
          __builtin_memcpy(_ct6_r.src_addr, &ct_k6_d0, 8);
          __builtin_memcpy((__u8 *)_ct6_r.src_addr + 8, &ct_k6_d1, 8);
          __builtin_memcpy(_ct6_r.dst_addr, &ct_k6_s0, 8);
          __builtin_memcpy((__u8 *)_ct6_r.dst_addr + 8, &ct_k6_s1, 8);
          _ct6_v = bpf_map_lookup_elem(&conntrack6, &_ct6_f);{undelivered}
          if (!_ct6_v) {
            _ct6_v = bpf_map_lookup_elem(&conntrack6, &_ct6_r);
            _ct6_rev = 1;
          }
        }
        if (_ct6_v) {
          ct_state = 1;
          _ct6_v->last_seen_ns = bpf_ktime_get_ns();
          _ct6_v->packets += 1;
          // `unreplied` and `opening`, as for IPv4.
          if (_ct6_rev)
            fwl_ct_unmark(_ct6_v, 0x40);
          else if (proto == IPPROTO_TCP && !tcp_syn)
            fwl_ct_unmark(_ct6_v, 0x80);
          // Teardown marks, as for IPv4 (see the IPv4 branch).
          if (proto == IPPROTO_TCP) {
            if (tcp_fin)
              fwl_ct_mark(_ct6_v, _ct6_rev ? 0x20 : 0x10);
            if (tcp_rst)
              fwl_ct_mark(_ct6_v, 0x04);
          }
        } else if (proto == IPPROTO_ICMPV6 && !fwl_later) {
          ct_state = fwl_ct6_icmp_related(fwl_l4p, data_end) ? 2 : 0;
        } else if (proto == IPPROTO_TCP && !tcp_syn) {
          ct_state = 3;
        }"""
  # Indented for the keys' block (_CT_PROBE_SCOPE).
  return block.replace(
    "{undelivered}",
    _CT_UNDELIVERED_PROBE.format(v="_ct6_v").replace("\n", "\n  ")
    if delivers else "")


def _emit_v6_branch(
  fields: set[str], needs_l4: bool, needs_tcp: bool,
  needs_icmp6: bool = False, ct6: bool = False, frag_rules: bool = False,
  delivers: bool = False,
) -> str:
  """Emit the IPv6 parse branch for the dual-stack prelude (v0.2).

  Reads the 40-byte fixed header where the tags end, populates the
  src_ip6_hi/lo and dst_ip6_hi/lo locals, then walks the
  extension-header chain (`fwl_ip6_chain`, `parse_through.py`): the
  protocol is what it ends on and the transport header (TCP, UDP or
  ICMPv6) is read where it ends; a later fragment reads none. A chain
  the walk does not get past leaves the protocol at the header it
  stopped at and the L4/ICMP fields at zero, so rules touching them
  fall through.

  `ct6`: the object tracks IPv6 flows, so the branch probes `conntrack6`
  exactly as the IPv4 branch probes `conntrack` (`_emit_ct6_block`);
  `delivers` as there.

  `frag_rules` (a tc block): a later fragment whose fragment header
  follows the fixed header of an untagged frame is given its first
  fragment's fields when that was admitted here (`fwl_frag_rules6`),
  and reads none otherwise.
  """
  reads: list[str] = []
  if ast.FIELD_SRC_IP6 in fields:
    reads.append(
      "        src_ip6_hi = "
      "((__u64)bpf_ntohl(ip6->saddr.s6_addr32[0]) << 32) | "
      "bpf_ntohl(ip6->saddr.s6_addr32[1]);\n"
      "        src_ip6_lo = "
      "((__u64)bpf_ntohl(ip6->saddr.s6_addr32[2]) << 32) | "
      "bpf_ntohl(ip6->saddr.s6_addr32[3]);"
    )
  if ast.FIELD_DST_IP6 in fields:
    reads.append(
      "        dst_ip6_hi = "
      "((__u64)bpf_ntohl(ip6->daddr.s6_addr32[0]) << 32) | "
      "bpf_ntohl(ip6->daddr.s6_addr32[1]);\n"
      "        dst_ip6_lo = "
      "((__u64)bpf_ntohl(ip6->daddr.s6_addr32[2]) << 32) | "
      "bpf_ntohl(ip6->daddr.s6_addr32[3]);"
    )
  read_block = "\n".join(reads)
  if read_block:
    read_block = "\n" + read_block

  # IPv6 L4 parse: where the chain walk ended.
  l4_at = "fwl_l4p"
  l4_block = ""
  if needs_l4:
    port_tcp: list[str] = []
    port_udp: list[str] = []
    if ast.FIELD_SRC_PORT in fields:
      port_tcp.append("            src_port = bpf_ntohs(tcp->source);")
      port_udp.append("            src_port = bpf_ntohs(udp->source);")
    if ast.FIELD_DST_PORT in fields:
      port_tcp.append("            dst_port = bpf_ntohs(tcp->dest);")
      port_udp.append("            dst_port = bpf_ntohs(udp->dest);")
    tcp_flags: list[str] = []
    if needs_tcp:
      for field_const, c_var, bit in _TCP_FLAG_VARS:
        if field_const in fields:
          tcp_flags.append(f"            {c_var} = tcp->{bit};")
    tcp_branch = "\n".join(port_tcp + tcp_flags)
    udp_branch = "\n".join(port_udp)
    tcp_block = ""
    if tcp_branch:
      tcp_block = f"""
        if (proto == IPPROTO_TCP) {{
          struct tcphdr *tcp = {l4_at};
          if ((void *)(tcp + 1) <= data_end) {{
            l4_ok = 1;
{tcp_branch}
          }}
        }}"""
    udp_block = ""
    if udp_branch:
      udp_block = f"""
        if (proto == IPPROTO_UDP) {{
          struct udphdr *udp = {l4_at};
          if ((void *)(udp + 1) <= data_end) {{
            l4_ok = 1;
{udp_branch}
          }}
        }}"""
    l4_block = tcp_block + udp_block

  # ICMPv6 type/code, where the chain walk ended.
  icmp6_block = ""
  if needs_icmp6:
    icmp6_reads = []
    if ast.FIELD_ICMP6_TYPE in fields:
      icmp6_reads.append("            icmp6_type = icmp6->type;")
    if ast.FIELD_ICMP6_CODE in fields:
      icmp6_reads.append("            icmp6_code = icmp6->code;")
    icmp6_read_block = "\n".join(icmp6_reads)
    icmp6_block = f"""
        if (proto == IPPROTO_ICMPV6) {{
          struct fwl_icmphdr *icmp6 = {l4_at};
          if ((void *)(icmp6 + 1) <= data_end) {{
            icmp6_ok = 1;
{icmp6_read_block}
          }}
        }}"""
  l4_block = l4_block + icmp6_block
  # The chain walked; a later fragment reads nothing behind its
  # fragment header but, in a tc block, its first fragment's fields
  # when that header follows the fixed header of an untagged frame
  # (where `fwl_frag_note` notes first fragments).
  later = ""
  if frag_rules:
    lines = []
    if needs_l4:
      lines += _frag_rules_reads(fields, "tcp", "          ")
      lines += _frag_rules_reads(fields, "udp", "          ")
    if needs_icmp6:
      lines += _frag_rules_reads(fields, "icmp", "          ", v6=True)
    if lines:
      later = "\n".join(lines)
      later = f"""
        if (fwl_later && fwl_l4o == sizeof(struct ipv6hdr) &&
            l3 == (void *)(eth + 1) &&
            (void *)((__u8 *)(ip6 + 1) + 8) <= data_end) {{
          struct fwl_frag_l4 *fwl_fr =
              fwl_frag_rules6(ip6, (__u8 *)(ip6 + 1));
          if (fwl_fr) {{
{later}
          }}
        }}"""
  frag_head = f"""
        __u64 fwl_ch = fwl_ip6_chain(ctx, (__u32)((void *)ip6 - data));
        proto = (fwl_ch >> 16) & 0xFF;
        __u8 fwl_later = (fwl_ch & FWL_IP6_CHAIN_LATER) != 0;
        __u32 fwl_l4o = fwl_ch & 0x3FFF;{later}
        // One pointer for the transport header, checked and read (see
        // `fwl_ip6_chain`).
        void *fwl_l4p = (void *)ip6 + fwl_l4o;
        asm volatile("" : "+r"(fwl_l4p));"""
  if l4_block:
    l4_block = f"""
        if (!fwl_later) {{{l4_block}
        }}"""
  l4_block = frag_head + l4_block
  if ct6:
    l4_block += _emit_ct6_block(delivers)

  # `l3` / `l3_proto` are the VLAN-aware L3 pointer + EtherType the
  # prelude computes once (`fwl_l3_of`: 14 untagged, 18 or 22 tagged);
  # deriving ip6 from `l3` keeps the v6 path correct on tagged frames.
  return f""" else if (l3_proto == bpf_htons(ETH_P_IPV6)) {{
      struct ipv6hdr *ip6 = l3;
      if ((void *)(ip6 + 1) <= data_end) {{
        v6_ok = 1;
        proto = ip6->nexthdr;{read_block}{l4_block}
      }}
    }}"""


def _emit_condition(
  node: ast.Condition,
  counter_slots: dict[str, int] | None = None,
  zone_name: str | None = None,
  *,
  counters: str,
) -> str:
  """Emit a C boolean expression for `node`. Parens for safety.

  `zone_name` is the zone of the @xdp block being emitted; it folds
  any `pkt.zone` comparison to a compile-time 1/0 (v0.4 § 6.4).
  `counters` is the program's counter array (`MapNames.counters`),
  which a `count(name)` reads: in a bundle, the zone's own.
  """
  if isinstance(node, ast.Comparison):
    return _emit_comparison(node)
  if isinstance(node, ast.PairIn):
    return _emit_pair_in(node)
  if isinstance(node, ast.CountCompare):
    return _emit_count_compare(node, counter_slots or {}, counters)
  if isinstance(node, ast.ConntrackStateCompare):
    return _emit_ct_state_compare(node)
  if isinstance(node, ast.ZoneCompare):
    return _emit_zone_compare(node, zone_name)
  if isinstance(node, ast.BoolField):
    return _emit_bool_field(node)
  if isinstance(node, ast.NotOp):
    inner = _emit_condition(node.inner, counter_slots, zone_name,
                            counters=counters)
    return f"!({inner})"
  if isinstance(node, ast.AndOp):
    parts = [
      _emit_condition(c, counter_slots, zone_name, counters=counters)
      for c in node.operands
    ]
    return "(" + " && ".join(parts) + ")"
  if isinstance(node, ast.OrOp):
    parts = [
      _emit_condition(c, counter_slots, zone_name, counters=counters)
      for c in node.operands
    ]
    return "(" + " || ".join(parts) + ")"
  raise NotImplementedError(
    f"emitter: unsupported condition {type(node).__name__}"
  )


def _emit_zone_compare(node: ast.ZoneCompare, zone_name: str | None) -> str:
  """Fold a `pkt.zone` comparison to a compile-time 1/0 (v0.4 § 6.4).

  pkt.zone is a constant within an @xdp block — the compiler knows the
  block's zone — so the comparison resolves entirely at compile time.
  """
  if node.op == "==":
    return "1" if zone_name == node.zones[0] else "0"
  if node.op == "!=":
    return "1" if zone_name != node.zones[0] else "0"
  # `in`: membership against the listed zone names.
  return "1" if zone_name in node.zones else "0"


def _emit_count_compare(
  node: ast.CountCompare,
  counter_slots: dict[str, int],
  counters: str,
) -> str:
  """Emit a C expression for count(name) op value, read from the
  counter array `counters`."""
  slot = counter_slots.get(node.call.counter_name)
  if slot is None:
    return "0"
  val = node.operand.value  # type: ignore[union-attr]
  return (
    f"({{ __u32 _ck = {slot}; "
    f"__u64 *_cv = bpf_map_lookup_elem(&{counters}, &_ck); "
    f"_cv ? (*_cv {node.op} {val}) : (0 {node.op} {val}); }})"
  )


def _emit_ct_state_compare(node: ast.ConntrackStateCompare) -> str:
  """Emit a C boolean expression for a conntrack(pkt).state comparison.

  `ct_state` is the u8 the prelude computed (0=new, 1=established,
  2=related, 3=invalid). No `*_ok` gate is needed: a non-IP or IPv6
  frame leaves ct_state at 0 (NEW), which is the correct conntrack
  reading for an untracked frame.
  """
  if node.op == "==":
    return f"(ct_state == {_CT_STATE_TO_INT[node.states[0]]})"
  if node.op == "!=":
    return f"(ct_state != {_CT_STATE_TO_INT[node.states[0]]})"
  # `in`: OR over the listed states.
  parts = [f"(ct_state == {_CT_STATE_TO_INT[s]})" for s in node.states]
  return "(" + " || ".join(parts) + ")"


def _emit_bool_field(node: ast.BoolField) -> str:
  """Emit a C expression for a bare bool field.

  Gated on `l4_ok` so a non-TCP frame (or an IP frame with no L4
  parse) cannot spuriously evaluate `if pkt.tcp.syn:` to true when
  the underlying byte stays 0 (which it does on every non-TCP
  packet, by construction).
  """
  if node.field.name == ast.FIELD_TO_BOX:
    return _TO_BOX_C
  for field_const, c_var, _bit in _TCP_FLAG_VARS:
    if node.field.name == field_const:
      return f"(l4_ok && {c_var})"
  raise NotImplementedError(
    f"emitter: unsupported bool field {node.field.name}"
  )


# `pkt.to_box`: the destination the prelude read, in the family the
# packet is, looked up in the box's own addresses (`TO_BOX_HELPER`).
# Neither family parsed (a non-IP frame, a truncated header, IPv6 in a
# block that parses IPv4 alone) reads false, as every address
# comparison does.
_TO_BOX_C = "fwl_to_box(v4_ok, dst_ip, v6_ok, dst_ip6_hi, dst_ip6_lo)"

# The lookup behind `_TO_BOX_C`, in every object whose block reads
# `pkt.to_box`, after the maps it reads (`l7park.LOCAL_DECL`,
# `LOCAL6_DECL`), which `fd` writes before it attaches the object. The
# keys are the address bytes in network order, as `fd` writes them and
# the park reads them; the prelude holds the address in host order.
TO_BOX_HELPER = f"""
static __always_inline int fwl_to_box(__u8 v4, __u32 d4, __u8 v6,
                                      __u64 hi, __u64 lo) {{
  if (v4) {{
    __u32 k4 = bpf_htonl(d4);
    return bpf_map_lookup_elem(&{l7_abi.LOCAL_MAPS[0]}, &k4) != 0;
  }}
  if (v6) {{
    struct fwl_l7_addr6 k6 = {{{{
      bpf_htonl((__u32)(hi >> 32)), bpf_htonl((__u32)hi),
      bpf_htonl((__u32)(lo >> 32)), bpf_htonl((__u32)lo),
    }}}};
    return bpf_map_lookup_elem(&{l7_abi.LOCAL_MAPS[1]}, &k6) != 0;
  }}
  return 0;
}}
"""


_FIELD_TO_C = {
  ast.FIELD_PROTO: "proto",
  ast.FIELD_SRC_IP: "src_ip",
  ast.FIELD_DST_IP: "dst_ip",
  ast.FIELD_SRC_PORT: "src_port",
  ast.FIELD_DST_PORT: "dst_port",
  ast.FIELD_ICMP_TYPE: "icmp_type",
  ast.FIELD_ICMP_CODE: "icmp_code",
  ast.FIELD_ICMP6_TYPE: "icmp6_type",
  ast.FIELD_ICMP6_CODE: "icmp6_code",
  ast.FIELD_TTL: "ttl",
  ast.FIELD_VLAN_ID: "vlan_id",
  ast.FIELD_VLAN_PRIORITY: "vlan_priority",
}


def _emit_comparison(cmp: ast.Comparison) -> str:
  """Emit a C boolean expression for a comparison."""
  if cmp.lookup is not None:
    return _emit_ident_compare(cmp)
  field_name = cmp.field.name
  if field_name == ast.FIELD_PROTO:
    return _emit_proto_compare(cmp)
  if field_name in ast.IP_FIELDS:
    return _emit_ip_compare(cmp)
  if field_name in ast.IP6_FIELDS:
    return _emit_ip6_compare(cmp)
  if field_name in ast.PORT_FIELDS:
    return _emit_port_compare(cmp)
  if field_name in ast.ICMP_FIELDS or field_name in ast.ICMP6_FIELDS:
    return _emit_icmp_compare(cmp)
  if field_name in ast.VLAN_FIELDS:
    return _emit_vlan_compare(cmp)
  if isinstance(cmp.operand, ast.FlowField):
    return _emit_flow_compare(cmp)
  if field_name == ast.FIELD_TTL:
    return _emit_ttl_compare(cmp)
  if field_name == ast.FIELD_CGROUP:
    # `pkt.cgroup in <table>`: the walk up the socket's cgroups
    # (`_emit_fed_table`'s `fwl_tbl_<id>_cgroup`).
    return f"fwl_tbl_{cmp.operand.table_id}_cgroup(ctx)"
  raise NotImplementedError(
    f"emitter: comparison on {field_name} not supported"
  )


def _emit_ident_compare(cmp: ast.Comparison) -> str:
  """`ident(<address>, <table>) <op> <operand>` (TABLES.md values).

  The read is one helper call returning the u32 the table holds for
  the address, or 0 -- the reserved "world" identity -- when no entry
  covers it (`_emit_table_maps_and_helpers`). It is gated on the
  address's own parse flag, exactly as `pkt.src_ip == ...` is: a
  packet that carries no IPv4 header has no address to ask about, so
  the comparison is false rather than a question about identity 0.

  The identity is read once per comparison into a local inside a
  statement expression, so `in [a, b, c]` costs one map lookup rather
  than three.
  """
  gate, read = _ident_read(cmp)
  operand = cmp.operand
  if cmp.op in ("==", "!="):
    test = f"_fwl_id {cmp.op} {operand.value}u"  # type: ignore[union-attr]
  elif isinstance(operand, ast.TableRef):
    test = f"fwl_tbl_{operand.table_id}_id(_fwl_id)"
  else:
    test = " || ".join(
      f"_fwl_id == {item.value}u" for item in operand.items  # type: ignore
    )
  return f"({gate} && ({{ __u32 _fwl_id = {read}; ({test}); }}))"


def _ident_read(cmp: ast.Comparison) -> tuple[str, str]:
  """(gate, read): the C of one identity read, `ident(...)` or
  `pkt.endpoint` -- the parse flag it needs, and the u32 expression."""
  table = cmp.lookup
  if isinstance(table, ast.EndpointRef):
    # IV-A4: `pkt.endpoint`. No parse flag gates it -- every packet on
    # an endpoint's interface belongs to that endpoint, IP or not -- and
    # a miss is world, exactly as ident() reads one.
    gate = "1"
    read = "fwl_endpoint_ident(ctx)"
  elif table.kind == ast.TABLE_DNS_KIND and table.dns_client:
    # Keyed by the client as well as the address: the client is the
    # packet's other address, of the same family.
    if cmp.field.name in ast.IP_FIELDS:
      gate = "v4_ok"
      read = (f"fwl_tbl_{table.table_id}_ident_v4("
              f"{_FIELD_TO_C[_DNS_CLIENT_OF[cmp.field.name]]}, "
              f"{_FIELD_TO_C[cmp.field.name]})")
    else:
      gate = "v6_ok"
      hi_var, lo_var = _IP6_FIELD_TO_C[cmp.field.name]
      chi, clo = _IP6_FIELD_TO_C[_DNS_CLIENT_OF[cmp.field.name]]
      read = (f"fwl_tbl_{table.table_id}_ident_v6({chi}, {clo}, "
              f"{hi_var}, {lo_var})")
  elif table.kind == ast.TABLE_DNS_KIND:
    # Keyed by the endpoint as well as the address: the helper takes the
    # context it reads the interface from.
    if cmp.field.name in ast.IP_FIELDS:
      gate = "v4_ok"
      read = (f"fwl_tbl_{table.table_id}_ident_v4(ctx, "
              f"{_FIELD_TO_C[cmp.field.name]})")
    else:
      gate = "v6_ok"
      hi_var, lo_var = _IP6_FIELD_TO_C[cmp.field.name]
      read = (f"fwl_tbl_{table.table_id}_ident_v6(ctx, {hi_var}, "
              f"{lo_var})")
  elif cmp.field.name in ast.IP_FIELDS:
    gate = "v4_ok"
    read = (f"fwl_tbl_{table.table_id}_ident_v4("
            f"{_FIELD_TO_C[cmp.field.name]})")
    if cmp.carried:
      # § Encapsulation: the identity the tunnel stamped, when there is
      # one; the table's for everything that did not arrive through it.
      read = (f"({{ __u32 _fwl_c; fwl_tun_carried(ctx, &_fwl_c) ? _fwl_c "
              f": {read}; }})")
  else:
    gate = "v6_ok"
    hi_var, lo_var = _IP6_FIELD_TO_C[cmp.field.name]
    read = f"fwl_tbl_{table.table_id}_ident_v6({hi_var}, {lo_var})"
    if cmp.carried:
      # The same for an IPv6 sender (`tunnel6`).
      read = (f"({{ __u32 _fwl_c; fwl_tun_carried(ctx, &_fwl_c) ? _fwl_c "
              f": {read}; }})")
  return gate, read


# A pair's lookup key past the identities (FWL_V04_SPEC.md § Policy
# over identities at scale): the trie is asked with the longest prefix
# the packet can answer -- local and peer only for a frame that is not
# IP, then the protocol, then the destination port where the program
# read one -- so an entry for a port block never covers a packet whose
# port it does not know.
_PAIR_PLEN = (
  f"(l4_ok ? {ast.POLICY_PLEN_PORT}u : (v4_ok || v6_ok) ? "
  f"{ast.POLICY_PLEN_PROTO}u : {ast.POLICY_PLEN_ANY_PROTO}u)")
_PAIR_PORT = "(l4_ok ? dst_port : 0)"
_PAIR_PROTO = "proto"


def _emit_pair_in(node: ast.PairIn) -> str:
  """`(<local>, <peer>) in <policy table>`: one or two trie lookups.

  False when the local read's address is not in the packet. The peer
  read's absence is not: the entry for `*` is still asked.
  """
  gate_l, read_l = _ident_read(node.local)
  gate_p, read_p = _ident_read(node.peer)
  tid = node.table.table_id
  return (
    f"({gate_l} && ({{ __u32 _fwl_pl = {read_l}; __u32 _fwl_pp = "
    f"{ast.POLICY_ANY_PEER:#x}u; if ({gate_p}) _fwl_pp = {read_p}; "
    f"fwl_tbl_{tid}_pair(_fwl_pl, _fwl_pp, {_PAIR_PLEN}, {_PAIR_PROTO}, "
    f"{_PAIR_PORT}); }}))"
  )


def _emit_proto_compare(cmp: ast.Comparison) -> str:
  """proto == tcp, proto != udp, proto in [tcp, icmp6], etc.

  Gated on `(v4_ok || v6_ok)` so a non-IP frame (where proto is the
  zero default) cannot spuriously match `pkt.proto == 0` or
  `pkt.proto != tcp` (which evaluates true when proto stays 0).
  v6_ok is only declared in v6-active programs; for v0.1-shaped
  programs the gate degrades to `v4_ok`, which is the same as
  v0.1's implicit "non-IP frames don't match" intent.
  """
  if isinstance(cmp.operand, ast.ListLiteral):
    parts = [
      f"(proto == {_PROTO_TO_IPPROTO[item.proto]})"
      for item in cmp.operand.items
    ]
    body = "(" + " || ".join(parts) + ")"
  else:
    ipproto = _PROTO_TO_IPPROTO[cmp.operand.proto]  # type: ignore[union-attr]
    body = f"(proto {cmp.op} {ipproto})"
  return f"((v4_ok || v6_ok) && {body})"


def _emit_ip_compare(cmp: ast.Comparison) -> str:
  """src_ip/dst_ip comparisons (== / != / in).

  Gated on `v4_ok` so non-IPv4 frames (v6 packets, ARP, etc.) where
  src_ip/dst_ip stay at their zero default cannot spuriously match
  `pkt.src_ip == 0.0.0.0`, `pkt.src_ip in [0.0.0.0/0]`, or any other
  pattern that evaluates true when the field is 0.
  """
  c_field = _FIELD_TO_C[cmp.field.name]
  if cmp.op in ("==", "!="):
    val = cmp.operand.value  # type: ignore[union-attr]
    return f"(v4_ok && ({c_field} {cmp.op} 0x{val:08X}u))"
  if cmp.op == "in":
    return f"(v4_ok && {_emit_ip_in(c_field, cmp.operand)})"
  raise NotImplementedError(
    f"emitter: ip op {cmp.op} not supported"
  )


def _emit_ip_in(c_field: str, operand: ast.Operand) -> str:
  """Emit a C expression for `<ip_field> in <operand>`."""
  if isinstance(operand, ast.CidrLiteral):
    return _emit_cidr_match(c_field, operand)
  if isinstance(operand, ast.CidrListLiteral):
    parts = [_emit_cidr_match(c_field, c) for c in operand.items]
    return "(" + " || ".join(parts) + ")"
  if isinstance(operand, ast.ListLiteral):
    parts = [
      f"({c_field} == 0x{item.value:08X}u)"
      for item in operand.items
      if isinstance(item, ast.IPv4Literal)
    ]
    return "(" + " || ".join(parts) + ")"
  if isinstance(operand, ast.GeoIp):
    return f"fwl_geoip_{operand.call_index}_v4({c_field})"
  if isinstance(operand, ast.TableRef):
    return f"fwl_tbl_{operand.table_id}_v4({c_field})"
  raise NotImplementedError(
    f"emitter: ip 'in' operand {type(operand).__name__} not supported"
  )


def _emit_cidr_match(c_field: str, cidr: ast.CidrLiteral) -> str:
  """Emit a C expression for a CIDR membership test."""
  if cidr.bits == 0:
    return "1"
  mask = ((1 << cidr.bits) - 1) << (32 - cidr.bits)
  return (
    f"(({c_field} & 0x{mask:08X}u) == 0x{cidr.prefix:08X}u)"
  )


def _emit_remember(rule):
  """The insert for `remember <field> in <table>`.

  Non-terminal, so it emits a side effect and falls through: a rule
  that records something almost always wants to go on and decide the
  packet on other grounds, and making this terminal would force every
  policy to repeat its condition on the next line.

  The insert is unconditional and its result is not checked. LRU makes
  a full map evict rather than fail, so the only way this returns an
  error is a key the verifier already proved well-formed -- and a
  policy that dropped packets because a *record* failed would be
  trading the traffic it exists to pass for bookkeeping.
  """
  field = rule.remember_key.name
  table_id = rule.remember_table.table_id
  if field in _IP6_FIELD_TO_C:
    hi_var, lo_var = _IP6_FIELD_TO_C[field]
    return f"fwl_tbl_{table_id}_remember_v6({hi_var}, {lo_var});"
  c_field = _FIELD_TO_C[field]
  return f"fwl_tbl_{table_id}_remember_v4({c_field});"


_IP6_FIELD_TO_C = {
  ast.FIELD_SRC_IP6: ("src_ip6_hi", "src_ip6_lo"),
  ast.FIELD_DST_IP6: ("dst_ip6_hi", "dst_ip6_lo"),
}

# The client a read of a client-keyed DNS table asks for: the packet's
# other address. `ident(pkt.dst_ip, t)` is what the source was told
# about the destination; `ident(pkt.src_ip, t)`, on a reply, what the
# destination was told about the source.
_DNS_CLIENT_OF = {
  ast.FIELD_SRC_IP: ast.FIELD_DST_IP,
  ast.FIELD_DST_IP: ast.FIELD_SRC_IP,
  ast.FIELD_SRC_IP6: ast.FIELD_DST_IP6,
  ast.FIELD_DST_IP6: ast.FIELD_SRC_IP6,
}


def _split_ipv6_value(value: int) -> tuple[int, int]:
  """Split a 128-bit IPv6 integer into (hi 64 bits, lo 64 bits)."""
  return (value >> 64) & 0xFFFFFFFFFFFFFFFF, value & 0xFFFFFFFFFFFFFFFF


def _emit_ip6_compare(cmp: ast.Comparison) -> str:
  """Emit a C boolean expression for an IPv6 field comparison.

  ==/!= split the 128-bit literal into two 64-bit halves and compare
  each half independently — the BPF verifier dislikes 128-bit ops.
  Every comparison is gated by `v6_ok`, the flag the prelude sets to
  1 only after the v6 fixed-header bounds check succeeds. Without
  the gate, a v4 packet (where hi=lo=0) would spuriously match
  `pkt.src_ip6 == ::` and `pkt.src_ip6 != <non-zero>`.
  """
  hi_var, lo_var = _IP6_FIELD_TO_C[cmp.field.name]
  if cmp.op in ("==", "!="):
    lit = cmp.operand.value  # type: ignore[union-attr]
    lit_hi, lit_lo = _split_ipv6_value(lit)
    if cmp.op == "==":
      body = (
        f"{hi_var} == 0x{lit_hi:016X}ull && "
        f"{lo_var} == 0x{lit_lo:016X}ull"
      )
    else:
      body = (
        f"{hi_var} != 0x{lit_hi:016X}ull || "
        f"{lo_var} != 0x{lit_lo:016X}ull"
      )
    return f"(v6_ok && ({body}))"
  if cmp.op == "in":
    return f"(v6_ok && {_emit_ip6_in(hi_var, lo_var, cmp.operand)})"
  raise NotImplementedError(
    f"emitter: ipv6 op {cmp.op} not supported"
  )


def _emit_ip6_in(hi_var: str, lo_var: str, operand: ast.Operand) -> str:
  """Emit a C expression for `<ipv6_field> in <operand>`."""
  if isinstance(operand, ast.Ipv6CidrLiteral):
    return _emit_ipv6_cidr_match(hi_var, lo_var, operand)
  if isinstance(operand, ast.Ipv6CidrListLiteral):
    parts = [
      _emit_ipv6_cidr_match(hi_var, lo_var, c) for c in operand.items
    ]
    return "(" + " || ".join(parts) + ")"
  if isinstance(operand, ast.ListLiteral):
    parts = []
    for item in operand.items:
      if isinstance(item, ast.Ipv6Literal):
        lit_hi, lit_lo = _split_ipv6_value(item.value)
        parts.append(
          f"({hi_var} == 0x{lit_hi:016X}ull && "
          f"{lo_var} == 0x{lit_lo:016X}ull)"
        )
    return "(" + " || ".join(parts) + ")"
  if isinstance(operand, ast.GeoIp):
    return f"fwl_geoip_{operand.call_index}_v6({hi_var}, {lo_var})"
  if isinstance(operand, ast.TableRef):
    return f"fwl_tbl_{operand.table_id}_v6({hi_var}, {lo_var})"
  raise NotImplementedError(
    f"emitter: ipv6 'in' operand {type(operand).__name__} not supported"
  )


def _emit_ipv6_cidr_match(
  hi_var: str, lo_var: str, cidr: ast.Ipv6CidrLiteral
) -> str:
  """Emit a C expression for an IPv6 CIDR membership test.

  The 128-bit prefix and mask are split across the hi/lo halves:
    bits == 0    -> always true (default-route equivalent ::/0)
    bits <= 64   -> only hi matters; lo is unconstrained
    bits == 64   -> hi must match exactly; lo is unconstrained
    bits >  64   -> hi must match exactly; lo is partially masked
    bits == 128  -> both halves must match exactly
  """
  if cidr.bits == 0:
    return "1"
  prefix_hi, prefix_lo = _split_ipv6_value(cidr.prefix)
  if cidr.bits <= 64:
    mask_hi = ((1 << cidr.bits) - 1) << (64 - cidr.bits)
    return (
      f"(({hi_var} & 0x{mask_hi:016X}ull) == 0x{prefix_hi:016X}ull)"
    )
  # bits in 65..128: hi is full mask, lo is partially masked.
  if cidr.bits == 128:
    return (
      f"({hi_var} == 0x{prefix_hi:016X}ull && "
      f"{lo_var} == 0x{prefix_lo:016X}ull)"
    )
  lo_bits = cidr.bits - 64
  mask_lo = ((1 << lo_bits) - 1) << (64 - lo_bits)
  return (
    f"({hi_var} == 0x{prefix_hi:016X}ull && "
    f"({lo_var} & 0x{mask_lo:016X}ull) == 0x{prefix_lo:016X}ull)"
  )


def _emit_port_compare(cmp: ast.Comparison) -> str:
  """Port comparisons (== / != / < / > / <= / >= / in).

  Gated on `l4_ok` so frames where the L4 parse never ran (non-IP,
  ICMPv6, IPv6 extension headers, IHL-mismatch) cannot spuriously
  match `pkt.dst_port == 0` or `pkt.dst_port != 80` (which evaluates
  true when dst_port stays 0).
  """
  c_field = _FIELD_TO_C[cmp.field.name]
  if cmp.op in ("==", "!=", "<", ">", "<=", ">="):
    val = cmp.operand.value  # type: ignore[union-attr]
    return f"(l4_ok && ({c_field} {cmp.op} {val}))"
  if cmp.op == "in":
    return f"(l4_ok && {_emit_port_in(c_field, cmp.operand)})"
  raise NotImplementedError(
    f"emitter: port op {cmp.op} not supported"
  )


def _emit_port_in(c_field: str, operand: ast.Operand) -> str:
  """Emit a C expression for `<port_field> in <operand>`."""
  if isinstance(operand, ast.RangeLiteral):
    return f"({c_field} >= {operand.lo} && {c_field} <= {operand.hi})"
  if isinstance(operand, ast.ListLiteral):
    parts = [
      f"({c_field} == {item.value})"
      for item in operand.items
      if isinstance(item, ast.IntLiteral)
    ]
    return "(" + " || ".join(parts) + ")"
  if isinstance(operand, ast.TableRef):
    return f"fwl_tbl_{operand.table_id}_port({c_field})"
  raise NotImplementedError(
    f"emitter: port 'in' operand {type(operand).__name__} not supported"
  )


def _emit_icmp_compare(cmp: ast.Comparison) -> str:
  """ICMP/ICMPv6 type/code comparisons (== / != / < / > / <= / >= / in).

  Gated on `icmp_ok` (v4) or `icmp6_ok` (v6) so a frame whose ICMP
  header never parsed (non-ICMP proto, truncated header, IPv6 ext
  headers) cannot spuriously match `pkt.icmp.type == 0` or
  `pkt.icmp.code != 3` (which evaluates true when the byte stays 0).
  """
  c_field = _FIELD_TO_C[cmp.field.name]
  ok = "icmp_ok" if cmp.field.name in ast.ICMP_FIELDS else "icmp6_ok"
  if cmp.op in ("==", "!=", "<", ">", "<=", ">="):
    val = cmp.operand.value  # type: ignore[union-attr]
    return f"({ok} && ({c_field} {cmp.op} {val}))"
  if cmp.op == "in":
    return f"({ok} && {_emit_port_in(c_field, cmp.operand)})"
  # Unreachable: the analyzer restricts ICMP type/code to exactly the
  # comparison ops handled above.
  raise AssertionError(f"unexpected icmp op {cmp.op}")


def _emit_flow_compare(cmp: ast.Comparison) -> str:
  """`pkt.<f> == flow.<f>` / `!=`.

  Gated on `flow_ok`, which is zero when no record existed when this
  packet arrived. So the comparison is FALSE on the first packet of a
  flow in BOTH directions -- `!=` does not fire because there is
  nothing to differ from, and `==` does not fire because there is
  nothing to match. A rule that wants "no record yet" should say so
  some other way rather than reading it out of a comparison that has
  no second operand.
  """
  c_field = _FIELD_TO_C[cmp.field.name]
  flow_var = "flow_" + c_field
  return f"(flow_ok && ({c_field} {cmp.op} {flow_var}))"


def _emit_ttl_compare(cmp: ast.Comparison) -> str:
  """`pkt.ttl` comparisons (== / != / < / > / <= / >= / in).

  Gated on `v4_ok` for the same reason the VLAN reads are gated on
  `vlan_ok`: on a frame with no IPv4 header the local stays at its
  zero default, and an ungated `pkt.ttl < 5` would match every ARP
  frame on the wire. The gate is the difference between a rule about
  IPv4 hop counts and a rule that quietly drops everything else.
  """
  c_field = _FIELD_TO_C[cmp.field.name]
  if cmp.op == "in":
    return f"(v4_ok && {_emit_port_in(c_field, cmp.operand)})"
  val = cmp.operand.value  # type: ignore[union-attr]
  return f"(v4_ok && ({c_field} {cmp.op} {val}))"


def _emit_vlan_compare(cmp: ast.Comparison) -> str:
  """VLAN field comparisons (== / != / < / > / <= / >= / in).

  Integer comparisons over u16 vlan_id / u8 vlan_priority. Gated on
  `vlan_ok` so a frame with no 802.1Q tag (where the vlan locals stay
  at their zero default) cannot spuriously match `pkt.vlan_id == 0` or
  `pkt.vlan_id != 10`. Membership reuses the port `in` helper — the
  operand shapes (integer list / lo..hi range) are identical.
  """
  c_field = _FIELD_TO_C[cmp.field.name]
  if cmp.op == "in":
    return f"(vlan_ok && {_emit_port_in(c_field, cmp.operand)})"
  # The analyzer admits only ==/!=/</>/<=/>= and `in` for vlan
  # fields, so any remaining op is one of the integer comparators.
  val = cmp.operand.value  # type: ignore[union-attr]
  return f"(vlan_ok && ({c_field} {cmp.op} {val}))"


# The bits of a conntrack entry's `state` byte (`struct fwl_conn_value`),
# which `include/f/conntrack_mgr.h` names too (kConn*) and fd's GC and
# listing read. FWL_V04_SPEC.md § Conntrack, "The state byte".
#
# Set on every entry when it is made, by every writer (an admission,
# a NAT, the egress tracker), and never cleared. It says nothing but
# that the entry exists: a fresh entry reads 0x01. Through 0.11 the
# opening side's FIN was ALSO 0x01, so a fresh entry already read as
# half closed, and one FIN from the other side made it read closed.
CT_TRACKED = 0x01
# Retired: the other side's FIN through 0.11. Nothing sets it now and
# fd's GC ignores it, so an entry an older datapath marked lives the
# full idle timeout rather than the closed one -- never shorter.
CT_RETIRED_FIN_REVERSE = 0x02
# A RST was seen, from either side (a mark, never a deletion).
CT_RESET = 0x04
# The `state` bit of a conntrack entry a @tc_ingress block opened and no
# @tc_egress block has admitted a packet of yet: the flow is not yet
# delivered (FWL_V04_SPEC.md § Conntrack, "Delivery"). fd's GC reads
# none of this one.
CT_UNDELIVERED = 0x08
# A FIN from the side that opened the flow (a hit on the entry's own
# key), and one from the other side (a hit on its reverse). Both set is
# a closed connection, which fd's GC reaps after `closed_timeout_s`.
CT_FIN_FORWARD = 0x10
CT_FIN_REVERSE = 0x20
# What fd's GC chooses an entry's idle timeout by, each set when the
# entry is made and cleared by the packet that ends it, so that an
# entry of a datapath older than the bits (which has neither) reads as
# the longer-lived kind, never the shorter.
#
# `unreplied`: a UDP flow a rule admitted that nothing has answered.
# Cleared by a hit on the entry's reverse key.
CT_UNREPLIED = 0x40
# `opening`: a TCP flow whose SYN was seen and nothing more from the
# side that sent it. Cleared by a segment without SYN on the entry's
# own key: the opener sends one only once its SYN was answered, so a
# flood of SYNs from addresses nobody is at never clears it.
CT_OPENING = 0x80

# A @tc_egress block's forward probe: an undelivered entry is a miss
# here, remembered in `ct_pend` for the admission that delivers it. Its
# reverse is still probed, and the miss classified as any other is
# (related, invalid, new); no refresh and no teardown mark, which the
# block that opened the flow made for this very packet.
_CT_UNDELIVERED_PROBE = """
        if ({v} && ({v}->state & 0x08)) {{
          ct_pend = 1;
          {v} = 0;
        }}"""

# _CT_PROBE_SCOPE: the IPv6 conntrack probe's two 40-byte keys are
# declared in a block of their own that ends after their lookups.
# Declared beside the rest of the parse, they lived to the end of the
# IPv6 branch, across the ICMPv6 error's own two keys
# (`fwl_ct6_icmp_related`), and clang gave all four frame slots of their
# own: the agent's widest pods' @tc_egress was 448 bytes deep, 392 with
# the block, which is what lets it load on Linux 6.6 with room to spare
# (agent/tests/test_stack_budget.py). IPv4's 16-byte keys stay as they
# were: scoped too, they saved nothing and made the verifier walk a
# quarter to a third more instructions. What the probe reads and
# writes is unchanged.


def _ct_delivers(program) -> bool:
  """Whether `program` is a @tc_egress block: what is delivered to an
  endpoint, which reads a flow no @tc_egress block has admitted yet as
  new and delivers it by admitting it."""
  hook = getattr(program, "hook", None)
  return hook is not None and hook.kind == ast.HOOK_TC_EGRESS


def _emit_ct_create(indent: str = "    ", ct6: bool = False,
                    hook: str | None = None) -> str:
  """Conntrack entry-creation snippet (the body before an allow return).

  Inserts the forward 5-tuple when the packet is an allowed NEW IPv4
  flow (`ct_v4 && ct_state == 0`). BPF_NOEXIST keeps it idempotent and
  lets the daemon's slow path win an insert race. Mirrors the
  interpreter's `ConntrackTable.create` on an explicit allow.

  `ct6`: the object tracks IPv6 too, and an allowed NEW IPv6 flow
  (`ct_v6 && ct_state == 0`) is inserted into `conntrack6` the same
  way. Without it the snippet is byte for byte what it always was.

  `hook`: the block's tc hook, or None (XDP: the snippet as it always
  was). A @tc_ingress block's entry is undelivered (`CT_UNDELIVERED`);
  a @tc_egress block's admission of a flow it read as new because it
  is undelivered (`ct_pend`) clears the bit instead of inserting.
  """
  # CT_TRACKED, written `1` as every other writer of an entry writes it.
  state = f"{CT_TRACKED}"
  if hook == ast.HOOK_TC_INGRESS:
    state = f"{CT_TRACKED} | 0x{CT_UNDELIVERED:02x}"
  # What fd's GC chooses the idle timeout by. A new TCP flow is always
  # a SYN here (without one the probe read `invalid`, not `new`), so it
  # is `opening`; a new UDP flow has been seen one way, `unreplied`.
  state += (f" | (ct_k_proto == IPPROTO_TCP ? 0x{CT_OPENING:02x} : "
            f"ct_k_proto == IPPROTO_UDP ? 0x{CT_UNREPLIED:02x} : 0)")

  def make(table, key, value):
    insert = (f"bpf_map_update_elem("
              f"&{table}, &{key}, &{value}, BPF_NOEXIST);\n")
    if hook != ast.HOOK_TC_EGRESS:
      return f"{indent}  {insert}"
    return (
      f"{indent}  if (ct_pend) {{\n"
      f"{indent}    struct fwl_conn_value *_ct_pv =\n"
      f"{indent}      bpf_map_lookup_elem(&{table}, &{key});\n"
      f"{indent}    if (_ct_pv)\n"
      f"{indent}      fwl_ct_unmark(_ct_pv, 0x{CT_UNDELIVERED:02x});\n"
      f"{indent}  }} else {{\n"
      f"{indent}    {insert}"
      f"{indent}  }}\n")

  v6 = ""
  if ct6:
    v6 = (
      f"if (ct_v6 && ct_state == 0) {{\n"
      f"{indent}  struct fwl_conn_key6 _ct6_ck = {{\n"
      f"{indent}    .src_port = ct_k_sport, .dst_port = ct_k_dport,\n"
      f"{indent}    .proto = ct_k_proto,\n"
      f"{indent}  }};\n"
      f"{indent}  __builtin_memcpy(_ct6_ck.src_addr, &ct_k6_s0, 8);\n"
      f"{indent}  __builtin_memcpy("
      f"(__u8 *)_ct6_ck.src_addr + 8, &ct_k6_s1, 8);\n"
      f"{indent}  __builtin_memcpy(_ct6_ck.dst_addr, &ct_k6_d0, 8);\n"
      f"{indent}  __builtin_memcpy("
      f"(__u8 *)_ct6_ck.dst_addr + 8, &ct_k6_d1, 8);\n"
      f"{indent}  struct fwl_conn_value _ct6_cv = {{\n"
      f"{indent}    .last_seen_ns = bpf_ktime_get_ns(),"
      f" .packets = 1, .state = {state},\n"
      f"{indent}  }};\n"
      + make("conntrack6", "_ct6_ck", "_ct6_cv") +
      f"{indent}}}\n"
      f"{indent}"
    )
  return v6 + (
    f"if (ct_v4 && ct_state == 0) {{\n"
    f"{indent}  struct fwl_conn_key _ct_ck = {{\n"
    f"{indent}    .src_addr = ct_k_src, .dst_addr = ct_k_dst,\n"
    f"{indent}    .src_port = ct_k_sport, .dst_port = ct_k_dport,\n"
    f"{indent}    .proto = ct_k_proto,\n"
    f"{indent}  }};\n"
    f"{indent}  struct fwl_conn_value _ct_cv = {{\n"
    f"{indent}    .last_seen_ns = bpf_ktime_get_ns(),"
    f" .packets = 1, .state = {state},\n"
    f"{indent}  }};\n"
    + make("conntrack", "_ct_ck", "_ct_cv") +
    f"{indent}}}\n"
    f"{indent}"
  )


def _redirect_return(zone: str) -> str:
  """C expression that forwards out the destination zone (v0.4 § 6.3).

  `fwl_redirect_<zone>` routes when this box's own routing table says
  the destination is reachable through one of that zone's interfaces —
  next-hop MAC from `bpf_fib_lookup`, TTL decremented — and the frame
  then leaves through the interface the FIB chose. Otherwise it is
  forwarded with the Ethernet header it arrived with, which is all a
  redirect ever did: out the zone's only interface, or, for a zone of
  several, flooded to all of them but the one it arrived on (see
  `_bridge_flags`). Nothing downstream picks a port: the devmap slot is
  the physical egress. Returns XDP_REDIRECT, or XDP_DROP/XDP_PASS when
  the route lookup says the packet must not go out as it is.
  """
  return f"fwl_redirect_{zone}(ctx)"


def _emit_rule(
  names: MapNames, rule: ast.Rule, idx: int,
  counter_slots: dict[str, int],
  ct_create: str = "", zone_name: str | None = None,
  redirect_create: str = "",
) -> str:
  """Emit C statements for one rule.

  Terminal actions return; non-terminal actions execute their side
  effect and fall through to the next rule. A rate_limit modifier
  gates the entire rule body — when blocked, neither the action's
  side effect nor return fires. `ct_create` (non-empty only when the
  program reads conntrack) is the entry-creation snippet prepended to
  an `allow` return so an allowed NEW flow is tracked.
  `redirect_create` is the same snippet for a `redirect`, non-empty
  only in a tc object, where every redirect is a delivery to an
  endpoint (IV-A3) and admits the packet as `allow` does.
  """
  overflow_slot = counter_slots.get(RATE_LIMIT_OVERFLOW_COUNTER)
  if rule.action in ast.TERMINAL_ACTIONS:
    if rule.action == ast.Action.REDIRECT:
      ret = _redirect_return(rule.redirect_zone)
    else:
      ret = _TERMINAL_ACTION_TO_RETURN[rule.action]
    # Only an `allow` creates conntrack state. A `redirect` forwards the
    # frame but (pre-NAT, v0.4 § 6) does not yet open a tracked flow --
    # except a delivery to an endpoint (IV-A3), which is an `allow`
    # with a destination.
    create = ct_create if rule.action == ast.Action.ALLOW else ""
    if rule.action == ast.Action.REDIRECT:
      create = redirect_create
    if rule.modifier is not None:
      fire_block = _emit_rate_limit_gate(
        names, rule.modifier, idx, ret, overflow_slot, create
      )
    else:
      fire_block = f"{create}return {ret};"
  else:
    # Non-terminal: emit the side effect, no return.
    if rule.action == ast.Action.LOG:
      side_effect = _emit_log(names, idx, zone_name, rule.log_sample)
    elif rule.action == ast.Action.COUNT:
      slot = counter_slots[rule.counter_name]  # type: ignore[index]
      side_effect = _emit_count(names, slot)
    elif rule.action == ast.Action.REMEMBER:
      side_effect = _emit_remember(rule)
    elif rule.action == ast.Action.OBSERVE:
      side_effect = f"fwl_tbl_{rule.observe_table.table_id}_observe(ctx);"
    elif rule.action in ast.NAT_ACTIONS:
      side_effect = _emit_nat_call(
        rule.action, rule.nat_addr, rule.nat_port
      )
    else:
      raise NotImplementedError(
        f"emitter: unsupported action {rule.action}"
      )
    if rule.modifier is not None:
      fire_block = _emit_rate_limit_side_effect(
        names, rule.modifier, idx, side_effect, overflow_slot
      )
    else:
      fire_block = side_effect

  if rule.condition is None:
    return f"  {{\n    {fire_block}\n  }}\n"
  expr = _emit_condition(rule.condition, counter_slots, zone_name,
                         counters=names.counters())
  return f"  if ({expr}) {{\n    {fire_block}\n  }}\n"


def _emit_log(
  names: MapNames, rule_idx: int, zone_name: str | None,
  sample: int | None = None,
) -> str:
  """Emit code that submits a log_event for rule `rule_idx`.

  `zone_name` is the @xdp block being emitted. It is stamped into the
  record as `log_abi.zone_id(zone_name)` because `fwl_log_events` is
  one ring for the whole bundle while `rule_idx` is numbered per zone:
  without the tag, zone `wan`'s rule 2 and zone `lan`'s rule 2 are the
  same record and no consumer can separate them.
  """
  tag = log_abi.ZONE_ID_NONE if zone_name is None \
    else log_abi.zone_id(zone_name)
  submit = f"""struct fwl_log_event *ev =
      bpf_ringbuf_reserve(&fwl_log_events, sizeof(*ev), 0);
    if (ev) {{
      ev->magic = FWL_LOG_EVENT_MAGIC;
      ev->version = FWL_LOG_EVENT_VERSION;
      ev->event_size = sizeof(*ev);
      ev->timestamp_ns = bpf_ktime_get_ns();
      ev->zone_id = 0x{tag:08X}u;
      ev->rule_index = {rule_idx};
      ev->src_ip = src_ip;
      ev->dst_ip = dst_ip;
      ev->src_port = src_port;
      ev->dst_port = dst_port;
      ev->proto = proto;
      ev->flags = (tcp_syn ? 0x01 : 0) | (tcp_ack ? 0x02 : 0);
      ev->pad[0] = 0;
      ev->pad[1] = 0;
      bpf_ringbuf_submit(ev, 0);
    }}"""
  if sample is not None and sample > 1:
    return f"""__u32 lsk = {rule_idx};
    __u64 *lsc = bpf_map_lookup_elem(&{names.log_sample()}, &lsk);
    __u64 lsv = lsc ? *lsc + 1 : 1;
    if (lsc) {{ *lsc = lsv; }}
    if ((lsv - 1) % {sample} == 0) {{
      {submit}
    }}"""
  return submit


def _emit_count(names: MapNames, slot: int) -> str:
  """Emit code that bumps the counter at `slot`."""
  return f"""__u32 ck = {slot};
    __u64 *cnt = bpf_map_lookup_elem(&{names.counters()}, &ck);
    if (cnt) {{
      __sync_fetch_and_add(cnt, 1);
    }}"""


def _emit_rate_limit_overflow(
  names: MapNames, overflow_slot: int | None
) -> str:
  """Emit the post-update overflow check (or empty when no slot)."""
  if overflow_slot is None:
    return ""
  return f"""
    if (upd_rc == -7) {{
      __u32 ovf_slot = {overflow_slot};
      __u64 *ovf = bpf_map_lookup_elem(&{names.counters()}, &ovf_slot);
      if (ovf) __sync_fetch_and_add(ovf, 1);
    }}"""


def _rl_base_name(mod: ast.RateLimit, idx: int) -> str:
  """The unqualified name of a rate_limit rule's bucket map.

  ZONE scope uses `fwl_rl_map_<rule idx>`: PRIVATE in the registry, so
  in a bundle `MapNames` gives it the zone (`fwl_rl_<zone>_<idx>`) and
  two zones can never address one kernel map by their own rule
  indices.

  GLOBAL scope uses `fwl_rl_g<slot>`, where the slot is the
  bundle-wide number the analyzer assigned from the rule's structure.
  That name is SHARED in the registry — one name, one kernel map, one
  budget — and is therefore held to the bundle invariant that every
  zone declare it identically.
  """
  if mod.scope is ast.RlScope.GLOBAL:
    return f"fwl_rl_g{mod.global_slot}"
  return f"fwl_rl_map_{idx}"


def rl_map_name(
  mod: ast.RateLimit, idx: int, zone: str | None = None
) -> str:
  """The map a rate_limit rule's bucket lives in (v0.4 § 6.7).

  `zone` is None for a single-object emission (the test runner's BPF
  oracle seeds bucket state by this name) and the emitting zone in a
  bundle.
  """
  return MapNames(zone).rate_limit(mod, idx)


def _emit_rate_limit_side_effect(
  names: MapNames, mod: ast.RateLimit, idx: int, side_effect: str,
  overflow_slot: int | None,
) -> str:
  """Wrap a non-terminal side effect with rate_limit gating.

  Counts every matching packet in the bucket; the side effect fires
  only once the bucket count reaches the threshold (rate exceeded).
  When the per-CPU map's bucket key space is exhausted, the
  reserved `__rate_limit_overflow` counter ticks once per dropped
  insert.
  """
  c_field = _RL_FIELD_TO_C[mod.per_field]
  ovf = _emit_rate_limit_overflow(names, overflow_slot)
  rl_map = names.rate_limit(mod, idx)
  if mod.precision is ast.RlPrecision.EXACT:
    return f"""__u32 rl_key = (__u32){c_field};
    {_rl_exact_count(rl_map, ovf, "    ")}
    if (cur >= {mod.threshold}) {{
      {side_effect}
    }}"""
  return f"""__u32 rl_key = (__u32){c_field};
    {_rl_per_cpu_count(rl_map, ovf, "    ")}
    if (cur >= {mod.threshold}) {{
      {side_effect}
    }}"""


def _emit_rate_limit_gate(
  names: MapNames, mod: ast.RateLimit, idx: int, ret: str,
  overflow_slot: int | None,
  ct_create: str = "",
) -> str:
  """Emit a rate-limit gate that returns `ret` only when rate exceeded.

  Reads the bucket counter from the per-CPU map; if (now - ts) >= 1s
  the counter resets. Every matching packet bumps the counter; the
  rule fires once the count has reached the threshold (matching the
  user-facing reading: `drop ... limited by rate_limit(N)` drops the
  N+1-th packet onward, not the first N). On bucket-key-space
  exhaustion, the reserved `__rate_limit_overflow` counter ticks.
  """
  c_field = _RL_FIELD_TO_C[mod.per_field]
  ovf = _emit_rate_limit_overflow(names, overflow_slot)
  rl_map = names.rate_limit(mod, idx)
  if mod.precision is ast.RlPrecision.EXACT:
    return f"""__u32 rl_key = (__u32){c_field};
    {_rl_exact_count(rl_map, ovf, "    ")}
    if (cur >= {mod.threshold}) {{
      {ct_create}return {ret};
    }}"""
  return f"""__u32 rl_key = (__u32){c_field};
    {_rl_per_cpu_count(rl_map, ovf, "    ")}
    if (cur >= {mod.threshold}) {{
      {ct_create}return {ret};
    }}"""


# The count of a `precision=exact` bucket: `cur` is the count before
# this packet, and the bucket holds `cur + 1` afterwards -- the same
# arithmetic as the per-CPU form, done once for every CPU.
#
# An absent key is inserted empty with BPF_NOEXIST and looked up again,
# so two CPUs meeting a new key both end up on the one element (the
# loser's insert fails with -EEXIST, which is not an overflow). A full
# map refuses the insert with -E2BIG, the lookup misses, and `cur`
# stays 0: the per-CPU form's overflow behaviour exactly.
#
# The clock is read before the lock (no helper may be called while it
# is held), so another CPU may have opened a window with a later clock
# than this one read. The signed difference keeps that packet in the
# window instead of wrapping to a huge age and opening another.
RL_EXACT_TEMPLATE = """__u64 now = bpf_ktime_get_ns();
{i}struct fwl_rl_shared *st =
{i}  bpf_map_lookup_elem(&{rl_map}, &rl_key);
{i}int upd_rc = 0;
{i}if (!st) {{
{i}  struct fwl_rl_shared fresh = {{}};
{i}  upd_rc = bpf_map_update_elem(
{i}    &{rl_map}, &rl_key, &fresh, BPF_NOEXIST);
{i}  st = bpf_map_lookup_elem(&{rl_map}, &rl_key);
{i}}}{ovf}
{i}__u32 cur = 0;
{i}if (st) {{
{i}  bpf_spin_lock(&st->lock);
{i}  if ((__s64)(now - st->ts) < 1000000000LL) {{
{i}    cur = st->count;
{i}  }} else {{
{i}    st->ts = now;
{i}  }}
{i}  st->count = cur + 1;
{i}  bpf_spin_unlock(&st->lock);
{i}}}"""


# The count of a `precision=per_cpu` bucket: `cur` is this CPU's count
# before the packet, and it holds `cur + 1` afterwards. The lookup of a
# per-CPU hash returns THIS CPU's copy, which no other CPU writes, so
# it is updated in place: no lock and no cache line shared with another
# CPU. Only a key the map does not hold yet is written through
# bpf_map_update_elem, which takes the hash bucket's lock -- as every
# packet used to, and which made a per-CPU count of one source flooding
# from every CPU cost as much as a shared one (docs/fwl/07).
#
# A key another CPU inserted is zero on this one (the kernel zeroes
# the other CPUs' copies of an element a program creates): its ts is 0,
# the window has ended, and the count starts over -- as a key with no
# element does.
RL_PER_CPU_TEMPLATE = """__u64 now = bpf_ktime_get_ns();
{i}struct fwl_rl_state *st =
{i}  bpf_map_lookup_elem(&{rl_map}, &rl_key);
{i}__u32 cur = 0;
{i}int upd_rc = 0;
{i}if (st) {{
{i}  if (now - st->ts < 1000000000ULL) {{
{i}    cur = st->count;
{i}  }} else {{
{i}    st->ts = now;
{i}  }}
{i}  st->count = cur + 1;
{i}}} else {{
{i}  struct fwl_rl_state new_st = {{ .ts = now, .count = 1 }};
{i}  upd_rc = bpf_map_update_elem(
{i}    &{rl_map}, &rl_key, &new_st, BPF_ANY);
{i}}}{ovf}"""


def _rl_per_cpu_count(rl_map: str, ovf: str, indent: str) -> str:
  """C that counts this packet in a `precision=per_cpu` bucket.

  Declares `now`, `st`, `upd_rc` and `cur` in the enclosing block; the
  gate compares `cur` after it.
  """
  return RL_PER_CPU_TEMPLATE.format(i=indent, rl_map=rl_map, ovf=ovf)


def _rl_exact_count(rl_map: str, ovf: str, indent: str) -> str:
  """C that counts this packet in a `precision=exact` bucket.

  Declares `now`, `st`, `upd_rc` and `cur` in the enclosing block, as
  the per-CPU form does; the gate compares `cur` after it.
  """
  return RL_EXACT_TEMPLATE.format(i=indent, rl_map=rl_map, ovf=ovf)


def _rl_value_type(precision: ast.RlPrecision) -> tuple[str, str]:
  """(map type, value struct) of a bucket map counted with `precision`."""
  if precision is ast.RlPrecision.EXACT:
    return "BPF_MAP_TYPE_HASH", "struct fwl_rl_shared"
  return "BPF_MAP_TYPE_PERCPU_HASH", "struct fwl_rl_state"


# Bucket-key capacity of every rate-limit map, zone- and global-scoped
# alike. A CONSTANT on purpose: a globally named map must be declared
# identically in every zone object or libbpf rejects the pin reuse
# (-EINVAL) the moment two zones' analyses disagree. Nothing here may
# ever be derived from a per-zone rule count.
_RL_MAX_ENTRIES = 4096


def _emit_rl_maps(
  program: ast.Program, names: MapNames, pinned_shared: bool = False
) -> str:
  """Emit the hash map declaration for each rate_limit bucket.

  Its type follows `precision=`: a shared hash for `exact`, a per-CPU
  one for `per_cpu` (`_rl_value_type`).

  ZONE-scoped buckets get one map per rule index, unpinned and named
  for the emitting zone, so two zones can never land on one kernel
  map.

  GLOBAL-scoped buckets get one map per bundle-wide slot, pinned by
  name (in a bundle) so every zone object that holds the rule resolves
  to the SAME kernel map. Several rules in one zone may share a slot —
  that is the point — so the declarations are de-duplicated here.
  """
  blocks: list[str] = []
  emitted: set[str] = set()
  for idx, rule in enumerate(program.rules):
    if rule.modifier is None:
      continue
    name = names.rate_limit(rule.modifier, idx)
    if name in emitted:
      continue
    emitted.add(name)
    map_type, value_type = _rl_value_type(rule.modifier.precision)
    decl = f"""\
struct {{
  __uint(type, {map_type});
  __type(key, __u32);
  __type(value, {value_type});
  __uint(max_entries, {_RL_MAX_ENTRIES});
}} {name} SEC(".maps");
"""
    if rule.modifier.scope is ast.RlScope.GLOBAL:
      decl = _maybe_pin(decl, pinned_shared)
    blocks.append(decl)
  return "\n".join(blocks)


def _rate_limit_calls_tier2(program: ast.Program) -> list:
  """Tier 2 rate_limit call sites, from the analyzer's own walk.

  Deliberately not a second traversal: the map and helper names below
  are derived from call_index, so walking independently would let the
  emitter and the analyzer disagree about which call is which the
  moment either walk gains a statement form.
  """
  from . import analyzer
  return analyzer.rate_limit_calls_tier2(program)


def _emit_rl_t2_maps_and_helpers(
  program: ast.Program, names: MapNames, overflow_slot: int | None
) -> str:
  """Emit a bucket map and its lookup helper per Tier 2 rate_limit call.

  The helper does the same window arithmetic and the same `cur >= N`
  comparison as `_emit_rate_limit_gate`. Keeping the two identical is
  the point: a Tier 2 limiter with its own idea of what "rate
  exceeded" means would be worse than the gap this replaces, because
  it would be invisible rather than absent — a policy author cannot
  see which tier their rule compiled through.

  Always zone-scoped, so never pinned: the Tier 2 form has no `scope=`
  spelling to widen it to a bundle-global budget.
  """
  blocks: list[str] = []
  for call in _rate_limit_calls_tier2(program):
    idx = call.call_index
    rl_map = names.rate_limit_call(idx)
    ovf = _emit_rate_limit_overflow(names, overflow_slot)
    map_type, value_type = _rl_value_type(call.precision)
    if call.precision is ast.RlPrecision.EXACT:
      blocks.append(f"""\
struct {{
  __uint(type, {map_type});
  __type(key, __u32);
  __type(value, {value_type});
  __uint(max_entries, {_RL_MAX_ENTRIES});
}} {rl_map} SEC(".maps");

static __always_inline int fwl_rl_t2_hit_{idx}(__u32 rl_key) {{
  {_rl_exact_count(rl_map, ovf, "  ")}
  return cur >= {call.threshold};
}}
""")
      continue
    blocks.append(f"""\
struct {{
  __uint(type, {map_type});
  __type(key, __u32);
  __type(value, {value_type});
  __uint(max_entries, {_RL_MAX_ENTRIES});
}} {rl_map} SEC(".maps");

static __always_inline int fwl_rl_t2_hit_{idx}(__u32 rl_key) {{
  {_rl_per_cpu_count(rl_map, ovf, "  ")}
  return cur >= {call.threshold};
}}
""")
  return "\n".join(blocks)


def _collect_geoip_calls(program: ast.Program) -> list[ast.GeoIp]:
  """Walk every rule (Tier 1) and statement (Tier 2) collecting geoip
  call sites in source order. Mirrors the analyzer's call-index
  assignment so the emitted helpers' indices line up with the bundle
  manifest."""
  out: list[ast.GeoIp] = []
  for rule in program.rules:
    for n in _walk(rule.condition):
      if isinstance(n, ast.Comparison) and isinstance(n.operand, ast.GeoIp):
        out.append(n.operand)
  if program.function is not None:
    out.extend(_collect_geoip_in_stmts(program.function.body))
  return out


def _collect_geoip_in_stmts(stmts) -> list[ast.GeoIp]:
  out: list[ast.GeoIp] = []
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      for n in _walk_with_compares(s.rhs):
        if isinstance(n, ast.Comparison) and isinstance(n.operand, ast.GeoIp):
          out.append(n.operand)
    elif isinstance(s, ast.IfStmt):
      for n in _walk_with_compares(s.cond):
        if isinstance(n, ast.Comparison) and isinstance(n.operand, ast.GeoIp):
          out.append(n.operand)
      out.extend(_collect_geoip_in_stmts(s.body))
      for cond, body in s.elif_branches:
        for n in _walk_with_compares(cond):
          if isinstance(n, ast.Comparison) and isinstance(n.operand, ast.GeoIp):
            out.append(n.operand)
        out.extend(_collect_geoip_in_stmts(body))
      if s.else_body is not None:
        out.extend(_collect_geoip_in_stmts(s.else_body))
  return out


def _emit_geoip_maps_and_helpers(
  program: ast.Program, names: MapNames
) -> str:
  """Emit one BPF_MAP_TYPE_LPM_TRIE + lookup helper per geoip call site.

  Per FWL_V02_SPEC.md, each call site is bound to exactly one family
  (ipv4 or ipv6) and gets its own LPM trie. The daemon populates
  the trie at load time from `geoip.json`; the BPF program does the
  lookup. Helpers are `__always_inline` so the verifier sees a flat
  call site rather than a function-pointer indirection.

  The trie is a PRIVATE map — its call indices are numbered within the
  zone and userspace finds it by name — so its name (and the matching
  key struct) carries the zone in a bundle. The lookup helper does
  not: it is a static function with no linkage past this object, and
  its call sites elsewhere in the emitter address it by call index
  alone.
  """
  blocks: list[str] = []
  seen: set[int] = set()
  for call in _collect_geoip_calls(program):
    if call.call_index in seen:
      continue
    seen.add(call.call_index)
    trie = names.geoip(call.call_index)
    if call.family == "ipv4":
      blocks.append(f"""\
struct {trie}_key {{
  __u32 prefixlen;
  __u32 ip;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct {trie}_key);
  __type(value, __u8);
  __uint(max_entries, 65536);
  __uint(map_flags, BPF_F_NO_PREALLOC);
}} {trie} SEC(".maps");

static __always_inline int fwl_geoip_{call.call_index}_v4(__u32 ip) {{
  struct {trie}_key key = {{
    .prefixlen = 32,
    .ip = bpf_htonl(ip),
  }};
  return bpf_map_lookup_elem(&{trie}, &key) != 0;
}}
""")
    elif call.family == "ipv6":
      blocks.append(f"""\
struct {trie}_key {{
  __u32 prefixlen;
  __u8  ip[16];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct {trie}_key);
  __type(value, __u8);
  __uint(max_entries, 65536);
  __uint(map_flags, BPF_F_NO_PREALLOC);
}} {trie} SEC(".maps");

static __always_inline int fwl_geoip_{call.call_index}_v6(
    __u64 hi, __u64 lo) {{
  struct {trie}_key key = {{ .prefixlen = 128 }};
  key.ip[0]  = (hi >> 56) & 0xff; key.ip[1]  = (hi >> 48) & 0xff;
  key.ip[2]  = (hi >> 40) & 0xff; key.ip[3]  = (hi >> 32) & 0xff;
  key.ip[4]  = (hi >> 24) & 0xff; key.ip[5]  = (hi >> 16) & 0xff;
  key.ip[6]  = (hi >>  8) & 0xff; key.ip[7]  = (hi      ) & 0xff;
  key.ip[8]  = (lo >> 56) & 0xff; key.ip[9]  = (lo >> 48) & 0xff;
  key.ip[10] = (lo >> 40) & 0xff; key.ip[11] = (lo >> 32) & 0xff;
  key.ip[12] = (lo >> 24) & 0xff; key.ip[13] = (lo >> 16) & 0xff;
  key.ip[14] = (lo >>  8) & 0xff; key.ip[15] = (lo      ) & 0xff;
  return bpf_map_lookup_elem(&{trie}, &key) != 0;
}}
""")
    else:
      raise AssertionError(
        f"geoip call {call.call_index} has no family bound; "
        f"analyzer should have set it"
      )
  return "\n".join(blocks)


def _collect_table_refs(units: list[ast.ZoneProgram]) -> list[ast.TableRef]:
  """Every TableRef in a zone body and the helpers it reaches.

  `units` is the zone program plus one synthetic unit per reachable
  helper (`_synth_unit`), so a table matched inside a shared `def`
  gets its map declared into that zone's object. geoip() cannot be
  used that way — its call sites are numbered inside a zone, so a body
  duplicated across zones has no single index — but a table is named
  once for the whole unit and composes.
  """
  out: list[ast.TableRef] = []
  for unit in units:
    for rule in unit.rules:
      # A written table needs its map and its insert helper declared
      # into the zone that WRITES it, which is not always a zone that
      # reads it. Collecting only comparisons gave the writing zone a
      # call to a helper no object declared.
      if (rule.action == ast.Action.REMEMBER
          and isinstance(rule.remember_table, ast.TableRef)):
        out.append(rule.remember_table)
      # An observing object declares the learned map it writes and the
      # names trie it classes by.
      if (rule.action == ast.Action.OBSERVE
          and isinstance(rule.observe_table, ast.TableRef)):
        out.append(rule.observe_table)
        if rule.observe_table.names is not None:
          out.append(rule.observe_table.names)
      for n in _walk(rule.condition):
        # f-l7 alone reads an `l7_only` table: the datapath reads its
        # comparisons as true (l7_rules.datapath_part) and declares no
        # map of it.
        out.extend(r for r in _comparison_table_refs(n)
                   if not r.l7_only)
    if unit.function is not None:
      out.extend(_collect_table_refs_in_stmts(unit.function.body))
    # The tables this box's own resolver's answers are learned into:
    # every @xdp object declares their maps, which the egress tracker
    # writes through the same pins (`analyzer._attach_box_dns`).
    for ref in getattr(unit, "box_dns", ()):
      out.append(ref)
      if ref.names is not None:
        out.append(ref.names)
  return out


def _comparison_table_refs(n) -> list[ast.TableRef]:
  """The tables one condition node reads: `ident`'s, then `in`'s.

  A pair's own table; its reads' tables come with the reads, which
  every walk yields after it.
  """
  if isinstance(n, ast.PairIn):
    return [n.table]
  if not isinstance(n, ast.Comparison):
    return []
  out = []
  if isinstance(n.lookup, ast.TableRef):
    out.append(n.lookup)
  if isinstance(n.operand, ast.TableRef):
    out.append(n.operand)
  return out


def _collect_table_refs_in_stmts(stmts) -> list[ast.TableRef]:
  """TableRefs reachable from a Tier 2 statement block, in order."""
  out: list[ast.TableRef] = []
  for stmt in stmts:
    if isinstance(stmt, ast.AssignStmt):
      exprs = [stmt.rhs]
    elif isinstance(stmt, ast.IfStmt):
      exprs = [stmt.cond]
    else:
      continue
    for expr in exprs:
      for n in _walk_with_compares(expr):
        out.extend(_comparison_table_refs(n))
    if isinstance(stmt, ast.IfStmt):
      out.extend(_collect_table_refs_in_stmts(stmt.body))
      for cond, body in stmt.elif_branches:
        for n in _walk_with_compares(cond):
          out.extend(_comparison_table_refs(n))
        out.extend(_collect_table_refs_in_stmts(body))
      if stmt.else_body is not None:
        out.extend(_collect_table_refs_in_stmts(stmt.else_body))
  return out


def table_decls_by_name(
  program: ast.Program,
) -> dict[str, ast.TableDecl]:
  """The unit's `table` declarations, keyed by their canonical name."""
  return {t.name: t for t in getattr(program, "tables", ())}


def _emit_exact_table(trie, ref, decl, pinned_shared):
  """Map, TTL-checked lookup and insert for a table rules write.

  BPF_MAP_TYPE_LRU_HASH rather than HASH because a table a rule writes
  on every packet is unbounded by construction, and an unbounded map
  is a denial of service shipped to the customer. LRU bounds capacity
  in the kernel: at `max` entries the least recently used is evicted
  and the insert still succeeds, so an adversary who floods the table
  costs themselves the entries they inserted rather than costing the
  policy its ability to record anything at all.

  Expiry is enforced on READ, against a stored insertion timestamp,
  not by a sweep. Nothing walks the map: a sweep would be a second
  source of truth about what is live, and at these rates it would have
  to hold a lock the datapath wants. A stale entry occupies capacity
  until LRU reclaims it, which is the tradeoff -- capacity is
  approximate, liveness is exact, and liveness is the one a rule
  depends on.
  """
  ttl_ns = decl.ttl_s * 1_000_000_000
  if decl.kind == "ipv4":
    key_struct = ""
    map_decl = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, {decl.max_entries});
}} {trie} SEC(".maps");
"""
    helpers = f"""\
static __always_inline int fwl_tbl_{ref.table_id}_v4(__u32 ip) {{
  __u32 key = ip;
  __u64 *at = bpf_map_lookup_elem(&{trie}, &key);
  if (!at)
    return 0;
  // Expired entries read as absent. The rule that reads this table
  // must not see a hit the ttl says is gone, even though the entry is
  // still occupying capacity until LRU gets to it.
  if (bpf_ktime_get_ns() - *at > {ttl_ns}ULL)
    return 0;
  return 1;
}}

static __always_inline void fwl_tbl_{ref.table_id}_remember_v4(__u32 ip) {{
  __u32 key = ip;
  __u64 now = bpf_ktime_get_ns();
  // BPF_ANY: remembering something already remembered refreshes it.
  // A table of "seen recently" whose entries could not be renewed
  // would expire hosts that never stopped talking.
  bpf_map_update_elem(&{trie}, &key, &now, BPF_ANY);
}}
"""
  else:
    key_struct = f"""\
struct {trie}_key {{
  __u64 hi;
  __u64 lo;
}};
"""
    map_decl = f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct {trie}_key);
  __type(value, __u64);
  __uint(max_entries, {decl.max_entries});
}} {trie} SEC(".maps");
"""
    helpers = f"""\
static __always_inline int fwl_tbl_{ref.table_id}_v6(
    __u64 hi, __u64 lo) {{
  struct {trie}_key key = {{ .hi = hi, .lo = lo }};
  __u64 *at = bpf_map_lookup_elem(&{trie}, &key);
  if (!at)
    return 0;
  if (bpf_ktime_get_ns() - *at > {ttl_ns}ULL)
    return 0;
  return 1;
}}

static __always_inline void fwl_tbl_{ref.table_id}_remember_v6(
    __u64 hi, __u64 lo) {{
  struct {trie}_key key = {{ .hi = hi, .lo = lo }};
  __u64 now = bpf_ktime_get_ns();
  bpf_map_update_elem(&{trie}, &key, &now, BPF_ANY);
}}
"""
  head = (key_struct + "\n") if key_struct else ""
  return head + _maybe_pin(map_decl, pinned_shared) + "\n" + helpers


def _emit_table_maps_and_helpers(
  units: list[ast.ZoneProgram],
  names: MapNames,
  decls: dict[str, ast.TableDecl],
  pinned_shared: bool,
) -> str:
  """Emit one map and its lookup helpers per table a rule reads.

  A prefix table is shape-identical to the geoip trie, which is the
  point: the datapath
  cost measured on the rig — 227 instructions and 99% of line rate at
  50,000 prefixes — is a property of this map type and this lookup,
  not of what fills it. The program does not grow with the table
  because the size lives in the map.

  Two differences from geoip. `max_entries` comes from the
  declaration's `max` rather than a constant, because capacity is
  something the policy states; and the map is SHARED, so it pins by
  name in a bundle and every zone that matches the table resolves to
  one kernel map.

  A table declared but never referenced emits nothing: there is no
  lookup to serve, and a map with no reader is capacity spent on
  nobody. The analyzer warns about it at the source level, where the
  name is.
  """
  blocks: list[str] = []
  seen: set[int] = set()
  for ref in _collect_table_refs(units):
    if ref.table_id in seen:
      continue
    seen.add(ref.table_id)
    decl = decls.get(ref.resolved)
    if decl is None:
      raise AssertionError(
        f"table reference '{ref.name}' reached the emitter unresolved; "
        f"the analyzer should have bound it or refused the program"
      )
    if decl.kind == ast.TABLE_DNS_KIND:
      if not any(_DNS_DECL in b for b in blocks):
        blocks.insert(0, _DNS_DECL)
      blocks.append(_emit_dns_table(names.learned_map(decl), ref, decl,
                                    pinned_shared))
      continue
    if decl.kind == ast.TABLE_FQDN_KIND:
      if not any(_DNS_DECL in b for b in blocks):
        blocks.insert(0, _DNS_DECL)
      blocks.append(_maybe_pin(_FQDN_MAP_TEMPLATE.format(
        trie=names.table(ref.table_id), max=decl.max_entries),
        pinned_shared))
      continue
    if decl.ttl_s is not None:
      # A written table gets its own map name, so what `bpftool map
      # list` shows says which adoption rule applies to it.
      learned = names.learned_table(decl.name)
      blocks.append(
        _emit_exact_table(learned, ref, decl, pinned_shared)
      )
      continue
    if decl.kind == ast.TABLE_POLICY_KIND and not any(
        POLICY_KEY_MAP in b for b in blocks):
      blocks.insert(0, _POLICY_KEY_DECL)
    blocks.append(_emit_fed_table(
      names.table(ref.table_id), ref.table_id, decl, pinned_shared,
    ))
  # The observe, after every map it uses.
  done: set[int] = set()
  for unit in units:
    for rule in unit.rules:
      if rule.action != ast.Action.OBSERVE:
        continue
      ref = rule.observe_table
      if ref.table_id in done:
        continue
      done.add(ref.table_id)
      decl = decls[ref.resolved]
      blocks.append(_DNS_OBSERVE_TEMPLATE.format(
        **_dns_observe_shape(decl.dns_key == ast.DNS_KEY_CLIENT),
        tid=ref.table_id, trie=names.table(ref.names.table_id),
        learned=names.learned_map(decl), port=ast.DNS_PORT,
        wire_max=ast.DNS_NAME_WIRE_MAX,
        answers_max=ast.DNS_ANSWERS_MAX,
        owner_max=ast.DNS_OWNER_LABELS_MAX,
        ttl_min=decl.ttl_min_s, ttl_max=decl.ttl_s,
      ))
  return "\n".join(blocks)


# DNS-observed tables (FWL_V04_SPEC.md § DNS-observed tables). Every
# layout and the parse's scratch, declared once per object. The scratch
# is a one-slot per-CPU array: a name is 256 bytes, and the pods'
# @tc_ingress has none of its 512 to spare (agent/tests/
# test_stack_budget.py), so nothing of the parse or of a read's key is
# on the stack.
DNS_SCRATCH_MAP = "fwl_dns_scratch"
_DNS_DECL = f"""\
#ifndef FWL_DNS_DECLARED
#define FWL_DNS_DECLARED
// A name class's trie key: the name written backwards, so that a
// wildcard is a prefix of every name under it.
struct fwl_fqdn_key {{
  __u32 prefixlen;
  __u8  name[{ast.DNS_KEY_NAME_BYTES}];
}};

// What an endpoint was told: (its interface, an answer's address) ->
// the class of the name it asked for, until `expires` (ktime ns).
struct fwl_dns_key {{
  __u32 ifindex;
  __u32 family;
  __u8  addr[16];
}};

// What a gateway's client was told: (its address, an answer's
// address) -> the class of the name it asked for, until `expires`.
struct fwl_dnc_key {{
  __u32 cfamily;
  __u8  client[16];
  __u32 family;
  __u8  addr[16];
}};

struct fwl_dns_val {{
  __u64 expires;
  __u32 ident;
  __u32 pad;
}};

struct fwl_dns_scratch {{
  struct fwl_dns_key k;
  struct fwl_dns_val v;
  __u32 next;
  __u32 n;
  __u32 off;
  __u32 pad;
  __u8  rec[16];
  __u8  raw[{ast.DNS_KEY_NAME_BYTES}];
  struct fwl_fqdn_key q;
  struct fwl_dnc_key c;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct fwl_dns_scratch);
  __uint(max_entries, 1);
}} {DNS_SCRATCH_MAP} SEC(".maps");

// What the verifier must not follow: a value read back from the
// scratch, which a loop's exit leaves the same on every path.
#define FWL_DNS_FRESH(x) (*(volatile __u32 *)&(x))
#endif
"""

_FQDN_MAP_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct fwl_fqdn_key);
  __type(value, __u32);
  __uint(max_entries, {max});
  __uint(map_flags, BPF_F_NO_PREALLOC);
}} {trie} SEC(".maps");
"""

# A DNS-observed table's map and its reads. The key is built in the
# scratch; an entry past its `expires` reads as a miss, class 0, like
# an address nothing covers. LRU, as a remembered table is: a flood of
# answers costs the entries it made, never the ability to learn.
_DNS_TABLE_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_dns_key);
  __type(value, struct fwl_dns_val);
  __uint(max_entries, {max});
}} {learned} SEC(".maps");

static __always_inline __u32 fwl_tbl_{tid}_dns_read(
    struct fwl_dns_scratch *s) {{
  struct fwl_dns_val *v = bpf_map_lookup_elem(&{learned}, &s->k);
  if (!v || bpf_ktime_get_ns() >= v->expires)
    return {miss}u;
  return v->ident;
}}

static __always_inline __u32 fwl_tbl_{tid}_ident_v4(
    struct __sk_buff *ctx, __u32 ip) {{
  __u32 slot = 0;
  struct fwl_dns_scratch *s = bpf_map_lookup_elem(&{scratch}, &slot);
  if (!s) return {miss}u;
  __builtin_memset(&s->k, 0, sizeof(s->k));
  s->k.ifindex = fwl_ctx_ifindex(ctx);
  s->k.family = 4;
  s->k.addr[0] = ip >> 24; s->k.addr[1] = ip >> 16;
  s->k.addr[2] = ip >> 8;  s->k.addr[3] = ip;
  return fwl_tbl_{tid}_dns_read(s);
}}

static __always_inline __u32 fwl_tbl_{tid}_ident_v6(
    struct __sk_buff *ctx, __u64 hi, __u64 lo) {{
  __u32 slot = 0;
  struct fwl_dns_scratch *s = bpf_map_lookup_elem(&{scratch}, &slot);
  if (!s) return {miss}u;
  s->k.ifindex = fwl_ctx_ifindex(ctx);
  s->k.family = 6;
{v6_bytes}
  return fwl_tbl_{tid}_dns_read(s);
}}
"""


# A table an @xdp block observes into, keyed by the client's address as
# well as the answer's. A read is asked with the packet's other address
# as the client: `ident(pkt.dst_ip, t)` in a client's packet is what
# that client (its source) was told about its destination.
_DNC_TABLE_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct fwl_dnc_key);
  __type(value, struct fwl_dns_val);
  __uint(max_entries, {max});
}} {learned} SEC(".maps");

static __always_inline __u32 fwl_tbl_{tid}_dns_read(
    struct fwl_dns_scratch *s) {{
  struct fwl_dns_val *v = bpf_map_lookup_elem(&{learned}, &s->c);
  if (!v || bpf_ktime_get_ns() >= v->expires)
    return {miss}u;
  return v->ident;
}}

static __always_inline __u32 fwl_tbl_{tid}_ident_v4(
    __u32 client, __u32 ip) {{
  __u32 slot = 0;
  struct fwl_dns_scratch *s = bpf_map_lookup_elem(&{scratch}, &slot);
  if (!s) return {miss}u;
  __builtin_memset(&s->c, 0, sizeof(s->c));
  s->c.cfamily = 4;
  s->c.client[0] = client >> 24; s->c.client[1] = client >> 16;
  s->c.client[2] = client >> 8;  s->c.client[3] = client;
  s->c.family = 4;
  s->c.addr[0] = ip >> 24; s->c.addr[1] = ip >> 16;
  s->c.addr[2] = ip >> 8;  s->c.addr[3] = ip;
  return fwl_tbl_{tid}_dns_read(s);
}}

static __always_inline __u32 fwl_tbl_{tid}_ident_v6(
    __u64 chi, __u64 clo, __u64 hi, __u64 lo) {{
  __u32 slot = 0;
  struct fwl_dns_scratch *s = bpf_map_lookup_elem(&{scratch}, &slot);
  if (!s) return {miss}u;
  s->c.cfamily = 6;
{client_bytes}
  s->c.family = 6;
{v6_bytes}
  return fwl_tbl_{tid}_dns_read(s);
}}
"""


def _emit_dns_table(learned: str, ref, decl, pinned_shared: bool) -> str:
  """The learned map of a `kind = dns` table and its two reads."""
  if decl.dns_key == ast.DNS_KEY_CLIENT:
    body = _DNC_TABLE_TEMPLATE.format(
      learned=learned, tid=ref.table_id, max=decl.max_entries,
      miss=ast.IDENT_MISS, scratch=DNS_SCRATCH_MAP,
      client_bytes=(_V6_KEY_BYTES.replace("key.ip[", "s->c.client[")
                    .replace("(hi ", "(chi ").replace("(lo ", "(clo ")),
      v6_bytes=_V6_KEY_BYTES.replace("key.ip[", "s->c.addr["))
    head, sep, helpers = body.partition(" SEC(\".maps\");\n")
    return _maybe_pin(head + sep, pinned_shared) + helpers
  body = _DNS_TABLE_TEMPLATE.format(
    learned=learned, tid=ref.table_id, max=decl.max_entries,
    miss=ast.IDENT_MISS, scratch=DNS_SCRATCH_MAP,
    v6_bytes=_V6_KEY_BYTES.replace("key.ip[", "s->k.addr["))
  head, sep, helpers = body.partition(" SEC(\".maps\");\n")
  return _maybe_pin(head + sep, pinned_shared) + helpers


# `observe dns_responses into <t>`: the parse, in the observing object
# (FWL_V04_SPEC.md § DNS-observed tables; the reference model is
# fwl/fwl/dns_model.py). Everything is read with bpf_skb_load_bytes
# (bpf_xdp_load_bytes in an @xdp block, `_dns_observe_shape`), which
# needs no linear data and no packet pointer, into the scratch.
# The loops are bounded and not unrolled; every value a loop carries
# between iterations is kept in the scratch, and read back through
# FWL_DNS_FRESH after it, so that the paths out of a loop reach what
# follows in one state and the verifier walks the rest once.
_DNS_OBSERVE_TEMPLATE = """\
static __always_inline void fwl_tbl_{tid}_observe({ctx_type} *ctx) {{
  __u32 slot = 0;
  struct fwl_dns_scratch *s = bpf_map_lookup_elem(&fwl_dns_scratch, &slot);
  if (!s) return;
  __u32 l4, dns, len, n, an, i;
  // An untagged IPv4 datagram, whole (no fragment), or IPv6 with UDP
  // straight after the fixed header.
  if ({load}(ctx, 12, s->rec, 2)) return;
  if (s->rec[0] == 0x08 && s->rec[1] == 0x00) {{
    if ({load}(ctx, 14, s->rec, 10)) return;
    if ((s->rec[0] >> 4) != 4) return;
    l4 = (s->rec[0] & 0x0f) * 4;
    if (l4 < 20) return;
    if ((s->rec[6] & 0x3f) || s->rec[7]) return;
    if (s->rec[9] != IPPROTO_UDP) return;
{client_v4}    l4 += 14;
  }} else if (s->rec[0] == 0x86 && s->rec[1] == 0xdd) {{
    if ({load}(ctx, 20, s->rec, 1)) return;
    if (s->rec[0] != IPPROTO_UDP) return;
{client_v6}    l4 = 54;
  }} else {{
    return;
  }}
  // From the DNS port.
  if ({load}(ctx, l4, s->rec, 8)) return;
  if (s->rec[0] != 0 || s->rec[1] != {port}) return;
  dns = l4 + 8;
  // A response (QR) to a standard query, NOERROR, one question, an
  // answer.
  if ({load}(ctx, dns, s->rec, 12)) return;
  if ((s->rec[2] & 0xf8) != 0x80 || (s->rec[3] & 0x0f)) return;
  if (s->rec[4] != 0 || s->rec[5] != 1) return;
  an = ((__u32)s->rec[6] << 8) | s->rec[7];
  if (an == 0) return;
  // The question's name: what is left of the frame, at most a name.
  if ({frame_len} <= dns + 12) return;
  len = {frame_len} - (dns + 12);
  if (len > {wire_max}) len = {wire_max};
  if (len == 0) return;
  // [1, 256] to the verifier; the same value to the program.
  asm volatile("" : "+r"(len));
  len = ((len - 1) & 0xff) + 1;
  if ({load}(ctx, dns + 12, s->raw, len)) return;
  // Labels to text, in place: each length byte becomes a dot, letters
  // fold to lowercase. Uncompressed, 1..63 bytes a label, no dot or NUL
  // inside one; `n` is where the root is.
  s->next = 0;
  s->n = 0;
#pragma clang loop unroll(disable)
  for (i = 0; i < {wire_max}; i++) {{
    if (i >= len) return;
    __u8 c = s->raw[i];
    if (i == FWL_DNS_FRESH(s->next)) {{
      if (c == 0) {{
        s->n = i;
        break;
      }}
      if (c > 63) return;
      s->next = i + 1 + c;
      c = '.';
    }} else {{
      if (c == '.' || c == 0) return;
      if (c >= 'A' && c <= 'Z') c += 32;
    }}
    s->raw[i] = c;
  }}
  n = FWL_DNS_FRESH(s->n);
  if (n < 2) return;
  // The trie's key: the text (raw[1..n-1]) backwards, then a NUL.
#pragma clang loop unroll(disable)
  for (i = 0; i < {wire_max} - 1; i++) {{
    if (i + 1 >= n) break;
    s->q.name[i] = s->raw[(n - 1 - i) & 0xff];
  }}
  n = FWL_DNS_FRESH(s->n);
  s->q.name[(n - 1) & 0xff] = 0;
  s->q.prefixlen = (n & 0xff) * 8;
  __u32 *cls = bpf_map_lookup_elem(&{trie}, &s->q);
  if (!cls) return;
  s->v.ident = *cls;
  s->v.pad = 0;
  // Past the question's type and class.
  s->off = dns + 12 + n + 1 + 4;
  if (an > {answers_max}) an = {answers_max};
#pragma clang loop unroll(disable)
  for (i = 0; i < {answers_max}; i++) {{
    if (i >= an) break;
    // The owner name: labels to the root or a compression pointer.
    __u32 done = 0;
#pragma clang loop unroll(disable)
    for (__u32 k = 0; k < {owner_max}; k++) {{
      __u32 at = FWL_DNS_FRESH(s->off);
      if ({load}(ctx, at, s->rec, 1)) return;
      __u8 b = s->rec[0];
      if (b == 0) {{
        s->off = at + 1;
        done = 1;
        break;
      }}
      if (b >= 0xc0) {{
        s->off = at + 2;
        done = 1;
        break;
      }}
      if (b > 63) return;
      s->off = at + 1 + b;
    }}
    if (!done) return;
    __u32 at = FWL_DNS_FRESH(s->off);
    if ({load}(ctx, at, s->rec, 10)) return;
    __u32 type = ((__u32)s->rec[0] << 8) | s->rec[1];
    __u32 klass = ((__u32)s->rec[2] << 8) | s->rec[3];
    __u32 ttl = ((__u32)s->rec[4] << 24) | ((__u32)s->rec[5] << 16) |
                ((__u32)s->rec[6] << 8) | s->rec[7];
    __u32 rdlen = ((__u32)s->rec[8] << 8) | s->rec[9];
    at += 10;
    if (klass == 1 && ((type == 1 && rdlen == 4) ||
                       (type == 28 && rdlen == 16))) {{
      __builtin_memset(s->{key}.addr, 0, 16);
      if (type == 1) {{
        if ({load}(ctx, at, s->{key}.addr, 4)) return;
        s->{key}.family = 4;
      }} else {{
        if ({load}(ctx, at, s->{key}.addr, 16)) return;
        s->{key}.family = 6;
      }}
{key_ifindex}      if (ttl < {ttl_min}) ttl = {ttl_min};
      if (ttl > {ttl_max}) ttl = {ttl_max};
      s->v.expires = bpf_ktime_get_ns() + (__u64)ttl * 1000000000ULL;
      bpf_map_update_elem(&{learned}, &s->{key}, &s->v, BPF_ANY);
    }}
    s->off = at + rdlen;
  }}
}}
"""


# What the observe's C differs in between its two places. An endpoints
# zone's @tc_egress reads the skb and keys by the endpoint's interface;
# an @xdp block reads the xdp_md (bpf_xdp_load_bytes, Linux 5.18) and
# keys by the client the response is addressed to, which it reads from
# the frame's own destination: after the NAT's reverse translation,
# which every zone program runs before its rules, so behind a
# masquerade it is the client's address and not the box's.
_DNS_OBSERVE_CLIENT_V4 = """\
    __builtin_memset(&s->c, 0, sizeof(s->c));
    s->c.cfamily = 4;
    if (bpf_xdp_load_bytes(ctx, 30, s->c.client, 4)) return;
"""
_DNS_OBSERVE_CLIENT_V6 = """\
    __builtin_memset(&s->c, 0, sizeof(s->c));
    s->c.cfamily = 6;
    if (bpf_xdp_load_bytes(ctx, 38, s->c.client, 16)) return;
"""


# The egress tracker's: an answer this box's own resolver sends, read
# from the skb, keyed by the client it is sent to (its destination).
_DNS_OBSERVE_CLIENT_TC_V4 = _DNS_OBSERVE_CLIENT_V4.replace(
  "bpf_xdp_load_bytes", "bpf_skb_load_bytes")
_DNS_OBSERVE_CLIENT_TC_V6 = _DNS_OBSERVE_CLIENT_V6.replace(
  "bpf_xdp_load_bytes", "bpf_skb_load_bytes")


def _dns_observe_shape(client: bool, tc: bool = False) -> dict[str, str]:
  """The observe template's per-hook fields: endpoint (tc), client
  (XDP), or client at a tc hook (`tc`: the egress tracker)."""
  if client and tc:
    return {
      "ctx_type": "struct __sk_buff", "load": "bpf_skb_load_bytes",
      "frame_len": "ctx->len", "key": "c",
      "client_v4": _DNS_OBSERVE_CLIENT_TC_V4,
      "client_v6": _DNS_OBSERVE_CLIENT_TC_V6, "key_ifindex": "",
    }
  if client:
    return {
      "ctx_type": "struct xdp_md", "load": "bpf_xdp_load_bytes",
      "frame_len": "bpf_xdp_get_buff_len(ctx)", "key": "c",
      "client_v4": _DNS_OBSERVE_CLIENT_V4,
      "client_v6": _DNS_OBSERVE_CLIENT_V6, "key_ifindex": "",
    }
  return {
    "ctx_type": "struct __sk_buff", "load": "bpf_skb_load_bytes",
    "frame_len": "ctx->len", "key": "k", "client_v4": "",
    "client_v6": "",
    "key_ifindex": "      s->k.ifindex = fwl_ctx_ifindex(ctx);\n",
  }


# The C that turns the (hi, lo) halves of an IPv6 address into the 16
# network-order bytes every v6 table key holds -- the trie's and the
# hash's alike, so `fd` writes one layout for both.
_V6_KEY_BYTES = """\
  key.ip[0]  = (hi >> 56) & 0xff; key.ip[1]  = (hi >> 48) & 0xff;
  key.ip[2]  = (hi >> 40) & 0xff; key.ip[3]  = (hi >> 32) & 0xff;
  key.ip[4]  = (hi >> 24) & 0xff; key.ip[5]  = (hi >> 16) & 0xff;
  key.ip[6]  = (hi >>  8) & 0xff; key.ip[7]  = (hi      ) & 0xff;
  key.ip[8]  = (lo >> 56) & 0xff; key.ip[9]  = (lo >> 48) & 0xff;
  key.ip[10] = (lo >> 40) & 0xff; key.ip[11] = (lo >> 32) & 0xff;
  key.ip[12] = (lo >> 24) & 0xff; key.ip[13] = (lo >> 16) & 0xff;
  key.ip[14] = (lo >>  8) & 0xff; key.ip[15] = (lo      ) & 0xff;
"""


# An IPv6 table's key is built in a one-slot per-CPU array, as a policy
# table's is (POLICY_KEY_MAP), not on the stack: every inlined read
# put 20 more bytes in the frame, and a dual-stack pod hook reading
# `ipcache6` and `cidrcache6` (an IPv6 ipBlock) outgrew its 512 bytes
# -- "combined stack size of 2 calls is 560" on a kind cluster. One
# layout serves the tries and the hashes: a hash is given `ip`. Every
# IPv6 table emits the declaration, guarded, since more than one path
# emits tables into an object (the zone's own, masquerade's, the
# tunnel's).
V6_KEY_MAP = "fwl_v6_key"
_V6_KEY_DECL = f"""\
#ifndef FWL_V6_KEY_DECLARED
#define FWL_V6_KEY_DECLARED
struct fwl_v6_key {{
  __u32 prefixlen;
  __u8  ip[16];
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct fwl_v6_key);
  __uint(max_entries, 1);
}} {V6_KEY_MAP} SEC(".maps");
#endif
"""
_V6_KEY_BYTES_PTR = _V6_KEY_BYTES.replace("key.ip[", "k->ip[")


def _l7_cgroups_helper(zp) -> str:
  """What a park's copy event says of `pkt.cgroup`: bit k of its
  `cgroups` (the key's padding) set where the segment's socket is under
  the k-th cgroup table the rules f-l7 decides read
  (`l7_rules.cgroup_tables`), which f-l7 reads those rules by. "" for a
  block whose rules from the park on read none; the copy then leaves
  the padding 0."""
  names = l7_rules.cgroup_tables(zp)
  if not names:
    return ""
  ids = {}
  for r in zp.rules:
    for n in l7_rules.walk(r.condition):
      if (isinstance(n, ast.Comparison) and n.lookup is None
          and n.field.name == ast.FIELD_CGROUP):
        ids[n.operand.resolved] = n.operand.table_id
  bits = "".join(
    f"  if (fwl_tbl_{ids[name]}_cgroup(ctx)) m |= 1u << {k};\n"
    for k, name in enumerate(names))
  return ("#define FWL_L7_CGROUPS 1\n"
          "static __always_inline __u32 fwl_l7_cgroups("
          "struct xdp_md *ctx) {\n"
          f"  __u32 m = 0;\n{bits}  return m;\n}}\n\n")


# `pkt.cgroup in <table>` (FWL_V04_SPEC.md § pkt.cgroup): the cgroup
# of the skb's socket and each of its ancestors, asked level by level
# from the root (level 0) down, each looked up in the table. The
# kernel answers 0 past the socket's own level, and for a packet with
# no socket or one that is not a full socket (a TIME_WAIT one; a
# request socket answers for its listener), which ends the walk: such
# a packet is in no table. A tc program alone has an skb to ask.
#
# A function of its own (global, so the verifier walks it once): inlined,
# each of the walk's ways out went on to every rule after it, and a block
# whose rules each read the table (a pods block's rules for a
# hostNetwork pod at the uplink, every one under its selector) took the
# verifier tens of thousands of instructions a rule more (Linux 6.12).
# The context is the program's own, never null; the check is for the
# verifier, which takes a global function's pointers as maybe null.
_CGROUP_WALK = """\
__attribute__((noinline)) int fwl_tbl_{tid}_cgroup(struct xdp_md *ctx) {{
  if (!ctx) return 0;
  for (int l = 0; l < {levels}; l++) {{
    __u64 id = bpf_skb_ancestor_cgroup_id(ctx, l);
    if (!id) return 0;
    if (bpf_map_lookup_elem(&{trie}, &id)) return 1;
  }}
  return 0;
}}
"""


def _emit_fed_table(trie: str, tid: int, decl, pinned_shared: bool) -> str:
  """The map and lookup helpers for one fed table (TABLES.md).

  The key is the declared `kind`:

  - `cidr4`/`cidr6`: an LPM trie, `{__u32 prefixlen; addr}` with the
    address in network order -- the geoip shape, measured on the rig.
  - `ipv4`/`ipv6`: a hash on the address, network order.
  - `ident`: a hash on a u32 identity, host order.
  - `port`: a hash on a u16 port, host order.

  The value is a presence byte for a set, and a u32 identity for a
  table declared `value = ident`. Every fed table gets a membership
  helper (`fwl_tbl_<id>_v4/_v6/_id/_port`, true when an entry covers
  the key); a value table also gets `fwl_tbl_<id>_ident_v4/_v6`, which
  returns the identity of the longest covering prefix, or 0 -- the
  reserved "world" identity -- when none covers it. A miss is a value
  and not an absence, so no rule above it has to say what an unknown
  address means; FWL_V04_SPEC.md § Tables says it once.

  Hashes are preallocated (the kernel default): a table that refused a
  write because the allocator was out of memory would fail at the
  moment an agent most needs it, while `max` already bounds the cost.
  The tries keep BPF_F_NO_PREALLOC, which an LPM trie requires.
  """
  if decl.kind == ast.TABLE_POLICY_KIND:
    return _emit_policy_table(trie, tid, decl, pinned_shared)
  value_type = "__u32" if decl.value else "__u8"
  kind = decl.kind
  lpm = kind in ("cidr4", "cidr6")
  if kind in ("cidr4", "ipv4"):
    key_fields = "  __u32 prefixlen;\n  __u32 ip;\n" if lpm else (
      "  __u32 ip;\n"
    )
  elif kind in ("cidr6", "ipv6"):
    key_fields = ("  __u32 prefixlen;\n" if lpm else "") + (
      "  __u8  ip[16];\n"
    )
  else:
    key_fields = None
  if key_fields is not None:
    key_struct = f"struct {trie}_key {{\n{key_fields}}};\n"
    key_type = f"struct {trie}_key"
  else:
    key_struct = ""
    key_type = {"ident": "__u32", ast.TABLE_CGROUP_KIND: "__u64"}.get(
      kind, "__u16")
  map_type = "BPF_MAP_TYPE_LPM_TRIE" if lpm else "BPF_MAP_TYPE_HASH"
  flags = "  __uint(map_flags, BPF_F_NO_PREALLOC);\n" if lpm else ""
  map_decl = (
    "struct {\n"
    f"  __uint(type, {map_type});\n"
    f"  __type(key, {key_type});\n"
    f"  __type(value, {value_type});\n"
    f"  __uint(max_entries, {decl.max_entries});\n"
    f"{flags}"
    f"}} {trie} SEC(\".maps\");\n"
  )
  if kind in ("cidr4", "ipv4"):
    prefix = "    .prefixlen = 32,\n" if lpm else ""
    sig = "__u32 ip"
    build = (
      f"  {key_type} key = {{\n{prefix}    .ip = bpf_htonl(ip),\n  }};\n"
    )
    suffix = "v4"
  elif kind in ("cidr6", "ipv6"):
    sig = "\n    __u64 hi, __u64 lo"
    build = (
      "  __u32 slot = 0;\n"
      f"  struct fwl_v6_key *k = bpf_map_lookup_elem(&{V6_KEY_MAP}, "
      "&slot);\n"
      "  if (!k) return {miss};\n"
      + ("  k->prefixlen = 128;\n" if lpm else "")
      + _V6_KEY_BYTES_PTR
    )
    suffix = "v6"
  elif kind == "ident":
    sig = "__u32 id"
    build = "  __u32 key = id;\n"
    suffix = "id"
  elif kind == ast.TABLE_CGROUP_KIND:
    return _maybe_pin(map_decl, pinned_shared) + "\n" + _CGROUP_WALK.format(
      tid=tid, trie=trie, levels=ast.CGROUP_LEVELS)
  else:
    sig = "__u16 port"
    build = "  __u16 key = port;\n"
    suffix = "port"
  # The lookup's key: on the stack, or the per-CPU IPv6 slot.
  keyp = "&key"
  if kind in ("cidr6", "ipv6"):
    keyp = "k" if lpm else "k->ip"
  helpers = (
    f"static __always_inline int fwl_tbl_{tid}_{suffix}({sig}) {{\n"
    f"{build.replace('{miss}', '0')}"
    f"  return bpf_map_lookup_elem(&{trie}, {keyp}) != 0;\n"
    "}\n"
  )
  if decl.value:
    helpers += (
      "\n"
      f"static __always_inline __u32 fwl_tbl_{tid}_ident_{suffix}("
      f"{sig}) {{\n"
      f"{build.replace('{miss}', f'{ast.IDENT_MISS}u')}"
      f"  __u32 *v = bpf_map_lookup_elem(&{trie}, {keyp});\n"
      f"  return v ? *v : {ast.IDENT_MISS}u;\n"
      "}\n"
    )
  head = (key_struct + "\n") if key_struct else ""
  if kind in ("cidr6", "ipv6"):
    head = _V6_KEY_DECL + "\n" + head
  return head + _maybe_pin(map_decl, pinned_shared) + "\n" + helpers


# A policy table's lookup: the any-peer entry, then -- unless the peer
# read had no address to read, which the caller passes as `*` itself --
# the peer's own. The key is built in a one-slot per-CPU array, not on
# the stack: a pod hook of eight pairs with its key on the stack (or in
# a subprogram's frame) outgrew the 512 bytes a dual-stack, tunnelled
# hook with NodePorts leaves -- that object used 456 of them before
# there were pairs at all.
POLICY_KEY_MAP = "fwl_pair_key"
_POLICY_KEY_DECL = f"""\
struct fwl_pol_key {{
  __u32 prefixlen;
  __u32 local;
  __u32 peer;
  __u8  proto;
  __u8  port[2];
  __u8  pad;
}};

struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct fwl_pol_key);
  __uint(max_entries, 1);
}} {POLICY_KEY_MAP} SEC(".maps");
"""
_POLICY_PAIR_TEMPLATE = """\
static __always_inline int fwl_tbl_{tid}_pair(
    __u32 local, __u32 peer, __u32 plen, __u32 proto, __u32 port) {{
  __u32 slot = 0;
  struct fwl_pol_key *key = bpf_map_lookup_elem(&{scratch}, &slot);
  if (!key) return 0;
  key->prefixlen = plen;
  key->local = local;
  key->peer = {any}u;
  key->proto = proto;
  key->port[0] = port >> 8;
  key->port[1] = port & 0xff;
  key->pad = 0;
  if (bpf_map_lookup_elem(&{trie}, key)) return 1;
  if (peer == {any}u) return 0;
  key->peer = peer;
  return bpf_map_lookup_elem(&{trie}, key) != 0;
}}
"""


def _emit_policy_table(trie: str, tid: int, decl,
                       pinned_shared: bool) -> str:
  """The trie and lookup of a policy table (FWL_V04_SPEC.md § Policy
  over identities at scale).

  Key `struct fwl_pol_key` (`_POLICY_KEY_DECL`, declared once per
  object): identities host order, as an `ident` table's, the port
  network order so that a prefix of it is a block of ports.
  `fwl_tbl_<id>_pair` asks for the any-peer entry first, then -- when
  the peer read had an address to read -- the peer's own: two lookups
  however many entries the table holds, which is what keeps a policy of
  a thousand NetworkPolicies the size of a policy of one.
  """
  map_decl = (
    "struct {\n"
    "  __uint(type, BPF_MAP_TYPE_LPM_TRIE);\n"
    "  __type(key, struct fwl_pol_key);\n"
    "  __type(value, __u8);\n"
    f"  __uint(max_entries, {decl.max_entries});\n"
    "  __uint(map_flags, BPF_F_NO_PREALLOC);\n"
    f"}} {trie} SEC(\".maps\");\n"
  )
  helper = _POLICY_PAIR_TEMPLATE.format(
    trie=trie, tid=tid, any=f"{ast.POLICY_ANY_PEER:#x}",
    scratch=POLICY_KEY_MAP)
  return _maybe_pin(map_decl, pinned_shared) + "\n" + helper


def _collect_redirect_zones(
  zp: ast.ZoneProgram,
  helpers: list[ast.FunctionDef] | None = None,
) -> list[str]:
  """Ordered, de-duplicated list of zones `zp` redirects to (v0.4 § 6.3).

  `helpers` are the unit's top-level defs. A `redirect to <zone>` that
  a helper performs emits a `fwl_devmap_<zone>` into this object just
  the same, and the daemon fills that devmap from the manifest's
  `redirects_to` — so a caller building the manifest must pass them,
  or the map stays empty and every redirected packet is dropped with
  nothing logged. `_emit_zone_source` scans the same closure.
  """
  out: list[str] = []
  seen: set[str] = set()

  def _add(z):
    if z and z not in seen:
      seen.add(z)
      out.append(z)

  units = [zp] + [
    _synth_unit(zp, h) for h in _reachable_helpers(zp, helpers or [])
  ]
  for u in units:
    for rule in u.rules:
      if rule.action == ast.Action.REDIRECT:
        _add(rule.redirect_zone)
    if u.function is not None:
      _collect_redirect_zones_stmts(u.function.body, _add)
  return out


def _collect_redirect_zones_stmts(stmts, add) -> None:
  for s in stmts:
    if isinstance(s, ast.ActionStmt) and s.action == ast.Action.REDIRECT:
      add(s.redirect_zone)
    elif isinstance(s, ast.IfStmt):
      _collect_redirect_zones_stmts(s.body, add)
      for _, body in s.elif_branches:
        _collect_redirect_zones_stmts(body, add)
      if s.else_body is not None:
        _collect_redirect_zones_stmts(s.else_body, add)


def _program_uses_nat(
  zp: ast.ZoneProgram,
  helpers: list[ast.FunctionDef] | None = None,
) -> bool:
  """True iff `zp` contains any NAT rewrite action (Phase 5).

  `helpers` are the unit's top-level defs (v0.4 § 6.5), and they are
  not optional in a bundle: `emit_bundle` uses this to decide whether
  EVERY zone object carries the NAT machinery, because the reply to a
  translated flow arrives on a different zone from the one that
  translated it and de-NATs there. Asked without the helpers, a policy
  whose only `masquerade` lives in a `def` answered "no NAT in this
  bundle", the other zones' objects got no de-NAT pass, and the gateway
  was one-way — the failure `tests/system/return_path_probe.sh` exists
  for, reached the quiet way.

  Same shape as `_program_masquerades` and `bundle_needs_egress_tracker`
  above, and the third time this project has found one question asked
  two ways in two places. `_emit_zone_source` decides `nat_active` over
  the zone PLUS its reachable helpers; this must be asked the same way
  or the two disagree.
  """
  units = [zp] + [
    _synth_unit(zp, h) for h in _reachable_helpers(zp, helpers or [])
  ]
  for u in units:
    for rule in u.rules:
      if rule.action in ast.NAT_ACTIONS:
        return True
    if u.function is not None and _stmts_use_nat(u.function.body):
      return True
  return False


def _stmts_use_nat(stmts) -> bool:
  for s in stmts:
    if isinstance(s, ast.ActionStmt) and s.action in ast.NAT_ACTIONS:
      return True
    if isinstance(s, ast.IfStmt):
      if _stmts_use_nat(s.body):
        return True
      for _, body in s.elif_branches:
        if _stmts_use_nat(body):
          return True
      if s.else_body is not None and _stmts_use_nat(s.else_body):
        return True
  return False


def _program_masquerades(
  zp: ast.ZoneProgram,
  helpers: list[ast.FunctionDef] | None = None,
) -> bool:
  """True iff `zp` uses the `masquerade` action.

  Only `masquerade` derives its source from the runtime `fwl_nat_cfg`
  map (the WAN address the daemon programs); `snat`/`dnat` bake fixed
  addresses into the emitted C. The daemon reads this manifest flag to
  decide which zone's fwl_nat_cfg to seed, so a non-masquerading zone
  that merely carries the shared de-NAT machinery is not mistaken for a
  masquerade source.

  `helpers` are the unit's top-level defs (v0.4 § 6.5). A `masquerade`
  reached only through a helper is still a masquerade, and the flag is
  what makes the daemon program an address at all — miss it and the
  action compiles, loads, and silently no-ops. Scanned over the same
  reachable set `_emit_zone_source` emits into the object, so the
  manifest cannot disagree with the code.
  """
  units = [zp] + [
    _synth_unit(zp, h) for h in _reachable_helpers(zp, helpers or [])
  ]
  for u in units:
    for rule in u.rules:
      if rule.action == ast.Action.MASQUERADE:
        return True
    if u.function is not None and _stmts_masquerade(u.function.body):
      return True
  return False


def _stmts_masquerade(stmts) -> bool:
  for s in stmts:
    if isinstance(s, ast.ActionStmt) and s.action == ast.Action.MASQUERADE:
      return True
    if isinstance(s, ast.IfStmt):
      if _stmts_masquerade(s.body):
        return True
      for _, body in s.elif_branches:
        if _stmts_masquerade(body):
          return True
      if s.else_body is not None and _stmts_masquerade(s.else_body):
        return True
  return False


def _emit_nat_call(action: ast.Action, nat_addr, nat_port) -> str:
  """C side-effect statement for one NAT rewrite action.

  `nat_addr` is the dotted-quad-as-int (big-endian) the parser produced;
  `bpf_htonl` converts it to the __be32 the packet carries. masquerade
  takes the source from the runtime `fwl_nat_cfg` map instead.

  A NAT action is non-terminal — it rewrites and falls through to the
  next rule — with ONE exception: a rewrite the helper could not claim a
  reply mapping for terminates the packet with XDP_DROP. Translating
  without a mapping is what makes a reply arrive at the firewall's own
  address (a full table, l11_02) or in another guest's socket (a port
  collision, l11_01), and both were silent. A drop is visible, is
  counted in `fwl_nat_stats`, and is the only outcome that cannot
  misdeliver somebody else's payload.
  """
  if action == ast.Action.MASQUERADE:
    call = "fwl_masquerade(ctx)"
  elif action == ast.Action.SNAT:
    call = f"fwl_snat_egress(ctx, bpf_htonl({nat_addr & 0xffffffff}U))"
  else:
    call = (f"fwl_dnat_ingress(ctx, bpf_htonl({nat_addr & 0xffffffff}U), "
            f"bpf_htons({nat_port}))")
  return f"if ({call} < 0) return XDP_DROP;"


def _emit_devmaps(zones: list[str], pinned: bool) -> str:
  """Emit one BPF_MAP_TYPE_DEVMAP per redirect-destination zone.

  The daemon populates each devmap at load time with the destination
  zone's interface ifindexes, in slots 0..n-1. `fwl_redirect_<zone>`
  redirects a routed frame to the slot whose ifindex the FIB chose, and
  a bridged one to slot 0 (one interface) or to every slot but the
  ingress (several) — v0.4 § 6.3.

  A devmap is NEVER pinned, in a bundle or out of one — `_MAP_KINDS`
  classifies it PRIVATE for that reason and `_check_map_scopes`
  enforces it. Every zone object that redirects to `<dest>` declares
  `fwl_devmap_<dest>`, so pinning by name made the SECOND such object
  fail to load: the kernel forces BPF_F_RDONLY_PROG in dev_map_alloc
  and libbpf's pin-reuse check compares that against the declared
  map_flags of 0. `fd` fills each object's own copy from the manifest
  (`FindMap(obj, "fwl_devmap_" + dest)` in the per-zone load loop), so
  the copies agree without ever being one map.

  `pinned` therefore governs only `_ROUTE_DECL`, the bundle-wide
  routing tally emitted alongside them, which IS shared.
  """
  blocks: list[str] = []
  for z in zones:
    blocks.append(f"""\
struct {{
  __uint(type, BPF_MAP_TYPE_DEVMAP);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, 64);
}} fwl_devmap_{z} SEC(".maps");
""")
  if blocks:
    blocks.append(_maybe_pin(_ROUTE_DECL, pinned))
  return "\n".join(blocks)


def _emit_route_helpers(
  zones: list[str], iface_counts: dict[str, int] | None = None,
) -> str:
  """The routing helpers, plus one redirect function per destination.

  Emitted only when the object can redirect somewhere. Must follow the
  devmap declarations (each function names its own map) and precede any
  `static __noinline` helper body, since a helper may redirect too.

  `iface_counts` maps a zone to the number of interfaces it declares:
  how many devmap slots a route's egress is matched against, and
  whether a bridged frame has one interface to go to or several
  (`_bridge_flags`). A zone it does not name counts as one interface.
  """
  if not zones:
    return ""
  counts = iface_counts or {}
  return _ROUTE_HELPERS + "\n" + "\n".join(
    _ROUTE_ZONE_TEMPLATE.format(
      zone=z, nslots=max(1, counts.get(z, 1)),
      bridge_flags=_bridge_flags(counts.get(z, 1)),
    )
    for z in zones
  )


def zone_iface_counts(zones: list[ast.ZoneDecl]) -> dict[str, int]:
  """Map each declared zone to its interface count, refusing > 64.

  A devmap has `_DEVMAP_MAX_ENTRIES` slots. A destination zone with
  more interfaces than that cannot be written into one, and its excess
  interfaces would never receive a frame — so it is a compile error.
  Checked for every declared zone rather than only for redirect
  destinations: the declaration is the thing that is wrong.
  """
  counts: dict[str, int] = {}
  for z in zones:
    if len(z.interfaces) > _DEVMAP_MAX_ENTRIES:
      raise _codegen_error(
        f"zone {z.name!r} declares {len(z.interfaces)} interfaces and "
        f"a zone may have at most {_DEVMAP_MAX_ENTRIES}: a redirect "
        f"into it goes through a devmap of that many slots, and the "
        f"interfaces past the last slot would never receive a frame."
      )
    counts[z.name] = len(z.interfaces)
  return counts


def _walk_calls_in_stmts(stmts):
  """Yield every CallStmt name in a statement block (all branches)."""
  for s in stmts:
    if isinstance(s, ast.CallStmt):
      yield s.name
    elif isinstance(s, ast.IfStmt):
      yield from _walk_calls_in_stmts(s.body)
      for _cond, body in s.elif_branches:
        yield from _walk_calls_in_stmts(body)
      if s.else_body is not None:
        yield from _walk_calls_in_stmts(s.else_body)


def _reachable_helpers(
  zp: ast.ZoneProgram, helpers: list[ast.FunctionDef]
) -> list[ast.FunctionDef]:
  """Transitive closure of helper defs called from a zone's body (v0.4
  § 6.5).

  Returns the reachable helpers in dependency order (callee before
  caller), so a C prototype block is unnecessary for straight-line call
  chains — though the emitter emits prototypes anyway for safety. Only
  a Tier 2 body can host a CallStmt; a Tier 1 rule zone reaches none.
  """
  by_name = {h.name: h for h in helpers}
  order: list[ast.FunctionDef] = []
  seen: set[str] = set()

  def visit(name: str) -> None:
    if name in seen or name not in by_name:
      return
    seen.add(name)
    h = by_name[name]
    for callee in _walk_calls_in_stmts(h.body):
      visit(callee)
    order.append(h)

  if zp.function is not None:
    for callee in _walk_calls_in_stmts(zp.function.body):
      visit(callee)
  return order


def _synth_unit(zp: ast.ZoneProgram, func: ast.FunctionDef) -> ast.ZoneProgram:
  """Wrap a helper def as a ZoneProgram so per-unit collectors reuse."""
  return ast.ZoneProgram(hook=zp.hook, function=func)


def _allocate_counter_slots_units(
  units: list[ast.ZoneProgram],
) -> dict[str, int]:
  """Allocate counter slots across a zone body + its reachable helpers.

  Counters of the same name in the body and a helper share one slot
  (one per-CPU map per zone object). The reserved rate-limit overflow
  slot stays last, after every user counter from every unit.
  """
  slots: dict[str, int] = {}
  uses_rl = False
  for u in units:
    for rule in u.rules:
      if rule.action == ast.Action.COUNT and rule.counter_name:
        if rule.counter_name not in slots:
          slots[rule.counter_name] = len(slots)
      for n in _walk(rule.condition):
        if isinstance(n, ast.CountCompare):
          name = n.call.counter_name
          if name not in slots:
            slots[name] = len(slots)
    if u.function is not None:
      _collect_tier2_counter_slots(u.function.body, slots)
    if _program_uses_rate_limit(u):
      uses_rl = True
  if uses_rl:
    slots[RATE_LIMIT_OVERFLOW_COUNTER] = len(slots)
  return slots


def _emit_helper_function(
  names: MapNames,
  func: ast.FunctionDef,
  counter_slots: dict[str, int],
  zp: ast.ZoneProgram,
  ct_create: str,
  zone_name: str | None,
  frag_rules: bool = False,
) -> str:
  """Emit one helper `def` as a `static __noinline` BPF function (v0.4
  § 6.5).

  The helper parses the frame independently (its own prelude, whose
  non-IP early-out returns FWL_CONTINUE so the caller keeps going),
  runs its Tier 2 body, and falls through to `return FWL_CONTINUE`. A
  terminal action inside the body emits `return XDP_...`, which the
  call site propagates.
  """
  synth = _synth_unit(zp, func)
  prelude = _emit_parse_prelude(synth, early_out="FWL_CONTINUE",
                                ct6=_tracks_v6(zp), frag_rules=frag_rules)
  body, _ = _emit_tier2_body(
    names, func, counter_slots, synth, ct_create, zone_name
  )
  return (
    f"static __noinline int fwl_helper_{func.name}"
    f"(struct xdp_md *ctx) {{\n"
    f"{prelude}{body}  return FWL_CONTINUE;\n"
    f"}}\n"
  )


def bundle_uses_nat(program: ast.Program) -> bool:
  """Whether any zone of the unit translates (helpers included): then
  every zone program of its bundle carries the NAT map and the reverse
  translation (`emit_bundle`)."""
  return any(_program_uses_nat(zp, program.helpers)
             for zp in program.programs)


def emit(program: ast.Program, *, split: bool | None = None,
         force_nat: bool = False, unit: ast.Program | None = None) -> str:
  """Emit BPF C source for the first @xdp block of `program`.

  This is the single-object entry point used by `fwl compile -o` and
  by the test runner's BPF oracle (one zone program per object,
  maps defined inline, no bpffs pinning). For a multi-zone bundle with
  bpffs-pinned shared maps, see `emit_bundle`.

  `split` (v0.4 § 6.6): None lets the estimator decide; True/False force
  a tail-call pipeline / single program. The pipeline_equivalence
  harness emits the same program both ways and checks identical
  behavior.

  `force_nat` gives the object the NAT map and the reverse translation
  whether or not its own block translates, as `emit_bundle` gives every
  zone of a unit that translates anywhere: what a sequence that crosses
  zones needs to load each zone as `fd` would.

  `unit` is the whole unit `program`'s block was taken from, whose
  Layer 7 parks decide what the object carries for them (the
  server-facing check of a zone whose other hook holds flows); None
  reads them from `program` itself.
  """
  unit = unit if unit is not None else program
  _check_zone_ids(program)
  check_learned_name_collisions(program)
  return _emit_zone_source(
    program.programs[0], pinned_shared=False, helpers=program.helpers,
    split=split, tables=table_decls_by_name(program), force_nat=force_nat,
    iface_counts=zone_iface_counts(program.zones),
    endpoints=program.endpoints,
    policy_id=drop_abi.policy_id(program.source_sha256),
    zones=program.zones,
    l7_reply=bundle_holds_l7(unit),
    l7_tc_holders=tc_holding_zones(unit),
    l7_tc_out_holders=tc_out_holding_zones(unit),
    l7_udp=l7park.holds_udp(unit),
    l7_stamp=l7ruleset.stamp(unit),
  )


def _emit_zone_source(
  zp: ast.ZoneProgram, *, pinned_shared: bool, force_nat: bool = False,
  helpers: list[ast.FunctionDef] | None = None,
  split: bool | None = None,
  tables: dict[str, ast.TableDecl] | None = None,
  iface_counts: dict[str, int] | None = None,
  endpoints: list[ast.EndpointsDecl] | None = None,
  policy_id: int = 0,
  accel: bool = False,
  zones: list[ast.ZoneDecl] | None = None,
  l7_reply: bool = False,
  l7_udp: bool = False,
  l7_tc_holders: frozenset = frozenset(),
  l7_tc_out_holders: frozenset = frozenset(),
  l7_stamp: int = 0,
) -> str:
  """Emit one zone's complete BPF C source.

  `zones` are the unit's `zone` declarations, for what an XDP block's
  zone asks of its program (`drop_events`, `stats`), as `endpoints` are
  for a tc block's.

  `accel` (FWL_V04_SPEC.md § XDP NodePort) asks for the source of a
  `@tc_ingress` block as `accel.emit_object` builds the zone's XDP
  object from it: the same text, in XDP vocabulary (not retargeted),
  with the zone's egress Services reverse and masquerade beside it,
  returned with the `MapNames` it issued. A split block raises: its
  stages are tail calls of tc programs.

  `policy_id` is `drop_abi.policy_id` of the unit's source text, which
  a drop-recording object stamps into every record. `l7_stamp` is the
  unit's `l7ruleset.stamp`, which a park writes into every copy event.

  `zp` is a single @xdp block. `pinned_shared` controls whether the
  bpffs-backed maps carry LIBBPF_PIN_BY_NAME (v0.4 § 6.2), and is true
  exactly for a bundle. Pinning alone does NOT make a map
  bundle-shared: the NAME decides that, and the name comes from
  `MapNames`, which gives every map classified PRIVATE in `_MAP_KINDS`
  a per-zone name so it pins to its own kernel map. Only the maps
  classified SHARED — bundle-global by construction — resolve to one
  kernel map across every zone program. Before returning, the source
  is checked against the registry (`_check_map_scopes`), so a map
  nobody classified fails the compile instead of quietly sharing.

  `helpers` are the unit's top-level helper defs (v0.4 § 6.5); the ones
  this zone reaches via CallStmt are emitted into this object as
  `static __noinline` functions, and the shared-map / counter analysis
  spans the zone body plus those reachable helpers.

  `split` (v0.4 § 6.6): None lets the estimator decide; True forces a
  tail-call pipeline (used by the pipeline_equivalence harness); False
  forces a single program. When the plan splits, the object holds N
  `fwl_stage_i` programs chained through a prog_array + per-CPU scratch
  map instead of one `fwl_prog`.

  `tables` are the unit's `table` declarations keyed by name
  (TABLES.md). They are a property of the unit rather than of a zone
  — a table is named once and every zone means the same set — so they
  arrive here from the caller rather than off `zp`.

  `iface_counts` is `zone_iface_counts(program.zones)`: how many
  interfaces each redirect destination declares (`_emit_route_helpers`).

  `endpoints` are the unit's endpoints declarations (IV-A3): a tc
  object's redirects are deliveries into them, and how each is
  delivered depends on the destination's own hooks.

  `l7_reply`: some block of the unit holds flows for f-l7
  (`bundle_holds_l7`), so this `@xdp` object checks every segment
  against the held flows' entries, as the server-facing side of the
  park (`l7park.py`). A block with its own `l7_park` holds flows too.
  A `@tc_egress` object of such a bundle skips its policy for a packet
  carrying f-l7's mark (milestone 5), and the one of a zone in
  `l7_tc_holders` (`tc_holding_zones`: its @tc_ingress block holds
  flows) runs the server-facing check, as does the @tc_ingress object of
  a zone in `l7_tc_out_holders` (`tc_out_holding_zones`: its @tc_egress
  block holds the box's own flows). `l7_udp`: some `@xdp` block of
  the unit holds UDP (QUIC; `l7park.holds_udp`), so the park and the
  server-facing check of this object read UDP too.

  Tier 1: prelude + per-rule blocks + final return.
  Tier 2: prelude + locals declaration + statement-by-statement body.
  """
  zone_name = zp.zone_name
  # IV-A4: which program kind this object is. Everything below writes
  # XDP vocabulary; `_retarget` rewrites it for a tc object at the end.
  target = target_for(zp)
  # A PRIVATE map's name carries the zone only in a bundle; a
  # single-object emission pins nothing, so base names are unambiguous
  # there and the test runner's BPF oracle can address them. The
  # qualifier is the object's unit name, which for an XDP block is the
  # zone and for a tc block the zone and its hook: an endpoints zone has
  # two objects, and each one's counters are its own.
  names = MapNames(zp.unit_name if pinned_shared else None)
  # § Handoff: a handoff zone's one object is fixed, whatever its block.
  hand = next((e for e in (endpoints or ())
               if target.is_tc and e.name == zone_name and e.is_handoff
               and not e.l3_rules),
              None)
  # § L3 devices: a zone of rules on a device with no link layer.
  l3_zone = next((e for e in (endpoints or ())
                  if target.is_tc and e.name == zone_name and e.is_l3
                  and e.l3_rules), None)
  if hand is not None:
    hand_target = next(t for t in endpoints if t.name == hand.handoff)
    return _emit_handoff_source(zp, hand, hand_target, pinned_shared,
                                names)
  if split is False:
    plan = splitter.SplitPlan(
      split=False, stages=(), estimate=splitter.estimate(zp),
      reason="forced single",
    )
  else:
    plan = splitter.plan(zp, force_split=(split is True))
  # Three refusals, in the order an operator meets them.
  #
  # First: one rule that is too big for any stage. A rule is the unit
  # the splitter cuts in, so there is no smaller piece to make. The way
  # to get here is a long inline list -- `pkt.src_ip in [a/24, b/24,
  # ...]` becomes one `||` chain -- and without this check it arrives
  # as `error in backend: Branch target out of insn range` from clang,
  # which names neither the rule nor the list nor anything an operator
  # can act on. Measured: 9,000 inline /24s assemble and 10,000 do not.
  oversized = splitter.oversized_rule(zp)
  if oversized is not None:
    index, cost = oversized
    rule = zp.rules[index]
    entries = splitter.rule_list_entries(rule)
    line = getattr(getattr(rule, "span", None), "line", None)
    where = f" (line {line})" if line else ""
    detail = (
      f"It expands an inline list of {entries} entries into a single "
      f"`||` chain, and a chain inside one rule cannot be split across "
      f"stages. "
      if entries else
      "")
    raise _codegen_error(
      f"zone {zone_name!r}: rule {index + 1}{where} is too large for "
      f"one pipeline stage -- about {cost} instructions against a "
      f"budget of {splitter.STAGE_INSTR_BUDGET}. {detail}"
      f"The limit underneath is LLVM's signed 16-bit branch offset, "
      f"which stops at {splitter.LLVM_BRANCH_RANGE_INSTR} instructions "
      f"and would otherwise report this as an internal backend crash. "
      f"Split the list across several rules, or hold it in a table: a "
      f"prefix table of 50,000 entries costs 227 instructions and does "
      f"not grow with what is in it."
    )

  # Second: more rules than any arrangement of them is known to load.
  # Not a stage-count arithmetic -- the verifier's jump-sequence limit,
  # measured on the rig at 10,000 rules ("the sequence of 8193 jumps is
  # too complex") with the million-instruction limit still four fifths
  # unused.
  if len(zp.rules) > splitter.MAX_TIER1_RULES:
    raise _codegen_error(
      f"zone {zone_name!r} has {len(zp.rules)} rules and the ceiling "
      f"is {splitter.MAX_TIER1_RULES}. Past it the kernel's verifier "
      f"refuses the program -- `BPF_COMPLEXITY_LIMIT_JMP_SEQ` is "
      f"{splitter.JMP_SEQ_LIMIT} explored jumps, and a rule of a few "
      f"terms costs about one -- so there is no way to arrange this "
      f"policy that loads. Split it across zones, or express the bulk "
      f"of it as a data structure rather than as rules: a table of "
      f"50,000 prefixes is one lookup, 227 instructions, and 99% of "
      f"line rate, where 2,000 rules is 12%."
    )

  # Third: a chain the kernel will not follow is not a program. Past
  # `MAX_TAIL_CALL_CNT` the last stages never run, which for a Tier 1
  # policy means the terminal verdict never runs, which means the box
  # forwards nothing and reports healthy. The rule ceiling above now
  # keeps an automatic split to about nine stages, so this is reachable
  # only through manual `chain` markers -- which is exactly why it stays.
  if plan.split and plan.n_stages > splitter.MAX_STAGES:
    raise _codegen_error(
      f"zone {zone_name!r} needs {plan.n_stages} pipeline stages and "
      f"the kernel will only follow {splitter.MAX_STAGES}. Past that "
      f"limit `bpf_tail_call` stops happening and the stages holding "
      f"the final verdict never run -- the policy would load, report "
      f"attached, and enforce nothing. This zone has "
      f"{len(zp.rules)} rules and "
      f"{len(getattr(zp, 'chain_boundaries', ()))} manual `chain` "
      f"boundaries; each `chain` is a stage the splitter may not merge "
      f"away. Remove some of them, or split the policy across zones."
    )
  park = getattr(zp, "l7_park", None)
  if park is not None:
    # Milestone 1 of LAYER7_PHASE1.md: the park in a single XDP
    # program of rules; milestone 5 at an endpoints zone's @tc_ingress.
    # Tier 2 and split pipelines come with the milestones that give
    # them a reason to.
    if accel:
      raise _codegen_error(
        f"zone {zone_name!r}: the Layer 7 park is built for @xdp and "
        f"tc blocks only so far, not an XDP NodePort object")
    if zp.function is not None:
      raise _codegen_error(
        f"zone {zone_name!r}: the Layer 7 park is built for blocks of "
        f"rules only so far, not a `def` body")
    if plan.split:
      raise _codegen_error(
        f"zone {zone_name!r}: the Layer 7 park cannot yet sit in a "
        f"split pipeline; the policy needs {plan.n_stages} stages")
    if not 0 <= park.position <= len(zp.rules):
      raise _codegen_error(
        f"zone {zone_name!r}: the Layer 7 park is at rule "
        f"{park.position} of {len(zp.rules)}")
  l7_active = park is not None or (l7_reply and not target.is_tc)
  # A @tc_egress object of a bundle that holds flows: f-l7's mark skips
  # its policy; and the server-facing check, where its zone holds them.
  l7_egress = (l7_reply and target.is_tc
               and zp.hook.kind == ast.HOOK_TC_EGRESS and not accel)
  l7_egress_reply = l7_egress and zone_name in l7_tc_holders
  # A @tc_ingress object of a zone whose @tc_egress block holds the
  # box's own flows: the server-facing check, where the servers'
  # replies to the box arrive.
  l7_ingress_reply = (l7_reply and target.is_tc and park is None
                      and zp.hook.kind == ast.HOOK_TC_INGRESS
                      and zone_name in l7_tc_out_holders and not accel)
  l7_out = l7park.out_park(zp)
  reachable = _reachable_helpers(zp, helpers or [])
  # The zone body plus every helper it reaches, each wrapped as a unit
  # so the per-unit collectors (conntrack/NAT/log/rate-limit/counters)
  # account for helper usage — the maps are declared once, shared by the
  # body and its `static __noinline` helper functions.
  units = [zp] + [_synth_unit(zp, h) for h in reachable]
  prelude = _emit_parse_prelude(zp, frag_rules=target.is_tc)
  rl_maps = _emit_rl_maps(zp, names, pinned_shared)
  geoip_block = _emit_geoip_maps_and_helpers(zp, names)
  table_block = _emit_table_maps_and_helpers(
    units, names, tables or {}, pinned_shared
  )
  uses_ct = any(_program_uses_conntrack(u) for u in units)
  # Redirect targets from the zone body and any reachable helper (a
  # helper may `redirect to <zone>`), de-duplicated in first-seen order.
  redirect_zones: list[str] = []
  for u in units:
    for z in _collect_redirect_zones(u):
      if z not in redirect_zones:
        redirect_zones.append(z)
  # IV-A3: in a tc object every redirect is a delivery to an endpoints
  # zone, which has no devmap and no FIB lookup -- its own lookup, maps
  # and helpers instead.
  deliveries: list[str] = []
  if target.is_tc:
    deliveries, redirect_zones = redirect_zones, []
  devmaps = _emit_devmaps(redirect_zones, pinned_shared)
  route_helpers = _emit_route_helpers(redirect_zones, iface_counts)
  ep_decl, ep_helpers = _emit_endpoint_delivery(
    deliveries, endpoints or [], pinned_shared)
  # The address maps serve delivery and the source check alike; an
  # object that does either declares them once.
  guarded = target.is_tc and source_checked(zp, endpoints or [])
  # Masquerade / SNAT to a remote backend: the zone's own tc NAT, which
  # asks the address maps who is a local endpoint.
  masq_zone = next(
    (e for e in (endpoints or ())
     if target.is_tc and e.name == zone_name and e.translates_addresses),
    None)
  # Encapsulation: a tunnel device's zone, which asks the node map and,
  # encapsulating, the address maps who sent a packet.
  tun_zone = next(
    (e for e in (endpoints or ())
     if target.is_tc and e.name == zone_name and e.is_tunnel),
    None)
  # A handoff zone with blocks of its own hands off first, at its
  # @tc_ingress (§ L3 devices), with the fixed program's maps.
  l3_hand = (l3_zone is not None and l3_zone.is_handoff
             and zp.hook.kind == ast.HOOK_TC_INGRESS)
  ep_addr_decl = (_maybe_pin(_EP_ADDR_DECL, pinned_shared)
                  if (deliveries or guarded or masq_zone is not None
                      or tun_zone is not None or l3_hand)
                  else "")
  guard_decl = _maybe_pin(_EP_GUARD_DECL, pinned_shared) if guarded else ""
  # Drop events: only in a zone that asks, so every other object is
  # what it was before they existed.
  drop_rate = drop_events_rate(zp, endpoints or [], zones or [])
  drop_decl = (_maybe_pin(drop_abi.c_decl(drop_rate), pinned_shared)
               if drop_rate else "")
  # Verdict counters likewise. Not in the XDP NodePort object built
  # from this text (`accel`), which has its own tally.
  counted = (not accel
             and counts_verdicts(zp, endpoints or [], zones or []))
  # `reject`: the window of its answers, and the helper that builds
  # them. Only in an object that has one (the analyzer keeps it to
  # @xdp blocks).
  rejects = any(_unit_rejects(u) for u in units)
  reject_decl = reject_abi.c_decl(names.reject_rl()) if rejects else ""
  verdict_decl = ""
  if counted:
    verdict_decl = _maybe_pin(
      verdict_abi.c_decl(names.verdicts()), pinned_shared)
    if target.is_tc:
      verdict_decl = _TC_REDIRECT_DECL + verdict_decl
  # Flow records likewise, and with the zone's Services, the slot their
  # frontend lookup's key is built in (never pinned).
  flow_rate = flow_records_rate(zp, endpoints or []) if target.is_tc else 0
  flow_zone = next((e for e in (endpoints or ()) if e.name == zone_name),
                   None)
  flow_svc = (flow_rate and flow_zone is not None
              and flow_zone.services is not None)
  flow_decl = ""
  if flow_rate:
    flow_decl = _maybe_pin(
      flow_abi.c_decl(flow_rate, flow_zone.flow_sample), pinned_shared)
    if flow_svc:
      flow_decl += "\n" + flow_abi.KEY_DECL

  # Phase 5 NAT. Emit the maps + helpers when this program uses NAT, or
  # when forced (a bundle where some other zone does — so return traffic
  # de-NATs on whichever zone it arrives). The de-NAT pass runs before
  # any rule.
  nat_active = any(_program_uses_nat(u) for u in units) or force_nat
  # A tc object never carries NAT. The analyzer refuses NAT in a tc
  # block, and the bundle-wide de-NAT pass `force_nat` asks for is for
  # return traffic arriving on an XDP zone, which never reaches here.
  if target.is_tc:
    nat_active = False

  # A source-NAT action tracks the flow (fwl_snat_egress inserts the
  # post-NAT 5-tuple into conntrack so the reply reads `established`), so
  # the conntrack map + structs must be present whenever NAT helpers are
  # emitted — even in a program that never reads conntrack(pkt).state.
  conntrack_decl = (
    _maybe_pin(_CONNTRACK_DECL, pinned_shared)
    if (uses_ct or nat_active or masq_zone is not None or l7_active
        or l7_egress_reply or l7_ingress_reply)
    else ""
  )
  # The RELATED classifier is only referenced by the prelude's ct
  # block, so it follows `uses_ct` alone — a NAT-only program declares
  # the map (for the post-NAT insert) but never reads a state.
  if uses_ct:
    conntrack_decl += _CONNTRACK_HELPERS
  # IPv6 flows, in an object that parses IPv6 (`_tracks_v6`).
  ct6 = _tracks_v6(zp)
  if ct6:
    conntrack_decl += ("\n" + _maybe_pin(_CONNTRACK6_DECL, pinned_shared)
                       + _CONNTRACK6_HELPERS)
  elif masq_zone is not None and masq_zone.translates6:
    # The IPv6 tc NAT's anchor, in a zone whose rules track no IPv6.
    conntrack_decl += "\n" + _maybe_pin(_CONNTRACK6_DECL, pinned_shared)
  elif l7_active or l7_egress_reply or l7_ingress_reply:
    # The park holds IPv6 flows whatever the rules parse.
    conntrack_decl += "\n" + _maybe_pin(_CONNTRACK6_DECL, pinned_shared)
  # The per-flow record rides alongside the conntrack declaration
  # rather than inside it: the two are keyed the same way and mean
  # different things, and merging them would tie a policy feature to
  # a struct the daemon owns byte-for-byte in include/f/types.h.
  if any(_program_uses_flow(u) for u in units):
    conntrack_decl += "\n" + _maybe_pin(_FLOW_DECL, pinned_shared)
  ct_create = _emit_ct_create(
    ct6=ct6, hook=zp.hook.kind if target.is_tc else None) if uses_ct else ""
  # IP fragments: in a tc object whose rules read a transport field, a
  # first fragment is remembered by whatever admits it, as conntrack
  # state is created, for its datagram's later fragments.
  frag_reads = target.is_tc and any(_parses_transport(u) for u in units)
  if frag_reads:
    ct_create += FRAG_NOTE_CALL
  redirect_create = ct_create if deliveries else ""

  # The bundle-wide half (fwl_nat, fwl_nat_stats) and this zone's own
  # masquerade source, which is a per-zone fact and takes its name from
  # the registry through MapNames — see _NAT_CFG_DECL_TEMPLATE.
  nat_decl = ""
  nat_helpers = ""
  if nat_active:
    nat_cfg_name = names.nat_cfg()
    nat_decl = (
      _maybe_pin(_NAT_DECL, pinned_shared)
      + "\n"
      + _maybe_pin(
        _NAT_CFG_DECL_TEMPLATE.format(name=nat_cfg_name), pinned_shared
      )
    )
    nat_helpers = _NAT_HELPERS.replace("FWL_NAT_CFG_MAP", nat_cfg_name)
    # A rewrite before the park tells it what it found of the flow's
    # anchor (`l7park.fwl_l7_anchored`), defined with the park's helpers.
    if park is not None and not target.is_tc:
      nat_helpers = l7park.ANCHORED_DECL + nat_helpers
  nat_denat = "  fwl_nat_denat(ctx);\n" if nat_active else ""
  # The tc NAT shares the XDP NAT's table, tally and address slot.
  masq_helpers = ""
  if masq_zone is not None:
    nat_cfg_name = names.nat_cfg()
    nat6_cfg_name = names.nat6_cfg() if masq_zone.translates6 else ""
    masq_decl, masq_helpers = _emit_masquerade(
      masq_zone, zp.hook.kind, nat_cfg_name, nat6_cfg_name)
    nat_decl = (
      _maybe_pin(_NAT_DECL, pinned_shared)
      + "\n"
      + _maybe_pin(
        _NAT_CFG_DECL_TEMPLATE.format(name=nat_cfg_name), pinned_shared
      )
      + "\n"
      + _maybe_pin(masq_decl, pinned_shared)
    )
    if nat6_cfg_name:
      nat_decl += "\n" + _maybe_pin(
        _NAT6_CFG_DECL_TEMPLATE.format(name=nat6_cfg_name), pinned_shared)
    # The zone's objects both carry the tables it names, as both carry
    # its Services tables: the egress one reads them.
    for mref in (masq_zone.masquerade, masq_zone.masquerade6,
                 masq_zone.dsr):
      if (mref is not None
          and all(r.table_id != mref.table_id
                  for r in _collect_table_refs(units))):
        table_block += "\n" + _emit_fed_table(
          names.table(mref.table_id), mref.table_id,
          (tables or {})[mref.resolved], pinned_shared)

  # The tunnel's stats, its key helpers, and the node map in both of
  # the zone's objects; the stamp reader wherever a rule reads it.
  tun_decl = ""
  tun_helpers = ""
  if tun_zone is not None:
    tun_decl, tun_helpers = _emit_tunnel(tun_zone, zp.hook.kind)
    tun_decl = _maybe_pin(tun_decl, pinned_shared)
    for tref in tun_zone.tunnel_maps:
      if all(r.table_id != tref.table_id
             for r in _collect_table_refs(units)):
        table_block += "\n" + _emit_fed_table(
          names.table(tref.table_id), tref.table_id,
          (tables or {})[tref.resolved], pinned_shared)
  if target.is_tc and (tun_zone is not None or any(
      True for u in units for _ in analyzer.carried_reads(u))):
    tun_decl = _TUN_MARK_DECL + tun_decl

  counter_slots = _allocate_counter_slots_units(units)
  has_log = any(_program_uses_log(u) for u in units)

  log_decl = _maybe_pin(_LOG_EVENT_DECL, pinned_shared) if has_log else ""
  sampled = sum(
    1 for r in zp.rules
    if r.action == ast.Action.LOG
    and r.log_sample is not None and r.log_sample > 1
  )
  log_sample_decl = ""
  if sampled > 0:
    log_sample_decl = _maybe_pin(
      _LOG_SAMPLE_MAP_DECL_TEMPLATE.format(
        n_rules=len(zp.rules), name=names.log_sample()
      ),
      pinned_shared,
    )
  if counter_slots:
    counter_decl = _maybe_pin(
      _COUNTER_MAP_DECL_TEMPLATE.format(
        n_slots=max(len(counter_slots), 1), name=names.counters()
      ),
      pinned_shared,
    )
    counter_table = _emit_counter_table(counter_slots)
  else:
    counter_decl = ""
    counter_table = ""

  # v0.4 § 6.5: forward-declare every reachable helper (so any call
  # order compiles), then emit their definitions before the program(s).
  # The helpers come after nat_helpers because a NAT helper
  # (fwl_masquerade etc.) may be referenced from a helper body.
  helper_protos = "".join(
    f"static __noinline int fwl_helper_{h.name}(struct xdp_md *ctx);\n"
    for h in reachable
  )
  helper_defs = "".join(
    _emit_helper_function(
      names, h, counter_slots, zp, ct_create, zone_name,
      frag_rules=target.is_tc,
    )
    + "\n"
    for h in reachable
  )
  route_helpers += ep_helpers
  if guarded:
    route_helpers += _EP_GUARD_HELPERS
  if drop_rate:
    route_helpers += drop_abi.helper(
      zone_name, drop_abi.HOOKS[zp.hook.kind], policy_id)
  if counted:
    route_helpers += verdict_abi.helper(names.verdicts(), target.is_tc)
  if rejects:
    route_helpers += reject_abi.helpers(names.reject_rl())
  if flow_rate:
    route_helpers += flow_abi.helper(
      zone_name, flow_abi.HOOK_TC_INGRESS
      if zp.hook.kind == ast.HOOK_TC_INGRESS else flow_abi.HOOK_TC_EGRESS,
      policy_id,
      svc4=SVC_REV_MAP if flow_svc else "",
      svc6=(SVC6_REV_MAP if flow_svc and flow_zone.services6 is not None
            else ""))

  # Tier 2 bucket helpers come after the counter array they may tick
  # the overflow slot in, and before any body that calls them.
  rl_t2_block = _emit_rl_t2_maps_and_helpers(
    zp, names, counter_slots.get(RATE_LIMIT_OVERFLOW_COUNTER))

  # IV-A4: the tc object's own declarations, and the endpoint map when
  # this policy reads `pkt.endpoint`.
  tc_decl = ""
  tc_pull = ""
  endpoint_decl = ""
  if target.is_tc:
    tc_decl = _TC_DECL
    tc_pull = "  fwl_tc_linearize(ctx);\n"
    if guarded:
      tc_pull += _EP_GUARD_CALL
    if any(True for u in units for _ in analyzer.endpoint_reads(u)):
      endpoint_decl = _maybe_pin(
        _ENDPOINT_DECL_TEMPLATE.format(
          name=names.qualified(ENDPOINT_MAP), max=ENDPOINT_MAP_MAX,
          miss=ast.IDENT_MISS),
        pinned_shared,
      )

  # Services: the frontend, backend and selection maps and the flow
  # maps, and the translation that runs before the prelude (ingress) or
  # behind every pass (egress).
  svc_zone = next(
    (e for e in (endpoints or ())
     if target.is_tc and e.name == zone_name and e.services is not None),
    None)
  svc_decl = ""
  # A reply to a translated flow is translated back before the Services
  # translation reads it.
  if masq_zone is not None and zp.hook.kind == ast.HOOK_TC_INGRESS:
    tc_pull += _MASQ_IN_CALL
    if masq_zone.translates6:
      tc_pull += _MASQ6_IN_CALL
  if tun_zone is not None and zp.hook.kind == ast.HOOK_TC_INGRESS:
    if l7_ingress_reply:
      tc_pull += _TUN_RST_CALL
    tc_pull += _TUN_IN_CALL
  svc6 = svc_zone is not None and svc_zone.services6 is not None
  # IP fragments: every parse of either translation reads through them.
  frag_decl = ""
  if (svc_zone is not None or masq_zone is not None or frag_reads
      or l3_hand):
    frag_decl = _maybe_pin(_FRAG_DECL, pinned_shared)
    route_helpers += _FRAG_HELPERS
  if frag_reads:
    route_helpers += _FRAG_RULES_HELPERS
  if l3_hand:
    hand_target = next(t for t in endpoints if t.name == l3_zone.handoff)
    hand6 = hand_target.translates6
    hand_id = log_abi.zone_id(hand_target.name)
    frag_decl += (_maybe_pin(_NAT_DECL, pinned_shared) + "\n"
                  + (_maybe_pin(_MASQ6_DECL, pinned_shared) + "\n"
                     if hand6 else "")
                  + _maybe_pin(_HANDOFF_DECL, pinned_shared))
    route_helpers += (
      _HANDOFF_HELPERS_TEMPLATE.format(zone_id=hand_id,
                                       failed="TC_ACT_SHOT")
      + (_HANDOFF6_HELPERS_TEMPLATE.format(zone_id=hand_id)
         if hand6 else "")
      + _L3_HANDOFF_DISPATCH.format(
        v6=("  if (ctx->protocol == bpf_htons(ETH_P_IPV6)) "
            "return fwl_handoff6(ctx);\n" if hand6 else "")))
    tc_pull += _L3_HANDOFF_CALL
  if svc_zone is not None:
    svc_decl, svc_helpers = _emit_services(
      svc_zone, tables or {}, zp.hook.kind, pinned_shared, uses_ct, accel)
    route_helpers += svc_helpers
    if zp.hook.kind == ast.HOOK_TC_INGRESS:
      tc_pull += (DSR_XLATE_CALL if svc_zone.dsr is not None
                  else SVC_XLATE_CALL)
    # IPv6 Services: their own maps and translation, after IPv4's (whose
    # helpers they use), only when the zone names `services6`.
    if svc6:
      decl6, helpers6 = _emit_services6(
        svc_zone, tables or {}, zp.hook.kind, pinned_shared, ct6, accel)
      svc_decl += decl6
      route_helpers += helpers6
      if zp.hook.kind == ast.HOOK_TC_INGRESS:
        tc_pull += SVC6_XLATE_CALL
  route_helpers += masq_helpers
  route_helpers += tun_helpers
  if accel:
    # What the zone's @tc_egress (`allow` alone) does to a packet the
    # ingress code sends back out of the uplink: the Services reverse,
    # then the masquerade. The XDP object runs it after a send, as the
    # egress hook a tc redirect passes through would.
    if svc_zone is not None:
      route_helpers += _SVC_OUT_TEMPLATE.format(
        **_svc_format(svc_zone, tables or {}, uses_ct, accel=True))
    if masq_zone is not None and masq_zone.masquerade is not None:
      route_helpers += _MASQ_OUT_TEMPLATE.format(
        zone_id=log_abi.zone_id(masq_zone.name),
        table_id=masq_zone.masquerade.table_id)
  svc_egress = (svc_zone is not None
                and zp.hook.kind == ast.HOOK_TC_EGRESS)
  # Where every pass of the body goes: the Services reverse, then the
  # masquerade (@tc_egress); the send to a remote backend (@tc_ingress).
  route_out = None
  if svc_egress:
    route_out = _route_through_svc_out46 if svc6 else _route_through_svc_out
  svc_out_fn = "fwl_svc_out46" if svc6 else "fwl_svc_out"
  if masq_zone is not None:
    svc_call = (f"  int r = {svc_out_fn}(ctx);\n"
                "  if (r != XDP_PASS) return r;\n" if svc_egress else "")
    if (zp.hook.kind == ast.HOOK_TC_EGRESS
        and masq_zone.masquerade6 is not None):
      route_helpers += _ZONE_OUT46_TEMPLATE.format(
        svc=svc_call,
        v4=("  int m = fwl_masq_out(ctx);\n"
            "  if (m != XDP_PASS) return m;\n"
            if masq_zone.masquerade is not None else ""))
      route_out = _route_through_zone_out
    elif zp.hook.kind == ast.HOOK_TC_EGRESS and masq_zone.masquerade:
      route_helpers += _ZONE_OUT_TEMPLATE.format(svc=svc_call)
      route_out = _route_through_zone_out
    elif (zp.hook.kind == ast.HOOK_TC_INGRESS
          and masq_zone.snat_remote):
      route_out = _route_through_svc_remote
  if tun_zone is not None and zp.hook.kind == ast.HOOK_TC_EGRESS:
    route_out = _route_through_tun_out
    # A frame the prelude does not parse as IP leaves early; it must
    # meet the key too, which refuses it, rather than reach a device
    # that drops it uncounted.
    prelude = _route_through_tun_out(prelude)

  maps_block = (
    f"{log_decl}{log_sample_decl}{counter_decl}{rl_maps}{geoip_block}"
    f"{table_block}{conntrack_decl}{nat_decl}{devmaps}{rl_t2_block}"
    f"{endpoint_decl}{ep_addr_decl}{ep_decl}{guard_decl}{frag_decl}"
    f"{svc_decl}{tun_decl}{drop_decl}{flow_decl}{verdict_decl}"
    f"{reject_decl}"
  )
  # The Layer 7 park: its maps, its helpers (after every map they
  # read), the check before the rules and the park among them.
  l7_pre = ""
  # An endpoints zone's park that records the way in of its flows, for
  # f-l7's packet socket (`l7park.tc_records_links`).
  l7_link = target.is_tc and l7park.tc_records_links(zp, endpoints or [])
  if l7_active or l7_egress_reply or l7_ingress_reply:
    maps_block += _maybe_pin(l7park.shared_decls(target.is_tc),
                             pinned_shared)
    # A Fast Open SYN's redirect says where it goes before it goes, so
    # the tc companion can send it there once the data is off. A tc
    # park strips the SYN itself (`l7park.TC_HELPERS`).
    if park is not None and not target.is_tc:
      route_helpers = l7park.note_redirects(route_helpers)
    route_helpers = (l7park.early(target.is_tc, l7_udp, l7_stamp) + "\n"
                     + _l7_cgroups_helper(zp) + route_helpers
                     + l7park.late(target.is_tc, l7_link, l7_out,
                                   l3=l3_zone is not None))
    hold = (_emit_condition(park.hold, counter_slots, zone_name,
                            counters=names.counters())
            if park is not None else None)
    if l7_active:
      l7_pre = l7park.pre_call(hold)
  elif l7_egress:
    maps_block += _maybe_pin(l7park.CFG_DECL, pinned_shared)
    route_helpers = l7park.EGRESS_DECL + route_helpers
  if l7_egress:
    route_helpers += l7park.EGRESS_HELPER
    # Before the prelude, whose own early ends would otherwise judge
    # the packet; through the hook's translation, as every pass.
    l7_skip = l7park.EGRESS_SKIP
    if tun_zone is not None:
      # A frame f-l7 sent into the tunnel's device by its packet socket
      # carries the link guard's bit, and the device's envelope keeps
      # the mark: the guard at the uplink would read the envelope as
      # one of f-l7's frames, find no link of its tuple, and refuse it
      # (`no_link`). The guard at this device has let the frame by;
      # the bit goes before the key.
      l7_skip = l7_skip.replace(
        "return XDP_PASS;", "{\n    fwl_tun_unlink(ctx);\n"
        "    return XDP_PASS;\n  }")
      route_helpers += _TUN_UNLINK_HELPER
    if route_out is not None:
      l7_skip = route_out(l7_skip)
    tc_pull += l7_skip
    if l7_egress_reply:
      tc_pull += l7park.EGRESS_REPLY
  if l7_ingress_reply:
    if l3_zone is not None:
      tc_pull += _L3_RST_CALL
      route_helpers += _OWN_RST_SEG_HELPER + _L3_RST_HELPER
    tc_pull += l7park.EGRESS_REPLY
    if tun_zone is not None:
      route_helpers += _OWN_RST_SEG_HELPER + _TUN_RST_HELPER
  # `pkt.to_box`: the box's own addresses, the park's maps (declared
  # above where the object has the park's), and the lookup.
  if any(reads_to_box(u) for u in units):
    if not (l7_active or l7_egress_reply or l7_ingress_reply):
      maps_block += (_maybe_pin(l7park.LOCAL_DECL, pinned_shared)
                     + _maybe_pin(l7park.LOCAL6_DECL, pinned_shared))
    route_helpers += TO_BOX_HELPER

  if plan.split and accel:
    raise _codegen_error(
      f"zone {zone_name!r}: its @tc_ingress block is split into a "
      f"tail-call pipeline, and the XDP object cannot follow tc stages")
  if plan.split:
    # v0.4 § 6.6: N-program tail-call pipeline in one object.
    programs = _emit_split_programs(
      names, zp, plan, counter_slots, ct_create, zone_name,
      tc_pull + prelude + l7_pre, nat_denat, redirect_create,
      drop_events=bool(drop_rate), flow_records=bool(flow_rate),
    )
    if route_out is not None:
      programs = route_out(programs)
    if counted:
      programs = _count_verdicts(programs)
    if rejects:
      programs = _answer_rejects(programs)
    scratch_struct = _emit_scratch_struct(zp)
    # The scratch + prog_array are object-private transients (per-packet
    # per-CPU metadata; this zone's own stage table). They must NOT pin
    # by name — pinning would collide two split zones onto one kernel
    # map in a bundle, cross-wiring their pipelines. Each zone object
    # keeps its own unpinned copy. `_MAP_KINDS` classifies both PRIVATE
    # with no zone-qualified name, and `_check_map_scopes` fails the
    # compile if either ever acquires LIBBPF_PIN_BY_NAME.
    scratch_map = _SCRATCH_MAP_DECL_TEMPLATE.format(
      name=names.qualified("fwl_scratch")
    )
    prog_array = _PROG_ARRAY_DECL_TEMPLATE.format(
      n=plan.n_stages, name=names.qualified("fwl_stages")
    )
    # The walks every prelude, the XDP NAT and the park read through
    # (`parse_through.py`), ahead of every helper that calls them.
    pt_helpers = pt.helpers_for(
      nat_helpers + route_helpers + helper_defs + programs,
      l3=l3_zone is not None)
    src = f"""{_HEADER}{tc_decl}
{scratch_struct}
{maps_block}{scratch_map}{prog_array}
{pt_helpers}{nat_helpers}{route_helpers}
{helper_protos}{helper_defs}{programs}
char _license[] SEC("license") = "GPL";
{counter_table}"""
    src = _retarget(src, target, zone_name)
    if l3_zone is not None:
      src = _l3_rewrite(src, zone_name)
    _check_map_scopes(src, names)
    return src

  if zp.function is not None:
    body, _ = _emit_tier2_body(
      names, zp.function, counter_slots, zp, ct_create, zone_name,
      redirect_create,
    )
    # Tier 2 fall-through is an implicit XDP_PASS (no rule "allowed"
    # the packet), so it does not create conntrack state.
    final_stmt = "return XDP_PASS;"
  else:
    def rule_text(r: ast.Rule, i: int) -> str:
      return _record_events(
        _emit_rule(names, r, i, counter_slots, ct_create, zone_name,
                   redirect_create), i,
        bool(drop_rate) and _records_drops(r), bool(flow_rate))
    final_stmt = _record_events(_emit_final_stmt(zp, ct_create), None,
                                bool(drop_rate), bool(flow_rate))
    dispatching = park is not None and park.dispatch
    rules_text = [
      # An L7 rule is false for a packet the park does not hold: its
      # packet part is part of the hold predicate.
      "" if dispatching and i >= park.position
      and l7_rules.is_l7_rule(r) else rule_text(r, i)
      for i, r in enumerate(zp.rules)
    ]
    if dispatching:
      dispatch, pending, bypass_body, bypass_tag = _l7_dispatch(
        zp, park, names, counter_slots, ct_create, zone_name,
        redirect_create, rule_text, final_stmt)
      term = (_emit_condition(park.terminate, counter_slots, zone_name,
                              counters=names.counters())
              if park.terminate is not None else None)
      up = ""
      if term is not None and park.prewrite is not None:
        # `proxy to` below a source rewrite: terminated before it.
        rules_text, masq_src = _l7_prewrite(
          zp, park, rules_text, hold, term, counter_slots, zone_name,
          names)
        if masq_src:
          helper_defs += l7park.MASQ_SOURCE_HELPER.replace(
            "FWL_NAT_CFG_MAP", names.nat_cfg())
        term = None
        up = l7park.TERM_UP
      rules_text.insert(park.position, up + l7park.park_call(
        hold, log_abi.zone_id(zone_name), park.fail_open, dispatch,
        pending, tail=_l7_tail_pick(zp, park, counter_slots, zone_name,
                                    names), terminate=term, out=l7_out,
        bypass=bypass_body, bypass_tag=bypass_tag))
    elif park is not None:
      rules_text.insert(park.position, l7park.park_call(
        hold, log_abi.zone_id(zone_name), park.fail_open, out=l7_out))
    body = "".join(rules_text)
  if route_out is not None:
    body = route_out(body)
    final_stmt = route_out(final_stmt)

  program_text = f"""SEC("xdp")
int fwl_prog(struct xdp_md *ctx) {{
{tc_pull}{prelude}{l7_pre}{nat_denat}{body}  {final_stmt}
}}
"""
  if counted:
    program_text = _count_verdicts(program_text)
  if rejects:
    program_text = _answer_rejects(program_text)
  if park is not None:
    # Last: a Fast Open SYN the rules forwarded goes up to the tc
    # companion, after the counter and a reject have seen it.
    program_text = l7park.wrap(program_text, sealed=not target.is_tc,
                               injected=l7_link)
  pt_helpers = pt.helpers_for(
    nat_helpers + route_helpers + helper_defs + program_text,
    l3=l3_zone is not None)
  src = f"""{_HEADER}{tc_decl}
{maps_block}
{pt_helpers}{nat_helpers}{route_helpers}
{helper_protos}{helper_defs}{program_text}
char _license[] SEC("license") = "GPL";
{counter_table}"""
  if accel:
    # The XDP object's builder adds to this text and checks it against
    # the names this emission issued.
    return src, names
  src = _retarget(src, target, zone_name)
  if l3_zone is not None:
    src = _l3_rewrite(src, zone_name)
  _check_map_scopes(src, names)
  return src


# --- L3 devices: blocks of rules on a device with no link layer ------
#
# FWL_V04_SPEC.md § L3 devices. A zone whose endpoint is an L3 device
# (`l3 = on`, or a handoff zone with blocks of its own) is emitted as any
# endpoints zone's and then given what an L3 device needs: its packets
# start at the IP header, whose protocol the stack keeps in
# `skb->protocol`. The parse's one question of where L3 starts
# (`fwl_l3_of`) is answered from that (`parse_through.L3_OF_L3`), and the
# few places that read an untagged frame's Ethernet header directly (the
# prelude's EtherType and its test for an untagged frame, the fragment
# note) read the packet's protocol and its start instead
# (`_l3_rewrite`). The park's want_hop and reset are its L3 versions
# (`l7park.TC_HELPERS_OUT_L3`). What is left must read no Ethernet
# header: the rewrite fails the compile if one is.

# A handoff zone with blocks of its own: the fixed handoff first, then
# the rules (§ Handoff). A reply that cannot be handed is dropped: it is
# none of the rules' packets, and the stack would deliver it to no
# socket.
_L3_HANDOFF_DISPATCH = """\
static __always_inline int fwl_handoff(struct __sk_buff *ctx) {{
  if (ctx->protocol == bpf_htons(ETH_P_IP)) return fwl_handoff4(ctx);
{v6}  return TC_ACT_OK;
}}
"""

_L3_HANDOFF_CALL = (
  "  {\n"
  "    int _hand = fwl_handoff(ctx);\n"
  "    if (_hand != TC_ACT_OK) return _hand;\n"
  "  }\n"
)

# An L3 zone whose @tc_egress holds the box's own flows: the park's
# fail-closed RST to the box's socket is put into this device's ingress
# (`l7park._TC_L3_RESET`), as the server's own would arrive. It carries
# f-l7's mark, and nothing from the device does: WireGuard clears the
# mark of what it decrypts (and a TUN device's packets are new). It is a
# TCP RST, and only that is let by, before the server-facing check and
# the rules, which judged its flow once.
_L3_RST_HELPER = """\
static __always_inline int fwl_l3_own_rst(struct __sk_buff *ctx) {
  return fwl_l7_own_mark(ctx) && fwl_l7_rst_seg(ctx);
}
"""

_L3_RST_CALL = "  if (fwl_l3_own_rst(ctx)) return TC_ACT_OK;\n"

# The untagged frame's Ethernet header, as the emitted C reads it, and
# what an L3 device's packet reads instead: no header, the protocol the
# stack recorded. Every one of them is about an untagged frame (a tag
# is read through `fwl_l3_of`, and a VLAN field is refused there).
_L3_REWRITES = (
  ("struct ethhdr *eth = data;",
   "__u16 fwl_dev_proto = (__u16)ctx->protocol;"),
  ("  if ((void *)(eth + 1) > data_end) return 0;\n", ""),
  ("eth->h_proto", "fwl_dev_proto"),
  ("(void *)(eth + 1)", "data"),
)

_L3_LEFT = re.compile(r"\bstruct ethhdr\b|\beth->|\beth \+ 1\b|"
                      r"vlan_present|sizeof\(struct ethhdr\)")


def _l3_rewrite(src: str, zone: str) -> str:
  """`src`, a tc object of an L3 device's zone, reading the packet from
  its IP header (§ L3 devices). Raises a codegen error where anything
  that reads an Ethernet header is left: an object that read one at
  the wrong offset would judge every packet by the wrong bytes."""
  for old, new in _L3_REWRITES:
    src = src.replace(old, new)
  # The parks of the pods' zones, which an object holding no pod's flow
  # carries unused (`l7park.TC_HELPERS`: clang drops what is not
  # called), are the one place left that reads a frame's MACs.
  live = _strip_unused_static(src)
  # The handoff builds the frame it hands to the uplink, Ethernet
  # header and all (§ Handoff): it writes one, and reads none.
  live = _strip_function(live, "fwl_handoff_to")
  left = _L3_LEFT.search(live)
  if left is not None:
    line = live[:left.start()].count("\n") + 1
    raise _codegen_error(
      f"zone {zone!r} is an L3 device's, and its program still reads an "
      f"Ethernet header ({left.group(0)!r}, line {line} of the object): "
      f"nothing that reads one may run there")
  return src


_STATIC_FN_RE = re.compile(
  r"^static __always_inline [^\n(]*?\b(\w+)\(", re.MULTILINE)


def _strip_function(src: str, name: str) -> str:
  """`src` without the body of static function `name`."""
  m = re.search(rf"^static __always_inline [^\n(]*?\b{name}\(", src,
                re.MULTILINE)
  if m is None:
    return src
  end = src.find("\n}\n", m.start())
  return src if end < 0 else src[:m.start()] + src[end + 3:]


def _strip_unused_static(src: str) -> str:
  """`src` without the bodies of its `static __always_inline` functions
  that nothing live calls: what clang leaves out of the object. Live is
  what the rest of `src` (the programs, the global functions) calls,
  and what a live function calls."""
  spans = []
  for m in _STATIC_FN_RE.finditer(src):
    end = src.find("\n}\n", m.start())
    if end >= 0:
      spans.append((m.group(1), m.start(), end + 3))
  if not spans:
    return src
  names = sorted({re.escape(n) for n, _, _ in spans})
  ref = re.compile(r"\b(" + "|".join(names) + r")\(")
  rest, last = [], 0
  for _n, start, end in spans:
    rest.append(src[last:start])
    last = end
  rest.append(src[last:])
  calls = {}
  for name, start, end in spans:
    calls.setdefault(name, set()).update(
      c for c in ref.findall(src[start:end]) if c != name)
  live = set(ref.findall("".join(rest)))
  todo = list(live)
  while todo:
    for c in calls.get(todo.pop(), ()):
      if c not in live:
        live.add(c)
        todo.append(c)
  out, last = [], 0
  for name, start, end in spans:
    if name not in live:
      out.append(src[last:start])
      last = end
  out.append(src[last:])
  return "".join(out)


def _l7_prewrite(zp, park, rules_text, hold, term, counter_slots,
                 zone_name, names):
  """`proxy to` below a source rewrite (`ast.L7Park.prewrite`): the
  rules' text with the terminate step before the block's first
  rewrite (keeping the datapath tail's pick for a terminated SYN, as
  the park's terminate step does), and each rewrite from there to the
  park noting the source it would give a terminated flow instead of
  rewriting it (`l7park.noted_rewrite`); and whether a `masquerade` is
  among them (which reads the zone's address,
  `l7park.MASQ_SOURCE_HELPER`)."""
  out = list(rules_text)
  masq = False
  for i in range(park.prewrite, park.position):
    r = zp.rules[i]
    if r.action not in ast.NAT_ACTIONS:
      continue
    if r.action == ast.Action.MASQUERADE:
      source = l7park.MASQ_SOURCE
      masq = True
    else:
      source = f"bpf_htonl({r.nat_addr & 0xffffffff}U)"
    cond = (_emit_condition(r.condition, counter_slots, zone_name,
                            counters=names.counters())
            if r.condition is not None else None)
    out[i] = l7park.noted_rewrite(out[i], cond, source)
  out[park.prewrite] = l7park.term_wire_call(
    hold, term, log_abi.zone_id(zone_name), park.fail_open,
    tail=_l7_tail_pick(zp, park, counter_slots, zone_name, names)
  ) + out[park.prewrite]
  return out, masq


def _l7_tail_pick(zp, park, counter_slots, zone_name, names):
  """The datapath tail's pick as a C expression (`ast.L7Park.tail`): the
  entry of the first of its rules whose condition holds, the default's
  if none does, plus one, as the copy event's `tail` carries it; None
  for a block without a datapath tail."""
  if park.tail is None:
    return None
  out = f"{len(zp.rules) - park.position + 1}u"
  for i in range(len(zp.rules) - 1, park.tail - 1, -1):
    r = zp.rules[i]
    k = f"{i - park.position + 1}u"
    if r.condition is None:
      out = k
      continue
    cond = _emit_condition(r.condition, counter_slots, zone_name,
                           counters=names.counters())
    out = f"({cond}) ? {k} : {out}"
  return out


def _l7_dispatch(zp, park, names, counter_slots, ct_create, zone_name,
                 redirect_create, rule_text, final_stmt):
  """What a held flow's segment meets after the park lets it through
  (LAYER7_PHASE1.md finding 2): the action of the rule f-l7 decided it
  by, by `l7_rule` and the entry's tag beside it (`l7_released`, the
  park's label, FWL_V04_SPEC.md § Layer 7, "A decided flow across a
  reload"); and for an undecided flow's handshake, the rules from the
  park on with every L7 rule that forwards reduced to its packet part
  and every L7 rule that drops left out, so the handshake goes the
  first way the flow could be allowed. Both end in a return.

  Returns (dispatch, pending, the bypass entry's body or None, its
  tag): `dispatch` is (case labels, C body) per entry, each entry by
  its label with its tag and by its index alone (an entry an f-l7 from
  before the tags wrote).
  """
  dispatch = []
  tags = l7_rules.ruleset_tags(zp, park.position)
  bypass = None
  for k, (i, _action, _zone) in enumerate(
      l7_rules.ruleset_entries(zp, park.position)):
    if i is None:
      body = f"      {{\n        {final_stmt}\n      }}\n"
    elif zp.rules[i].action == ast.Action.PROXY:
      # A flow f-l7 hands to a proxy is terminated: its segments leave
      # at the park, and f-l7 writes no verdict naming this entry.
      body = "      return XDP_DROP;\n"
    else:
      bare = dataclasses.replace(zp.rules[i], condition=None, modifier=None)
      body = _emit_rule(names, bare, i, counter_slots, ct_create, zone_name,
                        redirect_create)
    # An entry no flow reaches has no tag (0): its index alone.
    tagged = [f"FWL_L7_LABEL({k}, 0x{tags[k]:04X})"] if tags[k] else []
    dispatch.append((tagged + [str(k)], body))
    if park.bypass == k:
      bypass = body
      tagged = ([f"FWL_L7_LABEL(FWL_L7_RULE_BYPASS, 0x{tags[k]:04X})"]
                if tags[k] else [])
      dispatch.append((tagged + ["FWL_L7_RULE_BYPASS"], body))
  pending = []
  for i, r in enumerate(zp.rules):
    if i < park.position:
      continue
    if not l7_rules.is_l7_rule(r):
      pending.append(rule_text(r, i))
      continue
    if r.action not in (ast.Action.ALLOW, ast.Action.REDIRECT):
      continue
    part = l7_rules.datapath_part(r.condition)
    cond = (None if not part else part[0] if len(part) == 1
            else ast.AndOp(operands=part, span=r.span))
    pending.append(rule_text(dataclasses.replace(r, condition=cond), i))
  pending.append(f"  {final_stmt}\n")
  bypass_tag = tags[park.bypass] if park.bypass is not None else 0
  return dispatch, "".join(pending), bypass, bypass_tag


def _emit_final_stmt(zp: ast.ZoneProgram, ct_create: str) -> str:
  """The default-action / fall-through return for a Tier 1 rule zone."""
  if zp.default is not None:
    ret = _TERMINAL_ACTION_TO_RETURN[zp.default.action]
    # An explicit `default allow` creates state like any allow; an
    # explicit `default drop` (or the implicit fall-through) does not.
    create = ct_create if zp.default.action == ast.Action.ALLOW else ""
    return f"{create}return {ret};"
  return "return XDP_PASS;"


# v0.4 § 6.6 pipeline maps. The scratch map is a single-entry per-CPU
# array holding the parsed-packet metadata the parse stage writes and
# every later stage reads — one entry per CPU keeps the tail-call chain
# (which stays on one CPU) race-free. The prog_array wires the stages;
# the daemon/runner populates it with each stage program's fd at load.
_SCRATCH_MAP_DECL_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct fwl_meta);
  __uint(max_entries, 1);
}} {name} SEC(".maps");
"""

_PROG_ARRAY_DECL_TEMPLATE = """\
struct {{
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(key_size, sizeof(__u32));
  __uint(value_size, sizeof(__u32));
  __uint(max_entries, {n});
}} {name} SEC(".maps");
"""


def _scratch_members(zp: ast.ZoneProgram) -> list[tuple[str, str]]:
  """The (C type, name) members of `struct fwl_meta` for a split zone.

  Mirrors exactly the local declarations `_emit_parse_prelude` makes
  for the same zone, so the parse stage packs each parsed local into
  the scratch struct and every policy stage unpacks it back into an
  identically-named local — the rule/statement emitters then run
  unchanged against those bare locals (v0.4 § 6.6).
  """
  fields = _referenced_fields(zp)
  # Keep the scratch struct in lockstep with the parse prelude: when the
  # zone body references no packet fields directly (e.g. a Tier 2 body
  # that only calls helpers, which re-parse from ctx themselves),
  # _emit_parse_prelude emits nothing, so there are no parsed locals to
  # pack — the scratch is empty too.
  if not fields:
    return []
  needs_l4 = _needs_l4(fields)
  needs_icmp = _needs_icmp(fields)
  needs_icmp6 = _needs_icmp6(fields)
  uses_ct = _program_uses_conntrack(zp)
  needs_vlan_id = ast.FIELD_VLAN_ID in fields
  needs_vlan_priority = ast.FIELD_VLAN_PRIORITY in fields
  needs_vlan = needs_vlan_id or needs_vlan_priority
  m: list[tuple[str, str]] = [("__u8", "proto"), ("__u8", "v4_ok")]
  if needs_l4:
    m.append(("__u8", "l4_ok"))
  if ast.FIELD_SRC_IP in fields:
    m.append(("__u32", "src_ip"))
  if ast.FIELD_DST_IP in fields:
    m.append(("__u32", "dst_ip"))
  m.append(("__u8", "v6_ok"))
  if ast.FIELD_SRC_IP6 in fields:
    m += [("__u64", "src_ip6_hi"), ("__u64", "src_ip6_lo")]
  if ast.FIELD_DST_IP6 in fields:
    m += [("__u64", "dst_ip6_hi"), ("__u64", "dst_ip6_lo")]
  if ast.FIELD_SRC_PORT in fields:
    m.append(("__u16", "src_port"))
  if ast.FIELD_DST_PORT in fields:
    m.append(("__u16", "dst_port"))
  for field_const, c_var, _bit in _TCP_FLAG_VARS:
    if field_const in fields:
      m.append(("__u8", c_var))
  if needs_icmp:
    m.append(("__u8", "icmp_ok"))
    if ast.FIELD_ICMP_TYPE in fields:
      m.append(("__u8", "icmp_type"))
    if ast.FIELD_ICMP_CODE in fields:
      m.append(("__u8", "icmp_code"))
  if needs_icmp6:
    m.append(("__u8", "icmp6_ok"))
    if ast.FIELD_ICMP6_TYPE in fields:
      m.append(("__u8", "icmp6_type"))
    if ast.FIELD_ICMP6_CODE in fields:
      m.append(("__u8", "icmp6_code"))
  if needs_vlan:
    m.append(("__u8", "vlan_ok"))
    if needs_vlan_id:
      m.append(("__u16", "vlan_id"))
    if needs_vlan_priority:
      m.append(("__u8", "vlan_priority"))
  if uses_ct:
    m += [
      ("__u8", "ct_state"), ("__u8", "ct_v4"),
      ("__u32", "ct_k_src"), ("__u32", "ct_k_dst"),
      ("__u16", "ct_k_sport"), ("__u16", "ct_k_dport"),
      ("__u8", "ct_k_proto"),
    ]
    if _ct_delivers(zp):
      m.append(("__u8", "ct_pend"))
  if _tracks_v6(zp):
    m += [
      ("__u8", "ct_v6"),
      ("__u64", "ct_k6_s0"), ("__u64", "ct_k6_s1"),
      ("__u64", "ct_k6_d0"), ("__u64", "ct_k6_d1"),
    ]
  return m


def _emit_scratch_struct(zp: ast.ZoneProgram) -> str:
  """Emit `struct fwl_meta { ... }` for a split zone's scratch map."""
  members = _scratch_members(zp)
  # A zone whose body references no fields directly (helpers re-parse)
  # has an empty working set — but a zero-size map value is invalid, so
  # emit a one-byte placeholder to keep the per-CPU array well-formed.
  if not members:
    members = [("__u8", "_unused")]
  lines = "".join(f"  {ctype} {name};\n" for ctype, name in members)
  return (
    "// v0.4 § 6.6 per-CPU scratch: parsed once by the parse stage,\n"
    "// read by every downstream stage (no re-parsing).\n"
    f"struct fwl_meta {{\n{lines}}};\n"
  )


def _emit_scratch_lookup(scratch_map: str) -> str:
  """Emit the scratch-map lookup prologue shared by every stage."""
  return (
    "  __u32 _zero = 0;\n"
    f"  struct fwl_meta *_m = bpf_map_lookup_elem(&{scratch_map}, "
    "&_zero);\n"
    "  if (!_m) return XDP_PASS;\n"
  )


def _emit_scratch_pack(zp: ast.ZoneProgram) -> str:
  """Copy the parse stage's parsed locals into the scratch struct."""
  return "".join(
    f"  _m->{name} = {name};\n" for _ctype, name in _scratch_members(zp)
  )


def _emit_scratch_unpack(zp: ast.ZoneProgram) -> str:
  """Restore a downstream stage's bare locals from the scratch struct."""
  return "".join(
    f"  {ctype} {name} = _m->{name};\n"
    for ctype, name in _scratch_members(zp)
  )


def _emit_split_programs(
  names: MapNames,
  zp: ast.ZoneProgram,
  plan: "splitter.SplitPlan",
  counter_slots: dict[str, int],
  ct_create: str,
  zone_name: str | None,
  prelude: str,
  nat_denat: str,
  redirect_create: str = "",
  drop_events: bool = False,
  flow_records: bool = False,
) -> str:
  """Emit the N `fwl_stage_i` programs of a split pipeline (v0.4 § 6.6).

  Stage 0 parses into the scratch struct and tail-calls stage 1. Each
  policy stage restores the scratch locals, runs its slice of the
  policy, and either tail-calls the next stage or (the last stage)
  applies the default. A tail-call that finds no successor program
  falls through to `XDP_PASS` — fail-open, matching the implicit
  fall-through of a single program; the loader always populates every
  slot so this is unreachable in practice.
  """
  stages_map = names.qualified("fwl_stages")
  scratch_map = names.qualified("fwl_scratch")
  out: list[str] = []
  # Stage 0: parse + de-NAT + pack scratch, then jump to stage 1.
  out.append(
    f'SEC("xdp")\nint fwl_stage_0(struct xdp_md *ctx) {{\n'
    f"{prelude}{nat_denat}"
    f"{_emit_scratch_lookup(scratch_map)}{_emit_scratch_pack(zp)}"
    f"  bpf_tail_call(ctx, &{stages_map}, 1);\n"
    f"  return XDP_PASS;\n}}\n"
  )
  unpack = _emit_scratch_unpack(zp)
  for stage in plan.stages:
    if stage.kind == "parse":
      continue
    if stage.kind == "policy":
      body, _ = _emit_tier2_body(
        names, zp.function, counter_slots, zp, ct_create, zone_name,
        redirect_create,
      )
      tail = "  return XDP_PASS;\n"
    else:
      lo, hi = stage.rule_range
      body = "".join(
        _record_events(_emit_rule(
          names, zp.rules[i], i, counter_slots, ct_create, zone_name,
          redirect_create,
        ), i, drop_events and _records_drops(zp.rules[i]), flow_records)
        for i in range(lo, hi)
      )
      if stage.is_last:
        final = _record_events(_emit_final_stmt(zp, ct_create), None,
                               drop_events, flow_records)
        tail = f"  {final}\n"
      else:
        tail = (
          f"  bpf_tail_call(ctx, &{stages_map}, {stage.index + 1});\n"
          f"  return XDP_PASS;\n"
        )
    out.append(
      f'SEC("xdp")\nint fwl_stage_{stage.index}(struct xdp_md *ctx) {{\n'
      f"{_emit_scratch_lookup(scratch_map)}{unpack}{body}{tail}}}\n"
    )
  return "\n".join(out) + "\n"


def _maybe_pin(map_decl: str, pinned: bool) -> str:
  """Add LIBBPF_PIN_BY_NAME to a `} name SEC(".maps");` declaration.

  Inserts the pinning attribute on the last map-struct body before its
  closing brace so the map is shared by name across the bundle's zone
  programs (bpffs pinning, v0.4 § 6.2). A no-op when `pinned` is False
  (single-object emission, e.g. the test runner).
  """
  if not pinned:
    return map_decl
  out: list[str] = []
  for block in map_decl.split("\n\n"):
    if 'SEC(".maps")' in block and "LIBBPF_PIN_BY_NAME" not in block:
      idx = block.rfind("\n}")
      if idx != -1:
        block = (
          block[:idx]
          + "\n  __uint(pinning, LIBBPF_PIN_BY_NAME);"
          + block[idx:]
        )
    out.append(block)
  return "\n\n".join(out)


def emit_bundle(program: ast.Program) -> dict[str, str]:
  """Emit a multi-zone bundle: one BPF C file per @xdp block (v0.4 § 6.2).

  Returns a mapping of filename -> C source:
    - `<zone>.bpf.c` per zone program — its prelude, rules/function,
      redirect devmaps, the cross-zone shared maps it uses (conntrack,
      fwl_nat, fwl_log_events, a scope=global rate-limit bucket) under
      their bundle-global names, and its zone-private maps (counters,
      zone-scoped rate limits, geoip, log-sample, the masquerade source
      address) under per-zone names. Both kinds may carry
      LIBBPF_PIN_BY_NAME; the NAME is what decides sharing, and
      `_MAP_KINDS` is what decides the name.

    - `fwl_shared.h` — a manifest header documenting the pinned maps
      every zone program shares via bpffs (the cross-zone state).

  Each zone compiles to its own .bpf.o. The daemon loads them with a
  common bpffs pin root so libbpf resolves the pin-by-name shared maps
  (above all, `conntrack`) to a single kernel map — established flows
  tracked on one zone are visible to every other zone. The single-zone
  degenerate case still goes through `emit()` (no pinning).

  Three invariants run here, on every compile:
    - per zone, `_check_map_scopes` — every map in the generated source
      has a declared scope, and carries (or does not carry) the pinning
      attribute and the zone qualifier that scope demands;
    - across zones, `_check_bundle_pinned_maps` — a name pinned by more
      than one object is declared identically in all of them;
    - across zones, `_check_zone_ids` — no two zones share the
      `zone_id` their log events are tagged with.
  The first catches a map nobody classified; the second catches one
  classified SHARED whose shape still comes from a per-zone analysis;
  the third catches the shared ring buffer's records becoming
  ambiguous again.
  """
  _check_zone_ids(program)
  check_learned_name_collisions(program)
  # When any zone uses NAT, every zone program emits the shared NAT map
  # + de-NAT pass so return traffic is un-translated on whichever zone
  # it lands (the egress zone installs the reply mapping; the ingress
  # zone consumes it). Helpers included, or a policy whose only
  # `masquerade` lives in a `def` gets the machinery in the zone that
  # translates and in no other, and the gateway is one-way.
  bundle_nat = bundle_uses_nat(program)
  _check_unit_names(program)
  files: dict[str, str] = {}
  bundle_l7 = bundle_holds_l7(program)
  tc_holders = tc_holding_zones(program)
  tc_out_holders = tc_out_holding_zones(program)
  # The ruleset every park of the bundle stamps its copies with, the
  # one `l7.json` carries.
  stamp = l7ruleset.stamp(program)
  for zp in program.programs:
    files[f"{object_stem(zp)}.bpf.c"] = _emit_zone_source(
      zp, pinned_shared=True, force_nat=bundle_nat, l7_reply=bundle_l7,
      l7_tc_holders=tc_holders, l7_tc_out_holders=tc_out_holders,
      l7_udp=l7park.holds_udp(program), helpers=program.helpers,
      tables=table_decls_by_name(program),
      iface_counts=zone_iface_counts(program.zones),
      endpoints=program.endpoints,
      policy_id=drop_abi.policy_id(program.source_sha256),
      zones=program.zones, l7_stamp=stamp,
    )
  # The egress tracker is part of the bundle's map graph, not an extra
  # beside it: it declares the same pinned `conntrack`. Emitting it here
  # is what puts it through `_check_bundle_pinned_maps` below, so a
  # conntrack declaration that ever drifted between the zone objects
  # and the tracker fails the COMPILE instead of failing libbpf's pin
  # reuse at load with nothing but "Invalid argument".
  if bundle_needs_egress_tracker(program):
    # A zone called `fwl_egress` would compile to the same filename and
    # the tracker would silently replace it in this dict — the zone's
    # object would then be built from the tracker's source, carry no
    # `fwl_prog`, and fail the load with a message about the wrong
    # thing. A reserved name is a compile error, like a zone_id
    # collision, and for the same reason.
    clash = [
      zp.zone_name for zp in program.programs
      if f"{object_stem(zp)}.bpf.c" == EGRESS_TRACKER_SOURCE
    ]
    if clash:
      raise _codegen_error(
        f"zone '{clash[0]}' collides with the bundle's egress "
        f"conntrack tracker, which is emitted as "
        f"'{EGRESS_TRACKER_SOURCE}' (v0.4 § 6.9). Rename the zone."
      )
    files[EGRESS_TRACKER_SOURCE] = emit_egress_tracker(
      l7=bundle_holds_l7(program),
      box_dns=analyzer.box_dns_refs(program),
      decls=table_decls_by_name(program),
      ct=bundle_reads_conntrack(program))
  # Socket-level Services: one object for the node's sockets, sharing
  # the Services maps with the per-packet translation.
  sock_src = emit_socket_object(program)
  if sock_src is not None:
    clash = [
      zp.zone_name for zp in program.programs
      if f"{object_stem(zp)}.bpf.c" == SOCK_SOURCE
    ]
    if clash:
      raise _codegen_error(
        f"zone '{clash[0]}' collides with the bundle's socket object, "
        f"which is emitted as '{SOCK_SOURCE}'. Rename the zone."
      )
    files[SOCK_SOURCE] = sock_src
  # XDP NodePort acceleration: a zone's XDP object, built from its
  # @tc_ingress block, on the same pinned maps (fwl/fwl/accel.py).
  from . import accel
  for p in accel.plans(program):
    if not p.active:
      continue
    name = f"{accel.object_stem(p.zone)}.bpf.c"
    if name in files:
      raise _codegen_error(
        f"zone {p.zone!r}'s XDP object would be {name!r}, which another "
        f"object of the bundle already is. Rename the zone.")
    e = next(e for e in program.endpoints if e.name == p.zone)
    files[name] = accel.emit_object(program, e, pinned=True)
  # The Layer 7 park's tc ingress companion: one per holding zone, on
  # the park's pinned tally and heartbeat (l7_companion.py).
  terminating = l7_lookup.terminates(program)
  for zp in program.programs:
    # A park at an endpoints zone's @tc_ingress does the companion's
    # work itself. Where some block terminates flows for `proxy to`,
    # every @xdp zone has one: the far side of a terminated flow (to
    # f-l7's transparent upstream socket) goes up wherever it arrives.
    if zp.hook.is_tc:
      continue
    if getattr(zp, "l7_park", None) is None and not terminating:
      continue
    name = l7_companion.source_name(zp.zone_name)
    if name in files:
      raise _codegen_error(
        f"zone {zp.zone_name!r}'s tc companion would be {name!r}, which "
        f"another object of the bundle already is. Rename the zone.")
    files[name] = emit_l7_companion(zp.zone_name)
  # What may leave by f-l7's packet socket, where it is handed one:
  # only where some zone's XDP program records the links held flows
  # leave by (l7_guard.py).
  if l7park.records_links(program):
    files[l7_guard.SOURCE] = emit_l7_guard(
      endpoints=l7park.tc_links(program))
  # `proxy to`: the namespace's sk_lookup program, which gives a
  # terminated flow's SYN to f-l7's listener (l7_lookup.py).
  if terminating:
    files[l7_lookup.SOURCE] = emit_l7_lookup()
  # What f-l7 relabels a decided flow's entry by, in place, after a
  # reload (l7_relabel.py): wherever some zone holds flows.
  if l7park.manifest(program) is not None:
    files[l7_relabel.SOURCE] = emit_l7_relabel()
  _check_bundle_pinned_maps(files)
  files["fwl_shared.h"] = _emit_shared_header(program)
  return files


def _check_unit_names(program: ast.Program) -> None:
  """No two objects of one bundle may qualify their maps the same way.

  A PRIVATE map is named for its object's unit name (`ZoneProgram.
  unit_name`): the zone for an XDP block, `<zone>_<hook>` for a tc one.
  An XDP zone called `pods_tc_ingress` beside `@tc_ingress(pods)` would
  give both objects `fwl_counters_pods_tc_ingress`, pinned by name -- one
  kernel map, two numberings. Refused here, naming both.
  """
  seen: dict[str, ast.ZoneProgram] = {}
  for zp in program.programs:
    other = seen.get(zp.unit_name)
    if other is not None:
      raise _codegen_error(
        f"@{other.hook.kind}({other.zone_name}) and "
        f"@{zp.hook.kind}({zp.zone_name}) would both name their "
        f"private maps for '{zp.unit_name}', and two objects pinning "
        f"one name share one kernel map. Rename the zone."
      )
    seen[zp.unit_name] = zp


# The filename of the bundle's egress tracker, in the bundle directory
# and in the manifest. One per bundle, not one per zone: what it does is
# a property of the box, not of a policy.
EGRESS_TRACKER_SOURCE = "fwl_egress.bpf.c"

# The entry program's name; `fd` resolves it by name in the object.
EGRESS_TRACKER_PROG = "fwl_egress_ct"


_EGRESS_STATS_DECL = """\
#define FWL_EGRESS_STAT_SEEN       0
#define FWL_EGRESS_STAT_NOT_LOCAL  1
#define FWL_EGRESS_STAT_UNTRACKED  2
#define FWL_EGRESS_STAT_TRACKED    3
#define FWL_EGRESS_STAT_REFRESHED  4
#define FWL_EGRESS_STAT_REFUSED    5
#define FWL_EGRESS_STAT_SLOTS      6

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FWL_EGRESS_STAT_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} fwl_egress_stats SEC(".maps");

static __always_inline void fwl_egress_bump(__u32 slot) {
  __u64 *c = bpf_map_lookup_elem(&fwl_egress_stats, &slot);
  if (c) *c += 1;
}
"""


# The whole tracker. Deliberately policy-independent: it asks one
# question about each packet ("did this box originate this flow?") and
# writes one kind of answer, so there is nothing in it a rule could
# change and nothing to recompile when a rule does.
_EGRESS_TRACKER_BODY = """\
// <linux/pkt_cls.h> drags in headers that do not compile under
// `clang -target bpf` on every distro. TC_ACT_OK is 0 and has been
// since the classifier API existed.
#define FWL_TC_ACT_OK 0

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

// Flows the BOX ITSELF originates (v0.4 § 6.9).
//
// XDP conntrack only ever sees INGRESS. The DNS query the forwarder
// sends upstream, the NTP exchange that sets the clock, the update it
// fetches — each leaves through the local stack, which no XDP program
// is attached to, so no entry is created; the reply arrives on the WAN
// port, reads NEW, and `default drop` eats it. Measured on the rig
// before this existed (l12_01): 5 requests out, 5 replies at the port
// by datapath counter, 0 survived, conntrack 0 -> 0. That kills DNS
// forwarding, which is the entire purpose of the DNS service, and NTP,
// and every update path.
//
// The qdisc layer is where the gap is exactly covered, and the reason
// is measured rather than assumed: this hook sees 5/5 of what the local
// stack sends and 0 of 13 frames the XDP datapath forwarded out the
// same port, because bpf_redirect_map() leaves through ndo_xdp_xmit,
// below the qdisc entirely. So the forwarding fast path pays nothing
// for this and cannot be double-counted by it.
//
// The alternative — bpf_sk_lookup_udp() from XDP, with no second copy
// of the state at all — was refuted the same way: it can only tell a
// reply from an unsolicited arrival when the socket carries a peer, and
// dnsmasq's upstream sockets are unconnected 2/2. Admitting on an
// unconnected match would open every bound port to the WAN.
SEC("tc")
int fwl_egress_ct(struct __sk_buff *skb) {
  fwl_egress_bump(FWL_EGRESS_STAT_SEEN);

  // The discriminator, and the whole reason this hook does not change
  // what the firewall forwards. A packet the LOCAL STACK sent carries
  // the socket that sent it; a packet this box merely FORWARDED (the
  // XDP_PASS path plus ip_forward, or the NO_NEIGH fallback) has none.
  // Without this test the tracker would create an entry for every
  // forwarded flow and quietly admit its replies — a policy change,
  // made by a component whose job is to observe.
  if (skb->sk == NULL) {
    fwl_egress_bump(FWL_EGRESS_STAT_NOT_LOCAL);
    return FWL_TC_ACT_OK;
  }
L7_MARK_CHECK
BOX_DNS
CT_PART
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) {
    fwl_egress_bump(FWL_EGRESS_STAT_UNTRACKED);
    return FWL_TC_ACT_OK;
  }
  // 802.1Q, skipped exactly as the XDP prelude skips it. The prelude
  // advances L3 past the tag and keys conntrack on the INNER header, so
  // a tracker that rejected every tagged frame would leave every
  // box-originated flow on a VLAN zone untracked — while the daemon
  // logged an attach and the CLI rendered a healthy row. (A tag the
  // NIC inserts is not in the data at this hook and needs nothing: the
  // EtherType here is already the inner one.)
  __u16 h_proto = eth->h_proto;
  void *l3 = (void *)(eth + 1);
  if (h_proto == bpf_htons(ETH_P_8021Q) ||
      h_proto == bpf_htons(ETH_P_8021AD)) {
    struct fwl_vlanhdr *vh = l3;
    if ((void *)(vh + 1) > data_end) {
      fwl_egress_bump(FWL_EGRESS_STAT_UNTRACKED);
      return FWL_TC_ACT_OK;
    }
    h_proto = vh->inner_proto;
    l3 = (void *)(vh + 1);
  }
  // v0.4 conntrack is IPv4-only, so a v6 flow the box originates is
  // still not tracked. Counted here rather than ignored: the row is
  // what says so.
  if (h_proto != bpf_htons(ETH_P_IP)) {
    fwl_egress_bump(FWL_EGRESS_STAT_UNTRACKED);
    return FWL_TC_ACT_OK;
  }
  struct iphdr *ip = l3;
  if ((void *)(ip + 1) > data_end) {
    fwl_egress_bump(FWL_EGRESS_STAT_UNTRACKED);
    return FWL_TC_ACT_OK;
  }
  // A non-first fragment carries no L4 header; keying it on ports 0
  // would make it a different flow from its own first fragment.
  if ((bpf_ntohs(ip->frag_off) & 0x1FFF) != 0) {
    fwl_egress_bump(FWL_EGRESS_STAT_UNTRACKED);
    return FWL_TC_ACT_OK;
  }
  __u32 hlen = ip->ihl * 4;
  if (hlen < sizeof(struct iphdr)) {
    fwl_egress_bump(FWL_EGRESS_STAT_UNTRACKED);
    return FWL_TC_ACT_OK;
  }
  __u8 proto = ip->protocol;
  // ICMP is keyed on ports 0, exactly as the XDP prelude keys it and as
  // fwl_snat_egress installs it, so the box's own ping hears back.
  //
  // ONE variable-offset pointer and ONE bounds check for both TCP and
  // UDP, because the ports sit at the same two offsets in each (which
  // is the only reason fwl_inner_l4 serves both) and both headers are
  // at least these 8 bytes long. Written as two branches with a
  // `struct tcphdr *` and a `struct udphdr *`, clang common-subexpresses
  // the two `(void *)ip + hlen` computations and the UDP read inherits
  // the TCP branch's range: the verifier rejects it with "R2 offset is
  // outside of the packet". Caught by loading it, not by reading it.
  //
  // Every other protocol is keyed on ports 0, which is not a
  // concession: it is what the XDP prelude does. It parses ports for
  // TCP and UDP and leaves `src_port`/`dst_port` at 0 for everything
  // else, so a box-originated GRE or IPsec flow HAS a key on the
  // ingress side — and refusing to write it here would leave the two
  // disagreeing about a tuple they both compute.
  __u16 sport = 0, dport = 0;
  if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
    struct fwl_inner_l4 *l4 = (void *)ip + hlen;
    if ((void *)(l4 + 1) > data_end) {
      fwl_egress_bump(FWL_EGRESS_STAT_UNTRACKED);
      return FWL_TC_ACT_OK;
    }
    sport = bpf_ntohs(l4->source);
    dport = bpf_ntohs(l4->dest);
  }

  // BOTH directions are probed before anything is created, which is
  // what keeps the occupancy cost at one entry per flow the box
  // genuinely originates. A reply the box sends to a LAN client is
  // egress traffic too, and its forward key is the REVERSE of the entry
  // the client's own query already created on ingress: probing one
  // direction only would insert a second entry for every served flow
  // and double conntrack's fill rate — in a table that is already the
  // binding constraint at two entries per NAT mapping.
  struct fwl_conn_key fwd = {
    .src_addr = ip->saddr, .dst_addr = ip->daddr,
    .src_port = sport, .dst_port = dport, .proto = proto,
  };
  struct fwl_conn_key rev = {
    .src_addr = ip->daddr, .dst_addr = ip->saddr,
    .src_port = dport, .dst_port = sport, .proto = proto,
  };
  __u64 now = bpf_ktime_get_ns();
  struct fwl_conn_value *v = bpf_map_lookup_elem(&conntrack, &fwd);
  if (!v) {
    v = bpf_map_lookup_elem(&conntrack, &rev);
    // This box answering a flow a rule admitted is that flow's reply:
    // it is no longer `unreplied` (0x40), as after a reverse hit in a
    // rule's own probe.
    if (v) fwl_ct_unmark(v, 0x40);
  }
  if (v) {
    // Refresh, never re-create. The GC ages on last_seen_ns, so an
    // entry whose traffic is mostly OUTBOUND (a long upload, a held DNS
    // socket) has to be stamped from here as well or it is collected
    // out from under a live flow.
    v->last_seen_ns = now;
    v->packets += 1;
    fwl_egress_bump(FWL_EGRESS_STAT_REFRESHED);
    return FWL_TC_ACT_OK;
  }
  struct fwl_conn_value nv = {
    .last_seen_ns = now, .packets = 1, .state = 1,
  };
  if (bpf_map_update_elem(&conntrack, &fwd, &nv, BPF_NOEXIST) != 0) {
    // Almost always the table at its cap, and this is the failure that
    // has no other symptom: the packet still goes out, the reply still
    // arrives, and `default drop` eats it. "DNS stopped resolving" with
    // every counter climbing. fd turns this slot into a log line.
    fwl_egress_bump(FWL_EGRESS_STAT_REFUSED);
    return FWL_TC_ACT_OK;
  }
  fwl_egress_bump(FWL_EGRESS_STAT_TRACKED);
  return FWL_TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
"""


# A bundle that holds flows for f-l7: its raw sockets carry a socket
# too, so a segment it re-injects (or a RST it sends) would read as the
# box's own flow and be tracked. fwd writes the mark it set on those
# sockets into `fwl_l7_cfg` (fd.yaml `l7.mark`); a packet carrying it is
# forwarded traffic, judged already, and neither tracked nor refreshed.
_EGRESS_L7_MARK_CHECK = """\
  {
    __u32 k = FWL_L7_CFG_MARK;
    __u64 *m = bpf_map_lookup_elem(&fwl_l7_cfg, &k);
    if (m && *m && (skb->mark & (__u32)*m) == (__u32)*m) {
      fwl_egress_bump(FWL_EGRESS_STAT_NOT_LOCAL);
      return FWL_TC_ACT_OK;
    }
  }
"""


def emit_egress_tracker(l7: bool = False, box_dns: tuple = (),
                        decls: dict | None = None, ct: bool = True,
                        pinned: bool = True) -> str:
  """The bundle's TC clsact egress conntrack tracker (v0.4 § 6.9).

  `box_dns` are the tables `box_resolver = true` learns into
  (`analyzer.box_dns_refs`, `decls` their declarations): an answer
  this box's own resolver sends a client, UDP from port 53 out of a
  socket of the box's, is learned into each for the client it is sent
  to, before the conntrack part. `ct` False (a unit that reads no
  conntrack and has such a table) leaves the conntrack part and its
  map out: the tracker learns the answers and nothing else. `pinned`
  False is the oracles' single object, its maps unpinned.

  One object per bundle, attached by `fd` to every interface the
  bundle's XDP programs are attached to. It creates a conntrack entry
  for each flow this box ORIGINATES, so the reply reads ESTABLISHED at
  XDP ingress instead of NEW.

  The `conntrack` declaration is `_CONNTRACK_DECL` itself, not a copy of
  it: this object and every zone object must present libbpf with a
  byte-identical definition of the pinned map or the second load fails
  with -EINVAL and no detail. Two hand-written declarations of the same
  map is precisely the drift this shares its way out of.
  """
  body = _EGRESS_TRACKER_BODY.replace(
    "L7_MARK_CHECK\n", _EGRESS_L7_MARK_CHECK if l7 else "")
  box_decl, box_call = _egress_box_dns(box_dns, decls or {}, pinned)
  body = body.replace("BOX_DNS\n", box_call)
  if ct:
    body = body.replace("CT_PART\n", "")
  else:
    head, _, rest = body.partition("CT_PART\n")
    _, _, tail = rest.partition("\n}\n\nchar _license")
    body = (head + "  return FWL_TC_ACT_OK;\n}\n\nchar _license"
            + tail)
  l7_decl = ""
  if l7:
    l7_decl = (f"#define FWL_L7_CFG_MARK {l7_abi.CFG_MARK}\n"
               f"{_maybe_pin(l7park.CFG_DECL, pinned)}\n")
  ct_decl = f"{_maybe_pin(_CONNTRACK_DECL, pinned)}\n" if ct else ""
  stats = _EGRESS_STATS_DECL if pinned else _EGRESS_STATS_DECL.replace(
    "  __uint(pinning, LIBBPF_PIN_BY_NAME);\n", "")
  src = (
    f"{_HEADER}\n"
    f"{ct_decl}"
    f"{stats}\n"
    f"{l7_decl}"
    f"{box_decl}"
    f"{body}"
  )
  # The same invariant every zone source runs, on the one object that is
  # not a zone: each map here must have a row in `_MAP_KINDS` and must
  # carry the pinning its scope demands. A tracker that quietly got its
  # OWN copy of `conntrack` would write entries no XDP program can read
  # — the feature failing in exactly the silent way it exists to close.
  _check_map_scopes(src, MapNames(zone="fwl_egress" if pinned else None))
  return src


# The call the tracker makes for each table this box's own resolver's
# answers are learned into: only for a datagram from port 53 (the
# parse checks the rest), and before anything else, so an answer over
# IPv6, which the conntrack part leaves alone, is learned too.
_EGRESS_BOX_CALL = """\
  // What this box's own resolver answers a client (FWL_V04_SPEC.md §
  // DNS-observed tables, "This box's own resolver"): learned for the
  // client it is sent to, as an @xdp observe learns an answer arriving
  // from a resolver elsewhere. A socket of the box's sends it; a port
  // below 1024 is a privileged process's.
  fwl_tbl_{tid}_observe(skb);
"""


def _egress_box_dns(refs, decls: dict, pinned: bool) -> tuple[str, str]:
  """(the maps and parse, the calls) of the tables `box_resolver =
  true` learns into, for the egress tracker; two empty strings for
  none. The maps are the zone objects' own declarations, pinned alike,
  so libbpf gives the tracker the bundle's maps."""
  if not refs:
    return "", ""
  names = MapNames()
  blocks = [_DNS_DECL]
  calls = []
  for ref in refs:
    decl = decls[ref.resolved]
    blocks.append(_maybe_pin(_FQDN_MAP_TEMPLATE.format(
      trie=names.table(ref.names.table_id),
      max=decls[ref.names.resolved].max_entries), pinned))
    blocks.append(_emit_dns_table(names.learned_map(decl), ref, decl,
                                  pinned))
    blocks.append(_DNS_OBSERVE_TEMPLATE.format(
      **_dns_observe_shape(True, tc=True),
      tid=ref.table_id, trie=names.table(ref.names.table_id),
      learned=names.learned_map(decl), port=ast.DNS_PORT,
      wire_max=ast.DNS_NAME_WIRE_MAX,
      answers_max=ast.DNS_ANSWERS_MAX,
      owner_max=ast.DNS_OWNER_LABELS_MAX,
      ttl_min=decl.ttl_min_s, ttl_max=decl.ttl_s,
    ))
    calls.append(_EGRESS_BOX_CALL.format(tid=ref.table_id))
  return "\n".join(blocks) + "\n", "".join(calls)


def emit_l7_companion(zone: str, pinned: bool = True) -> str:
  """A holding zone's tc ingress companion (`l7_companion.py`).

  The tally and the heartbeat map are the park's declarations
  themselves, pinned (but where `pinned` is False, as `emit` writes a
  single object for the tests), so libbpf finds them the same as every
  zone object's; the buffer is its own.
  """
  src = (
    f"{_HEADER}\n"
    f"{l7_abi.c_defines()}\n"
    f"{l7_abi.C_STRUCTS}\n"
    f"{_maybe_pin(l7park.CFG_DECL, pinned)}\n"
    f"{_maybe_pin(l7park.STATS_DECL, pinned)}\n"
    f"{l7_companion.SCRATCH_DECL}\n"
    f"{l7_companion.PROGRAM_C}\n"
    f'char _license[] SEC("license") = "GPL";\n'
  )
  # A single object (`pinned` False) is checked as `emit`'s are.
  _check_map_scopes(src, MapNames(
    zone=l7_companion.object_stem(zone) if pinned else None))
  return src


def emit_l7_guard(pinned: bool = True, endpoints: bool = False) -> str:
  """The link guard (`l7_guard.py`): the conntrack maps, the park's
  heartbeat, tally, link records and native ports, each the zone objects' own
  declaration, pinned (but where `pinned` is False, for the tests), and
  the last refusal. `endpoints`: some endpoints zone's park records
  links (`l7park.tc_links`), and the guard reads the endpoint address
  maps to admit a pod's veth."""
  pin = functools.partial(_maybe_pin, pinned=pinned)
  src = (
    f"{_HEADER}\n"
    f"{l7_abi.c_defines()}\n"
    f"{l7_abi.C_STRUCTS}\n"
    f"{pin(_CONNTRACK_DECL)}\n"
    f"{pin(_CONNTRACK6_DECL)}\n"
    f"{l7_guard.decls(pin, _EP_ADDR_DECL if endpoints else '')}\n"
    f"{l7_guard.PROGRAM_C}\n"
    f'char _license[] SEC("license") = "GPL";\n'
  )
  _check_map_scopes(src, MapNames(zone="fwl_l7_guard" if pinned else None))
  return src


def emit_l7_relabel(pinned: bool = True) -> str:
  """The relabel (`l7_relabel.py`): the conntrack maps, each the zone
  objects' own declaration, pinned (but where `pinned` is False, for the
  tests), and a program for each."""
  pin = functools.partial(_maybe_pin, pinned=pinned)
  src = (
    f"{_HEADER}\n"
    f"{l7_abi.c_defines()}\n"
    f"{pin(_CONNTRACK_DECL)}\n"
    f"{pin(_CONNTRACK6_DECL)}\n"
    f"{l7_relabel.PROGRAM_C}\n"
    f'char _license[] SEC("license") = "GPL";\n'
  )
  _check_map_scopes(src, MapNames(
    zone="fwl_l7_relabel" if pinned else None))
  return src


def emit_l7_lookup(pinned: bool = True) -> str:
  """The sk_lookup program for `proxy to` (`l7_lookup.py`): the
  conntrack maps, the park's tally and the box's own addresses, each
  the zone objects' own declaration, pinned (but where `pinned` is
  False, for the tests), and its own listener map."""
  pin = functools.partial(_maybe_pin, pinned=pinned)
  src = (
    f"{_HEADER}\n"
    f"{l7_abi.c_defines()}\n"
    f"{pin(_CONNTRACK_DECL)}\n"
    f"{pin(_CONNTRACK6_DECL)}\n"
    f"{pin(l7park.STATS_DECL)}\n"
    f"{pin(l7park.LOCAL_DECL)}\n"
    f"{pin(l7park.LOCAL6_DECL)}\n"
    f"{l7_lookup.LISTEN_DECL}\n"
    f"{l7_lookup.PROGRAM_C}\n"
    f'char _license[] SEC("license") = "GPL";\n'
  )
  _check_map_scopes(src, MapNames(zone="fwl_l7_lookup" if pinned else None))
  return src


def bundle_holds_l7(program: ast.Program) -> bool:
  """True when some block of the unit holds flows for f-l7.

  Every `@xdp` program of such a bundle carries the park's server-side
  check, since the replies of a held flow arrive on whichever zone the
  server is behind; every `@tc_egress` program skips its policy for
  f-l7's own segments.
  """
  return any(getattr(zp, "l7_park", None) is not None
             for zp in program.programs)


def tc_out_holding_zones(program: ast.Program) -> frozenset:
  """The endpoints zones whose @tc_egress block holds the box's own
  flows for f-l7: their @tc_ingress object runs the server-facing
  check."""
  return frozenset(zp.zone_name for zp in program.programs
                   if l7park.out_park(zp))


def tc_holding_zones(program: ast.Program) -> frozenset:
  """The endpoints zones whose @tc_ingress block holds flows for f-l7:
  their @tc_egress object runs the server-facing check."""
  return frozenset(zp.zone_name for zp in program.programs
                   if getattr(zp, "l7_park", None) is not None
                   and zp.hook.kind == ast.HOOK_TC_INGRESS)


def bundle_needs_egress_tracker(program: ast.Program) -> bool:
  """True when this bundle's policy reads conntrack anywhere, or learns
  what this box's own resolver answers (`box_resolver = true`), which
  the tracker reads as it leaves."""
  return (bundle_reads_conntrack(program)
          or bool(analyzer.box_dns_refs(program)))


def bundle_reads_conntrack(program: ast.Program) -> bool:
  """True when this bundle's policy reads conntrack anywhere.

  The tracker exists to make `conntrack(pkt).state` answer correctly for
  a flow the box started. A unit that never asks the question has no
  conntrack map to write into and needs no tracker — emitting one would
  pin a map nothing reads, which the daemon would then have to reconcile
  against a bundle that does not declare it.

  Helpers are searched as well as zone bodies, and that is not an
  embellishment: `_emit_zone_source` decides `uses_ct` over the zone
  PLUS its reachable helpers, so a policy whose only conntrack read
  lives in a `def` emits the lookup, pins the map, and drops NEW — and
  asking the zone bodies alone answered "no tracker needed" for it. The
  daemon then reported it as a bundle compiled before the hook existed
  and told the operator to recompile, which produced the identical
  bundle. Two answers to one question, in two places, is how the map
  scope defect got in three times; ask it the way the emitter asks it.
  """
  helpers = program.helpers or []
  for zp in program.programs:
    units = [zp] + [
      _synth_unit(zp, h) for h in _reachable_helpers(zp, helpers)
    ]
    if any(_program_uses_conntrack(u) for u in units):
      return True
  return False


def shared_pinned_map_names(files: dict[str, str]) -> list[str]:
  """The bundle-global pinned names an emitted bundle actually declares.

  Read back out of the generated sources rather than listed by hand:
  the manifest used to state `["conntrack"]` unconditionally, which was
  wrong in both directions — it omitted fwl_nat, the devmaps, the log
  ring and the scope=global rate-limit buckets, and it claimed
  conntrack for bundles whose policy never reads it.
  """
  names: list[str] = []
  for fname, src in sorted(files.items()):
    if not fname.endswith(".bpf.c"):
      continue
    for decl in _scan_map_decls(src):
      kind = _map_kind(decl.name)
      if (
        decl.pinned
        and kind is not None
        and kind.scope is MapScope.SHARED
        and decl.name not in names
      ):
        names.append(decl.name)
  return sorted(names)


# A `struct { ... } name SEC(".maps");` declaration in generated C.
# Map bodies never nest braces, so `[^{}]*` keeps the match anchored to
# one declaration.
_MAP_DECL_RE = re.compile(
  r"struct\s*\{(?P<body>[^{}]*)\}\s*(?P<name>\w+)\s*SEC\(\"\.maps\"\);"
)

# One `__uint(attr, value);` / `__type(attr, value);` line of a map body.
_MAP_ATTR_RE = re.compile(r"__(?:uint|type)\(\s*(\w+)\s*,\s*(.+?)\s*\)\s*;")


@dataclasses.dataclass(frozen=True)
class _DeclaredMap:
  """A map declaration found in generated source."""
  name: str
  # (attribute, value) pairs in declaration order, whitespace-normalized
  # — the shape libbpf validates when it reuses a pin.
  attrs: tuple[tuple[str, str], ...]
  pinned: bool

  def attr(self, key: str) -> str | None:
    """The value declared for `key`, or None."""
    for name, value in self.attrs:
      if name == key:
        return value
    return None


def _scan_map_decls(src: str) -> list[_DeclaredMap]:
  """Every map declared in `src`.

  The generated text is the ground truth for what the emitter produced:
  a check driven by a list the author also has to update would fail in
  exactly the case it exists for.
  """
  found: list[_DeclaredMap] = []
  for m in _MAP_DECL_RE.finditer(src):
    attrs = tuple(
      (key, " ".join(value.split()))
      for key, value in _MAP_ATTR_RE.findall(m.group("body"))
    )
    found.append(_DeclaredMap(
      name=m.group("name"),
      attrs=attrs,
      pinned="LIBBPF_PIN_BY_NAME" in m.group("body"),
    ))
  return found


def _check_map_scopes(src: str, names: MapNames) -> None:
  """Fail the compile for any map whose sharing is not declared.

  Runs on every emitted zone source, single-object and bundle alike.
  Four things must hold for each map in the generated text:

    1. it has a row in `_MAP_KINDS` — SHARED or PRIVATE, no default;
    2. a PRIVATE map that qualifies by name is emitted under its
       zone-qualified name in a bundle, not its base name;
    3. a PRIVATE map that has no zone-qualified name (the object-local
       transients) does not carry LIBBPF_PIN_BY_NAME, which would
       collide two zones onto one kernel map;
    4. a SHARED map in a bundle does carry LIBBPF_PIN_BY_NAME —
       otherwise each object gets its own copy and the state that was
       supposed to be bundle-wide silently is not.

  (1) is the one that matters most: it is what makes forgetting fail
  loudly instead of aliasing quietly.
  """
  bundle = names.zone is not None
  for decl in _scan_map_decls(src):
    kind = names.issued.get(decl.name) or _map_kind(decl.name)
    if kind is None:
      raise _unclassified_map_error(decl.name)
    if (
      bundle
      and decl.name not in names.issued
      and kind.scope is MapScope.PRIVATE
      and kind.private_name is not None
    ):
      raise _codegen_error(
        f"map '{decl.name}' is PRIVATE ({kind.why}) but zone "
        f"'{names.zone}' emits it under its bundle-global name. Take "
        f"the name from MapNames so it carries the zone: two zones "
        f"pinning this name share one kernel map, and when their "
        f"shapes happen to agree that sharing is silent."
      )
    if (
      decl.pinned
      and kind.scope is MapScope.PRIVATE
      and kind.private_name is None
    ):
      raise _codegen_error(
        f"map '{decl.name}' is object-private ({kind.why}) but is "
        f"declared with LIBBPF_PIN_BY_NAME, so every zone object in a "
        f"bundle would resolve it to one kernel map."
      )
    if bundle and kind.scope is MapScope.SHARED and not decl.pinned:
      raise _codegen_error(
        f"map '{decl.name}' is SHARED ({kind.why}) but zone "
        f"'{names.zone}' declares it without LIBBPF_PIN_BY_NAME, so "
        f"each zone object would get its own kernel map and the state "
        f"would not be bundle-wide at all."
      )


def _check_bundle_pinned_maps(files: dict[str, str]) -> None:
  """Every bundle-global pin must be one map, declared identically.

  libbpf validates a map's definition when it reuses an existing pin.
  Two zone objects that pin the same NAME with different type, key,
  value or max_entries make the second load fail with -EINVAL
  ("parameter mismatch"); two that agree only by accident load and
  share one kernel map with no error and no symptom. Both are visible
  in the artifact SET at compile time, so they are caught here rather
  than on the wire.

  This is the check that catches MISCLASSIFICATION — a map declared
  SHARED whose shape is still derived from one zone's analysis.
  `_check_map_scopes` catches the omission; this catches the
  misjudgement.
  """
  # map name -> declared shape -> the zones declaring it that way.
  seen: dict[str, dict[tuple[tuple[str, str], ...], list[str]]] = {}
  for fname, src in files.items():
    if not fname.endswith(".bpf.c"):
      continue
    zone = fname[: -len(".bpf.c")]
    for decl in _scan_map_decls(src):
      if not decl.pinned:
        continue
      seen.setdefault(decl.name, {}).setdefault(decl.attrs, []).append(zone)
  for name, shapes in sorted(seen.items()):
    if len(shapes) < 2:
      continue
    raise _codegen_error(_bundle_shape_message(name, shapes))


def _bundle_shape_message(
  name: str,
  shapes: dict[tuple[tuple[str, str], ...], list[str]],
) -> str:
  """Name the map, the zones, and every attribute they disagree on."""
  variants = [(dict(shape), zones) for shape, zones in shapes.items()]
  keys = {k for shape, _ in variants for k in shape}
  differing = sorted(
    k for k in keys
    if len({shape.get(k) for shape, _ in variants}) > 1
  )
  lines = []
  for shape, zones in variants:
    zone_list = ", ".join(f"'{z}'" for z in sorted(zones))
    values = ", ".join(
      f"{k}={shape.get(k, '(absent)')}" for k in differing
    )
    lines.append(f"  zone(s) {zone_list}: {values}")
  detail = "\n".join(lines)
  return (
    f"map '{name}' is pinned under one bundle-global name but is not "
    f"declared the same way by every zone:\n{detail}\n"
    f"A pinned name is ONE kernel map. libbpf rejects the second "
    f"object with -EINVAL when the definitions differ, and shares the "
    f"map silently when they happen to agree. Either the shape must "
    f"not come from a per-zone analysis (size it from a constant), or "
    f"the map is not bundle-wide state at all and belongs in "
    f"_MAP_KINDS as MapScope.PRIVATE so its name carries the zone."
  )


def _emit_shared_header(program: ast.Program) -> str:
  """Emit a header documenting the bundle's bpffs-pinned shared maps.

  The maps are defined (pin-by-name) inside each zone's .bpf.c; this
  header is the human/daemon-facing manifest of which maps are shared
  and which zones redirect where, so the loader knows what to pin and
  populate.
  """
  zone_lines = "\n".join(
    f"//   zone {z.name} = [{', '.join(z.interfaces)}]"
    for z in program.zones
  )
  zone_id_lines = "\n".join(
    f"//   0x{zid:08X}  {name}"
    for name, zid in log_abi.zone_ids(
      emitting_zone_names(program)
    ).items()
  )
  redirect_lines = "\n".join(
    f"//   @{zp.hook.kind}({zp.zone_name}) redirects to: "
    f"{', '.join(_collect_redirect_zones(zp)) or '(none)'}"
    for zp in program.programs
  )
  return f"""\
// Generated by fwl. Do not edit.
// FWL multi-zone bundle manifest (v0.4 § 6.2).
//
// Each <zone>.bpf.c compiles to its own XDP program. Shared state is
// held in bpffs-pinned maps (LIBBPF_PIN_BY_NAME) so every zone program
// resolves to the SAME kernel map — load all objects with a common
// pin root. The `conntrack` map is the cross-zone state: a flow
// established on one zone is ESTABLISHED for every other zone.
//
// Zones:
{zone_lines or '//   (none — degenerate single-zone unit)'}
//
// Redirect topology (devmaps, daemon-populated with egress ifindexes):
{redirect_lines}
//
// Log-event zone ids. `fwl_log_events` is ONE ring for the bundle and
// `rule_index` is numbered per zone, so a record is read as
// (zone_id, rule_index). The machine-readable copy of this table is
// manifest.json's "zone_ids" — use that, not this comment.
{zone_id_lines or '//   (none)'}
"""


def _program_uses_log(program: ast.Program) -> bool:
  """True if any rule or Tier 2 statement uses log."""
  if any(r.action == ast.Action.LOG for r in program.rules):
    return True
  if program.function is not None:
    return _stmts_use_log(program.function.body)
  return False


def _stmts_use_log(stmts) -> bool:
  for s in stmts:
    if isinstance(s, ast.ActionStmt) and s.action == ast.Action.LOG:
      return True
    if isinstance(s, ast.IfStmt):
      if _stmts_use_log(s.body):
        return True
      for _, body in s.elif_branches:
        if _stmts_use_log(body):
          return True
      if s.else_body and _stmts_use_log(s.else_body):
        return True
  return False


_LOCAL_C_TYPE = {
  ast.LocalType.BOOL: "__u8",
  ast.LocalType.U16: "__u16",
  ast.LocalType.U32: "__u32",
  ast.LocalType.IPV4: "__u32",
  ast.LocalType.IPV6: "__u64",  # split into hi/lo halves below
  ast.LocalType.PROTO: "__u8",
}


def _collect_tier2_locals(stmts, out: dict[str, ast.LocalType]) -> None:
  """Walk Tier 2 stmts collecting (name, inferred type) pairs.

  Mirrors the analyzer's source-order first-assignment binding rule.
  """
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      if s.name not in out:
        out[s.name] = _infer_assign_type(s.rhs, out)
    elif isinstance(s, ast.IfStmt):
      _collect_tier2_locals(s.body, out)
      for _, body in s.elif_branches:
        _collect_tier2_locals(body, out)
      if s.else_body is not None:
        _collect_tier2_locals(s.else_body, out)


def _infer_assign_type(
  rhs, locals_: dict[str, ast.LocalType]
) -> ast.LocalType:
  """Light type inference for the emitter's local declarations.

  Mirrors analyzer._infer_scalar_type but doesn't run dominator
  checks — analyzer already validated the program. Recurses through
  comparison/condition exprs (always bool-typed in v0.2).
  """
  if isinstance(rhs, ast.IntLiteral):
    return ast.LocalType.U16 if rhs.value <= 0xFFFF else ast.LocalType.U32
  if isinstance(rhs, ast.IPv4Literal):
    return ast.LocalType.IPV4
  if isinstance(rhs, ast.Ipv6Literal):
    return ast.LocalType.IPV6
  if isinstance(rhs, ast.ProtoLiteral):
    return ast.LocalType.PROTO
  if isinstance(rhs, ast.LocalRead):
    return locals_[rhs.name]
  if isinstance(rhs, ast.FieldRef):
    return _FIELD_LOCAL_TYPE[rhs.name]
  if isinstance(rhs, (ast.BoolField, ast.Comparison, ast.AndOp, ast.OrOp,
                      ast.NotOp, ast.RateLimitCall, ast.PairIn)):
    return ast.LocalType.BOOL
  raise AssertionError(f"unexpected scalar expr {type(rhs).__name__}")


_FIELD_LOCAL_TYPE = {
  ast.FIELD_PROTO: ast.LocalType.PROTO,
  ast.FIELD_SRC_IP: ast.LocalType.IPV4,
  ast.FIELD_DST_IP: ast.LocalType.IPV4,
  ast.FIELD_SRC_IP6: ast.LocalType.IPV6,
  ast.FIELD_DST_IP6: ast.LocalType.IPV6,
  ast.FIELD_SRC_PORT: ast.LocalType.U16,
  ast.FIELD_DST_PORT: ast.LocalType.U16,
  ast.FIELD_TCP_SYN: ast.LocalType.BOOL,
  ast.FIELD_TCP_ACK: ast.LocalType.BOOL,
  ast.FIELD_TCP_FIN: ast.LocalType.BOOL,
  ast.FIELD_TCP_RST: ast.LocalType.BOOL,
  ast.FIELD_TCP_PSH: ast.LocalType.BOOL,
  ast.FIELD_TCP_URG: ast.LocalType.BOOL,
  ast.FIELD_TCP_ECE: ast.LocalType.BOOL,
  ast.FIELD_TCP_CWR: ast.LocalType.BOOL,
  ast.FIELD_ICMP_TYPE: ast.LocalType.U16,
  ast.FIELD_ICMP_CODE: ast.LocalType.U16,
  ast.FIELD_ICMP6_TYPE: ast.LocalType.U16,
  ast.FIELD_ICMP6_CODE: ast.LocalType.U16,
  # U16 rather than a byte type: the scalar universe has no u8,
  # and widening a one-octet field costs nothing while inventing
  # a seventh scalar for it would cost every pass that matches
  # on the set.
  ast.FIELD_TTL: ast.LocalType.U16,
  ast.FIELD_VLAN_ID: ast.LocalType.U16,
  ast.FIELD_VLAN_PRIORITY: ast.LocalType.U16,
}


def _emit_tier2_body(
  names: MapNames,
  func: ast.FunctionDef,
  counter_slots: dict[str, int],
  program: ast.Program,
  ct_create: str = "",
  zone_name: str | None = None,
  redirect_create: str = "",
) -> tuple[str, str]:
  """Emit the body of a Tier 2 function. Returns (body, final_return)."""
  locals_: dict[str, ast.LocalType] = {}
  _collect_tier2_locals(func.body, locals_)
  decls = []
  for name, t in locals_.items():
    if t == ast.LocalType.IPV6:
      decls.append(f"  __u64 fwl_local_{name}_hi = 0;")
      decls.append(f"  __u64 fwl_local_{name}_lo = 0;")
    else:
      ctype = _LOCAL_C_TYPE[t]
      decls.append(f"  {ctype} fwl_local_{name} = 0;")
  decl_block = "\n".join(decls)
  if decl_block:
    decl_block += "\n"
  ctx = _Tier2EmitCtx(
    locals=locals_, counter_slots=counter_slots, ct_create=ct_create,
    zone_name=zone_name, names=names, redirect_create=redirect_create,
  )
  body_text = _emit_tier2_stmts(func.body, ctx, indent="  ")
  return decl_block + body_text, "XDP_PASS"


class _Tier2EmitCtx:
  """Mutable context threaded through Tier 2 emission."""
  def __init__(self, *, locals, counter_slots, names,
               ct_create="", zone_name=None, redirect_create=""):
    self.locals = locals
    self.counter_slots = counter_slots
    self.ct_create = ct_create
    # IV-A3: a delivery admits as `allow` does (see `_emit_rule`).
    self.redirect_create = redirect_create
    # The @xdp block's zone, for folding pkt.zone (v0.4 § 6.4).
    self.zone_name = zone_name
    # The names this object's maps are emitted under (v0.4 § 6.2).
    self.names = names


def _emit_tier2_stmts(stmts, ctx: _Tier2EmitCtx, indent: str) -> str:
  out = []
  for stmt in stmts:
    out.append(_emit_tier2_stmt(stmt, ctx, indent))
  return "".join(out)


def _emit_tier2_stmt(stmt, ctx: _Tier2EmitCtx, indent: str) -> str:
  if isinstance(stmt, ast.ActionStmt):
    if stmt.action == ast.Action.ALLOW:
      return f"{indent}{ctx.ct_create}return XDP_PASS;\n"
    if stmt.action == ast.Action.DROP:
      return f"{indent}return XDP_DROP;\n"
    if stmt.action == ast.Action.REJECT:
      return f"{indent}return {reject_abi.RETURN};\n"
    if stmt.action == ast.Action.REDIRECT:
      return (f"{indent}{ctx.redirect_create}"
              f"return {_redirect_return(stmt.redirect_zone)};\n")
    if stmt.action == ast.Action.LOG:
      return (
        f"{indent}{{\n{indent}  "
        + _emit_log(ctx.names, 0, ctx.zone_name).replace(
          "\n", f"\n{indent}  "
        )
        + f"\n{indent}}}\n"
      )
    if stmt.action == ast.Action.COUNT:
      slot = ctx.counter_slots[stmt.counter_name]
      return (
        f"{indent}{{\n{indent}  "
        + _emit_count(ctx.names, slot).replace("\n", f"\n{indent}  ")
        + f"\n{indent}}}\n"
      )
    if stmt.action in ast.NAT_ACTIONS:
      return (
        f"{indent}"
        + _emit_nat_call(stmt.action, stmt.nat_addr, stmt.nat_port)
        + "\n"
      )
  if isinstance(stmt, ast.AssignStmt):
    return _emit_tier2_assign(stmt, ctx, indent)
  if isinstance(stmt, ast.CallStmt):
    # v0.4 § 6.5: BPF-to-BPF call. The helper returns FWL_CONTINUE when
    # it reached no terminal action; any other value is an XDP verdict
    # the caller propagates immediately.
    return (
      f"{indent}{{\n"
      f"{indent}  int _r = fwl_helper_{stmt.name}(ctx);\n"
      f"{indent}  if (_r != FWL_CONTINUE) return _r;\n"
      f"{indent}}}\n"
    )
  if isinstance(stmt, ast.IfStmt):
    return _emit_tier2_if(stmt, ctx, indent)
  raise AssertionError(f"unexpected stmt {type(stmt).__name__}")


def _emit_tier2_assign(
  stmt: ast.AssignStmt, ctx: _Tier2EmitCtx, indent: str
) -> str:
  """Emit a Tier 2 assignment: `<local> = <rhs>;`."""
  t = ctx.locals[stmt.name]
  if t == ast.LocalType.IPV6:
    hi_expr, lo_expr = _emit_ipv6_scalar(stmt.rhs, ctx)
    return (
      f"{indent}fwl_local_{stmt.name}_hi = {hi_expr};\n"
      f"{indent}fwl_local_{stmt.name}_lo = {lo_expr};\n"
    )
  expr = _emit_scalar(stmt.rhs, ctx)
  return f"{indent}fwl_local_{stmt.name} = {expr};\n"


def _emit_tier2_if(
  stmt: ast.IfStmt, ctx: _Tier2EmitCtx, indent: str
) -> str:
  cond = _emit_scalar(stmt.cond, ctx)
  inner = indent + "  "
  out = f"{indent}if ({cond}) {{\n"
  out += _emit_tier2_stmts(stmt.body, ctx, inner)
  out += f"{indent}}}"
  for elif_cond, elif_body in stmt.elif_branches:
    cond_text = _emit_scalar(elif_cond, ctx)
    out += f" else if ({cond_text}) {{\n"
    out += _emit_tier2_stmts(elif_body, ctx, inner)
    out += f"{indent}}}"
  if stmt.else_body is not None:
    out += " else {\n"
    out += _emit_tier2_stmts(stmt.else_body, ctx, inner)
    out += f"{indent}}}"
  return out + "\n"


def _emit_scalar(expr, ctx: _Tier2EmitCtx) -> str:
  """Emit a C scalar expression (non-IPv6)."""
  if isinstance(expr, ast.IntLiteral):
    return f"{expr.value}u"
  if isinstance(expr, ast.IPv4Literal):
    return f"0x{expr.value:08X}u"
  if isinstance(expr, ast.ProtoLiteral):
    return _PROTO_TO_IPPROTO[expr.proto]
  if isinstance(expr, ast.LocalRead):
    return f"fwl_local_{expr.name}"
  if isinstance(expr, ast.FieldRef):
    return _emit_field_read_scalar(expr.name)
  if isinstance(expr, ast.BoolField):
    if expr.field.name == ast.FIELD_TO_BOX:
      return _TO_BOX_C
    return _emit_field_read_scalar(expr.field.name)
  if isinstance(expr, ast.PairIn):
    return _emit_pair_in(expr)
  if isinstance(expr, ast.Comparison):
    return _emit_tier2_comparison(expr, ctx)
  if isinstance(expr, ast.ConntrackStateCompare):
    return _emit_ct_state_compare(expr)
  if isinstance(expr, ast.ZoneCompare):
    return _emit_zone_compare(expr, ctx.zone_name)
  if isinstance(expr, ast.AndOp):
    parts = [f"({_emit_scalar(c, ctx)})" for c in expr.operands]
    return "(" + " && ".join(parts) + ")"
  if isinstance(expr, ast.OrOp):
    parts = [f"({_emit_scalar(c, ctx)})" for c in expr.operands]
    return "(" + " || ".join(parts) + ")"
  if isinstance(expr, ast.NotOp):
    return f"(!({_emit_scalar(expr.inner, ctx)}))"
  if isinstance(expr, ast.RateLimitCall):
    # The bucket update is several statements and a scalar has to be an
    # expression, so the work lives in a helper emitted alongside the
    # map. The per= field is already a C local here: the analyzer's
    # dominance rule exists precisely to guarantee the implicit read
    # has happened on every path that reaches this call.
    key = _RL_FIELD_TO_C[expr.per_field]
    return f"fwl_rl_t2_hit_{expr.call_index}((__u32){key})"
  raise AssertionError(f"unsupported scalar {type(expr).__name__}")


def _emit_field_read_scalar(field_name: str) -> str:
  """Emit a Tier 2 statement-position field read as a C lvalue."""
  if field_name == ast.FIELD_PROTO:
    return "proto"
  if field_name == ast.FIELD_SRC_IP:
    return "src_ip"
  if field_name == ast.FIELD_DST_IP:
    return "dst_ip"
  if field_name == ast.FIELD_SRC_PORT:
    return "src_port"
  if field_name == ast.FIELD_DST_PORT:
    return "dst_port"
  for field_const, c_var, _bit in _TCP_FLAG_VARS:
    if field_name == field_const:
      return c_var
  if field_name in _FIELD_TO_C and (
    field_name in ast.ICMP_FIELDS or field_name in ast.ICMP6_FIELDS
  ):
    return _FIELD_TO_C[field_name]
  if field_name == ast.FIELD_VLAN_ID:
    return "vlan_id"
  if field_name == ast.FIELD_VLAN_PRIORITY:
    return "vlan_priority"
  raise NotImplementedError(f"emitter: tier2 field read {field_name}")


def _emit_ipv6_scalar(expr, ctx: _Tier2EmitCtx) -> tuple[str, str]:
  """Emit an IPv6-typed scalar as (hi_expr, lo_expr) C strings."""
  if isinstance(expr, ast.Ipv6Literal):
    hi, lo = _split_ipv6_value(expr.value)
    return f"0x{hi:016X}ull", f"0x{lo:016X}ull"
  if isinstance(expr, ast.LocalRead):
    return f"fwl_local_{expr.name}_hi", f"fwl_local_{expr.name}_lo"
  if isinstance(expr, ast.FieldRef):
    if expr.name == ast.FIELD_SRC_IP6:
      return "src_ip6_hi", "src_ip6_lo"
    if expr.name == ast.FIELD_DST_IP6:
      return "dst_ip6_hi", "dst_ip6_lo"
  raise AssertionError(f"unsupported ipv6 scalar {type(expr).__name__}")


def _emit_tier2_comparison(cmp: ast.Comparison, ctx: _Tier2EmitCtx) -> str:
  """Emit a Tier 2 comparison's C expression.

  Reuses the Tier 1 emit helpers when both sides are field/literal
  shapes; for local-vs-local or local-vs-literal forms, emits the
  appropriate C operator directly.
  """
  field = cmp.field
  if isinstance(field, ast.FieldRef) and isinstance(cmp.operand, (
    ast.IntLiteral, ast.IPv4Literal, ast.Ipv6Literal, ast.ProtoLiteral,
    ast.CidrLiteral, ast.CidrListLiteral, ast.ListLiteral,
    ast.Ipv6CidrLiteral, ast.Ipv6CidrListLiteral, ast.RangeLiteral,
    ast.GeoIp, ast.TableRef,
  )):
    # Reuse Tier 1 path.
    return _emit_comparison(cmp)
  # Tier 2 forms: at least one side is a Local or a same-side field.
  if cmp.op == "in":
    return _emit_tier2_in(cmp, ctx)
  lhs_is_v6 = _is_ipv6_lvalue(field, ctx)
  if lhs_is_v6:
    lhs_hi, lhs_lo = _emit_ipv6_scalar(field, ctx)
    rhs_hi, rhs_lo = _emit_ipv6_scalar(cmp.operand, ctx)
    if cmp.op == "==":
      return f"({lhs_hi} == {rhs_hi} && {lhs_lo} == {rhs_lo})"
    if cmp.op == "!=":
      return f"({lhs_hi} != {rhs_hi} || {lhs_lo} != {rhs_lo})"
  lhs = _emit_scalar(field, ctx)
  rhs = _emit_scalar(cmp.operand, ctx)
  return f"({lhs} {cmp.op} {rhs})"


def _is_ipv6_lvalue(node, ctx: _Tier2EmitCtx) -> bool:
  if isinstance(node, ast.FieldRef):
    return node.name in ast.IP6_FIELDS
  if isinstance(node, ast.LocalRead):
    return ctx.locals.get(node.name) == ast.LocalType.IPV6
  return False


def _emit_tier2_in(cmp: ast.Comparison, ctx: _Tier2EmitCtx) -> str:
  """Emit a Tier 2 `<lvalue> in <set>` comparison.

  Reuses Tier 1's _emit_ip_in / _emit_ip6_in / _emit_port_in via the
  underlying field type.
  """
  field = cmp.field
  if isinstance(field, ast.FieldRef):
    return _emit_comparison(cmp)
  # local on LHS with `in`
  assert isinstance(field, ast.LocalRead)
  t = ctx.locals[field.name]
  if t == ast.LocalType.IPV4:
    return _emit_ip_in(f"fwl_local_{field.name}", cmp.operand)
  if t == ast.LocalType.IPV6:
    hi = f"fwl_local_{field.name}_hi"
    lo = f"fwl_local_{field.name}_lo"
    return _emit_ip6_in(hi, lo, cmp.operand)
  if t == ast.LocalType.U16:
    return _emit_port_in(f"fwl_local_{field.name}", cmp.operand)
  raise NotImplementedError(f"emitter: tier2 'in' on local of type {t}")


RATE_LIMIT_OVERFLOW_COUNTER = "__rate_limit_overflow"


def _allocate_counter_slots(program: ast.Program) -> dict[str, int]:
  """Assign a stable per-CPU array slot to each named counter.

  Slots are allocated in source order — Tier 1 rules first, then
  Tier 2 statements in walk order. Userspace tools read the
  name->slot mapping from the emitted fwl_counter_table comment
  block.

  When the program uses any rate_limit primitive, a reserved
  `__rate_limit_overflow` slot is appended at the end. The BPF
  emitter increments it whenever `bpf_map_update_elem` on a
  rate-limit hash map returns -E2BIG (the per-CPU bucket key
  space is exhausted). Surfaces through the same `/api/v1/counters`
  endpoint as user-defined counters; double-underscore prefix
  signals it's reserved (the analyzer's stylistic-warning pass
  excludes names starting with `__`).
  """
  slots: dict[str, int] = {}
  for rule in program.rules:
    if rule.action == ast.Action.COUNT and rule.counter_name:
      if rule.counter_name not in slots:
        slots[rule.counter_name] = len(slots)
    for n in _walk(rule.condition):
      if isinstance(n, ast.CountCompare):
        name = n.call.counter_name
        if name not in slots:
          slots[name] = len(slots)
  if program.function is not None:
    _collect_tier2_counter_slots(program.function.body, slots)
  if _program_uses_rate_limit(program):
    slots[RATE_LIMIT_OVERFLOW_COUNTER] = len(slots)
  return slots


def _program_uses_rate_limit(program: ast.Program) -> bool:
  """True iff any rule or Tier 2 statement uses a rate_limit primitive."""
  for rule in program.rules:
    if rule.modifier is not None:
      return True
  if program.function is not None:
    if _stmts_use_rate_limit(program.function.body):
      return True
  return False


def _stmts_use_rate_limit(stmts) -> bool:
  for s in stmts:
    if isinstance(s, ast.IfStmt):
      for n in _walk_with_compares(s.cond):
        pass
      if _expr_has_rate_limit(s.cond):
        return True
      if _stmts_use_rate_limit(s.body):
        return True
      for cond, body in s.elif_branches:
        if _expr_has_rate_limit(cond):
          return True
        if _stmts_use_rate_limit(body):
          return True
      if s.else_body is not None and _stmts_use_rate_limit(s.else_body):
        return True
  return False


def _expr_has_rate_limit(expr) -> bool:
  if isinstance(expr, ast.RateLimitCall):
    return True
  if isinstance(expr, ast.NotOp):
    return _expr_has_rate_limit(expr.inner)
  if isinstance(expr, (ast.AndOp, ast.OrOp)):
    return any(_expr_has_rate_limit(c) for c in expr.operands)
  return False


def _collect_tier2_counter_slots(stmts, slots: dict[str, int]) -> None:
  """Walk Tier 2 statements collecting `count <name>` action names."""
  for s in stmts:
    if isinstance(s, ast.ActionStmt) and s.action == ast.Action.COUNT:
      if s.counter_name and s.counter_name not in slots:
        slots[s.counter_name] = len(slots)
    elif isinstance(s, ast.IfStmt):
      _collect_tier2_counter_slots(s.body, slots)
      for _, body in s.elif_branches:
        _collect_tier2_counter_slots(body, slots)
      if s.else_body is not None:
        _collect_tier2_counter_slots(s.else_body, slots)


def _emit_counter_table(slots: dict[str, int]) -> str:
  """Emit a comment block mapping counter names to their slot indices.

  Userspace tools parse this to look up counters by their declared
  identifier without needing the .fw source.
  """
  lines = ["// fwl_counter_table:"]
  for name, slot in slots.items():
    lines.append(f"//   {slot}\t{name}")
  return "\n".join(lines) + "\n"
