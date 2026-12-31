# FWL v0.4: Language Specification

## What FWL Is

FWL is a small declarative language for writing firewall rules. A `.fw`
file declares a sequence of rules; the compiler turns it into an
XDP/eBPF program that runs at line rate in the kernel.

This document specifies the v0.4 protocol-field additions. v0.4 is a
strict superset of [v0.2](FWL_V02_SPEC.md): every v0.2 program is a
valid v0.4 program with identical packet semantics. v0.4 adds two
protocol-field constructs to the v0.2 surface:

1. **All eight TCP flags**: `pkt.tcp.fin`, `pkt.tcp.rst`,
   `pkt.tcp.psh`, `pkt.tcp.urg`, `pkt.tcp.ece`, `pkt.tcp.cwr` join the
   existing `pkt.tcp.syn` and `pkt.tcp.ack`.
2. **ICMP and ICMPv6 type/code**: `pkt.icmp.type`, `pkt.icmp.code`,
   `pkt.icmp6.type`, `pkt.icmp6.code`.

Everything else from v0.2 is preserved. Both constructs follow the
same pattern as the existing `pkt.tcp.syn`/`pkt.tcp.ack` fields: a
typed packet accessor with a protocol guard requirement, evaluated by
three independent oracles (the spec, the AST interpreter, and
`BPF_PROG_TEST_RUN`).

v0.4 also adds two larger surfaces documented in their own sections
below: **VLAN 802.1Q** matching (`pkt.vlan_id`, `pkt.vlan_priority`)
and **stateful conntrack** (`conntrack(pkt).state`). Conntrack is the
first construct with a side effect: an allowed `new` packet creates
the connection-tracking entry a later packet reads as `established`.

## Surface deltas relative to v0.2

| Area | v0.2 | v0.4 |
|---|---|---|
| TCP flag fields | `pkt.tcp.syn`, `pkt.tcp.ack` | adds `fin`, `rst`, `psh`, `urg`, `ece`, `cwr` |
| ICMP fields | none | adds `pkt.icmp.type`, `pkt.icmp.code` |
| ICMPv6 fields | none | adds `pkt.icmp6.type`, `pkt.icmp6.code` |
| `pkt.proto` enum values | `tcp`, `udp`, `icmp`, `icmp6` | unchanged |
| Operators | `==`, `!=`, `<`, `<=`, `>`, `>=`, `in` | unchanged |
| Program shape | Tier 1 rule sequence **xor** one Tier 2 `def` | unchanged |
| `rate_limit` | `rate_limit(N, per=<field>)` | adds optional `scope=zone\|global` (§ 6.7), default `zone`, and `precision=exact\|per_cpu` (§ 6.7, *Precision*), default `exact` |
| Named tables | none | `table <name> { kind, max, source \| ttl, writable, value }`, matched with `in`; a `value = ident` table is read with `ident(<address>, <table>)`; a `writable` table changes at runtime through `fd` (§ Tables) |

`ident` is a reserved word from the identities work onward (§ Tables); `identity`, `ident_x` and every other identifier that merely starts with it are not.

No v0.4 reservation breaks v0.2 backward compatibility: the new field spellings (`fin`, `rst`, `psh`, `urg`, `ece`, `cwr`, `type`, `code`) are recognized only as field segments after `pkt.tcp.` / `pkt.icmp.` / `pkt.icmp6.`, not as globally reserved words. A Tier 2 local named `type` or a counter named `code` remains permitted. `global` is likewise not a reserved word; it is recognized only as the value of a `rate_limit` `scope=` field, so an interface, zone, or counter named `global` keeps working. Nor are `precision`, `exact` and `per_cpu` (§ 6.7, *Precision*): they are read only as a `rate_limit` option.

## TCP Flags (all 8)

**Construct.** Six new bool fields on the `pkt` object, completing the
TCP flag set:

```
pkt.tcp.fin              # FIN flag — sender finished sending
pkt.tcp.rst              # RST flag — reset the connection
pkt.tcp.psh              # PSH flag — push buffered data to the app
pkt.tcp.urg              # URG flag — urgent pointer is significant
pkt.tcp.ece              # ECE flag — ECN-Echo
pkt.tcp.cwr              # CWR flag — Congestion Window Reduced
```

These join the v0.1 `pkt.tcp.syn` and `pkt.tcp.ack`. All eight are
single bits in the TCP header flags byte (offset 13).

**Type rules.**

- Every TCP flag field has type `bool`. Boolean fields appear directly
  as conditions; there are no boolean literals (`true`, `false`), so
  write `pkt.tcp.fin` to test whether the FIN flag is set and
  `not pkt.tcp.fin` to test whether it is clear. `pkt.tcp.fin == true`
  is not valid (no `true` literal), identical to the v0.1 rule for
  syn/ack.
- A TCP flag read is valid only on a path guarded by `pkt.proto == tcp`
  (see Compile errors). Accessing a flag without the guard is a compile
  error, exactly as for syn/ack.
- A `bool` flag is a valid bare `if` condition primary in Tier 2; both
  sides of `==`/`!=` may be `bool` flags or `bool` locals, but mixing a
  `bool` flag with a non-`bool` value is a type error. There is no
  implicit truthiness coercion: `if pkt.dst_port:` stays a type error,
  while `if pkt.tcp.rst:` is fine.

**Semantics.**

- Single-bit extraction from the TCP header flags byte (offset 13).
  Bit positions, low to high: FIN `0x01`, SYN `0x02`, RST `0x04`,
  PSH `0x08`, ACK `0x10`, URG `0x20`, ECE `0x40`, CWR `0x80`.
- The compiler emits the TCP L4 parse only when a flag (or port) field
  is referenced. The flag byte is read after the parser bounds-checks
  the full TCP header; on a truncated TCP header, or any non-TCP frame,
  the flag reads do not happen and conditions touching them fall
  through (the rule does not match).
- Flags compose like any other bool: `pkt.tcp.syn and not pkt.tcp.ack`
  matches a bare SYN; `pkt.tcp.fin and pkt.tcp.psh and pkt.tcp.urg`
  matches the "XMAS" flag combination.
- Flags are readable on both IPv4 TCP (`tcp(...)`) and IPv6 TCP
  (`tcp6(...)`) frames; the dual-stack prelude extracts them on both
  paths into the same variables.

**Edge cases.**

- *Flag on a non-TCP packet.* A rule referencing `pkt.tcp.rst` does not
  match a UDP, ICMP, or ICMPv6 packet: the L4 TCP parse never runs, so
  the flag stays unread and the condition is false.
- *Truncated TCP header.* A frame whose TCP header is cut short (less
  than the full 20-byte `struct tcphdr`) does not satisfy any flag
  read; the rule falls through, identical to truncated-port behaviour.
- *All flags clear.* A TCP segment with a zero flags byte matches
  `not pkt.tcp.fin and not pkt.tcp.syn and ...` for every flag.
- *Flag combinations.* `pkt.tcp.fin and pkt.tcp.syn` (an illegal but
  observable combination) is matchable; FWL reports what the bits say,
  it does not validate TCP state.
- *Interaction with `not`.* `not pkt.tcp.ece` is true on a non-TCP
  frame only if the surrounding condition's other terms already
  established that the field is unreadable; by itself `not pkt.tcp.ece`
  evaluates the unread (false) bit, so `not pkt.tcp.ece` is true. This
  matches the existing syn/ack `not` semantics.

**Compile errors.**

| Condition | Error |
|---|---|
| `drop if pkt.tcp.fin` (no guard) | `error: pkt.tcp.fin requires 'pkt.proto == tcp' guard` |
| `drop if pkt.proto == udp and pkt.tcp.rst` | `error: pkt.tcp.rst requires 'pkt.proto == tcp' guard` |
| `pkt.tcp.psh == 1` (bool vs int) | `error: cannot apply '==' to bool with integer 1` |

**Examples.**

```
# Drop bare-SYN scans, allow established.
@xdp(eth0)
drop if pkt.proto == tcp and pkt.tcp.syn and not pkt.tcp.ack
allow

# Drop the XMAS-scan flag combination.
@xdp(eth0)
drop if pkt.proto == tcp and pkt.tcp.fin and pkt.tcp.psh and pkt.tcp.urg
allow

# Log connection teardown (FIN or RST).
@xdp(eth0)
log if pkt.proto == tcp and pkt.tcp.fin
log if pkt.proto == tcp and pkt.tcp.rst
allow
```

## ICMP and ICMPv6 type/code

**Construct.** Four new `u8` fields on the `pkt` object:

```
pkt.icmp.type            # ICMPv4 type byte   (e.g. 8 = echo request)
pkt.icmp.code            # ICMPv4 code byte
pkt.icmp6.type           # ICMPv6 type byte   (e.g. 128 = echo request)
pkt.icmp6.code           # ICMPv6 code byte
```

`pkt.icmp.*` reads the ICMPv4 header; `pkt.icmp6.*` reads the ICMPv6
header. They are distinct fields with distinct guards: the wire
protocols, EtherTypes, and type-number spaces differ.

Operands they accept:

| Operand kind | Syntax | Example |
|---|---|---|
| integer literal | decimal or hex, 0..255 | `pkt.icmp.type == 8` |
| integer range | `lo..hi` | `pkt.icmp6.type in 133..137` |
| integer list | `[ n, ... ]` | `pkt.icmp.type in [0, 3, 11]` |

Operators: `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, the same surface as
port fields. There is no boolean form (these are numeric u8 fields, not
flags).

**Type rules.**

- `pkt.icmp.type`, `pkt.icmp.code`, `pkt.icmp6.type`, `pkt.icmp6.code`
  all have type `u8` (an unsigned byte, value range 0..255).
- An integer literal compared against any of these fields must be in
  `0..255`. A literal outside that range is a compile error (the wire
  field is a single byte; a larger constant can never match and almost
  always signals a mistake).
- A range `lo..hi` requires `0 <= lo <= hi <= 255`.
- `pkt.icmp.*` reads require a `pkt.proto == icmp` guard on the path.
  `pkt.icmp6.*` reads require a `pkt.proto == icmp6` guard. Crossing
  them (`pkt.icmp.type` under an `icmp6` guard, or vice versa) is a
  compile error (the guard table treats `icmp` and `icmp6` as distinct
  protocols).
- When hoisted into a Tier 2 local (`t = pkt.icmp.type`), the local
  takes the smallest unsigned scalar that holds a byte: `u16` (v0.4 has
  no `u8` local type). The strict `0..255` literal check applies to
  direct field comparisons; once a value lives in a `u16` local the
  ordinary `u16` comparison rules apply, and a literal in `256..65535`
  simply never matches the byte.

**Semantics.**

- **ICMPv4.** When the program references a `pkt.icmp.*` field, the
  compiler emits an ICMP parse branch inside the IPv4 L4 region: after
  the variable-IHL IPv4 header, if `pkt.proto == icmp` (IP protocol 1)
  and the first two header bytes are in-bounds, `type` (offset 0) and
  `code` (offset 1) are read. The branch is gated by an `icmp_ok` flag
  set only when those bytes are present.
- **ICMPv6.** When the program references a `pkt.icmp6.*` field, the
  compiler emits an ICMPv6 branch in the IPv6 path: at the fixed offset
  after the 40-byte IPv6 header, if `next_header == IPPROTO_ICMPV6`
  (58) and the two bytes are in-bounds, `type` and `code` are read,
  gated by an `icmp6_ok` flag. The header is read where the prelude's
  walk of the extension-header chain ends (§ Parse-through), so an
  ICMPv6 message behind a hop-by-hop header (an MLD report) is
  `icmp6` with its type and code read; behind a chain the walk does
  not get past, `pkt.icmp6.*` is unreadable (the field reads fall
  through).
- A read on the wrong family does not match: `pkt.icmp.type` never
  matches an IPv6 frame (the v4 ICMP parse runs only on EtherType
  `0x0800`), and `pkt.icmp6.type` never matches an IPv4 frame.
- Byte semantics: `type` is the ICMP message type, `code` is the
  subtype. The values are protocol-defined integers; FWL does not name
  them. Common ICMPv4 types: 0 (echo reply), 3 (destination
  unreachable), 8 (echo request), 11 (time exceeded). Common ICMPv6
  types: 1 (destination unreachable), 128 (echo request), 129 (echo
  reply), 133–137 (NDP: router/neighbor solicitation/advertisement,
  redirect).

**Edge cases.**

- *Echo vs unreachable vs redirect.* `pkt.icmp.type == 8` matches a
  ping request; `pkt.icmp.type == 3` matches destination-unreachable;
  `pkt.icmp.type == 5` matches a redirect. Distinct type values are
  independently matchable.
- *ICMPv6 NDP range.* `pkt.icmp6.type in 133..137` matches the
  Neighbor Discovery message types (router solicitation 133, router
  advertisement 134, neighbor solicitation 135, neighbor advertisement
  136, redirect 137), the canonical "allow NDP" rule.
- *Truncated ICMP.* A frame cut before the 2-byte type/code pair does
  not satisfy any `pkt.icmp.*` / `pkt.icmp6.*` read; the rule falls
  through (`icmp_ok` / `icmp6_ok` stays 0).
- *v4 vs v6 ICMP.* An ICMPv4 echo request (`icmp(type=8)`) does not
  match `pkt.icmp6.type == 8`, and an ICMPv6 echo request
  (`icmp6(type=128)`) does not match `pkt.icmp.type == 128`. The two
  protocols' type spaces are independent (echo request is 8 in v4, 128
  in v6).
- *Code on a type with no codes.* `pkt.icmp.code` reads byte 1
  regardless of type; for an echo request (code always 0) it reads 0,
  matchable by `pkt.icmp.code == 0`.
- *Boundary type values.* `pkt.icmp.type == 0` (echo reply) and
  `pkt.icmp.type == 255` (the maximum u8) are both valid; `== 256` is a
  compile error.

**Compile errors.**

| Condition | Error |
|---|---|
| `drop if pkt.icmp.type == 8` (no guard) | `error: pkt.icmp.type requires 'pkt.proto == icmp' guard` |
| `drop if pkt.proto == tcp and pkt.icmp.type == 8` | `error: pkt.icmp.type requires 'pkt.proto == icmp' guard` |
| `drop if pkt.proto == icmp6 and pkt.icmp.type == 8` | `error: pkt.icmp.type requires 'pkt.proto == icmp' guard` |
| `drop if pkt.proto == icmp and pkt.icmp.type == 300` | `error: icmp type/code value 300 outside valid range 0..255` |
| `pkt.icmp.type == tcp` (proto vs u8) | `error: cannot apply '==' to icmp type (u8) with proto keyword 'tcp'` |

**Examples.**

```
# Allow ping (echo request), block everything else ICMP.
@xdp(eth0)
allow if pkt.proto == icmp and pkt.icmp.type == 8
drop if pkt.proto == icmp
allow

# Block ICMP destination-unreachable floods.
@xdp(eth0)
drop if pkt.proto == icmp and pkt.icmp.type == 3
allow

# Allow ICMPv6 Neighbor Discovery (types 133–137) — required for IPv6.
@xdp(eth0)
allow if pkt.proto == icmp6 and pkt.icmp6.type in 133..137
drop if pkt.proto == icmp6
allow

# Tier 2: branch on ICMP type after a single guard.
@xdp(eth0)
def filter(pkt):
  if pkt.proto == icmp:
    if pkt.icmp.type == 8:
      allow
    drop
  allow
```

## VLAN 802.1Q

### Construct

Two new read-only packet fields, available on every program (Tier 1
rules and Tier 2 function bodies):

| Field | Width | Range | Meaning |
|-------|-------|-------|---------|
| `pkt.vlan_id` | u16 | 0–4095 | 802.1Q VLAN identifier (VID, 12 bits) |
| `pkt.vlan_priority` | u8 | 0–7 | 802.1p priority code point (PCP, 3 bits) |

Both are integer-valued. The 1-bit DEI (drop-eligible indicator) is
parsed past but not exposed in v0.4.

### Type rules

- `pkt.vlan_id` and `pkt.vlan_priority` are integer fields. They
  behave like port fields for comparison purposes: the operators
  `==`, `!=`, `<`, `>`, `<=`, `>=`, and `in` (over an integer list
  or `lo..hi` range) all apply.
- **No protocol guard is required.** VLAN is an L2 construct, parsed
  before any L3/L4 dispatch. Unlike `pkt.src_port` (which needs
  `pkt.proto == tcp/udp`) or `pkt.tcp.syn` (which needs
  `pkt.proto == tcp`), a VLAN field read is legal in any context,
  exactly like `pkt.src_ip` is legal without a guard. This mirrors
  the `_ALL_PROTOS` (empty-guard) treatment the analyzer already
  gives the L3 IP fields.
- In Tier 2, `pkt.vlan_id` and `pkt.vlan_priority` are typed `u16`
  and bind to `u16` locals. Ordered comparisons (`<`, `>`, `<=`,
  `>=`) follow the same matching-integer-type rule as ports.
- Comparison operands must be integer literals (or integer lists /
  ranges for `in`). Comparing a VLAN field against an IP, proto, or
  IPv6 literal is a type error, identical to the port-field rule.

### Semantics

The Ethernet parse prelude dispatches on EtherType at offset 12:

1. If EtherType is `0x8100` (802.1Q), a 4-byte VLAN tag follows:
   - bits 15–13: PCP → `pkt.vlan_priority`
   - bit 12: DEI (parsed, not exposed)
   - bits 11–0: VID → `pkt.vlan_id`
   - The *real* EtherType follows the tag (offset 16).
   - L3 starts at **offset 18** (14 + 4).
2. If EtherType is not `0x8100`, there is no tag. L3 starts at the
   usual **offset 14**, and the VLAN fields are not readable.

The compiler computes the L3 offset once (14 untagged, 18 tagged)
and derives every downstream offset (IPv4 fixed header, IPv6 fixed
header, TCP/UDP/ICMP) from it. The VLAN tag is **transparent to IP
rules**: an existing IPv4 or IPv6 program matches a VLAN-tagged frame
exactly as it would the untagged equivalent, because the parser
re-reads the real EtherType after the tag.

A VLAN field read on a frame with no VLAN tag yields "unreadable":
the field comparison evaluates false (the rule does not match) and
the program falls through, identical to reading `pkt.dst_port` on an
ICMP packet. The emitter gates VLAN field comparisons on a `vlan_ok`
flag set to 1 only inside the tagged branch after the 4-byte tag's
bounds check succeeds, the same pattern as `v4_ok`/`v6_ok`/`l4_ok`.

### Edge cases

- **Untagged frames.** `pkt.vlan_id` / `pkt.vlan_priority` are not
  readable; rules using them do not match. IP rules still match
  normally. No regression for any pre-v0.4 program.
- **Stacked tags (802.1ad, QinQ).** Every block reads through an outer
  tag with TPID `0x8100` or `0x88A8` (802.1ad) and an `0x8100` tag
  behind it, two tags at most (§ Parse-through). `pkt.vlan_id` and
  `pkt.vlan_priority` are the outer tag's, whatever its TPID; L3 is
  parsed after the last tag, so an IP rule matches a doubly tagged
  frame as it matches an untagged one, and the NAT translates it. A
  third tag, or the legacy `0x9100` TPID, is not read through: the
  frame is not IP to the block and takes the non-IP early out. Until
  parse-through held for every block, only a block with a Layer 7
  park read stacked tags; every other block read an `0x8100` outer tag
  only, took a second tag's TPID for the EtherType and an `0x88A8` tag
  for no tag at all, and passed such a frame to the stack as non-IP
  whatever its rules said.
- **Native VLAN (VID = 0).** A priority-tagged frame (tag present,
  VID = 0) is a valid tagged frame: `pkt.vlan_id == 0` matches,
  `pkt.vlan_priority` carries the PCP. This is distinct from an
  untagged frame, where `pkt.vlan_id` is unreadable and
  `pkt.vlan_id == 0` does **not** match.
- **Tagged + truncated.** A frame truncated inside the 4-byte tag,
  or after the tag but before the L3 header fits, leaves the
  affected fields unreadable (VLAN, then L3, then L4 gates fall in
  that order).
- **Tagged + IPv6 + extension header.** The tags compose with the IPv6
  rules: the IPv6 fixed header is read where the tags end, and the
  extension-header chain is walked behind them as it is untagged
  (§ Parse-through).

### Compile errors

- `pkt.vlan_id` compared against a literal **above 4095** (e.g.
  `pkt.vlan_id == 5000`, `pkt.vlan_id > 9000`, or a range/list member
  such as `pkt.vlan_id in [1, 9000]`) is a compile error:
  *"vlan_id value N outside valid range 0..4095"*. The boundary
  value 4095 is itself valid, so `pkt.vlan_id == 4095` compiles;
  this mirrors the established port rule, where `pkt.dst_port ==
  65535` compiles but `pkt.dst_port == 70000` does not.
- `pkt.vlan_priority` compared against a literal **above 7** (e.g.
  `pkt.vlan_priority == 8`) is a compile error:
  *"vlan_priority value N outside valid range 0..7"*.
- Comparing a VLAN field against a non-integer operand (IP, IPv6, or
  proto literal) is the usual type-mismatch error.

### Examples

```python
@xdp(eth0)
# Allow management VLAN 10 over SSH.
allow if pkt.vlan_id == 10 and pkt.proto == tcp and pkt.dst_port == 22
# Drop the guest VLAN range entirely.
drop if pkt.vlan_id in 100..199
# High-priority voice traffic on VLAN 20.
allow if pkt.vlan_id == 20 and pkt.vlan_priority >= 5
default drop
```

### Builder additions (PKT format)

All packet builders (`tcp()`, `udp()`, `icmp()`, `tcp6()`,
`udp6()`, `icmp6()`) gain two optional parameters: `vlan_id` and
`vlan_priority`. When either is set, the builder inserts a 4-byte
802.1Q tag (TPID `0x8100`, PCP/DEI/VID) immediately after the
Ethernet source MAC, shifting the L3 header by 4 bytes. The decoded
fields dict gains `vlan_id` and `vlan_priority` keys so the
interpreter oracle reads the same values the BPF parser sees. A
builder call with neither parameter produces an untagged frame
(unchanged from v0.2).

`inner_vlan_id` and `inner_vlan_priority` add an `0x8100` tag behind
the outer one, and `outer_tpid=0x88a8` makes the outer tag an 802.1ad
service tag (the default is `0x8100`; nothing else is accepted, and it
needs a tag). The decoded fields are what every prelude reads, through
both tags (§ Parse-through): the outer tag's VLAN fields and the
packet's own. `truncate_to` is refused on a frame read through a
second tag, an 802.1ad tag or an IPv6 extension or fragment header.

A seventh builder, `icmperr()`, produces an ICMP **error**: the 8-byte
ICMP header (whose "unused" word carries the RFC 1191 next-hop MTU for
type 3 code 4) followed by the embedded datagram: a full 20-byte IP
header plus the first 8 bytes of its transport header. Nothing else in
the builder language can produce one: `icmp()` emits an 8-byte header
over a zero body, which no router has ever sent and which carries no
flow identity at all.

| Field | Default | Meaning |
|---|---|---|
| `src_ip`, `dst_ip` | `1.1.1.1`, `2.2.2.2` | the error's own addresses |
| `type`, `code` | `3`, `4` | fragmentation needed |
| `mtu` | `1400` | next-hop MTU (RFC 1191) |
| `inner_proto` | `tcp` | `tcp`, `udp` or `icmp` |
| `inner_src_ip` | the error's `dst_ip` | embedded source: an error comes back from the peer a packet went to, so its datagram was addressed *from* the error's destination |
| `inner_dst_ip` | `2.2.2.2` | embedded destination |
| `inner_src_port`, `inner_dst_port` | `0` | embedded ports (ignored when `inner_proto` is `icmp`) |
| `inner_len` | `1500` | the ORIGINAL datagram's total length; the router copies the header it could not forward, and that length is why the error exists |

`vlan_id`, `vlan_priority` and `ihl` apply as to every other v4
builder. The decoded-fields dict reports `proto: icmp` with
`icmp_type` / `icmp_code` (an error IS an ICMP packet, and
`pkt.proto == icmp` matches it), no `src_port` / `dst_port` (an error
has none), and the embedded tuple under `_inner_proto`,
`_inner_src_ip`, `_inner_dst_ip`, `_inner_src_port`, `_inner_dst_port`,
underscored, like `_ihl`, because no rule can name them.

`expected.output_packet` gains `inner_src_ip`, `inner_dst_ip`,
`inner_src_port` and `inner_dst_port` so a case can assert the
embedded rewrite. A case that asserted only the outer header would
pass on a NAT that steered an error to the right host and left it
describing the wrong connection.

All ICMP frames the builder produces now carry a **correct** checksum
(they carried a zero placeholder until ICMP-error NAT existed), and the
BPF oracle validates the ICMP and embedded-IP checksums of every
asserted `output_packet` alongside the outer IP and L4 ones.

## Parse-through: what every prelude reads past

Every block's parse prelude reads past the same headers to the packet's transport header (`fwl/fwl/parse_through.py`), and so do the XDP NAT that translates what the rules matched and a Layer 7 park's own parse:

- **Two VLAN tags**: an outer tag with TPID `0x8100` or `0x88A8` (802.1ad) and an `0x8100` tag behind it (§ VLAN 802.1Q, "Stacked tags"). `pkt.vlan_id` and `pkt.vlan_priority` are the outer tag's. A third tag, or the legacy `0x9100` TPID, is not read through: the frame is not IP to the rules.
- **IPv4 options**, by the header length. A header length below 20 leaves the transport fields unread.
- **The IPv6 extension-header chain**: hop-by-hop options (0), routing (43), destination options (60) and fragment (44) headers, **five at most**: every chain RFC 8200 § 4.1 recommends of these four (hop-by-hop, destination options, routing, fragment, destination options). The protocol is the next header the walk ends on, the ports, TCP flags and ICMPv6 type and code are read where it ends, and `conntrack6` keys the flow by them. Other headers end the walk and are the protocol: authentication (51) and ESP (50), which no receiver gets past without a security association, and anything else. A chain longer than five, or cut short by the frame, leaves the protocol at the header the walk stopped at and the transport fields unread.
- **Fragments.** An IPv6 fragment's protocol is its upper layer's, wherever its fragment header sits in the chain, and a first fragment's transport fields are read behind it, as an IPv4 first fragment's are. A later fragment of either family carries no transport header and reads none (a tc block gives one its first fragment's fields, § IP fragments, "The rules", when its fragment header follows the fixed header of an untagged frame).

**The XDP NAT** (§ NAT) finds the IPv4 header it translates the same way: `masquerade`, `snat`, `dnat`, the translation of their replies and of ICMP errors read and rewrite through both tags, which stay as they were, and past IPv4 options, behind which the ports are found. A header with options has its checksum updated by the difference (RFC 1624), one without recomputed as before. An ICMP error's embedded header must still have none.

**Records and answers.** A drop event and a flow record name the tuple the rules read, through the tags and the chain. A `reject` is a `drop` for a frame behind two tags or an 802.1ad tag, as for IPv4 options and now an IPv6 extension header (§ Reject): its answer is not built behind them.

**What does not read through.** The tc translations of an endpoints zone (Services and their reverse, `masquerade` and `masquerade6`, `snat_remote`, direct server return, the handoff) read an untagged IPv4 header without options, and IPv6 without extension headers or with a fragment header alone, as they always have; anything else is left untranslated and meets the policy as it is (§ Services, § Masquerade, "Not translated"). At a tc ingress hook the kernel has already taken a frame's outer tag off into the skb, so a tag in the frame there is a second one. The difference parse-through makes there is only that a rule by port now matches such a packet. The egress tracker (§ 6.9) reads one tag. The routed forward of a redirect (§ 6.3) routes untagged IPv4 and IPv6 and bridges a tagged frame, whose next hop is its VLAN's, as before; it asks the FIB about an IPv6 packet's protocol behind the extension-header chain, as the kernel's own forwarding does for a rule that selects by protocol.

**What changed.** Until this release only a block with a Layer 7 park read through; every other block read an `0x8100` outer tag only and the IPv6 fixed header only (FWL_V02_SPEC.md "Extension headers"), and the XDP NAT read one `0x8100` tag at most and no options. So:

- a doubly tagged frame, or one with an 802.1ad tag, was not IP to the rules: it took the non-IP early out and went to the stack whatever the policy said, `default drop` included. Now it meets the rules, conntrack, the NAT and the forwarding by the packet behind the tags.
- an IPv6 packet behind an extension header had that header for its protocol and no transport field: a deny-list by port (`drop if pkt.proto == tcp and pkt.dst_port == 22` over `default allow`) passed it, an allow-list by protocol and port with `default drop` dropped it, an MLD report (ICMPv6 behind a hop-by-hop header) was not `icmp6`, and `conntrack6` keyed it on ports 0. Now each is read as the packet behind the chain.
- an IPv6 fragment's protocol was `ipv6-frag` in an `@xdp` block, with no ports; now it is its upper layer's, with a first fragment's ports, and a later fragment of a TCP datagram reads `invalid` to conntrack (TCP without SYN), as an IPv4 later fragment always has.
- a packet with IPv4 options, or behind two tags, that a NAT rule matched crossed untranslated (a masquerade sent it out with the inside address, a port forward delivered it to the box), and an ICMP error with options in its outer header stopped at the box's own address. Now they are translated.

**What it costs.** Measured over the corpus, the examples and the agent's shapes (2,210 policies, 1,126 objects, 1,274 programs): every program loads on Linux 6.6.164 and 6.12; the instructions verified fall 18% in total on 6.6 and 15% on 6.12, the median program's unchanged (the prelude no longer branches on a tag: the verifier walks the rest of a program once, with one unknown offset, where it walked it once per tag count; a small program verifies the walks besides, about 750 instructions more); the largest program verifies 205,450 (+1.5%). The stack of the agent's widest programs is unchanged (480 bytes on 6.6, 448 on 6.12); among its other shapes it grows by 32 bytes at most on 6.6 (an uplink's `@tc_ingress`, to 416). Per packet, by `BPF_PROG_TEST_RUN` on one CPU of an i5-13600KF: 1 to 6 ns more for an untagged or singly tagged frame (the call of the walk); a doubly tagged frame or one with options through a port forward costs what any frame there does (24 to 25 ns) where it used to cost 6 to 9 ns, untranslated.

**The oracles.** The builders decode a frame as every prelude reads it. Corpus `62_nat_parse_through` (`masquerade`, `snat` and port forwards through both tags and past options, a reply translated back through both, a header length below 20 left alone, the tc translations leaving a segment behind an extension header alone) and the cases of `60_l7_parse` that read through without a park, every one through all three oracles; `fwl/tests/unit/test_l7_parse_through.py` plants defects in each oracle (a walk that reads no extension header, a parse or a NAT that reads one tag, a NAT that reads no options, sums 20 bytes of a header with options, or reads the ports 20 bytes in) and turns cases red. `tests/system/test_nat_parse_through.py` connects through port forwards on veths in network namespaces over six paths (untagged, 802.1Q, 802.1ad, 802.1ad and 802.1Q, two 802.1Q tags, IPv4 options), both ways, the kernels' own stacks checking every checksum the NAT rewrote; its control, the NAT reading as it did before, fails the four paths it does not read while the rules still match there.

## Conntrack: `conntrack(pkt).state`

### Construct

A single new accessor exposes the daemon's connection-tracking table
to the language:

```
conntrack(pkt).state
```

`conntrack(pkt)` denotes the connection-tracking view of the packet;
`.state` reads its state as a `ct_state`-typed value compared against
state keywords. A bare `conntrack(pkt)` (without `.state`) is not a
valid expression.

The four states:

| State | Meaning |
|-------|---------|
| `new` | the packet's 5-tuple is absent from the conntrack table |
| `established` | the 5-tuple was found (forward **or** reverse direction) |
| `related` | an ICMP error whose **embedded datagram** names a tracked flow |
| `invalid` | a TCP state-machine violation: a non-SYN segment for an untracked flow |

### Type rules

- `conntrack(pkt).state` has type `ct_state`. The only operators are
  `==`, `!=`, and `in` over a list of state keywords:
  ```
  allow if conntrack(pkt).state == established
  drop  if conntrack(pkt).state == invalid
  allow if conntrack(pkt).state in [established, related]
  ```
  Ordered comparisons (`<`, `>`, `<=`, `>=`) are a compile error.
- The right-hand side must be a state keyword (`new`, `established`,
  `related`, `invalid`). Comparing against a proto keyword, integer, or
  any other operand is a compile error.
- **No protocol guard is required.** Conntrack is evaluated on every
  frame; a non-IP frame simply reads `new`, and so does an IPv6 frame
  in a program that does not parse IPv6 (see Semantics).
  Like the L3 IP fields and the VLAN fields, `conntrack(pkt).state` is
  legal in any context, including before any `pkt.proto ==` test.
- The state keywords (`new`, `established`, `related`, `invalid`) are
  reserved words, like the proto keywords (`tcp`, `udp`, ...). An
  identifier that merely starts with one (e.g. a counter named
  `established_flows`) is unaffected.
- There is no `ct_state` Tier 2 local: `conntrack(pkt).state` cannot be
  hoisted into a variable (`x = conntrack(pkt).state` is invalid). It
  may be compared directly inside Tier 2 `if` conditions.

### Semantics

- **5-tuple.** The lookup key is `(src addr, dst addr, src port, dst
  port, protocol)`, extracted from the variable `l3` pointer so it is
  correct on VLAN-tagged frames. Addresses are network byte order, ports
  host byte order, byte-matching the daemon's `conntrack` map
  (`struct ConnKey` in `include/f/types.h`). For ICMP (and any frame
  with no L4 header) the ports are 0.
- **Lookup.** A single hash-map probe on the forward key; on a miss, a
  second probe on the reverse key (src/dst addresses and ports swapped).
  A hit in **either** direction is `established`; this is what lets a
  reply match the entry its initiating packet created.
- **Refresh.** A hit stamps the entry's `last_seen_ns` and bumps its
  packet count. This is what makes the daemon's `timeout_s` an *idle*
  timeout rather than a lifetime cap: without it an entry was collected
  `timeout_s` after the flow's FIRST packet, so a busy connection lost
  its state mid-flight and a stateful policy began dropping it.
- **Classification.** Forward-or-reverse hit → `established`. Otherwise a
  TCP segment with no SYN flag → `invalid` (data/ACK/RST for a flow whose
  handshake was never seen). Everything else → `new`. `established` takes
  precedence over `invalid`.
- **Entry creation (side effect).** Two constructs insert a forward
  5-tuple into the conntrack table (via `BPF_NOEXIST`):
  1. An explicit `allow` rule (or an explicit `default allow`) that
     permits a packet reading `new`: the packet's own 5-tuple.
  2. A **source-NAT** action (`masquerade`/`snat`) that actually rewrites
     the source: the **post-NAT** 5-tuple (the rewritten source, the
     unchanged destination, and the preserved ports). A NAT'd flow is a
     tracked connection: inserting the post-NAT tuple is what lets the
     reply, which arrives with that tuple reversed, read `established`,
     so a stateful gateway can redirect return traffic back in. Without
     it the canonical `masquerade` + `redirect to wan` / `redirect to lan
     if established` gateway would be outbound-only.
  3. A **destination-NAT** action (`dnat`) that actually rewrites the
     destination: likewise the post-NAT 5-tuple, so the internal
     server's reply reads `established` on its way back out. Same
     argument as (2), same failure without it: a port forward that
     admits the client and drops every reply.

  These post-NAT entries are also what gives each `fwl_nat` mapping an
  anchor the daemon can age it against (see § NAT, mapping lifetime).

  A `drop` on a `new` packet creates **nothing**, the implicit
  fall-through `XDP_PASS` (no matching rule and no `default`) does
  **not** create an entry, and `redirect` alone creates none. This is the
  first family of constructs whose evaluation of one packet changes the
  state a later packet sees.
- **Delivery (tc blocks).** The table is one per node, and an endpoints zone's two hooks both read it: a flow a pod sends to a pod on the same node passes the sender's `@tc_ingress` and then the destination's `@tc_egress`, and the first had already made its entry when the second reads it. So an entry a `@tc_ingress` block creates is **undelivered** (`state` bit `0x08`, beside the teardown marks) until a `@tc_egress` block admits a packet of the flow. A `@tc_egress` block reads the *forward* key of an undelivered entry as absent (the reverse is probed as always, and a miss is classified as any other (`related`, `invalid`, `new`), with no refresh and no teardown mark), and its admission of that packet (what would have created the entry) **delivers** it: the bit is cleared and nothing is inserted, so no flow record is made twice. Everywhere else an undelivered entry is `established`, as it always was: the sender's own later packets, every reply (a reverse hit), an `@xdp` block. The upshot is that the endpoint a flow is delivered to judges its first packet as it judges one from another node, which no hook of this node has seen: a `@tc_egress` block that begins `allow if conntrack(pkt).state in [established, related]` judges every new flow delivered to its endpoint once, whichever node the sender is on, and a `remember` or `rate_limit` behind it counts each connection once. The same holds for what a `@tc_ingress` of another endpoints zone (a node's uplink) admitted and a `@tc_egress` then delivers, and for a pod's flow leaving through the uplink's `@tc_egress`. An XDP program creates entries exactly as before, delivered. Through 0.11 a `@tc_egress` block read a flow a `@tc_ingress` of its node had opened as `established` from its first packet.
- **The state byte.** Each entry's value (`struct fwl_conn_value`, `ConnValue` in `include/f/types.h`) carries a `state` byte the datapath writes and `fd` reads; a packet's classification never depends on it, except `undelivered` at a `@tc_egress` block (above). Its bits, named alike in `fwl/fwl/emitter.py` (`CT_*`), the interpreter and `include/f/conntrack_mgr.h` (`kConn*`):

  | Bit | Name | Set when |
  |-----|------|----------|
  | `0x01` | `tracked` | the entry is made, by every writer (an admission, a NAT, the egress tracker); never cleared, and it means nothing else |
  | `0x02` | retired | never, now: the other side's FIN through 0.11 |
  | `0x04` | `reset` | a TCP RST of the flow, from either side, hits the entry (a mark, never a deletion: the datapath checks no sequence numbers) |
  | `0x08` | `undelivered` | a `@tc_ingress` block made the entry, until a `@tc_egress` block delivers the flow |
  | `0x10` | `fin_forward` | a TCP FIN from the side that opened the flow hits the entry's own key |
  | `0x20` | `fin_reverse` | a TCP FIN from the other side hits its reverse key |
  | `0x40` | `unreplied` | a rule's admission makes a UDP entry; cleared by the first hit on its reverse key |
  | `0x80` | `opening` | a TCP SYN makes the entry (an admission, or the XDP NAT's anchor); cleared by the first segment without SYN that hits its own key |

  A fresh entry reads `0x01` (`0x09` from a `@tc_ingress` block), with `0x80` beside it when a TCP SYN made it and `0x40` when a rule admitted a UDP packet. The marks are made by the probe of a program that reads `conntrack(pkt).state`, on every hit, whatever the verdict; a `@tc_egress` block's miss on an undelivered entry's forward key marks nothing. The XDP NAT (`masquerade`, `snat`, `dnat`) marks its own anchor, which is keyed on the translated tuple and so is hit by no rule's probe on the way out: `opening` from a SYN until the opener's next segment, the opener's FIN, a RST; and as it translates a reply back (`fwl_nat_mark_reply`), the other side's FIN and a RST, so a finished connection reads closed whether or not a rule reads conntrack. A SYN without ACK on an anchor that reads closed (the client used its port again before the collector took the old connection's anchor) starts it again, `opening`. An entry the tc NAT or the egress tracker makes carries `tracked` alone.

  The marks are written from both ends of a flow at once: the opener's packets on the CPU that sends or receives them, the other side's on another. Every mark is set and cleared with an atomic OR or AND (`fwl_ct_mark`, `fwl_ct_unmark` in `fwl/fwl/emitter.py`) on the aligned 64 bits that begin with `state`, the BPF instruction set having no atomic on a byte, and only where the bit is not yet as it should be, so most packets cost no atomic at all. Through 0.18.0 each was a plain read, change and write of the byte, and a mark the other CPU set between the read and the write was lost: about one server FIN in a hundred where two CPUs race one flow's segments (`fwl/tests/unit/test_l7_park.py`, `TestMarksAcrossCpus`), none in 15,000 with the atomics. A Service flow's lifetime (`fwl_svc_life`) is marked the same way (`fwl_svc_mark`).

  **Idle timeouts.** `fd`'s GC gives each entry the idle timeout of its kind (`ConnKindOf` in `include/f/conntrack_mgr.h`; the keys of `conntrack:` in `fd.yaml` and the fields of `set conntrack`):

  | Kind | An entry that is | Default |
  |------|------------------|---------|
  | `tcp_closed` | TCP with both FIN bits, or `reset` | 10 s |
  | `tcp_opening` | TCP and `opening` | 60 s |
  | `tcp_closing` | TCP with one FIN bit | 300 s |
  | `tcp_established` | any other TCP entry | 86400 s |
  | `udp` | UDP and `unreplied` | 60 s |
  | `udp_stream` | any other UDP entry | 300 s |
  | `icmp` | ICMP or ICMPv6 | 30 s |
  | `other` | any other protocol | 600 s |

  `opening` ends on the opener's segment and not on the other side's answer, because the opener sends a segment without SYN only once its SYN was answered: a SYN to a port nobody answers, a scan, and a flood from addresses nobody is at all stay `opening`, whatever the destination sends back. The datapath checks no sequence numbers, so a sender that forges both a SYN and a later ACK from one address makes an entry read established; the destination's RST for the forged ACK then marks it `reset`. Both marks are set when the entry is made and cleared later, so an entry without them (one a datapath before 0.17 made, in a pinned map that outlived the upgrade) reads as the longer-lived kind, established or a stream: never reaped sooner than it would have been. A translated UDP flow is a stream from its first packet (its anchor is written where no reply is seen), and so is a UDP flow this box originates. A bundle says that its datapath writes the marks (`"ct_marks": 1` in `manifest.json`); for one that does not, `fd` holds `tcp_established` to 300 s, the one timeout every flow had through 0.16, because that datapath cannot tell an established flow from a SYN nobody answered and every SYN let through would hold a slot for a day. A half-closed connection gets `tcp_closing`, as long as every flow got before, since its open half may stay quiet. Above 60% of the table's capacity the GC applies a falling share of every timeout (a third when the table is full; `ConnPressureScale`), because a table at its cap refuses new flows, and a flow that is not tracked is one whose replies a stateful policy drops. `show conntrack` names an entry `reset`, `closed`, `half-closed` or `established`, with `delivered` apart, and beside it its kind, how long it has been idle and the timeout that applies to it now. Corpus `fwl/tests/corpus/56_ct_kinds`; `fwl/tests/unit/test_ct_kinds.py` plants each defect in each oracle. Through 0.11 an entry was made with `0x01`, which was also the opening side's FIN, and the other side's FIN was `0x02`: every entry read half closed from its first packet, the other side's FIN alone made the GC reap the connection after 10 s idle, and a listing named such an entry `invalid`. `conntrack` and `conntrack6` outlive a reload and an upgrade in their pins, so an entry 0.11 made is read by this layout: its `0x01` is `tracked`, as it always was in effect, and its `0x02`, which nothing now sets or reads, can only give it the idle timeout where it might have had the closed one: an entry is never reaped sooner than 0.11 would have, and none reads differently to a packet. Corpus `fwl/tests/corpus/52_ct_state`; `fwl/tests/unit/test_ct_state.py` holds the four places to one layout and plants the defects; `tests/test_conntrack.cc` the GC and the listing per state.
- **The value's other half.** Beside `last_seen_ns` and `state`, the value carries a packet count, a u32 that wraps at 2^32 packets, and the Layer 7 state (`l7_base`, `l7_state`, `l7_guard`, `l7_copies`, `l7_rule`, and `l7_released` in what was the last two bytes of padding; once a flow is allowed, `l7_released` carries the deciding rule's tag instead, § Layer 7, "A decided flow across a reload") of a flow a block holds for inspection; `fwl/fwl/l7_abi.py` states the layout, `fwl/fwl/l7park.py` is the datapath that writes it. The count was a u64 whose high half no flow reached, and that half is `l7_base` now, so the value is still 24 bytes and a pinned map an older datapath made is adopted with every entry's Layer 7 state none. A block holds flows when it has a rule reading a Layer 7 field (§ Layer 7); the park is tested on its own in `fwl/tests/unit/test_l7_park.py`, and `fwd` loads a bundle whose manifest says it holds flows only where fd.yaml says f-l7 runs beside it (§ Layer 7, "f-l7 and fwd").
- **IPv6: in a program that parses it.** A program whose block has the
  IPv6 parse path (it names `pkt.src_ip6`, `pkt.dst_ip6`, an IPv6
  address or prefix, an ICMPv6 field or `icmp6`) tracks IPv6 flows
  exactly as IPv4 ones, in a map of their own, `conntrack6`: the key is
  the 5-tuple with the two 16-byte addresses as on the wire (`struct
  ConnKey6` in `include/f/types.h`, 40 bytes), the value the IPv4 map's,
  and lookup, refresh, classification, teardown marks and entry creation
  are the rules above. The protocol and ports are the L4 parse's, where
  the walk of the extension-header chain ends (§ Parse-through), so a
  frame behind extension headers keys with its own flow's tuple; one
  behind a chain the walk does not get past keys with ports 0 and the
  header the walk stopped at, and never matches a TCP or UDP flow. `related` is an ICMPv6 error, types 1 to 4 (destination
  unreachable, packet too big, time exceeded, parameter problem),
  whose embedded IPv6 header and first 8 transport bytes name a tracked
  flow; packet too big is the one IPv6 cannot do without, since routers
  never fragment. The families never share an entry. `fd` ages both
  maps with one rule (`ConntrackMgr`) and adopts `conntrack6` across
  reloads as it adopts `conntrack`; the manifest names it in
  `persistent_maps` only when some block declares it.
- **IPv6 in a program that does not parse it** reads `new` and creates
  no entry: such a program cannot key an IPv6 flow, and its IPv4 code
  and maps are exactly what they were before IPv6 tracking existed.
  The analyzer says so once per zone that uses conntrack and names no
  IPv6 field.

### Edge cases

- *Non-IP frame, or IPv6 in a program without the IPv6 parse path.*
  Reads `new`; creates no entry.
- *ICMP packet.* Tracked as a 5-tuple with ports 0; an untracked ICMP
  packet is `new` (never `invalid`: `invalid` is TCP-only).
- *UDP.* An untracked UDP datagram is `new`; its reply matches via the
  reverse key once the query created the entry.
- *Truncated TCP.* A frame cut before the flags byte cannot prove a SYN,
  so an untracked truncated-TCP segment reads `invalid` (the `l4_ok` /
  flag reads never happen).
- *`established` vs `invalid`.* A non-SYN packet that matches an existing
  entry is `established`, not `invalid`; the table lookup wins.
- *`related`.* An ICMP **error** (types 3, 4, 5, 11 and 12, the five
  RFC 792 messages that carry the datagram that provoked them) reads
  `related` when the 5-tuple of that embedded datagram matches a
  tracked flow in either direction. Nothing else is ever `related`: an
  ICMP **query** (echo, timestamp, …) carries nobody's packet and reads
  `new`, however closely its payload resembles one.
- *`related` creates nothing and refreshes nothing.* An error is
  evidence ABOUT a flow, not traffic belonging to one, so an allowed
  `related` packet adds no conntrack entry and does not stop an idle
  flow from being collected.
- *`established` does not include `related`.* This is the migration
  every policy written against v0.4 must make, and it is the same one
  nftables and iptables require: `allow if conntrack(pkt).state ==
  established` does **not** admit the ICMP errors your own outbound
  flows provoke, which for a masquerading gateway means path-MTU
  discovery is dead and large transfers hang with nothing logged. The
  idiom is `allow if conntrack(pkt).state in [established, related]`.
- *Classification is a property of the packet, not of NAT.* A policy
  with no NAT rule anywhere still classifies errors, because the flows
  it is protecting still provoke them.
- *5-tuple specificity.* A packet to a different port (or address, or
  protocol) than a tracked flow does not match it; it reads `new`.

### Compile errors

| Condition | Error |
|---|---|
| `conntrack(pkt).state < established` | ordered comparison rejected: only `==`, `!=`, `in` |
| `conntrack(pkt).state == tcp` | wrong RHS type (a state keyword is required) |
| `conntrack(pkt).state == 1` | wrong RHS type (a state keyword is required) |
| `conntrack(pkt) == established` | `conntrack(pkt)` is not an expression; access `.state` |
| `conntrack(pkt).state == bogus` | unknown state keyword |

### Examples

```
# Stateful allow: established flows pass; new SSH connections are
# rate-limited; everything else is dropped.
@xdp(eth0)
allow if conntrack(pkt).state == established
drop  if pkt.proto == tcp and pkt.dst_port == 22 limited by rate_limit(5, per=src_ip)
allow if pkt.proto == tcp and pkt.tcp.syn and pkt.dst_port in [80, 443]
default drop

# Drop state-machine violations early.
@xdp(eth0)
drop if conntrack(pkt).state == invalid
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == tcp and pkt.tcp.syn
default drop

# Tier 2.
@xdp(eth0)
def filter(pkt):
  if conntrack(pkt).state == established:
    allow
  if pkt.proto == tcp and pkt.tcp.syn and pkt.dst_port == 80:
    allow
  drop
```

### PKT format additions

The `.pkt` test format gains two v0.4 extensions for conntrack, both
exercised by the three-oracle runner:

- **`state.conntrack`**: a list of pre-seeded forward 5-tuple entries
  (analogous to `state.rate_limit`). Each entry has `src_ip`, `dst_ip`,
  `proto` (required) and optional `src_port`/`dst_port` (default 0). The
  interpreter starts its conntrack table with these entries; the BPF
  oracle seeds the `conntrack` map. An entry with IPv6 addresses (proto
  `tcp`, `udp` or `icmp6`) seeds `conntrack6` instead.
  ```yaml
  state:
    conntrack:
      - { src_ip: "1.2.3.4", dst_ip: "2.2.2.2", src_port: 12345, dst_port: 80, proto: tcp }
  ```
  An entry may name its `state` byte (§ Semantics, "The state byte"): a list of the bit names `tracked`, `reset`, `undelivered`, `fin_forward`, `fin_reverse` and integers (the retired `0x02`), or one integer. Without one it is `tracked`, as the datapath makes an entry.
- **`sequence`**: an ordered list of packets sharing one conntrack
  table, replacing the single `test_packet`/`expected` pair. The runner
  loads the BPF program **once** and runs each step against it, so an
  allowed `new` packet's created entry is visible to a later step. Each
  step carries its own `expected`. In a tc case a step may name the
  zone's other hook (§ Services, "Stats and the `.pkt` additions").
  ```yaml
  sequence:
    - name: client SYN out
      builder: tcp(src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=40000, dst_port=80, syn=true)
      expected: { bpf_action: allow }
    - name: server reply (established via reverse 5-tuple)
      builder: tcp(src_ip="2.2.2.2", dst_ip="1.1.1.1", src_port=80, dst_port=40000, syn=true, ack=true)
      expected: { bpf_action: allow }
  ```
  A step's `expected.conntrack` lists entries in `state.conntrack` form, each with its `state` (or `state: absent`), and both oracles compare those entries of the table after the packet, and no others: the interpreter's, and the BPF oracle's `conntrack` / `conntrack6` dumped after the run. Sequence steps only.
- **`icmp6err(...)`**: an ICMPv6 error carrying the datagram that
  provoked it, the IPv6 counterpart of `icmperr`: `type` (default 2,
  packet too big), `code`, `mtu`, and the embedded datagram's
  `inner_proto` (`tcp`, `udp` or `icmp6`), `inner_src_ip`,
  `inner_dst_ip`, `inner_src_port`, `inner_dst_port`. Corpus
  `fwl/tests/corpus/37_conntrack6`.

## Zones, Per-Zone @xdp, Redirect & `pkt.zone`

The zone model abstracts policy over physical interfaces. The operator
declares named zones (`wan`, `lan`, `dmz`) bound to interface lists,
writes one `@xdp(<zone>)` block per zone, and forwards traffic between
zones with `redirect to <zone>`. This is the first construct where one
`.fw` file compiles to **multiple** BPF programs, one per zone,
cooperating through bpffs-pinned shared maps.

### 6.1 Zone declarations

#### Construct

```
zone wan = [wan0]
zone lan = [lan0, lan1, lan2, lan3]
zone dmz = [dmz0]
```

Zero or more `zone` declarations appear at the top of the file, before
any `@xdp` block. A zone names a set of one or more interfaces; every
interface in a zone gets the same program attached. Interface names are
resolved to ifindexes by the daemon at load time (a missing interface is
a load-time error, not a compile error; interfaces may appear after
boot).

A zone may carry an attribute block after its interface list, written as an `endpoints` zone's is and with its words:

```
zone wan = [wan0] { drop_events = on  stats = on }
```

`drop_events = on | off | <records per second>` has the zone's XDP program record what its rules drop (§ Drop events); `stats = on | off` has it count every verdict it returns (§ Verdict counters). Both are off by default, and a zone without the block, with an empty one, or with both `off` compiles to exactly the bytes it did before the block existed. The attributes are the zone's and not the `@xdp` block's because they are the zone's in an `endpoints` declaration, because a zone has one block, and because the bare `@xdp(<interface>)` form, which has no declaration, is the degenerate single-program case that asks for nothing.

#### Type rules

A zone name is a compile-time identifier, not a runtime value. It
appears only in `@xdp(<zone>)` declarations, `redirect to <zone>`
actions, and `pkt.zone` comparisons, never as a packet-field operand.

#### Compile errors

- **Empty zone**: `zone wan = []`: a zone needs ≥ 1 interface.
- **Duplicate zone name**: two `zone <name> = ...` with the same name.
- **Overlapping interface**: one interface listed in two zones.
- **Unknown or repeated attribute**: `zone 'wan': unknown attribute '<key>' (the attributes are drop_events and stats)`, `zone 'wan' repeats attribute '<key>'`.
- **A value that is not the attribute's**: `zone 'wan': drop_events is on, off, or records per second from 1 to 1000000`, `zone 'wan': stats is on or off`.
- **An attribute on a zone with no `@xdp` block**: `zone 'wan' has drop_events and no @xdp block` (likewise `stats`): it is the zone's own program that records and counts, and a zone that is only redirected to runs none.

### 6.2 Per-zone `@xdp` blocks

#### Construct

```
zone wan = [wan0]
zone lan = [lan0, lan1, lan2, lan3]

@xdp(wan)
def from_wan(pkt):
  if conntrack(pkt).state == established:
    allow
  drop

@xdp(lan)
redirect to wan
```

Each `@xdp(<zone>)` block defines the policy for traffic arriving on
that zone's interfaces. A block is either a Tier 1 rule sequence
(optionally with `default`) or a single Tier 2 `def`, exactly as in
v0.2; the two tiers stay mutually exclusive **per block**. The
single-`@xdp` file with no zone declarations is the degenerate case: one
implicit zone whose name is the `@xdp` argument.

#### Compilation model

- Each zone compiles to its own BPF program (its own `<zone>.bpf.c` →
  `<zone>.bpf.o`), named `fwl_prog` within its object. The daemon
  attaches each object to every interface in its zone.
- Shared state is held in bpffs-**pinned** maps (`LIBBPF_PIN_BY_NAME`):
  above all the `conntrack` map, so a flow established on one zone is
  `established` for every other zone, the requirement that makes a
  stateful gateway work. Loading every zone object under a common pin
  root resolves the pinned maps to one kernel map each. `fwl compile
  --bundle <dir>` emits the per-zone sources, objects, a shared header,
  and a `manifest.json` describing zones, objects, redirect topology,
  the pinned maps, each zone's RULES in policy order, and the identity
  (path, name, SHA-256) of the policy text the bundle was compiled
  from. The rule metadata and the source digest exist so a box can
  answer "what am I enforcing right now" without reading a file: the
  loader captures both in the same call that opens the objects, and
  serves them over the control socket. A zone whose policy is a Tier 2
  function has no rule list and its entry says so (`"form":
  "function"`) rather than reporting an empty one.

#### Compile errors

- `@xdp(<name>)` naming an undeclared zone (when the file declares
  zones).
- More than one `@xdp` block targeting the same zone.

A declared zone need not have its own `@xdp` block; it may exist only
as a redirect destination.

### 6.3 Redirect action

#### Construct

```
redirect to <zone>
```

A terminal action (like `allow`/`drop`) that forwards the packet out one
of the destination zone's interfaces and returns `XDP_REDIRECT`. Valid
as a Tier 1 rule action (`redirect to wan if <cond>`) and as a Tier 2
action statement. **Not** valid as a `default` action (`default` admits
only `allow`/`drop`), so `default redirect to <zone>` is a syntax error.

#### Semantics

The emitter declares one `BPF_MAP_TYPE_DEVMAP` per destination zone
(`fwl_devmap_<zone>`). The daemon populates it at load time with the destination zone's interfaces this host has, in the order the zone declares them, in slots `0..n-1` (a declared interface the host lacks is skipped, so a slot number never says which declared interface it holds). The devmap slot a frame is redirected to IS its physical egress port: nothing downstream picks one. Which slot that is depends on whether the frame is routed or bridged (below).
`redirect` does not open a conntrack entry in v0.4 (NAT-driven flow
creation is Phase 5).

**A devmap is never pinned**, and every zone object that redirects to `<dest>` therefore carries its own copy of `fwl_devmap_<dest>`, which the daemon fills from that object's own `redirects_to`. This is not a choice: a devmap **cannot** be reused from a bpffs pin. The kernel sets `BPF_F_RDONLY_PROG` inside `dev_map_alloc` (so the verifier cannot let a program write through a devmap lookup) while the object declares `map_flags 0`, and libbpf's pin-reuse check compares the two (0 against 128, which can never agree). Under the old bundle-global pin the SECOND zone object to declare `fwl_devmap_<dest>` failed to load with `couldn't reuse pinned map ...: parameter mismatch`, which made a gateway with two inside zones behind one uplink unloadable: the shape `deploy/firstboot` generates for every box with more than two ports. Declaring the flag in the emitter does not work either: `DEV_CREATE_FLAG_MASK` excludes it and map creation returns `-EINVAL`. Per-object copies cost nothing, because the contents are re-derived from the manifest at every load rather than carried between them.

In the map registry (`emitter._MAP_KINDS`) this is `MapScope.PRIVATE` with no zone-qualified name (the same shape as `fwl_scratch` and `fwl_stages`, where the object boundary does the isolating) and `MapLifetime.POLICY`, which is now a statement that nothing of it reaches bpffs to be adopted rather than a rule about what may be. The two axes stay orthogonal: PRIVATE here is not "the contents belong to one zone" (they do not: every copy holds the same ifindexes) but "two zone objects must not land on one kernel map", which is the question `MapScope` actually asks.

**`f` routes.** A redirect is not only an egress decision, it is a
next-hop decision, and the two are not the same question. Through v0.4
the emitted code was one `bpf_redirect_map()`, which forwards the frame
with the Ethernet header it arrived carrying. For a zone-to-zone hop on
one L2 segment that is correct. For a hop across a subnet boundary it
is not, and **masquerade is that second case by construction**: you
cannot translate the source to your own address and then hand the frame
to a MAC you never addressed. The next hop's NIC reports the frame as
`PACKET_OTHERHOST` and its stack discards it before any socket exists.

So a redirect now resolves the next hop through the kernel's own
routing table (`bpf_fib_lookup`) and re-addresses the frame to it:

1. If devmap slot 0 is empty, nothing is known about this zone and the
   frame is forwarded L2-adjacent without consulting the FIB (this is
   also what makes an unpopulated devmap behave exactly as before,
   which is what a `.pkt` case without a `topology:` sees).
2. `bpf_fib_lookup` with the packet's post-NAT addresses and the
   ingress ifindex.
3. On `BPF_FIB_LKUP_RET_SUCCESS`, **the egress ifindex the FIB returns
   must be one of the zone's interfaces**, matched against the ifindex
   in every slot the zone declares, never against slot 0 alone. A box
   with a default route resolves every destination, so without this
   check a zone hop on an unrouted segment would be stamped with the
   default gateway's MAC, which lives on a different interface. A
   mismatch is counted (`off_zone`) and the frame is forwarded
   L2-adjacent.
4. Otherwise: the destination MAC and source MAC are written from the
   lookup, the TTL is decremented, and the IP checksum updated, and the
   frame is redirected to **the slot holding the interface the FIB
   chose**. The MACs were written for that segment; sending the frame
   out any other port of the zone puts it on a wire where nobody owns
   its destination MAC.

The failure outcomes follow the kernel's own classification:

| FIB result | Outcome |
|---|---|
| `SUCCESS`, ifindex is one of the zone's | routed (MACs rewritten, TTL decremented), out that interface |
| `SUCCESS`, ifindex is not the zone's | forwarded L2-adjacent, counted `off_zone` |
| `BLACKHOLE` / `UNREACHABLE` / `PROHIBIT` | `XDP_DROP`, counted `no_route` |
| `NO_NEIGH` | `XDP_PASS`, counted `no_neigh`, next hop recorded in `fwl_neigh_wanted` |
| anything else (incl. `FWD_DISABLED`, no route) | forwarded L2-adjacent |
| TTL ≤ 1 | `XDP_PASS`; the stack owns the ICMP time-exceeded |

`NO_NEIGH` is the one the stack cannot recover from on its own, and the consequence is bigger than one lost frame. Handing the packet up is what would normally trigger the ARP, but a **source-translated** packet does not survive that trip: its source is one of this box's own addresses and `fib_validate_source` rejects it as a martian *before* anything asks for a neighbour, so **no ARP is sent at all**. The next frame meets the same empty table. A reboot empties that table, so a masquerading box comes back forwarding nothing, with every other field reading healthy, until something the box itself originates happens to go the same way. Measured under qemu on 2026-08-15, twice: seven forwarded frames across a TCP client's whole retry window all counted here, `routed` 0, nothing on the far wire, and afterwards no neighbour entry of any state for the next hop.

So the datapath records what it could not resolve. `bpf_fib_lookup` has already computed it: `fib.ipv4_dst` holds the **next hop** (the gateway for a via route, the destination itself when it is on-link) and `fib.ifindex` the egress device. The pair goes into `fwl_neigh_wanted` (a bundle-wide hash of at most 64 entries) and `fd` asks the kernel to resolve what turns up there (rtnetlink `RTM_NEWNEIGH` with `NTF_USE`, so the only frames on the wire are the ARP the kernel would have sent for the packet, under the kernel's own retransmit limits).

The record is written **only when the FIB's egress ifindex is one of the zone's interfaces**, the same test `off_zone` makes one row up. That is what bounds the addresses a firewall daemon can be made to ARP for to the ones a loaded policy routes to, and it is why the management port can never be one of them: nothing redirects to it, so no XDP program names it.

The first frame is still lost and still counted. `no_neigh` is not conditional on any of this: the sender's retransmit is what crosses, and a count that keeps climbing means the next hop is not answering ARP.

`net.ipv4.ip_forward` is therefore load-bearing rather than advisory:
with it at 0 the lookup returns `FWD_DISABLED`, no next hop is
resolved, and every forward degrades to the L2-adjacent behaviour.

It is owned by `fd` rather than configured, and the box **fails
closed**: the knob is raised only while a compiled bundle is attached
to at least one interface, and lowered whenever one is not: while
`fd` starts, when it refuses a bundle, when an attach leaves nothing
in the packet path, when it stops, and when it is killed. The
generated drop-in (`f-sysconf render sysctl`) sets it to 0 and is only
the boot-time floor. The reason: a box that does not forward is a
visible fault, and a box that forwards what it is not filtering is an
invisible one, measured, on an image whose bundle had been removed,
as an inbound connection completing through a box whose daemon was in
`auto-restart` and whose XDP programs did not exist.

**IPv6 forwarding is closed on the same occasions, and given back as it was.** Its value is the system configuration's, not `fd`'s (`f-sysconf` writes `net.ipv6.conf.all.forwarding` and each port's own `forwarding` from the zones' `ipv6` stances), so `fd` does not decide it: wherever it lowers `ip_forward` it lowers `all.forwarding` too, keeping what it was in `/run/f/ipv6-forwarding` first, and where it raises `ip_forward` it puts that value back and removes the file (`include/f/ipv6_forwarding.h`). The file is what carries the value from a stop to the next `fd`; it is under `/run`, so a reboot forgets it and the drop-ins set the boot value again. A value raised by something else while `fd` was away is left as it is. While the file is there, `f-sysconf apply` writes the configuration's `all.forwarding` into it, and a 0 into the kernel as well, but not a 1 (`include/f/sysconfig/ipv6.h`, `Ipv6Options::fwd_saved_path`): `fd` cannot tell a 0 from its own lowering, so without it a zone set to `ipv6: off` and applied while `fd` was stopped was raised to 1 again at the next start, and a stance that forwards IPv6, applied while `fd` is away, would forward it with nothing filtering it. A saved 0 gives back nothing. Not told apart: a 0 written by hand (`sysctl -w`) while `fd` is away, which the next start raises to the value kept; set it in the configuration, or remove `/run/f/ipv6-forwarding`. `sysctl --system` writes the drop-in's value, the configuration's, into the kernel and not into the file, so with a stance that forwards IPv6 it opens IPv6 forwarding while `fd` is away, as at boot (below) (`tests/system/test_l7_gateway.py --only detach6conf`). Through 0.18.4 `fd` left IPv6 alone, and a box stopped with `on_stop: detach` forwarded IPv6 with nothing in the packet path: a WAN-to-LAN connection its policy drops connected as soon as `fd` stopped (`tests/system/test_l7_gateway.py --only detach6`), and on 0.18.0 to 0.18.3 the gateway suite's detach round had 90 to 96 IPv6 connections a round reach the server around the proxy (`--only proxyrestart`).

The one knob written is `all`, and every other is put back. The kernel forwards IPv6 only while `all.forwarding` is set (a port's own value does not gate `ip6_forward`; the bench shows it, `all` at 0 and every zone port's at 1 forwarding nothing). But a write of `all` is copied into `default` and into every interface's own `forwarding`, and that per-interface value is what makes a port a router or a host: whether it acts on an RA where `accept_ra` is 1, whether it sends router solicitations, the IsRouter flag in its neighbour advertisements, and, while `fd` runs, whether `bpf_fib_lookup` routes a frame arriving on it (above). So after each write of `all`, `fd` writes `default` and each interface's own value back to what it read just before. While `fd` is away the kernel forwards nothing, and every port keeps the router or host behaviour the configuration gave it: a WAN does not start taking the provider's RA and default route because `fd` stopped, and a port kept at 0 is not raised to 1 when `fd` starts. Not undone: the kernel drops the default routes it learned from RAs, on ports whose `accept_ra` is not 2, at every write of 1 to any `forwarding` (`f-sysconf apply`'s too), so a port that takes its default route from an RA with its own forwarding at 0 and `accept_ra=1` takes it again at the next RA. A port with `force_forwarding=1` (Linux 6.17) forwards whatever `all` says, and `fd` does not touch that knob.

After a kill `fd` runs no stop: its XDP programs stay attached and go on filtering both families, and every knob stays where it was. `fd.service`'s `ExecStopPost` (`fwd close-forwarding`) lowers `ip_forward` alone, so a killed `fd` under systemd leaves IPv6 forwarding on behind the programs it left, and the next start lowers it before it loads anything and gives it back once armed, as after a clean stop. An uninstall (the marker in § Attaching at runtime) gives IPv6 forwarding back after everything is detached, since nothing of `f` is left to filter it: what it was before `fd` lowered it. `on_stop: keep` leaves both knobs as they are, and its next start lowers neither. Not covered: at boot `systemd-sysctl` applies the IPv6 drop-in (`10-f-ipv6.conf`) before `fd` starts, so IPv6 forwarding is on from then until `fd`'s start lowers it; IPv4's drop-in is a floor of 0, IPv6's is the configuration's value.

Which of the two a forward took is **not observable on the wire**. Both
put the same frame on the same cable; only the far side's stack tells
them apart, and only by dropping one of them. `fwl_route_stats` (one
per-CPU array per bundle, surfaced as the `route` section of
`fctl status`) is where the difference is written down.

Routing covers untagged IPv4 and IPv6. An IPv6 frame is looked up in the FIB's IPv6 table and, routed, leaves with its hop limit one less (no checksum covers it) and the next hop's MACs, through the interface the FIB chose (`fwl_route_l2_v6`, counted with IPv4's in `fwl_route_stats`). What the kernel does better is passed to it: a next hop with no neighbour entry yet (the stack solicits it while it forwards the frame; IPv6 is never translated here, so the frame's source is not one of the box's own and nothing discards it as a martian), a hop limit that would expire, and a frame too big for the route (the stack's packet too big); a blackhole, unreachable or prohibit route drops it. With IPv6 forwarding off on the ingress interface (`net.ipv6.conf.<if>.forwarding`), or no route, the frame is bridged as before. Until this, an IPv6 frame was always bridged: it left with the MACs it arrived with, so a next hop on another segment discarded it as not addressed to it, and the hop limit was not decremented. A tagged frame keeps the L2-adjacent behaviour, because re-addressing a tagged frame without touching its tag addresses the right host on the wrong segment.

**A bridged frame into a zone of several interfaces is flooded to all of them but the one it arrived on.** "Forwarded L2-adjacent" names the header, not the port: a bridged frame has no FIB answer, so nothing says which of the zone's interfaces its destination sits behind. For a zone of one interface there is no choice and the frame goes out that interface, including back out the one it arrived on (the hairpin below). For a zone that declares more than one, the redirect is `bpf_redirect_map(&fwl_devmap_<zone>, 0, BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS)`: one copy to every interface in the devmap except the ingress, which is what an Ethernet bridge does with a frame whose destination it has not learned. The cases are a tagged frame, a destination with no route, forwarding off (`ip_forward`, or IPv6 forwarding on the ingress interface), and a route out of some other zone (`off_zone`).

The alternatives, and why not:

- **One port.** Through this revision every bridged frame, and every routed one whose route left through any interface but the first, went out slot 0. The destinations behind the other interfaces never received a frame, and the box read as healthy: the daemon logged `devmap -> 'lan' (2 ifaces)` and both of the oracles that existed agreed, because neither could observe an egress (finding `2026-08-16-multi-iface-destination-zone-redirect-only-uses-first-iface`). Any fixed choice of port is that defect again for every destination not behind it.
- **Refusing it at compile time.** Whether a frame is bridged is the kernel FIB's answer for that packet, not a property of the rule: the same `redirect to lan` routes an untagged frame and bridges a tagged one. The only thing the analyzer could refuse is every redirect into a multi-interface zone, which would remove the routed case along with the ambiguous one.
- **Dropping it.** Fails closed and is visible in a counter, but turns a zone of two ports into one that forwards no IPv6 at all, a regression against a box that, today, at least reaches the hosts behind its first port.

The flood stays inside the zone the policy named (no frame reaches an interface the policy did not send it to) and puts at most one copy on each of the zone's links, so no single link carries more than it would have had the destination been behind it. `bridged` counts frames, not copies. `BPF_F_BROADCAST` needs Linux 5.13; on an older kernel `bpf_redirect_map` rejects the flag and the frame is aborted (visible on the `xdp:xdp_exception` tracepoint), never sent out the wrong port. A zone of one interface does not use the flag and is unaffected.

A destination zone may declare at most 64 interfaces, the devmap's size. Past that the daemon's write for the 65th slot would fail and the interface would never receive a frame, so the compiler refuses the declaration instead.

**A port whose redirects would be dropped in native mode runs generic.** From a port running native XDP, `bpf_redirect_map` hands the frame to the target driver's `ndo_xdp_xmit`. A target without one (on 6.3 and later, a device whose XDP features lack `NETDEV_XDP_ACT_NDO_XMIT`), or one running generic XDP itself, refuses it, and the kernel drops the frame with nothing but the `xdp:xdp_redirect_err` tracepoint to say so. From a port running generic XDP the frame is an skb already and leaves through the target's ordinary transmit path, which every device has. So `fd` reads each zone port's XDP features before it attaches, and runs generic every port whose zone redirects to a port that cannot take frames from native XDP; that makes the port a non-target in turn, and the rule is applied until nothing changes (`src/xdp_modes.cc`). **Targets first.** Some drivers (virtio_net among them) advertise `NETDEV_XDP_ACT_NDO_XMIT` only while a native XDP program runs on the port, since they set up their XDP transmit queues for one: read before anything is attached, such a port looks like a driver without `ndo_xdp_xmit`, and every port redirecting to it went generic at each cold start until the first reload. So `fd` attaches the zones in an order that puts every zone after the zones it redirects to (a cycle is broken where the walk meets it), and plans each zone's ports just before it attaches them, from the features read then; a port this load has already attached counts as native only if it runs native. After the attach it plans again from the modes the ports actually run in, since a driver may refuse a native attach the features promised: a port that now needs generic is moved to generic, and a port planned generic whose targets now all take frames from native XDP is moved to native, each with a microsecond off the port, until nothing changes. Two such ports redirecting into each other (both virtio_net, each zone redirecting to the other) stay generic: whichever went native first would redirect into a port with no native program. The reason `fctl status` gives says which case it is: the target has no native XDP, its driver has no `ndo_xdp_xmit`, it offers none while no native program runs on it, or it runs generic itself. Each such port is logged at warning, naming it, its driver and the target with its driver, and listed by `fctl status` (`xdp[<port>]`) and under `show zones`. Handing the frame to the stack instead (`XDP_PASS`) was rejected: a masqueraded frame carries one of the box's own addresses as its source, and the stack discards it as a martian. A kernel before 6.3 has no feature query; there a port is taken to accept redirected frames when its own native attach succeeded, which is right for every driver without native XDP and wrong only for one with native XDP and no `ndo_xdp_xmit` (ixgbevf, nicvf, nfp). f's supported floor is 6.6, so this matters only on a kernel it does not support.

#### Edge cases

- **Hairpin** (`redirect to <ingress zone>`) is permitted; it forwards
  back out the arriving zone (an unusual but valid configuration). A
  routed hairpin leaves through the interface the FIB chose, which may
  be the arrival interface. A bridged hairpin into a zone of one
  interface goes back out that interface; into a zone of several it is
  flooded to the zone's other interfaces and not back onto the arrival
  segment.
- **Redirect destination down**: the kernel drops the frame at
  `xdp_do_redirect`; no crash.
- **Redirect without prior NAT** is valid: pure L2/L3 forwarding.
- **Redirect on a segment the box has no route to** keeps working: the
  lookup fails, the frame is forwarded unchanged, and `bridged` counts
  it. A bridge does not need a routing table.
- **A multi-interface zone routes through whichever of its interfaces
  the FIB chooses**, and a declared interface the host lacks is simply
  not a candidate. Proven by `fwl/tests/corpus/28_zone_egress`, whose
  cases carry a `topology:` and whose BPF oracle runs the program inside
  a network namespace built to match and reads the egress off the veth
  peers the kernel transmitted to.

#### Compile errors

- `redirect to <unknown_zone>`: destination not a declared zone.
- `redirect to <zone>` in a file that declares no zones.
- A zone that declares more than 64 interfaces (the devmap's size).

### Reject action

```
reject if pkt.proto == tcp and pkt.dst_port == 23
default reject
```

`reject` is `drop` that tells the sender. It is a terminal action wherever `drop` is one (a rule, `default`, a statement of a `def` body or of a helper), in an `@xdp` block. The packet is discarded, and the frame it came in is rebuilt as the answer and sent back out of the port it arrived on (`XDP_TX`):

| The rejected packet | The answer |
|---|---|
| a TCP segment | a TCP RST (RFC 9293 § 3.10.7.1): to a segment with ACK, a bare RST whose sequence number is the acknowledged one; to one without, RST and ACK, acknowledging what the segment held |
| a UDP datagram | ICMP destination unreachable, port unreachable (type 3 code 3); for IPv6, ICMPv6 type 1 code 4 |
| an ICMP or ICMPv6 echo request, and every other protocol | ICMP destination unreachable, communication administratively prohibited (type 3 code 13); for IPv6, ICMPv6 type 1 code 1 |

The answer's source is the address the packet was sent to, its TTL or hop limit is 64, and an ICMP error quotes the rejected packet's IP header and the eight bytes behind it (IPv6: the header and eight bytes). A frame with one 802.1Q tag is answered with its tag. The sender's `connect()` then fails at once with "connection refused" where a `drop` leaves it to time out.

**What is never answered.** A firewall that answers can be made to answer somebody else: a packet with a forged source turns the answer on the forged address. So a `reject` answers a packet from one host to one host and nothing else, and is `drop` for:

- a TCP RST, an ICMP message other than an echo request (an error is never answered with an error; RFC 1122 § 3.2.2), an ICMPv6 message other than an echo request (neighbour discovery and multicast listener reports among them);
- a frame whose Ethernet destination is a group or the broadcast address; an IPv4 source or destination in `0.0.0.0/8` or from `224.0.0.0` up (multicast, the reserved block, the limited broadcast); an IPv6 multicast source or destination, and the unspecified source;
- a fragment other than the first, an IPv4 header with options, an IPv6 packet behind an extension header (a fragment header included), a frame behind two tags or an 802.1ad tag: the rules read through all of these (§ Parse-through), the answer is not built behind them;
- a packet too short to quote (an IP datagram of less than 28 bytes, an IPv6 payload of less than 8).

**The budget.** A program answers at most 100 packets a second (`reject_abi.RATE`; the window is the program's own map, `fwl_reject_rl_<zone>`). Past that a `reject` is `drop` until the next second. An answer is 54 or 70 bytes on the wire (74 or 110 for IPv6) whatever the size of the packet it answers, so the most a flood with forged sources can aim at anybody through one zone is 100 such packets a second: 11 kB.

**As a drop.** A reject is recorded and counted as the drop it is, as the packet that arrived: a zone with `drop_events` records it with its rule (`show drops` reads `reject if ...`, or `default reject`), and a zone with `stats = on` counts it under `drop` with the rejected packet's bytes. Neither says whether an answer was sent. Conntrack: a `reject` on a `new` packet creates nothing, as a `drop` does.

**tc blocks refuse it.** `reject` in a `@tc_ingress` or `@tc_egress` block of an `endpoints` zone is a compile error. The answer leaves by the port the packet came in on, which is right for a zone's port and has no counterpart at a pod's veth for a packet on its way to the pod (`@tc_egress`), whose sender may be a pod on this node, another node or the uplink. A Service with no backend is still refused with an ICMP error there (§ Services).

**Where the answer goes.** `XDP_TX` returns the frame to the station it came from, with the Ethernet addresses turned round. That is the sender itself or the router it came through, so no route is looked up and the answer does not depend on this box having a route to the sender. It does not pass this box's own stack, the egress conntrack tracker or any other zone's program.

**A veth port.** Across a veth pair the kernel hands an `XDP_TX` frame to the other end only when that end runs an XDP program of its own; with none, the frame is counted as sent and never arrives, and the sender waits as it would for a `drop`. A physical port has no such rule, and neither has a program attached in generic mode. `fd` logs a warning when it loads a rejecting zone onto a veth (`RejectOnVethNote`). It matters for a box whose zone port is a veth (f in a container, a test rig in namespaces): give the other end any XDP program, one that returns `XDP_PASS` will do.

**Emission.** A rule's `reject` returns `FWL_REJECT`, which is no XDP action; every entry program of an object that has one (each stage of a split pipeline) is wrapped: the body runs, the verdict counter and the drop record see the packet as it arrived, and then `fwl_reject` builds the answer (`fwl/fwl/reject_abi.py`, the one statement of the rules above; `answer` there is the interpreter's model). An object without a `reject` carries none of it.

**`.pkt`.** `expected.bpf_action: reject` is a reject that answered (the BPF oracle's program returned `XDP_TX`); one that did not is `drop`. `expected.output_packet` asserts the answer, with three keys beside the ones it had: `tcp_flags` (`rst` or `rst,ack`), `icmp_type` and `icmp_code`; for IPv6 `icmp6_type`, `icmp6_code` and `inner_src_ip6` / `inner_dst_ip6` as before. Every checksum of an asserted frame is checked. Corpus `fwl/tests/corpus/57_reject`; `fwl/tests/unit/test_reject.py` plants each defect in each oracle and spends the budget with the rate made small.

### 6.4 `pkt.zone` field

#### Construct

```
@xdp(lan)
allow if pkt.zone == lan      # constant-true in this block
drop
```

`pkt.zone` is a **compile-time constant** within an `@xdp` block: the
compiler knows the block's zone, so the comparison folds to `1`/`0` in
the emitted C and to a fixed boolean in the interpreter. Useful in
shared helpers (future multi-def, § 6.5) that branch on ingress zone.

#### Type rules

Type: zone enum. Operators: `==`, `!=`, and `in [<zone>, ...]`. The RHS
zone names must be declared. Ordered operators (`<`, `>`, `<=`, `>=`)
are a compile error.

#### Compile errors

- `pkt.zone` compared against an undeclared zone.
- `pkt.zone` with an ordered operator.
- `pkt.zone` in a file that declares no zones.

### `pkt.to_box`: the box's own addresses

#### Construct

```
@xdp(lan)
allow if pkt.proto == udp and pkt.dst_port == 67
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443
allow if pkt.to_box
masquerade
redirect to wan
```

`pkt.to_box` is true when the packet's destination address is one of the box's own: any address the kernel lists on any of the box's interfaces, IPv4 or IPv6, the uplink's and the loopback's included. It is what a rule for the box's own services means when it cannot name an address: a LAN addressed by DHCP, a box whose addresses the host's network configuration owns (`addressing: external`), or a box with several addresses. A rule written for a port alone above a `masquerade` takes every connection to that port, to the box or past it (§ NAT, "An `allow` above the masquerade"); with `pkt.to_box` it takes only those to the box.

#### Type rules

A bool field, used as the TCP flags are: bare in a condition, under `not`, in `and` and `or`, and in Tier 2 as an `if` condition or a `bool` local (`mine = pkt.to_box`). It is never compared (`pkt.to_box == 1` is a syntax error) and never assigned. It needs no guard: it is read on any packet whose IP header was parsed, of any protocol. It is valid at every hook (`@xdp`, `@tc_ingress`, `@tc_egress`) and in a shared helper.

#### Semantics

- **The destination as the rules read it.** That is the packet as it arrived, after the reverse translation that runs before every rule (§ NAT), as `pkt.dst_ip` reads it: a `dnat` above the rule rewrites the frame that leaves, not what the rule compares, so a port forwarded to the box itself is not `pkt.to_box`, and its rule is written for the public address and port, as the `dnat` is (`corpus/68_to_box/dnat_reads_the_destination_as_it_arrived`).
- **Whichever family the block parses.** In a block that parses IPv6 (it names an IPv6 field, address or `icmp6`, or holds flows for Layer 7, § v0.2 Compilation), an IPv6 packet's destination is looked up among the box's IPv6 addresses. `pkt.to_box` does not by itself make a block parse IPv6: in one that names nothing of IPv6, an IPv6 frame meets the block's default as it always did, and `pkt.to_box` reads IPv4 alone. An IPv4-mapped IPv6 destination (`::ffff:10.0.0.1`) is an IPv6 address and never the box's IPv4 one. A frame whose IP header was not parsed has no destination; the prelude's early out passes it before any rule.
- **Where the addresses come from.** `fwd` keeps them in two pinned maps, `fwl_l7_local4` and `fwl_l7_local6` (the ones the Layer 7 park reads, § Layer 7 "A connection to the box itself is not held"; `src/l7_local.cc`), from the kernel's address list: when it loads a bundle, as soon as the first object that declares them is loaded and before any program of the bundle is attached, so no packet meets a program reading empty maps; and once a second after, so an address a DHCP client gains, or one taken away, counts within a second. The maps are kept across a reload (`persistent_maps`), so a reload never empties them either. A packet to an address the box has held for less than that second reads false.
- **Not in a rule f-l7 decides.** The park holds no flow to one of the box's addresses, and f-l7 does not know them, so `pkt.to_box` in an L7 rule, or in a rule between the first and the last L7 rule, is refused (`pkt.to_box in an L7 rule: ...`). Above the first L7 rule and below the last it is read as any packet condition is.

#### Cost

An object whose block reads `pkt.to_box` declares the two maps (two of the verifier's 64; none more where the block holds flows for Layer 7, whose objects have them already) and one inlined lookup per read, in the packet's family. Measured with Linux 6.12's verifier on the policy 0.17.0's firstboot wrote for a gateway (`fwl/tests/unit/data/firstboot_0170_gateway.fw`): its LAN object holds 8 maps and is verified in 31,239 instructions; with the two management rules rewritten for `pkt.to_box` (§ NAT, "An `allow` above the masquerade"), 10 maps and 31,450 instructions. With a rule by name added below the masquerade, which parses IPv6 for the park, 21 maps either way and 71,171 instructions before, 85,812 after: under 9% of the verifier's 1,000,000.

#### The oracles

A `.pkt` case's `box_addresses: [<address>, ...]` is the list `fwd` would write (`l7_local`, its older name from when only the park read it, is read the same; a case gives one or the other). The interpreter answers from it; the BPF oracle writes it into the maps of every object that declares them before the run. `show verdict` (the CLI's and the console's) writes the box's addresses as the kernel lists them into the case it hands `fwl interpret`, so its verdict on a packet to the box is the datapath's. `fwl/tests/corpus/68_to_box` has the cases (both families, a block that parses no IPv6, `not`, Tier 2, a helper, `@tc_ingress`, beside a park in a sequence, after a `dnat`, the refusals), and `fwl/tests/unit/test_to_box.py` plants a defect in each oracle (a lookup that never finds the box, one of the source address, maps left empty) and holds the measured object to the limits.

#### Compile errors

- `pkt.to_box` compared or assigned.
- `pkt.to_box` in an L7 rule, or between the first and the last L7 rule of a block.

### `pkt.cgroup`: the cgroup of the socket that sent the packet

*Since 0.19.*

#### Construct

```
table pod_cg { kind = cgroup  max = 1024  source = "/var/lib/f/tables/pod_cg.txt" }
endpoints uplink { source_check = off }

@tc_egress(uplink)
drop if pkt.cgroup in pod_cg and pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
allow
```

`pkt.cgroup in <table>` is true when the packet carries the socket that sent it (a packet of the box's own, at a `@tc_egress` hook) and that socket's cgroup, or one of its ancestors, is an entry of the table: a table of `kind = cgroup`, whose entries are cgroup v2 ids. It is how one workload's connections are told apart from the rest of a host's where they all leave from the host's address: on a Kubernetes node, a hostNetwork pod's, which is every process under the pod's cgroup (docs/kubernetes.md, "hostNetwork pods by name").

#### Type rules

Only as `pkt.cgroup in <table>`, and `not pkt.cgroup in <table>`, against a table of `kind = cgroup` (`pkt.cgroup == 5` is a syntax error, a table of another kind is refused, and so is a cgroup table against any other field). Only in the rules of a `@tc_egress` block: refused in an `@xdp` block (no skb, let alone a socket), in a `@tc_ingress` block (a packet arriving has no socket of the box's own yet), in a Tier 2 body and in a shared helper. It needs no guard.

#### Semantics

- **The socket's cgroup and its ancestors.** The program asks the kernel for the cgroup of the skb's socket at each level of the hierarchy from the root (level 0) down, `bpf_skb_ancestor_cgroup_id`, and looks each up in the table; the first that is an entry makes it true. 16 levels are read; a cgroup deeper than that is not asked about.
- **A socket's cgroup is set when it is made**, to the cgroup v2 of the process that makes it, and never changes: a socket handed to another process keeps it, and a process moved to another cgroup keeps its sockets' and makes new ones in the new one. Only cgroup v2 counts (on a host with v1 controllers the socket's v2 cgroup is still what is read).
- **No socket, no cgroup.** A forwarded packet has none (the stack orphans what it receives) and is in no table. A TIME_WAIT socket's packet (an ACK or a RST it answers with) reads as none; a request socket's (a SYN-ACK) reads its listener's.
- **An id is the kernel's**: the inode number of the cgroup's directory in the cgroup2 filesystem, unique for as long as the kernel runs (an id is never given again).
- **In a rule f-l7 decides.** At a `@tc_egress` park (§ Layer 7) `pkt.cgroup in` may stand in an L7 rule and in any rule after the first: the datapath reads it in the hold predicate, so only the connections of sockets under the table's cgroups are held (and, with f-l7 gone, reset), and the park writes it into each copy event for f-l7 (`cgroups`, the key tuple's padding: bit k for the k-th cgroup table the rules from the first L7 rule on read, in order of first read; at most 24 such tables a block). `l7.json` writes it as `{"field": "pkt.cgroup", "op": "in", "bit": k}`, and lists no cgroup table in `tables`: f-l7 reads none.

#### Cost

Each table is a hash of u64 ids, one of the verifier's 64 maps. Each read is a loop of at most 16 helper calls and lookups, in every rule that reads it and, at a park, once more for each copy event. *Since 0.19* the loop is a global function of its own (`fwl_tbl_<id>_cgroup`), which the verifier walks once: inlined, each of its ways out went on into every rule after it, and a block whose every rule reads a cgroup table (the agent's rules for a hostNetwork pod at the uplink, each under its selector) cost the verifier tens of thousands of instructions a rule. Measured on the agent's widest uplink (`agent/tests/test_stack_budget.py` and `test_insn_budget.py`, the `-hostnet` and `-hostnetpkt` shapes): one policy deciding hostNetwork pods by name adds 2 maps to the uplink's `@tc_egress` (its cgroup table and a table of addresses its rules read), 46 to 48; four, 54; one with three per-packet rules and its rules by name beside one with a `default drop`, 46 to 50, and four with a `default drop`, 54 (WireGuard and the tunnel; 47, 51 and 55 natively routed in the clear). The verifier walks that program in 148,533 instructions beside the node's own rules by name, 149,902 with one policy by name, 154,077 with four, 218,847 with the per-packet pair and 224,255 with the four (Linux 6.12; inlined, 162,965, 201,525, 309,993 and 314,729); on 6.6.164 259,128, 260,377, 263,857, 324,334 and 329,331 (33% of its 1,000,000).

#### The oracles

A `.pkt` case's `socket_cgroups: [<id>, ...]` is the cgroups of the socket that sent every packet of the case (and of every step of a sequence), level 1 first, its own last; without it the packets have no socket (docs/PKT_V02_SPEC.md). The interpreter reads it as written. `BPF_PROG_TEST_RUN` gives every packet a socket in the cgroup of the process that runs it, so the BPF oracle writes the case's ids as that process's own (the case's last is its cgroup, the one before its parent, and so on; the chain may be no deeper than the process's) and every other id of the case's tables as one no cgroup has. Corpus `fwl/tests/corpus/69_cgroup` (the socket's own cgroup, an ancestor, a sibling, no socket, an empty table, `not`, the refusals; held, decided and not held at a `@tc_egress` park, TCP and QUIC, two tables' bits, f-l7 gone); `fwl/tests/unit/test_cgroup.py` plants a defect in each oracle.

#### Compile errors

- `pkt.cgroup` compared with anything but `in`, or against a table not of `kind = cgroup`; a cgroup table against another field.
- `pkt.cgroup` outside the rules of a `@tc_egress` block.
- More than 24 cgroup tables read by the rules from a block's first L7 rule on.

### 6.7 `rate_limit` zone scope: `scope=`

v0.1 defined `rate_limit(N, per=<field>)` for a world with one program.
v0.4 compiles one program per zone, which raises a question v0.1 could
not ask: when a policy carries that rule in more than one zone, is `N`
a budget per zone or a budget for the bundle? Through v0.4 the answer
was per zone, by implementation and not by statement. `scope=` states
it.

#### Construct

```
<rule> limited by rate_limit(<N>, per=<field>[, scope=<zone|global>])
```

`scope` is optional and its **default is `zone`**, the behaviour every
policy written before this section already had, so adding the field
changes no deployed policy's meaning.

#### Semantics

- **`scope=zone`** (default): the bucket belongs to the zone program
  that holds the rule. A rule written into three zones is three
  independent budgets: each zone admits `N` per second per bucket key,
  so the bundle admits up to `3N`.
- **`scope=global`**: one bucket for the rule across the whole
  bundle. Every zone program that holds the rule spends the same
  budget, so the bundle admits `N` per second per bucket key no matter
  which zone the traffic arrives on.

Everything else about the primitive is unchanged: the one-second
window, the pre-increment comparison, and the "fires once the bucket
already holds `N`" reading of v0.1 § *The rate_limit Modifier* all
apply identically under both scopes.

**`scope` says nothing about CPUs; `precision=` does.** A bucket is counted once for the machine by default (`precision=exact`), under both scopes, so a global budget is `N` per second per bucket key for the bundle and the machine. With `precision=per_cpu` each CPU keeps its own count within the map `scope=` chose, which is what every bucket was until *Precision* below was added: then a global budget is `N` per second per bucket key **per CPU**.

**Which rules share a global bucket.** A `scope=global` bucket is one
bucket *per rule*, and "the same rule" means structurally the same
rule: same action, same condition, same threshold, same `per=` field,
same scope. That is what makes the common multi-zone shape work: one
rule written once per `@xdp` block is one rule, so it gets one bucket.
Two rules that differ anywhere in that list are two rules and get two
buckets, even when both say `scope=global`. Source position is not part
of the identity; a rule's line number and its index within its zone are
not.

#### Composition with `per=`

`scope` and `per=` are independent and orthogonal, and both are needed
to describe a bucket: `per=` chooses **how the traffic is divided into
buckets**, `scope` chooses **how far each bucket reaches**.

| | `scope=zone` (default) | `scope=global` |
|---|---|---|
| `per=src_ip` | each source IP gets `N`/s **in each zone** | each source IP gets `N`/s **across the bundle** |
| `per=dst_port` | each destination port gets `N`/s in each zone | each destination port gets `N`/s across the bundle |

`per=src_ip, scope=global` is the meaningful combination for a DoS
control: one attacking source cannot get a fresh budget by moving to
another zone's interface. `per=src_ip, scope=zone` is the meaningful
combination for a fairness control within a zone.

#### Composition with the v0.2 dominator rule

Unchanged. `scope` does not alter what `rate_limit` reads, only where
the resulting count is kept, so the implicit `pkt.<field>` read at the
call site is exactly the read v0.2 already governs: `per=src_port` /
`per=dst_port` still require a `pkt.proto == tcp`/`udp` dominator,
`per=src_ip` / `per=dst_ip` still require an IPv4-establishing
dominator, and the same
`error: rate_limit(per=<field>) call site does not dominate the
implicit read of pkt.<field>` applies. Dominance is a property of the
control-flow path to the call site within one program; a scope is a
property of the state behind the call. Adding `scope=global` neither
satisfies nor weakens a guard, and a rule shared across zones must
still be individually dominated **in every zone that holds it**; each
zone program is analysed on its own.

#### Compilation model

- A `scope=zone` bucket compiles to a map private to the zone object,
  named for the zone and the rule's index within it
  (`fwl_rl_<zone>_<idx>`), and is **not** pinned. Two zones cannot
  reach each other's buckets even when their rate-limit rules sit at
  the same index.
- A `scope=global` bucket compiles to a map named for its **bundle**
  slot (`fwl_rl_g<slot>`) and pinned `LIBBPF_PIN_BY_NAME`, so every
  zone object that declares it resolves to one kernel map under the
  bundle's common pin root.
- The slot number is allocated over the whole compilation unit from the
  rule's structure, never from its index inside a zone, and
  `max_entries` is a constant. Both are required, not incidental: a map
  wearing a bundle-global name whose shape or index meaning came from
  one zone's own analysis fails to load with `-EINVAL` when two zones
  disagree, and silently aliases their slots when they agree. A global
  bucket is on the shared side of that line precisely because the
  author declared the state bundle-wide; per-zone counters, geoip
  tries, log-sample accumulators and `scope=zone` buckets are not.

#### Diagnostic

When a `rate_limit` rule appears in **more than one zone** and the
author did **not** write `scope=`, the compiler warns and names the
effective aggregate:

```
warning: 6:58: rate_limit(1000, per=src_ip) appears in 3 zones
(wan, dmz, lan) with no scope=; scope defaults to zone, so each zone
keeps its own bucket and the bundle-wide aggregate is 3000/s. Write
scope=global for one shared bucket, or scope=zone to say per-zone is
what you meant
```

The warning is not a deprecation of the default; per-zone stays the
default and stays correct. It exists because per-zone is *more
permissive* than the naive reading of a single `rate_limit(N)`, and for
a rule used as a DoS control that gap is security-relevant. It fires
only for the implicit default: once any copy of the rule states a
scope, the author has declared intent and is not warned again.

#### Compile errors

- `scope=` with any value other than `zone` or `global`:
  `error: rate_limit scope= must be zone or global, not '<value>'`
- `precision=` with any value other than `exact` or `per_cpu`:
  `error: rate_limit precision= must be exact or per_cpu, not '<value>'`
- An option other than `per=`, `scope=` and `precision=`:
  `error: rate_limit takes per=, scope= and precision=, not '<name>='`
- `scope=` or `precision=` given twice:
  `error: rate_limit <option>= given twice`

#### Examples

```
# One SSH-flood budget for the whole appliance. A source that exhausts
# its 10/s on the WAN gets nothing more by arriving on the DMZ.
zone wan = [wan0]
zone dmz = [dmz0]

@xdp(wan)
drop if pkt.proto == tcp and pkt.dst_port == 22
       limited by rate_limit(10, per=src_ip, scope=global)
allow

@xdp(dmz)
drop if pkt.proto == tcp and pkt.dst_port == 22
       limited by rate_limit(10, per=src_ip, scope=global)
allow
```

```
# Per-zone fairness, stated rather than inherited: each zone admits
# 1000/s per source independently. Identical in behaviour to omitting
# scope, but it silences the multi-zone aggregate warning because the
# author has said the 2000/s bundle total is intended.
@xdp(wan)
drop limited by rate_limit(1000, per=src_ip, scope=zone)
allow

@xdp(lan)
drop limited by rate_limit(1000, per=src_ip, scope=zone)
allow
```

#### Precision: `precision=`

Through v0.4 as first published, a bucket was a **per-CPU** count: `rate_limit(N)` admitted `N` per second per bucket key on each CPU that handled the traffic, so a source whose packets the NIC spread over `k` receive queues got up to `kN`. `precision=` states the choice, and changes its default.

```
<rule> limited by rate_limit(<N>, per=<field>[, scope=<zone|global>][, precision=<exact|per_cpu>])
if rate_limit(<N>, per=<field>[, precision=<exact|per_cpu>]):
```

The options follow `per=` in either order, each at most once. Both the Tier 1 modifier and the Tier 2 call take `precision=`; only the modifier takes `scope=`.

- **`precision=exact`** (default): one count per bucket key for the machine. Every packet that reaches the limiter on any CPU is counted in it, and the rule fires once it already holds `N`: the reading of v0.1 § *The rate_limit Modifier*, with no CPU in it.
- **`precision=per_cpu`**: one count per bucket key on each CPU. A packet is counted on the CPU that handles it, and the rule fires once *that CPU's* count already holds `N`.

Everything else is shared by both: the one-second window opened by the first packet after the last one ended, the pre-increment comparison, the `__u32` count, the bucket key, the 4,096-key map and `__rate_limit_overflow` when it is full.

**Changed default.** A policy that does not write `precision=` was counted per CPU before this section and is counted exactly after it. The change can only make a limiter fire sooner, never later, and it changes nothing for a bucket key whose traffic reaches one CPU. To keep the earlier behaviour, write `precision=per_cpu`.

**Rule identity.** `precision` is part of a rule's structure (§ 6.7, *Which rules share a global bucket*): two `scope=global` rules that differ only in it are two rules with two slots. A written `precision=exact` and an omitted one are the same rule.

**Compilation model.**

- `exact`: a `BPF_MAP_TYPE_HASH` of `struct fwl_rl_shared { struct bpf_spin_lock lock; __u32 count; __u64 ts; }`. A key the map does not hold is inserted empty with `BPF_NOEXIST` and looked up again, so two CPUs meeting a new key both count in the one element. The window test and the count are made under the element's lock. The clock is read before the lock (no helper may be called under it), so the age is taken as a signed difference: a packet whose clock is older than a window another CPU just opened counts in that window.
- `per_cpu`: a `BPF_MAP_TYPE_PERCPU_HASH` of `struct fwl_rl_state { __u64 ts; __u32 count; }`. The lookup returns the handling CPU's copy, updated in place; only a key the map does not hold is written with `bpf_map_update_elem`. The kernel zeroes the other CPUs' copies of an element a program inserts, so each starts its own count.

Map naming, pinning and lifetime are those of the scope, unchanged.

**Interpreter and `.pkt`.** A `sequence:` step may say `cpu: <0..3>`, the CPU its packet is handled on (default 0). The interpreter keeps an `exact` bucket as one count and a `per_cpu` bucket as one count per (key, CPU), where a CPU that has not counted a key reads its seed from `state.rate_limit` (the BPF oracle writes a seed into every CPU's copy) or 0 for a key a packet inserted. The BPF oracle moves its thread to the step's CPU (the `cpu`-th of those it may run on) before `BPF_PROG_TEST_RUN`, because XDP's test run refuses `BPF_F_TEST_RUN_ON_CPU` and runs on the caller's CPU; a machine with fewer CPUs skips the case. Corpus: `fwl/tests/corpus/49_rate_limit_precision`. `fwl/tests/unit/test_rate_limit_precision.py` plants the defects (expectations reading `per_cpu` as `exact`, a loader dropping `cpu`, a model counting either precision as the other, an object counting either as the other, a bucket that never climbs in either form, an oracle that stays on one CPU), each red in the oracle it was planted in, and runs one object on up to eight CPUs at once (`bpf_runner.run_parallel`): an `exact` budget is spent exactly, a `per_cpu` one once per CPU, and the `exact` form with its lock removed over-admits.

**Cost.** `fwl/fwl/tools/rl_cost.py` measures both, in `docs/fwl/07-rate-limiting.md` § *What it costs*. Different keys on different CPUs do not contend for one element, so there `exact` costs a few nanoseconds more than `per_cpu`; one key counted by every CPU at once serialises them on its element, which is the case `per_cpu` is for.

### 6.8 Log-event record ABI

`log` submits one record to `fwl_log_events`, a `BPF_MAP_TYPE_RINGBUF`
that is **bundle-wide**: every zone object in a unit pins it by name
and writes into one kernel ring. That is deliberate: the ring is fixed
size and genuinely unit-wide, and splitting it per zone would push
multiplexing onto every consumer for no gain.

It does mean a record is only meaningful *with* its zone. `rule_index`
is numbered within a zone, so zone `wan`'s rule 2 and zone `lan`'s rule
2 write the same number into the same ring. **A logged rule is
identified by the pair `(zone_id, rule_index)`, never by `rule_index`
alone.**

#### Record layout (v1)

```c
#define FWL_LOG_EVENT_MAGIC 0x464C4745u   /* "FLGE" */
#define FWL_LOG_EVENT_VERSION 1u

struct fwl_log_event {
  __u32 magic;          /* offset  0 */
  __u16 version;        /*         4 */
  __u16 event_size;     /*         6 — sizeof(struct fwl_log_event) */
  __u64 timestamp_ns;   /*         8 */
  __u32 zone_id;        /*        16 */
  __u32 rule_index;     /*        20 */
  __u32 src_ip;         /*        24 */
  __u32 dst_ip;         /*        28 */
  __u16 src_port;       /*        32 */
  __u16 dst_port;       /*        34 */
  __u8  proto;          /*        36 */
  __u8  flags;          /*        37 — bit 0 SYN, bit 1 ACK */
  __u8  pad[2];         /*        38 */
};                      /* 40 bytes */
```

The layout is defined once, in `fwl/log_abi.py`: both the C the
emitter stamps into every object and the `struct` format its consumers
unpack come from that module, and a unit test compiles the struct and
asserts each offset against the format. Two copies of a record layout
is how a reader and a datapath drift apart without either reporting an
error.

#### Header fields

A consumer **must** validate `magic`, `version` and `event_size`
before reading any other field, and **must** treat a mismatch as an
error rather than skipping the record. The failure this guards against
is not a crash: a changed layout unpacks into values that all look
legal (a rule index that names a real rule, a port in range), so
without the header a mismatch produces plausible wrong data and no
diagnostic anywhere.

#### `zone_id`

`zone_id` is FNV-1a 32 over the UTF-8 zone name (offset basis
`0x811C9DC5`, prime `0x01000193`).

It is a hash of the name and not an ordinal assigned at emit time,
because an ordinal is a property of a zone's *position* in the unit:
inserting a zone renumbers every zone after it, and a table read back
against a previous compilation then names the wrong zone, silently.
The name is what every other artifact already keys on
(`fwl_counters_<zone>`, the manifest, `pkt.zone`), so the id follows
the name.

A hash's one failure mode is a collision, and a collision restores
exactly the ambiguity this field removes. It is therefore a **compile
error**, checked across the whole unit's zone set:

```
error: zones 'wan' and 'lan' share log-event zone id 0x0BADC0DE. Log
events identify their zone by a hash of its name, so a collision makes
the two zones' events indistinguishable — the ambiguity the zone tag
removes. Rename one of them.
```

`zone_id == 0` is reserved to mean "unattributed" and no zone may
compile to it.

#### The lookup table

A numeric id a consumer cannot resolve to a name is no improvement on
no id at all, so the table ships **with the bundle**. Every bundle's
`manifest.json` carries a `zone_ids` object mapping name to id, over
every zone the unit can emit an event from (including the degenerate
`@xdp(eth0)` case, which declares no zones and still tags its records
`eth0`):

```json
"zone_ids": {
  "lan": 1449164816,
  "wan": 736289537
}
```

`fwl_shared.h` repeats the table as a comment for a human reading the
bundle; `manifest.json` is the machine-readable copy.

#### Rejected alternatives

- **Bundle-global rule numbering.** Would couple every zone object to
  whole-unit knowledge at emit time, the same coupling that made the
  shared-counter-map defect possible.
- **Packing the zone into the high bits of `rule_index`.** Saves four
  bytes, costs clarity, and caps the rule count.
- **One ring buffer per zone.** The shared ring is correct; splitting
  it moves multiplexing into every consumer and buys nothing.

### 6.9 Egress conntrack tracking: flows the box originates

Conntrack in v0.4 is built by the XDP programs, and XDP only ever sees
INGRESS. A flow the appliance itself starts therefore creates no
conntrack entry at all: the DNS query its forwarder sends upstream, the
NTP exchange that sets its clock, the package update it fetches. Each
one leaves through the local stack, which no XDP program is attached
to. Its reply arrives on the WAN port, is looked up, reads `new`, and a
`default drop` policy (the one this whole section teaches) eats it.

Measured on hardware before the fix
(`fwl/tests/system/hw/l12_01_box_originated_flows.sh`): the box sent 5
UDP requests from its own WAN address, the datapath counter recorded 5
replies arriving at the port, 0 survived, conntrack went 0 -> 0. A
policy drop, not an empty wire. **A firewall that cannot resolve a name
or set its own clock is not deployable**, so this is not an edge case
of the language; it is the language's default policy being unusable on
the box that runs it.

#### The mechanism

Every bundle whose policy reads `conntrack(pkt).state` anywhere also
carries **one** extra object, `fwl_egress.bpf.c`, holding a single
`SEC("tc")` program. `fd` attaches it at the **clsact egress** hook of
every interface the bundle attaches XDP to; those are exactly the
ports on which a reply to a locally-originated flow would be judged.

Per packet it:

1. returns immediately unless `skb->sk` is set. A packet the local
   stack SENT carries the socket that sent it; a packet this box merely
   FORWARDED has none. This gate is what keeps the tracker an observer:
   without it, a forwarded flow would get an entry and its replies
   would be admitted, which is a policy change made by a component that
   has no business making one;
2. parses IPv4 / first fragment / TCP, UDP or ICMP, and builds the
   5-tuple exactly as the XDP prelude does (ICMP keyed on ports 0);
3. probes conntrack in **both** directions. A hit is refreshed
   (`last_seen_ns`, `packets`), not replaced;
4. only on a double miss inserts the forward tuple with state
   `established`, via `BPF_NOEXIST`.

An 802.1Q tag is skipped exactly as the prelude skips it, so the key is
built from the same inner header on a tagged segment as on an untagged
one; and every protocol other than TCP and UDP is keyed on ports 0,
again exactly as the prelude keys it, so a box-originated GRE or IPsec
flow is tracked rather than left for the two sides to disagree about.

Step 3 is what bounds the cost. A reply the box sends to a client that
queried it is egress traffic too, and its forward key is the reverse of
the entry the client's own query already created at ingress; probing
one direction would insert a second entry for every served flow and
double conntrack's fill rate. With both, the table grows by **exactly
one entry per flow the box originates**, and by nothing for the flows
it serves or forwards.

#### Why the qdisc layer

Measured, not argued. The same hook saw 5/5 of what the local stack
sent and **0 of 13** frames the XDP datapath forwarded out the same
port, because `bpf_redirect_map()` leaves through `ndo_xdp_xmit`, below
the qdisc layer entirely. It therefore covers precisely the gap and
costs the forwarding fast path nothing; it cannot even see it.

#### Rejected alternative

`bpf_sk_lookup_udp()` from XDP would need no second copy of the state
at all: ask the kernel's own socket table whether an arriving packet
belongs to a socket this box has open. It is refuted by measurement.
The lookup can only tell a reply from an unsolicited arrival when the
socket carries a **peer**, and a real DNS forwarder's upstream sockets
do not: dnsmasq's were unconnected 2/2 on the bench. Admitting on an
unconnected match would open every bound port to the WAN.

#### Visibility

`fwl_egress_stats` is a bundle-wide per-CPU array with six slots:
`seen`, `not_local`, `untracked`, `tracked`, `refreshed`, `refused`.
It is `MapScope.SHARED` and `MapLifetime.POLICY`: the entries the
tracker creates are flow-keyed and inherited across a reload; the tally
of how they got there is not.

`refused` is the one that matters. It means an insert failed, which in
practice means conntrack is at its cap: the query still goes out, the
reply still arrives, and `default drop` eats it: the original symptom,
restored, by a mechanism working exactly as designed. `fd` logs an
error naming the count whenever it moves, and `fctl status`'s `egress`
section reports it alongside a **live** count of the interfaces that
carry the filter right now.

**It also learns the box's own resolver's answers.** A unit with a `dns` table that says `box_resolver = true` gets the tracker whether or not it reads conntrack, and the tracker runs the DNS observe's parse on what passes the socket gate, before step 2 (§ DNS-observed tables, "This box's own resolver"). Without such a table the tracker is the program above, byte for byte.

#### Manifest

```json
"egress_tracker": {
  "source": "fwl_egress.bpf.c",
  "object": "fwl_egress.bpf.o",
  "program": "fwl_egress_ct"
}
```

**Known residual.** A locally-originated datagram large enough to be
fragmented loses `skb->sk` on the fragments (`ip_copy_metadata` does not
carry it), so such a flow is counted `not_local` and goes untracked. It
is narrow (DNS keeps itself under the MTU and TCP does not fragment)
and it is recorded rather than worked around because the workaround
(tracking socketless packets) is the policy change the gate exists to
prevent.

`null` means this policy reads no conntrack and needs no tracker. The
field being **absent** means something different: a bundle compiled
before the tracker existed, and `fd` warns about that case, because a
box running one looks healthy from every other line while dropping the
replies to its own DNS.

#### Failure policy

A bundle that declares a tracker and cannot attach it is a **failed
load**, on the same grounds as a bundle attached to zero interfaces:
loading is not attaching, and a second attach point must never report
success having attached to nothing. An attach that fails on any one of
the interfaces is rolled back rather than left partial: every one of
them demonstrably exists, since XDP just attached to it, so there is no
benign reason for a strict subset and a strict subset is a box whose
DNS works through one port and not another.

### Examples

```
# Stateful gateway: the LAN forwards everything to the WAN; the WAN
# only lets established return traffic back in.
zone wan = [wan0]
zone lan = [lan0, lan1, lan2, lan3]

@xdp(wan)
allow if conntrack(pkt).state == established
drop

@xdp(lan)
redirect to wan
```

```
# Port-forward-style steering with a per-zone branch.
zone wan = [wan0]
zone lan = [lan0]
zone dmz = [dmz0]

@xdp(wan)
redirect to dmz if pkt.proto == tcp and pkt.dst_port in [80, 443]
drop

@xdp(dmz)
def from_dmz(pkt):
  if pkt.zone == dmz:
    redirect to wan
  drop
```

## Policy directories: a unit in several files

A compilation unit may be written as one file or as a **policy directory**: `main.fw` and the files it imports. The language inside a file does not change. A directory is a way of storing one unit, and the compiler reads it as the one text its files make together.

### Import lines

`main.fw` names the files the policy is made of, one line each:

```
# main.fw
zone wan = [eth0]
zone lan = [eth1]
zone dmz = [eth2]

import "tables.fw"
import "office.fw"          # the uplink and the office
import "servers/web.fw"
```

An import line is the word `import` at the start of the line, one or more spaces or tabs, and the file's path in double quotes; after it there may be spaces and a `#` comment, and nothing else. A line that starts with `import` and a quote and is not that (indented, single quotes, something after the path) is an error, not something else. Only `main.fw` imports: an import line in an imported file is an error, so there is one level and no nesting.

A path is the file's name in the policy directory:

- relative to the directory, with `/` between directories (`servers/web.fw`), never absolute;
- ending in `.fw`;
- each part of it letters, digits, `_`, `-` and `.`, starting with a letter, a digit or `_`: no `.` or `..`, no hidden file, nothing that reads as an option; at most 64 bytes a part, 255 in all, and at most seven directories deep;
- not `main.fw` itself.

Upper case is allowed (`Office.fw`); the path is compared byte for byte, so `Office.fw` and `office.fw` are two files.

### Assembly

The text the compiler reads is `main.fw` with each import line replaced by the text of the file it names. The order is the order the lines are written in, and nothing else: not the files' names, not the zones' declarations. A file put in place of its import line that does not end with a new line is given one, unless nothing of `main.fw` follows the line. Nothing else is added, removed or reordered.

An imported file may hold anything that is valid where its import line is: one zone's blocks, several zones' blocks, the tables, the helpers, declarations. Where a file goes is where its import line is, so a file of tables is imported above the blocks that read them, and a file of blocks below the zones' declarations. Order matters as in one file: the order of the blocks is part of what the compiler emits (the zones' numbering in the shared header).

Every `.fw` file in the directory, at any depth, is imported exactly once. A `.fw` file nobody imports is an error rather than left out: a file that looks like policy and is not compiled is a rule nobody enforces. Files that are not `.fw` (notes, an editor's swap file) are not policy and are left alone. A link (symbolic) is read as the file it points to while that is in the directory; a link to a file or a directory outside it is an error. The directory itself may be a link.

### Without import lines: one file per zone

A `main.fw` with no import line is the form policy directories had before import lines: `main.fw` and `zones/<zone>.fw`, read in the order `main.fw` declares the zones (the `zone <name>` and `endpoints <name>` lines). It is read exactly as before, and it is the same as a `main.fw` that ends with the import lines of its zone files in that order:

```
<dir>/main.fw            the `zone` and `endpoints` declarations, the
                         `table` declarations and aliases, the helper
                         `def`s, and the comments around them
<dir>/zones/<zone>.fw    the blocks of one zone, with the comments
                         above and between them
```

In this form a zone's file holds every block of that zone and nothing else, and the file name is the zone's name (`[a-z_][a-z0-9_]*`, at most 64 characters). The one unit without declarations, a single `@xdp(<interface>)` block, is a `main.fw` with no declaration and one zone file named for the interface.

The two forms do not mix. Once `main.fw` has an import line, the files it does not import are not compiled, `zones/<zone>.fw` included, and are refused as any other file nobody imports. A directory moves from one form to the other by adding the import lines of its zone files to the end of `main.fw`, which changes nothing in the text; `einheit-f policy file add` and the console do that when they add the first file of another name.

### Errors

| Refused | Reported in |
|---|---|
| no `main.fw` | `main.fw` |
| a line that looks like an import and is not one | `main.fw`, its line |
| an import of a path the rules above refuse, or of `main.fw` | `main.fw`, its line |
| an import of a file that is not there | `main.fw`, its line |
| a file imported twice | `main.fw`, the second line |
| an import line in an imported file | that file, its line |
| a `.fw` file `main.fw` does not import, or (with no import line) that is not `zones/<zone>.fw` | that file |
| a `.fw` file whose name a policy file cannot have | that file |
| a link out of the directory | that link |
| a file of more than 4 MiB, or more than 8 MiB in all | that file |
| with no import line: a zone file whose zone `main.fw` does not declare (unless it declares none and there is one zone file) | that file |
| with no import line: a block in `main.fw` or in another zone's file, or a declaration, table or helper in a zone's file, or a zone file with no block of its zone | the file it is in, its line |

Every error and warning of the compiler names the file it is in and the line in that file: `error: servers/web.fw:12:9: ...`. A line named inside a message (`as declared at line 3`) is named in its file too (`line 3 of main.fw`). `main.fw`'s lines are its own, import lines counted. A one-file policy's messages are unchanged; an import line in one is an error that says import lines are a policy directory's.

### The manifest

A bundle compiled from a directory records it: `policy_source.form` is `directory`, and `policy_source.files` lists the runs of lines the assembled text is made of, in order, each with its file's `name`, its `first_line` in the assembled text, its line count (`lines`), the line of its file it starts at (`file_line`) and its digest. `main.fw` has a run between each two of its import lines that have lines between them. Every rule and default of every zone carries `file` and its `line` in that file. `policy_source.sha256`, the digest the policy id of a drop or flow record is cut from, is the digest of the assembled text, so it is the same as the one file's. `fwl interpret` names a deciding rule as `rule 3 at line 2 of servers/web.fw`.

### Split and join

`fwl split <file> <dir>` writes a one-file policy as a directory: `main.fw` is everything above the first block followed by an import line for each zone's file, `import "zones/<zone>.fw"` in the order of the blocks, and each zone's file starts with the comment lines directly above its first block and runs to the next zone's (comments, empty lines and continuation lines stay where they are). The files can then be renamed, merged and reordered as the owner likes, with the import lines changed to match. `fwl join <dir>` prints the one file. Assembling what `split` wrote gives back the file byte for byte, so the two compile to the same objects, and `fwl/tests/unit/test_policydir.py` holds that for every policy in the repository: 761 corpus sources and the examples split and compile to the same C, and four through `fwl compile --bundle` to byte-identical objects. `split` refuses what files could not keep: blocks in another order than their zones' declarations (it says to order them first, rather than reorder them for you) and a zone's blocks with another zone's between them.

### On a box

`fd`'s `watch.source` names the policy: `/etc/f/rules.fw` or `/etc/f/policy`. The tests are in `tests/` beside it either way (`/etc/f/tests`). `fd` notices a change in any `.fw` file of the directory, a new one and one taken away. What a client writes through `fd` is held to `main.fw` and the paths above, in the policy directory (`IsPolicySourcePath`, `include/f/policy_confirm.h`), and not through a link out of it (`PolicyPathStaysInside`). `einheit-f policy split` / `policy join` and the console's Editor convert, as one change with a confirm window that switches `watch.source` with the files and switches it back on a revert or at the deadline; `einheit-f policy file add`, `policy file rename` and `policy file remove` and the Editor's file actions make, rename and take away a file with its import line, as one change. An appliance starts with the directory form; a host keeps one file (`docs/install.md`).

## NAT: `masquerade`, `snat to <ip>`, `dnat to <ip>:<port>` (Phase 5)

NAT rewrites packets in flight: the source for outbound traffic
(`snat`/`masquerade`), the destination for inbound port forwarding
(`dnat`), and the matching reverse rewrite on the return path. NAT
builds on zones: `masquerade` + `redirect to wan` is the core gateway
pattern.

### Construct

```
masquerade                  # rewrite source -> the WAN interface address
snat to <ip>                # rewrite source -> a fixed IPv4 literal
dnat to <ip>:<port>         # rewrite destination -> a fixed IPv4:port
```

All three are **non-terminal rewrite actions**: they translate the
packet in place and fall through, so the *following* terminal action
(`redirect to <zone>` or `allow`) emits the rewritten frame. They are
valid as Tier 1 rule actions (`snat to 203.0.113.1 if pkt.proto == tcp`)
and as Tier 2 action statements. They are **not** valid `default`
actions: `default masquerade` is a syntax error.

### Type rules

`masquerade` takes no operand. `snat to` takes an IPv4 literal. `dnat
to` takes an IPv4 literal and a port (`1`–`65535`). A `dnat` port
outside that range is a compile error.

### Semantics

- **Source NAT (`snat`/`masquerade`).** When the action fires, the emitter rewrites the source address (to the literal, or, for `masquerade`, to the address the daemon wrote into this zone's own `fwl_nat_cfg_<zone>` map: the first IPv4 address on the zone THIS zone redirects to, resolved per masquerading zone because two masquerading zones need not name the same uplink), fixes the IPv4 header checksum and the TCP/UDP checksum, and installs a **reply mapping** in the shared `fwl_nat` map so the return packet is de-NAT'd.
- **Port allocation.** Source NAT **prefers to preserve** the source port: when the mapping key that port names is free, the translated port equals the original. When a **different flow already holds that key** (two guests picking the same ephemeral port toward the same destination), the mapping is moved to a port in the NAT-owned range `49152`–`65535`, and the source port is rewritten to match. Up to 64 ports are probed (`fwl_nat_walk`, a global function the verifier walks once), starting at the low 14 bits of a hash of the flow (`fwl_nat_hash`: the client's address and port, the destination's address and port) and stepping by a stride of the flow's own, odd and so a full cycle of the range, from its high 16 bits. The claim is a `BPF_NOEXIST` insert, so a collision is always *detected*: a mapping is never overwritten.
- **A moved flow keeps its port.** Every packet whose own port is not its flow's (free, or another flow's) looks for the flow's own mapping on every one of the 64 ports before it claims one, its own port if that is free, else the first free one of the walk. So a flow moved because another client held its port stays where it was moved once that client's mapping is freed. Before, each packet took the first free port, and such a flow went back to its own port in the middle of its connection, where the server, which knew no connection on it, reset it. One exception: a TCP SYN without ACK whose own port is free takes it with no walk. It is a new connection, and the walk would cost every new connection 64 lookups (its first packet 0.5 to 1.7 µs, `BPF_PROG_TEST_RUN`); a moved flow's SYN sent again after its own port was freed then opens on its own port, as the new connection its server sees. A new UDP flow, which has no SYN, is walked (its first packet about 2.0 µs where it was 0.6). Before 0.18 the probe was 8 tries, every flow by one stride: each flow walked a stretch of one cycle that every flow shared, held ports gathered in runs, and a flow was refused, a few in a hundred, once about half the range was held toward one destination; with 64 tries by a stride of the flow's own none is refused below about 90%. Corpus `24_nat_conntrack` (`moved_flow_*`, `alloc_exhausted_*`, `a_new_connections_syn_*`), `fwl/tests/unit/test_nat_walk.py`, and the gateway suite's `natmove` scenario (`tests/system/test_l7_gateway.py`).
- **Refusal is terminal.** If no mapping can be claimed (every probe
  taken, no port to move (a frame with no L4 ports), or `fwl_nat` at
  its `max_entries` cap), the packet is **dropped**, the frame is left
  untouched, and the event is counted in `fwl_nat_stats`. This is the
  one case where a NAT action, normally non-terminal, terminates
  evaluation. A translated packet without a mapping has nowhere for its
  reply to go: it is delivered either to the firewall's own address or
  into another guest's socket, and both used to happen silently.
- **Destination NAT (`dnat`).** Rewrites the destination address **and**
  port, fixes both checksums, and installs the reply mapping that
  restores the original (public) destination on return traffic. A
  `dnat` port is the operator's choice, so a `dnat` mapping is **never
  reallocated**; a collision is refused.
- **Return traffic (automatic de-NAT).** Before any rule evaluates,
  each NAT-carrying program probes `fwl_nat` with the packet's forward
  5-tuple; on a hit it rewrites the recorded side (destination for an
  SNAT/masquerade reply, source for a DNAT reply) back to the original
  endpoint, fixing checksums. In a bundle, **every** zone program emits
  this de-NAT pass and the shared `fwl_nat` map, so the egress zone
  installs the mapping and the ingress zone consumes it.
- **Two translations on one packet.** A packet that a `dnat` and a `snat` or `masquerade` both translate (a port forward reached from its own segment, § A port forward from its own segment) installs two mappings, and its reply is undone through both, the last translation first. The second mapping is marked chained (`FWL_NAT_F_CHAIN`, bit 0 of the value's `flags` byte); a reply undone through a chained mapping is looked up once more by the tuple it then has. Two at most: a third translation on one packet is not undone.
- **Mapping lifetime.** A mapping lives exactly as long as its flow.
  Every translated flow gets a conntrack entry carrying its **post-NAT**
  5-tuple (see § Conntrack, entry creation), and that entry is the
  mapping's own key with both endpoints swapped, so the daemon can ask
  conntrack, one lookup per mapping, whether the flow is still there.
  `fd` sweeps `fwl_nat` immediately after each conntrack sweep and frees
  every mapping whose entry is gone **and** which has itself carried no
  traffic for a grace window (default 30 s). A finished TCP connection's anchor reads closed (§ Conntrack, "The state byte": the opener's FIN or a RST marked where the packet is translated, the other side's FIN or a RST as its reply is translated back), and goes after `tcp_closed` (10 s idle), so its mapping and port are free 30 to 60 s after it ends. Until 0.18 the reply's marks were made only by a rule's conntrack probe, so behind a block that reads no conntrack a finished connection's anchor read half closed, and its mapping and port were held for `tcp_closing` (5 minutes). The second condition exists
  because the anchor can be missing without the flow being over (a
  conntrack table at its own cap refuses the insert silently) and a
  mapping that is carrying traffic is never freed whatever conntrack
  says. Nothing evicts a live mapping to make room: at the cap, new
  allocations are refused and logged.
  A hairpinned connection's two mappings have an anchor each (the client to the server, the box to the server), written by the same packets, and its replies stamp both, so the two are reclaimed in the same sweep.
- **Occupancy is observable.** `fctl status` carries a `nat` section:
  live mappings, the cap, occupancy percentage, high-water mark, total
  reclaimed, and the datapath's own tally (`installed`,
  `port_reallocated`, `refused`, `table_full`, `denat` (each
  translation undone: two for a hairpinned reply),
  `icmp_error`). `fd` logs a
  warning as the table crosses 80 % and an error naming the count
  whenever refusals move.
- **Checksums.** XDP has no `bpf_l3/l4_csum_replace` (skb-only), so the
  IPv4 header checksum is recomputed with `bpf_csum_diff` and the L4
  checksum is updated incrementally (RFC 1624) in native byte order.
  A wrong checksum compiles and passes the interpreter but is silently
  dropped on the wire; the BPF oracle therefore recomputes both
  checksums of every asserted `expected.output_packet`.
- **Conditions read the original packet.** A NAT rewrite affects the
  emitted frame and the reply mapping only; rule conditions evaluated
  after a `snat`/`dnat` still read the pre-NAT parsed fields (the
  emitter captures them into locals up front, and the interpreter
  mirrors this).
- **IPv4 only.** v0.4 NAT translates IPv4 only (the `fwl_nat` key is
  32-bit). An IPv6 frame is never rewritten and creates no mapping.
- **Through tags and options.** The IPv4 header is found as every
  prelude finds it (§ Parse-through): through an 802.1Q or 802.1ad tag
  and an 802.1Q tag behind it, which stay as they were, and past IPv4
  options, behind which the ports are read and rewritten. The header
  checksum is recomputed over the 20 bytes of a header without options,
  and updated by the difference (RFC 1624) for one with them. A header
  length below 20 is not translated (its transport header is not read
  either). Until parse-through, every NAT rewrite declined a header
  with options and read one `0x8100` tag at most, so such a packet,
  which the rules matched, crossed untranslated: a masquerade sent it
  out with the inside address.

### ICMP-error translation (RFC 5508 § 4.2)

An ICMP error carries no ports, so its own 5-tuple identifies nothing.
The flow it is about is named in the datagram it **carries**: the IP
header of the packet that provoked it plus the first 8 bytes of that
packet's transport header. For a translated flow, that embedded packet
is the one this NAT put on the wire, so reversing its tuple yields the
reply mapping's own key. No new state and no second table: the mapping
that de-NATs a flow's replies de-NATs the errors about it.

- **Which errors.** Types 3, 4, 5, 11 and 12, the five RFC 792
  messages that carry an embedded datagram. A query type carries
  nobody's packet and is never treated as an error, whatever its
  payload contains.
- **Two rewrites, and either alone is useless.** The outer header is
  re-addressed to the host behind the NAT (destination for a
  masquerade reply, source for a port-forward reply); the embedded
  header is put back the way that host sent it, address and port. An
  error left addressed to the firewall never reaches the host; an error
  delivered to the host still describing the translated connection is
  discarded by that host's own stack, the same black hole, reached the
  quiet way.
- **Three checksums.** The embedded IP header's checksum is updated for
  its changed address; the ICMP checksum, which covers the embedded
  datagram, is updated for every word changed inside it (including that
  embedded checksum); the outer IP checksum is recomputed (updated by
  the difference when the outer header carries options). Note that
  the embedded IP checksum absorbs an address change **exactly**, so an
  address-only translation leaves the ICMP checksum unmoved; only a
  changed embedded PORT makes that update observable.
- **The embedded tuple wins.** It is consulted before the error's own
  5-tuple, which is `(error-sender, us, 0, 0, icmp)`, a key that a
  ports-0 ICMP mapping (a guest's ping to that same router) can hold.
  Reading the outer header first delivers one host's path-MTU error to
  whichever host last pinged the sender.
- **Bounds.** The whole 8-byte ICMP header, 20-byte embedded IP header
  and 8 embedded transport bytes must be present, and the embedded
  header must have `ihl == 5` (the outer one may carry options, and
  tags, as any translated packet). Anything less names no flow: the
  error is neither `related` nor translated.
- **Counted.** `icmp_error` in the `nat` section of `fctl status`, a
  subset of `denat`. It is reported even at zero: a masquerading
  gateway carrying return traffic and translating no ICMP errors is a
  path-MTU black hole, and that failure produces no drop, no log, and
  no other counter movement.
- **Through two translations.** An error about a hairpinned connection (§ A port forward from its own segment) names the box's address in its embedded datagram; undone through that chained mapping, the embedded tuple names the forward's, and it is undone through that too: the outer header goes from the public address to the client, and the embedded datagram is the client's own, to the public address and port. `icmp_error` counts the error once, `denat` each translation.
- **The reply direction only.** An error a host behind the NAT sends about a reply it got (a client's port unreachable for a server's late datagram) is translated as any ICMP frame its block's rules translate, by its outer header; its embedded datagram is left as the host wrote it, hairpin or not.

### A port forward from its own segment (hairpin)

A host reaching a port forward by the box's public address, when the forward's server is on the host's own segment (a DMZ host reaching the DMZ's web server by the name that resolves to the public address), needs two translations on one connection: the destination to the server, as for any forward, and the source to an address of the box, so that the server answers through the box and not straight back to the host beside it, which would drop a reply from an address it never connected to. From another segment (NAT reflection: the LAN reaching the DMZ's forward) the destination alone is enough, and the server sees the client's own address.

**How a policy says it.** With the rules that already exist, in the block of the server's segment:

```
zone wan = [wan0]
zone dmz = [dmz0]

@xdp(dmz)
# The forward, reached from the DMZ by the public address...
dnat to 10.0.2.5:443 if pkt.proto == tcp and pkt.dst_ip == 203.0.113.1
  and pkt.dst_port == 443
# ...and from the box's DMZ address, so the server answers the box.
snat to 10.0.2.1 if pkt.proto == tcp and pkt.dst_ip == 203.0.113.1
  and pkt.dst_port == 443
# Back into the DMZ: the forwarded packet, and the server's reply,
# which the de-NAT pass has given the client's address.
redirect to dmz if pkt.dst_ip in [203.0.113.1/32, 10.0.2.0/24]
masquerade
redirect to wan
```

Conditions read the packet as it arrived (§ Semantics), so the `snat` repeats the forward's own guard, and the two can be written in either order. `masquerade` serves too where the zone's masquerade address routes back to the box (it is the address of the first zone the block redirects to, usually the uplink's, which a server whose default route is the box sends to the box). The source NAT is written, not implied, for three reasons. Zones name interfaces, not subnets, so the compiler cannot tell that a target is on the segment a packet arrived from, and the datapath could only find out per packet from the FIB. An automatic source NAT would take the client's address from the server for every connection from its own segment, which is a decision about what the server logs and filters on, and the policy's to make. And every NAT action is already explicit, non-terminal and guarded by the packet as it arrived, so two of them compose with no new syntax and no field to match a translated flow by; `einheit-f show nat` lists both mappings.

**What `set forward ... hairpin` writes.** `einheit-f set forward <zone> <proto> <port> <target> hairpin [<public address>]` and the console's *Also from inside* write the same two translations in the target zone's block, with the public address as the source (the `masquerade` variant above, with the address named) and a narrower redirect pair than the example's subnet. First, one for the server's answer, which a rule reads as it arrived, from the target to the public address (`redirect to dmz if pkt.proto == tcp and pkt.src_ip == 10.0.2.5 and pkt.src_port == 443 and pkt.dst_ip == 203.0.113.1`); the de-NAT pass then gives it the public address and the client back. Then the `dnat`, the `snat to 203.0.113.1` and a redirect on the forward's guard (the protocol and port to the public address). Nothing the four name is the box's own address on the segment, so neither the box's services there nor the box's own connections to the target are touched: a connection the box makes to `10.0.2.5:443` leaves from `10.0.2.1`, its answers are to `10.0.2.1`, no mapping is keyed by them, and they reach the box's stack. The answer's rule is first because an answer to a client that sent from the forward's own port (a WireGuard peer from 51820 to 51820) is to the public address and that port, which the `dnat`'s guard would match. The server sees the public address for these connections, and answers it through its default route, the box; the address need not be one of the box's own, since the answer is translated at the segment's `@xdp` before anything routes it. `no forward` takes the four with the forward, and takes the shape an earlier release wrote (the `snat` to the box's address on the segment and the answer's rule on that address, which also sent the answers to the box's own connections to the target's port into the segment). Corpus `63_nat_hairpin/*set_forwards_hairpin*` (the box's own connection beside a hairpinned one with the same client port, both answered; a UDP client on the forward's port; `redirect_an_earlier_hairpin_sent_the_boxs_own_answer_into_the_segment` the control), `tests/test_policy_edit.cc` for the text, and `tests/system/test_l7_gateway.py` `hairpin` end to end, with the controls that without the answer's rule the client hears nothing and that the earlier shape took the box's own connection's answers.

**What the datapath does.** The forward's mapping is installed as for any forward. The source NAT's helper finds, before it claims its own, a mapping keyed by the reverse of the tuple the packet has when it is reached (the forward's, which that translation just installed), and marks its own mapping chained (`FWL_NAT_F_CHAIN`). It looks only when it installs a mapping, on a flow's first packet, not on every packet of it. A mapping under that reverse tuple exists only when another translation rewrote this packet first: any other flow holding it would be this packet's own tuple on the wire, from another connection. The server's reply, to the box's address, meets the chained mapping in the de-NAT pass and is undone through it (the destination back to the client); since the mapping is chained, the tuple it then has is looked up once more and undone through the forward's (the source back to the public address and port). The client gets the reply from the address it connected to. A reply under a mapping that is not chained is looked up once, as before: a client that reached the server by its own address, behind a masquerade, gets the server's address back, whatever other mapping that tuple would name. The second lookup is a function of its own (`fwl_nat_chain`), called only for a chained reply. Through tags and IPv4 options as any translation (§ Parse-through).

**Conntrack and lifetime.** The rules see the reply as the client will get it, from the public address, so a stateful block reads it `established` by the entry its admission made of the client's first packet. Each mapping has its anchor (§ Semantics, mapping lifetime), the two are written by the same packets, and each reply stamps both mappings, so they are reclaimed in the same sweep. ICMP errors are undone through both (§ ICMP-error translation).

**Layer 7.** A rule by name decides a hairpinned connection as any other: both rewrites come before the first L7 rule (rule 8 of § Layer 7), the park holds the connection on the tuple after both (the box to the server), and the server's replies meet `fwl_l7_reply` on that tuple before the de-NAT pass. f-l7 re-injects from the box's address it was translated to.

**IPv6.** The XDP NAT translates IPv4 only, and an IPv6 server is reached by its own global address, from its segment or any other, so there is nothing to hairpin. The tc NAT of an endpoints zone (`masquerade6`) translates sources only.

**What it costs.** Measured over the corpus, the examples and the agent's shapes (2,221 policies, 1,136 objects, 1,284 programs) against the release before it: every program loads on Linux 6.6.164 and 6.12. The instructions verified of the programs whose C changed fall by 8% in total on 6.12 and by 5% on 6.6 (the de-NAT pass's ends now meet at one place, so the rules after it are verified fewer times), the median program's unchanged on both; the most up rises by 853 on 6.12 (a small program, +28%) and by 5,249 on 6.6 (`59_l7_sequences/seq_masquerade_then_held`, +19%). The largest NAT program, the new `seq_hairpin_reply_reads_established` (a forward, its source NAT and conntrack in one block), verifies 121,547 on 6.6 and 116,133 on 6.12, where the release before verified the same policy in 137,570 on 6.12. A program with the NAT has a frame more (`fwl_nat_chain`, 48 bytes): its deepest chain grows by 32 or 64 bytes on 6.6 and by 16 to 64 on 6.12, to at most 384 on 6.6 and 352 on 6.12 in the corpus; no program without the NAT changes, and the agent's widest stacks are unchanged. Per packet, by `BPF_PROG_TEST_RUN` on one CPU of an i5-13600KF: a packet no mapping names 18 ns and a reply undone once 46 to 47 ns, as before (18 and 45 to 51); a reply undone twice 86 ns.

**The oracles.** Corpus `63_nat_hairpin`: a hairpin both ways over TCP (the second mapping chained, a later packet changing nothing), with the source NAT written first, through `masquerade` over UDP, an ICMP error from the server, behind two tags with IP options, a stateful block reading the reply `established`; a chained seeded mapping undone twice, an unchained one undone once though the result names a mapping, a chain ending at two; NAT reflection from another segment translating once, unchained; the example above, its forwarded SYN and its reply redirected back into the DMZ and the DMZ's other traffic masqueraded out (the BPF oracle loads a redirecting program and leaves where it goes to the system tests). A sequence step that expects a redirect runs with every devmap of the object given the test namespace's loopback in slot 0, so `bpf_redirect_map` returns `XDP_REDIRECT` rather than its fallback `XDP_ABORTED` and the step's frame and mappings are checked in BPF like any other step's (`runner._redirect_devmap_init`); which zone it went to is still the interpreter's to check. A case's `state.nat.mappings` entry may say `chain: true`, and `expected.nat_mappings` is now checked for the XDP NAT too, chain bits included. `fwl/tests/unit/test_nat_hairpin.py` plants defects in each oracle (no chain, a chain after every reply, the mark never set, an error undone once) and turns the cases red. `tests/system/test_nat_parse_through.py` check 3 connects a host to its own forward over the six paths, both ways, and its control without the chain times out on every one, as the gateway did; `tests/system/test_l7_gateway.py` `hairpin` reaches the DMZ's forward from the DMZ through a real `fwd` and `f-l7`, allowed and denied by name.

### Edge cases

- *Guard miss.* `snat to <ip> if pkt.proto == tcp` leaves a UDP frame
  unrewritten (the action never fires).
- *IPv6 frame.* No rewrite, no mapping (NAT is IPv4-only).
- *UDP with checksum 0.* Left as 0 ("no checksum"); a computed checksum
  that folds to 0 is stored as `0xffff`.
- *Same flow, later packet.* Finds its own mapping, not a collision:
  the port does not move and the mapping's lifetime stamp is refreshed.
- *ICMP.* A source NAT translates an ICMP frame's address and installs a
  mapping keyed on **ports 0**, and de-NAT consumes it, so a masqueraded
  host's echo replies come home. Because the key has no port field to
  move, two hosts pinging the same peer collide, and the second is
  **refused and dropped** rather than silently taking over the first's
  mapping. `dnat` does not touch ICMP at all (there is no port to
  rewrite).
- *ICMP error.* An ICMP error (types 3, 4, 5, 11, 12) is translated
  off the datagram **embedded** in it, per RFC 5508 § 4.2; see
  § ICMP-error translation below. The embedded tuple is consulted
  **before** the error's own 5-tuple, because that tuple is
  (error-sender, us, 0, 0, icmp) and can belong to an unrelated ping.
- *Table at its cap.* Refused and dropped, never evicted. Freeing is
  driven by flow end, so reaching the cap means flows are genuinely
  live, not that the table failed to drain.

### Compile errors

| Condition | Error |
|---|---|
| `default masquerade` | `default` admits only `allow`/`drop` (syntax error) |
| `dnat to 10.0.0.5:70000` | dnat target port out of range 1-65535 |
| `snat to 999.0.0.1` | invalid IPv4 octet |

### Examples

```
# Outbound gateway: the LAN masquerades behind the WAN address and
# redirects out; return traffic is de-NAT'd automatically before the
# WAN program redirects it back.
zone wan = [wan0]
zone lan = [lan0, lan1]

@xdp(lan)
allow if pkt.proto == udp and pkt.dst_port == 67   # DHCP, to us
allow if pkt.dst_ip == 10.0.0.1                    # our own address
masquerade
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

**`masquerade` + `redirect` swallows traffic addressed to the box itself.** Both are unconditional, so anything reaching them is source-NATed and emitted on the other port, including packets that were never going anywhere, because their destination was the appliance. The case that finds this is DHCP: a client with no lease addresses its DISCOVER to `255.255.255.255`, since it has neither an address of its own nor yours. Without a terminal `allow` ahead of the rewrite the request is masqueraded onto the uplink and arrives on the far side as `<gateway>.68 > 255.255.255.255.67`, while the appliance's own DHCP server (correctly bound, correctly contained) never sees it. `allow` is terminal, so a rule that matches it never reaches `masquerade`.

The same reasoning covers the segment's own broadcast and multicast (`224.0.0.0/4`, `255.255.255.255`, the directed broadcast, NetBIOS): none of it is routable, and all of it would otherwise be masqueraded onto the uplink one frame at a time. `fwl/examples/storm_shield.fw` is the worked example.

**An `allow` above the masquerade that names no destination is a warning.** The other side of the same order: `allow` hands a packet to the kernel as it arrived, so an `allow` above the block's source NAT takes every connection it matches, to the box or past it. A connection to another host is forwarded with its private source address, its answers go to an address nobody routes back, and a rule by name below never sees it. 0.17.0's firstboot wrote a gateway LAN's management ports that way (`allow if pkt.proto == tcp and pkt.dst_port == 443`, and 22), and no client behind such a gateway could open an HTTPS page or an SSH session outside. The compiler warns of each such rule, naming the NAT it stands above:

```
warning: 77:1: this `allow` stands above the `masquerade` at line 88
  and names no destination: connections this matches to other hosts
  leave untranslated, with their private source address, and their
  replies never come back (nor does a rule by name below see them). If
  it is for this box, add `and pkt.to_box` (or `and pkt.dst_ip == <this
  box's address in lan>`); if it is for traffic passing through, remove
  it so that traffic reaches the masquerade
```

(one line, wrapped here). It is a warning, never a refusal: such a policy compiles and loads as it did. It is said where every compiler warning is: `fwl check` and `fwl compile`, `einheit-f check` and the console's change view, and `fwd`'s journal when a reload compiles the policy (`reload: the compiler warns: ...`); a box loading a bundle compiled before says nothing until the next compile. The fix for a rule meant for the box is `pkt.to_box` (§ `pkt.to_box`), `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443`, which is what firstboot writes since 0.18 for every inside zone, whatever its addressing, or the box's address where it is known and fixed. On a box provisioned by 0.17.0 the upgrade makes that change itself: `fwl upgrade-policy`, which `fd.service` runs before every start of `fwd` and `f-update` once an update is confirmed, rewrites exactly the two lines 0.17.0 wrote (`allow if pkt.proto == tcp and pkt.dst_port == 22`, and 443, the whole line as written, in an `@xdp` block with a `masquerade` below it) to `allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22` (and 443), and nothing else; see docs/howto/filter-by-name.md, "A gateway provisioned before 0.18". A rule meant for traffic passing through is removed, so that traffic reaches the masquerade. Moving the rule below the masquerade is no fix: there `allow` would pass the translated frame to the kernel, which discards a packet from its own address as a martian, and below an unconditional `redirect` it is never reached.

What is checked: in each `@xdp` block written as rules (a tc block may not NAT, and a Tier 2 function is not checked), the first `masquerade` or `snat to` that names no destination, and every `allow` above it. A source NAT that names its destination, such as a hairpin's `snat to <box> if ... pkt.dst_ip == <public>` (or `pkt.to_box`), is for that address alone and does not count. An `allow` is quiet when its condition holds, in a conjunction or on every branch of an `or`, one of these:

- a test of `pkt.dst_ip` or `pkt.dst_ip6` with `==` or `in` (an address, a list, a CIDR, a table, a country), or `pkt.to_box`. `!=`, `not` (`not pkt.to_box` is every address but the box's) and `ident()` name no destination.
- a conntrack state that matches only a flow conntrack already holds: `established`, `related`, or `in` a list of the two. A connection the masquerade translates is entered by its translated tuple, so its client's own packets never read either (the first reads `new` and the masquerade takes it, a later TCP segment reads `invalid`), and `new`, `invalid` and `!=` warn.
- a test only an IPv6 packet passes (an IPv6 field, `pkt.proto == icmp6`): the XDP NAT translates IPv4 alone.
- DHCP's ports, `pkt.dst_port == 67` (or 68, or `in` a list of the two), as the gateway example above writes it. DHCP is the box's on its own link: a client with no lease broadcasts to `255.255.255.255`, which nothing forwards, and one renewing its lease sends to the server that gave it, on a gateway's LAN the box.

`fwl/tests/unit/test_nat_bypass.py` holds 0.17.0's generated gateway policy verbatim (it warns on the 22 and 443 lines and nothing else) and each quiet shape; `deploy/tests/test_firstboot.py` runs firstboot's generator and checks what it writes, for a LAN with a static address, one addressed by DHCP and one under `addressing: external`, draws no such warning; `fwl/tests/unit/test_policy_upgrade.py` holds the upgrade's rewrite to the same policy, to lines a user changed (left alone), a block with no masquerade (left alone), a second run (nothing) and a policy that would not compile (left alone, and said).

```
# Port forward TCP/80 on the WAN address to an internal web server.
@xdp(wan)
dnat to 10.0.0.5:8080 if pkt.proto == tcp and pkt.dst_port == 80
redirect to lan
```

### PKT format additions

The `.pkt` test format gains two Phase 5 extensions, and a third for § 6.3 forwarding:

- **`topology:`**: the box a `redirect` is forwarded through: its interfaces (name, MAC, optional IPv4 address), extra routes (`via` a gateway, or `blackhole`/`unreachable`/`prohibit`), resolved neighbours, the ingress interface and `forwarding`. An interface a zone declares but the topology omits is one the host lacks, and is left out of the devmap as `fd` leaves it out. With a topology, `expected.egress` names the interfaces the frame is transmitted on (a set) and `expected.route_stats` the `fwl_route_stats` slots that moved (the complete set), and `expected.output_packet` also accepts `eth_dst`, `eth_src` and `ttl`. The interpreter evaluates the topology with its own FIB model (`interpreter.forward_redirect`); the BPF oracle builds it for real in a network namespace and runs the program twice: once for the verdict and the rewritten frame, once with `BPF_F_TEST_XDP_LIVE_FRAMES` so the kernel executes the redirect and the egress is what reached the veth peers (`fwl/netns_oracle.py`, root only). Single-packet cases only, and no `log_events`. Format: `fwl/fwl/topology.py`.

- **`expected.output_packet`**: the packet header fields after the
  program's NAT rewrite (`src_ip`, `dst_ip`, `src_port`, `dst_port`;
  only the listed keys are checked). Verified by both oracles; when set,
  the BPF oracle also recomputes the IPv4 + TCP/UDP checksums of the
  rewritten frame and fails on any invalid checksum.
  ```yaml
  expected:
    bpf_action: allow
    output_packet:
      src_ip: "198.51.100.9"
      dst_ip: "93.184.216.34"
      src_port: 12345
  ```
- **`state.nat`**: the masquerade source IP and pre-seeded reply
  mappings for return-traffic de-NAT (analogous to `state.conntrack`).
  Each mapping carries the forward 5-tuple the return packet presents,
  the address+port to restore, and `nat_type` (`snat` rewrites source,
  `dnat` rewrites destination).
  ```yaml
  state:
    nat:
      masq_ip: "203.0.113.7"
      mappings:
        - { proto: tcp, src_ip: "93.184.216.34", dst_ip: "198.51.100.9",
            src_port: 80, dst_port: 12345, new_ip: "10.0.0.5",
            new_port: 12345, nat_type: dnat }
  ```

## Tables: `table`, and writes at runtime

A table is a named set of prefixes whose contents come from outside the rule text and can change while the policy runs (`f.planning/TABLES.md`). Matching is the ordinary `in`, so the analyzer and all three oracles treat `pkt.src_ip in badhosts` exactly as they treat `pkt.src_ip in [10.0.0.0/8]`; what is new is who owns the contents and what happens to them across the box's lifecycle.

### Construct

```fwl
table badhosts {
  kind = cidr4                           # cidr4 | cidr6 | ipv4 | ipv6 | port | ident | service | backend | origin | policy | fqdn | dns
  max = 100000                           # capacity, fixed when the map is created
  source = "/var/lib/f/tables/badhosts.txt"
  writable = true                        # optional; default false
}

table blocklist = badhosts               # an alias: one table, two names

@xdp(eth0)
drop if pkt.src_ip in blocklist
default allow
```

`kind` is what the table is keyed by:

| `kind` | Key | Map | Matched with | Entry |
|---|---|---|---|---|
| `cidr4`, `cidr6` | a prefix | LPM trie | `<address field> in t` | `10.0.0.0/8`, or a bare address (a host) |
| `ipv4`, `ipv6` | one address | hash | `<address field> in t` | `192.0.2.10` (`/32` or `/128` accepted) |
| `port` | a port | hash | `<port field> in t` | `443` |
| `cgroup` | a cgroup v2 id (a u64, not 0) | hash | `pkt.cgroup in t` (§ `pkt.cgroup`) | `8127` |
| `ident` | a u32 identity | hash | `ident(...) in t` | `1234` (decimal or `0x` hex) |
| `service`, `backend` | a Service frontend; a backend of a service number | hash | never: read by the zone that names them (§ Services) | `10.96.0.10:53/udp=7`; `7/10.244.1.20:5353` |
| `origin`, `origin6` | a service number and a source prefix | LPM trie | never: read by the zone through its frontend table's `origins` (§ Services, "Origins") | `7/203.0.113.0/24=7` |
| `policy` | a local identity, a peer identity or `*`, a protocol and a block of destination ports | LPM trie | `(<identity read>, <identity read>) in t` (§ Policy over identities at scale) | `5/300/tcp/80`, `5/*/udp/8080-8087`, `5/300/any` |
| `fqdn` | a DNS name, `*.` and a name, or `*` | LPM trie (the name backwards) | never: read by the `observe` of a `dns` table that names it (§ DNS-observed tables) | `www.example.com=7`, `*.example.com=8` |
| `dns` | the endpoint (or, observed in an `@xdp` block, the client's address) and an address of either family | LRU hash | `ident(<address>, t)` in a tc block, or in an `@xdp` block for a table one observes into; learned by `observe dns_responses into t` alone (§ DNS-observed tables) | none: nothing writes one |

`value = ident` is valid on the four address kinds and makes every entry map its key to a u32 identity; such a table is read with `ident()` (below) and still answers `in` (any covering entry). `value = ipv4` is valid on the four address kinds and maps each key to an IPv4 address (a tunnel endpoint, the node map an endpoints zone's `tunnel` (IPv4 keys) or `tunnel6` (IPv6 keys) reads (§ Encapsulation)), written `10.244.1.0/24=172.18.0.3`, held as the same host-order u32 an identity is, 0.0.0.0 refused as identity 0 is; `ident()` refuses it, because what it holds is not an identity. `value` is refused on `port` and `ident`, beside `ttl`, and with any other type: an identity keyed by an identity is not a question any rule asks, and a value type nobody implemented must not parse.

Exactly one of `source` (a **fed** table: its contents are a file on the box) and `ttl` (a **learned** table: rules write it with `remember`, CONVERSATIONAL_RULES.md) is given. A learned table is `ipv4` or `ipv6`: a rule has one address to remember. `writable` is valid only on a fed table and takes `true` or `false`; `writable` beside `ttl` is a compile error, because a learned table already has a writer and a second one would hand entries a lifetime no rule gave them.

The manifest carries every declaration (name, id, map name, kind, `max`, `source`, `ttl`, `writable`, lifetime, whether any rule reads it) and never a prefix. The compiler does not open `source`.

### Semantics

- A fed table's contents are **the file**. The kernel map is a cache of it. `fd` reads the file at every load and reconciles the map to it by diff (adds before deletes, never clear-and-refill), so the datapath never sees the table empty on its way from old contents to new.
- A file that is missing, unreadable, empty, malformed, of the wrong family or longer than `max` **fails the load**, and the previous policy keeps running. The exception is a writable table: its file is the daemon's own, so missing or empty is a table nobody has written to yet, and loads empty.
- An entry's host bits are cleared (`10.0.0.5/24` is `10.0.0.0/24`), because the trie holds the two as one node.
- Capacity is refused, never evicted: a blocklist that dropped entries to make room fails open.

### Reading an identity: `ident(<address>, <table>)`

```fwl
table ipcache {
  kind = cidr4
  value = ident
  max = 65536
  source = "/var/lib/f/tables/ipcache.txt"
  writable = true
}

table sel_frontend {
  kind = ident
  max = 1024
  source = "/var/lib/f/tables/sel_frontend.txt"
  writable = true
}

@xdp(eth0)
allow if ident(pkt.src_ip, ipcache) in sel_frontend and pkt.proto == tcp and pkt.dst_port == 80
default drop
```

`ident(f, t)` takes an address field (`pkt.src_ip`, `pkt.dst_ip`, `pkt.src_ip6`, `pkt.dst_ip6`) and a table declared `value = ident` of the field's family, and is the u32 identity of **the longest prefix in `t` covering the address**. For an exact (`ipv4`/`ipv6`) table that is the entry for the address itself.

It appears only on the left of a comparison:

| Form | True when |
|---|---|
| `ident(f, t) == N`, `!= N` | the identity is (is not) `N`, `0 <= N <= 4294967295` |
| `ident(f, t) in [N, M, ...]` | the identity is one of them |
| `ident(f, t) in sel` | `sel`, a table of kind `ident`, holds the identity |

`<`, `<=`, `>`, `>=` are compile errors: identities are labels, and a rule that depended on how they are numbered would change meaning when the numbering did. So are a table with no `value`, a family mismatch, a right side that is not identities, and `pkt.src_ip in sel` for a selector (the message says to read the identity first).

**A miss is identity 0, the reserved "world".** When no entry covers the address, `ident(f, t)` is `0`: a value, not an absent one, so no comparison is vacuously true or false: `== 1234` is false, `!= 1234` is true, `in sel` is true exactly when `sel` holds `0`, and `== 0` is the test for "an address this table does not know". A selector holding `0` therefore admits every unknown address, which is what a NetworkPolicy peer outside the cluster means. To keep the rule exact, **no entry may map to 0**: `fd` refuses it on every write and at load, and the `.pkt` loader refuses it, because an entry that reads like a miss is a delete spelled as an insert.

A packet that does not carry the address (an IPv6 packet asked for `pkt.src_ip`) makes the comparison false, as every comparison on that field is; that is the parse gate (`v4_ok`, `v6_ok`), not identity 0.

The program reads the identity once per comparison into a local, so `in [a, b, c]` is one map lookup. An ipBlock with an `except` is two entries: the block with one identity and the except (a more specific prefix) with another; the longest-prefix read gives each address the right one.

### Writes at runtime

A writable table can be changed without a recompile or a reload, through `fd`'s control socket, by anything that can open it (the socket's group is the boundary; `include/f/protocol.h`):

| Opcode | Verb | Effect |
|---|---|---|
| 19 | `table add <name> <entry>...` | insert every entry, or none |
| 20 | `table del <name> <entry>...` | remove every entry, or none |
| 21 | `table replace <name> <entry>...` | make the table exactly this set, by diff |
| 22 | `table list [<name>]` | every table with occupancy and origin; one table with its entries |
| 23 | `table reload <name>` | re-read `source` now and diff the map to it (any fed table) |
| 24 | `table batch` | many of `add`/`del`/`replace`, one table or several, all or nothing |
| 31 | `table forget <name> <address>...` | a **learned** table: delete what its rules remembered, from the map (it has no file); an address not there, or expired, is reported, not refused |

A learned table is not writable, so 19-21 and 24 refuse it; it is listed by 22 with its name, its **live** entries (those its rules still read as present: younger than the `ttl`) as `entries`, each with `age_s` and `expires_in_s` in `remembered`, and `expired` counting those the map still holds and the datapath already reads as absent. Its key is the address as the program compares it, a host-order integer (IPv6: two host-order halves), not a fed `ipv4` table's header bytes, which fd's `FormatLearnedKey` / `ParseLearnedKey` translate. A forgotten address is written again by the next packet a `remember` matches.

The payload is JSON (`{"table": ..., "entries": [...], "force": false}`); the reply is JSON with `error` set on a refusal. An entry is written as the table's kind takes it (§ Construct); for a value table it is `<key>=<identity>` or `<key> <identity>`, the second being a line of the table's file. `del` names keys only and refuses an identity.

**A changed identity is an update in place.** `add` of a key already present with a different identity changes the value where it stands (one `BPF_ANY` map update, so the datapath reads the old identity or the new and never neither) and the reply counts it in `updated`, apart from `added`. An update takes no room, so a full table can still relabel. `replace`, `reload` and the load-time sync do the same; none of them deletes and re-adds a key whose identity moved, which would leave the address reading as world in between. The kernel-refusal undo puts the old identity back.

`table batch`'s payload is `{"ops": [{"op": "add", "table": ..., "entries": [...], "force": false}, ...]}`. Every op is parsed and checked (writability, entries, capacity, the floor) against the tables as the ops before it leave them, and one refusal refuses the batch, naming the op. Then each table's file is written **once** with its final contents, and only then are the maps changed, table by table **in the order the ops first name them**: a batch that names the selector before the ipcache never lets the datapath read an identity no selector holds. A file that cannot be written restores the files already written; a kernel refusal undoes every table already changed and restores every file. The reply has one row per table and `persist_us`, the time spent on files.

**`fd` is the only writer.** The pins stay `root:root 0600`; no other process writes a table map. Every write (and every refusal) is a `table audit:` line in the journal naming the table, the entries, the resulting count against `max`, and the time it took.

**Written through, file first.** A write computes the new set, writes it to `source` (a temporary file in the same directory, fsynced, renamed over the original, the directory fsynced), and only then changes the map. A write the file cannot take changes nothing. A kernel refusal part-way through undoes every map change and restores the file. So the file always holds every runtime write, and the table stays disk-authoritative: there is no journal, and nothing kernel-side exists that the file does not say.

**Refusals.** Each of these is a reply with `error` and a non-zero exit from the CLI, and none of them changes anything:

- the name is not a table the running bundle declares (the message lists the ones it does); an alias resolves to its table;
- the table is learned, or fed and not `writable`, or declared and read by no rule;
- any entry does not parse as the table's kind: the whole request is refused, naming the entry;
- the result would exceed `max`: the message gives the occupancy and how many would not fit;
- `replace` or `reload` would empty a non-empty table, or remove more than half of a table holding at least 8 entries, without `force`: that is what a feeder whose query failed sends.

`add` of an entry already present and `del` of one that is absent are not errors; the reply counts them, so a feeder can resend its state.

**The cost**, measured end to end in a network namespace (`tests/system/test_identity_tables.py`): a single-entry write round-trips in about 6.5 ms at p50, of which the map update is about 35 µs and the rest is the file's two fsyncs; 200 entries in one `add` take about 8 ms in all, 40 µs an entry; a batch over two tables writes two files, about 12 ms. Because the file is rewritten whole, a single write grows with the table: about 11 ms at 10,000 entries (a 210 kB file). An agent that writes per pod event should batch per burst; skipping the fsync for an API-authoritative table, which a re-list can rebuild, is the next step if that is not enough.

### Persistence

Because every runtime write is in the file, every event that rebuilds the map reconciles it against a file that already holds those writes.

| Event | The table's contents |
|---|---|
| `fd` reloads the same policy | kept: the pin is adopted and the diff against the file is empty |
| `fd` restarts | kept: the pin survives the process, is adopted, and is diffed against the file |
| reboot | kept: bpffs is gone, and the map is refilled from the file before any program attaches |
| policy edit, table still declared with the same name, kind and `max` | kept |
| policy edit that moves the table's id (`fwl_tbl_<id>` follows declaration order) | kept, under the new id. A pin that held a different table is discarded rather than adopted, so the running program never reads one table's entries under another's name during the reload; `fd` records which table each pin held in `/run/f/table-pins.json` so a restart onto an edited policy makes the same check |
| policy edit that changes `kind` or `max` | kept: the old pin is discarded and a new map of the new shape is filled from the file. This is how a full table's capacity is raised |
| policy edit that adds or removes `value`, or changes `kind` to one the file's lines are not | the load is refused, naming the first line that no longer parses, and the previous policy keeps running: a set's file has no identities to give a value table, and a value table's file has identities a set cannot hold. Point `source` at a file in the new form, or rewrite this one, and reload |
| policy edit that removes the table | the map is discarded; the file stays, and declaring the table again restores its contents |
| table renamed in the policy | a new table, reading whatever file its `source` names; pointing it at the old file keeps the contents |

`show status` names the tables written since the bundle was loaded (`tables.written_since_load`), and `table list` gives each table's `origin` (`source` until a runtime write, `runtime` after) and `last_write`, because from the first write onward the bundle alone no longer says what the box enforces.

### What the oracles prove, and what they do not

The three oracles prove the **lookup**: a `.pkt` seeds `table_data`, the interpreter reads it and the BPF oracle writes it into `fwl_tbl_<id>` before `BPF_PROG_TEST_RUN`. A `sequence:` step can change a table before its packet (`table_add`, `table_del`, below), and the BPF oracle writes that change into the same loaded object between two runs, the only shape that tells a lookup reading live contents from one reading a compile-time snapshot. The `seq_runtime_*` cases in `27_tables` and `29_identities` are that shape (in the second, a pod relabelled in place, an identity joining and leaving a selector, a new pod going world → member → world, an except arriving and going) and `fwl/tests/unit/test_table_sequences.py` checks each one goes red with its writes removed, and goes red on BPF alone when the runner applies writes only at load. It also moves the miss identity in both oracles and requires the miss cases to go red, and gives the interpreter a first-match instead of a longest-prefix read and requires the except case to go red. They cannot prove the write path (ordering, refusal, write-through, adoption), which is the daemon's, tested by `tests/test_tables.cc`, `tests/test_bpf_loader.cc` and, against the real datapath in a network namespace, `tests/system/test_runtime_tables.py`.

### PKT format additions

`table_data` seeds tables for the whole case, keyed by the declared name (never an alias, never `fwl_tbl_<id>`). A table absent from it is empty, which is what lets a vacuity sweep plant an empty table. Entries are written as `fd` takes them, so identities are integers and a value table's entries are `<key>=<identity>`:

```yaml
table_data:
  badhosts: ["203.0.113.0/24", "2001:db8::/32"]
  ipcache: ["10.0.0.0/16=100", "10.0.5.0/24=200"]
  sel_frontend: [100, 0]
```

A `sequence:` step may carry `table_add` and `table_del` in the same shape. They are applied before the step's packet, adds first, with `fd`'s semantics: host bits are cleared, an entry already present is not added twice, a present key given a new identity changes in place, `table_del` names keys, an entry that is absent is not an error. Every entry must parse, or the case does not load. The interpreter, the BPF oracle and the loader read entries through one model (`fwl/fwl/table_entries.py`), including the key and value layouts `fd` writes.

```yaml
sequence:
  - name: empty, passes
    builder: tcp(src_ip="203.0.113.7", dst_port=80)
    expected: { bpf_action: allow }
  - name: after table add, the same packet is dropped
    table_add:
      badhosts: ["203.0.113.0/24"]
    builder: tcp(src_ip="203.0.113.7", dst_port=80)
    expected: { bpf_action: drop }
```

### Policy over identities at scale: policy tables

`DATA_SOURCES.md` Decision 3: small sets inline, large sets become maps. Until 0.8.1 a NetworkPolicy compiled to one rule term per (peer selector, protocol, port) it allowed, each a pair of selector lookups, walked first-match: the program grew by about 500 instructions per selector, every selector was a map of its own (and a program may use at most 64), and from about 35 selectors on one pod the program did not load (docs/performance.md, "101 NetworkPolicies on one pod"). A **policy table** holds the same admission as data, so the program is the same size for one NetworkPolicy and for a thousand.

```fwl
table ipcache {
  kind = cidr4
  value = ident
  max = 65536
  source = "/var/lib/f/tables/ipcache.txt"
  writable = true
}

table cidrcache {
  kind = cidr4
  value = ident
  max = 16384
  source = "/var/lib/f/tables/cidrcache.txt"
  writable = true
}

table iso_in {
  kind = ident
  max = 8192
  source = "/var/lib/f/tables/iso_in.txt"
  writable = true
}

table pol_in {
  kind = policy
  max = 262144
  source = "/var/lib/f/tables/pol_in.txt"
  writable = true
}

endpoints pods

@tc_egress(pods)
drop if pkt.endpoint in iso_in and not (
    (pkt.endpoint, ident(pkt.src_ip, ipcache)) in pol_in
    or (pkt.endpoint, ident(pkt.src_ip, cidrcache)) in pol_in
  )
allow
```

**Entries.** `<local>/<peer>/<proto>[/<ports>]`, a set (no value):

| Part | Written | Means |
|---|---|---|
| local | a u32 identity | the endpoint whose policy this is; never `*` |
| peer | a u32 identity, or `*` | the other end; `*` is every peer. `0` is world, a peer like any other |
| proto | `any`, `tcp`, `udp`, or a number 1..255 | `any` takes no ports; 6 and 17 are spelled `tcp` and `udp` |
| ports | one port 1..65535, or an aligned block `lo-hi` | only after `tcp` or `udp`; a block is a power of two of ports starting at a multiple of it, so it is one trie prefix. `0-65535` is the same entry as no ports. A range that is not one block is several entries (`8081-8088` is `8081`, `8082-8083`, `8084-8087`, `8088`) |

`5/300/tcp/80` admits identity 300 to identity 5 on tcp/80; `5/*/udp/8080-8087` anyone to 5 on udp/8080-8087; `5/300/tcp` 300 on any tcp port; `5/300/any` 300 on anything.

**The key** is `struct fwl_pol_key {__u32 prefixlen; __u32 local; __u32 peer; __u8 proto; __u8 port[2]; __u8 pad}`: the identities host order, as an `ident` table's; the port network order, so that a prefix of it is a block of ports; `prefixlen` 64 for any protocol, 72 for one protocol and any port, 72 plus the block's prefix bits otherwise (88 for one port); `*` is 0xFFFFFFFF. `fd` writes it (`src/tables.cc`, `ParsePolicyKey`) and `fwl/fwl/table_entries.py` (`key_bytes`) models it for the oracles; `tests/test_tables.cc` (`PolicyKind`) and `fwl/tests/unit/test_policy_tables.py` pin the same bytes.

**The read.** `(A, B) in t` takes two identity reads (`pkt.endpoint` or `ident(<address>, <table>[, tunnel])`, each with every rule that applies to it alone) and a table of kind `policy`. It is true when an entry covers A's identity, B's identity or `*`, the packet's IP protocol and its destination port:

- If A's address is not in the packet (an IPv6 packet asked for `pkt.src_ip`) the pair is false, as every comparison on that field is.
- If B's is not, only an entry for `*` can admit it: "any peer" includes a peer of the other family.
- The protocol is the packet's (0 for a frame that is not IP). The port is the destination port where the program parsed a transport header (`l4_ok`: TCP or UDP, not truncated); where it did not, the port is unknown, and only an entry for every port covers it, never a block that happens to hold port 0.
- The program asks the trie twice at most: `(A, *)`, then `(A, B)` when B was read. The key is built in a one-slot per-CPU array (`fwl_pair_key`, private, never pinned) rather than on the stack, which a dual-stack pod hook does not have to spare. So is every IPv6 table's (`fwl_v6_key`, the same arrangement): with each `ipcache6` and `cidrcache6` read's 20-byte key in the frame, a dual-stack pod hook with an IPv6 ipBlock outgrew the verifier's 512 bytes.

A policy table is read only this way: `x in t`, `ident(x, t)` and `pkt.endpoint in t` against one are compile errors, as are a `value` and a `ttl` on one.

**Who fills it.** The agent: it expands each NetworkPolicy's selectors to the identities in them and writes one entry per (local identity, peer identity, protocol, port block) through `table batch`: the admissions before the isolation that needs them, and out after it (`agent/f_agent/translate.py` `policy_entries`, `agent/f_agent/reconcile.py` `_ROLE_ORDER`). A pod changing identity, a selector changing membership, a NetworkPolicy created, edited or deleted: all of them are entries, none is a compile. The entries are a product (every identity a policy selects times every identity its peers select times its port blocks), so a policy whose subject and peer are both whole namespaces of many label sets is many entries; the table is a trie that allocates as it fills, and the agent says so, and `fd` refuses the write, past `max`.

**How this departs from the design it replaces.** The design had the compiler recognise a run of rules that commute and lower it into a map itself, emitting the tuples into the manifest for the agent to expand. The agent wrote the rules from those tuples in the first place, so it writes the lowered form directly: the language has a table that means "this pair is admitted on these ports", and no rule is rewritten behind the author's back: what the interpreter evaluates is what the program does. Lowering a hand-written run of rules automatically remains designed, not built.

**The oracles.** All three read the same entries: the interpreter covers them in `table_entries.policy_covers` / `lookup`, the BPF oracle writes `key_bytes` into the trie, and `fwl/tests/corpus/45_policy_tables` (53 cases: exact ports, blocks and their edges, `*`, world, a peer or a local without an address, protocols by name and number, an unknown port, IPv6 reads, Tier 2, a split pipeline, runtime writes, and nine refusals) agrees in all three. `fwl/tests/unit/test_policy_tables.py` plants a defect in each part of the lookup (the interpreter ignoring ports or `*`, reading a missing local as world or an unknown port as 0; the program never asking `*`, never asking the peer, stopping its key at the peer, asking the wrong port or protocol, a port in host order, a seed in another layout) and requires the oracle it is planted in to go red. The agent's expansion is held to the NetworkPolicy reference by the agent's translation oracle (`agent/tests/test_oracle.py`, `agent/tests/test_policy_scale.py`).

**Context fields.** A long chain of identity reads used to make clang keep `&ctx->ifindex` in a register and load through it later, which the verifier refuses ("dereference of modified ctx ptr"). Every read of `ctx->ifindex` and `ctx->mark` a rule makes is now one instruction straight off `ctx` (`fwl_ctx_ifindex`, `fwl_ctx_mark` in the tc preamble), however many there are; `test_policy_tables.py` holds a shape that the plain read made the verifier refuse to loading, and requires the plain read to be refused again.

## DNS-observed tables: `observe dns_responses into <table>`

CONVERSATIONAL_RULES.md's `observe X into <table>`, for its first use: egress only to the addresses a client was actually told. A response delivered to an endpoint teaches the program which addresses it named, under the class of the name the endpoint asked for, for as long as the answer's own TTL says; a rule then admits the endpoint's packet to an address by that class. On a gateway, the same construct in the `@xdp` block of the zone the responses arrive on learns for the client address each response is delivered to (§ On a gateway, below). There is no DNS proxy and nothing in userspace on the DNS path.

### Construct

```fwl
table names {
  kind = fqdn
  max = 4096
  source = "/var/lib/f/tables/names.txt"
  writable = true
}

table resolved {
  kind = dns
  names = names
  max = 65536
  ttl = 86400
  ttl_min = 60
}

table dns_servers {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/dns_servers.txt"
  writable = true
}

endpoints pods

@tc_egress(pods)
observe dns_responses into resolved
  if conntrack(pkt).state == established and pkt.src_ip in dns_servers
allow

@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == udp and pkt.dst_port == 53 and pkt.dst_ip in dns_servers
allow if pkt.proto == tcp and ident(pkt.dst_ip, resolved) in [7, 8]
drop
```

| `kind` | Key | Value | Written by | Read by |
|---|---|---|---|---|
| `fqdn` | a name, `*.` and a name, or `*` | its name class, a u32 identity, never 0 | a file, like any fed table (`source`, optionally `writable`) | the `observe` of a `dns` table that names it |
| `dns` | (the endpoint, an address of either family), or (the client's address, an address of either family) when an `@xdp` block observes into it or it says `box_resolver = true` | the class of the name the endpoint (client) asked for, until the answer expires | `observe dns_responses into <it>`, and the box's own resolver's answers with `box_resolver = true` | `ident(<address field>, <it>)` in a tc block, or an `@xdp` block for a client-keyed table |

**`fqdn` entries** are `<pattern>=<class>`: `www.example.com=7` is that name; `*.example.com=8` every name under `example.com`, at any depth, and not `example.com` itself; `*=9` every name. A name is labels of 1 to 63 letters, digits, `-` or `_`, at most 253 characters; case and a trailing dot fold away. A name is classed by its **most specific** entry: itself, then the longest wildcard over it, then `*`. The map is an LPM trie keyed `{__u32 prefixlen; __u8 name[256]}` with the name written backwards (`www.example.com` is `moc.elpmaxe.www` and a NUL; `*.example.com` is `moc.elpmaxe.`; `*` is the empty prefix), so the wildcard is a prefix of every name under it, the NUL keeps `example.com` from being one of `example.company`, the dot keeps `badexample.com` out of `*.example.com`, and one lookup returns the most specific entry. `fd` (`src/tables.cc`, `ParseFqdnKey`) and `fwl/fwl/table_entries.py` (`fqdn_key_bytes`) write the same bytes; `tests/test_tables.cc` (`FqdnKind`) and `fwl/tests/unit/test_dns_observe.py` pin them. `value` and `ttl` are refused on an `fqdn` table: its value is the class.

**A `dns` table** takes `names` (the `fqdn` table, required), `ttl` (the most seconds an answer is believed, required), `ttl_min` (the least, default 1, at most `ttl`), `box_resolver` (`true` or `false`, default `false`: § This box's own resolver) and `max`; `source`, `writable` and `value` are refused. Its map is an LRU hash (`fwl_dnl_<digest of the name>`, `MapLifetime.LEARNED`): keyed `{__u32 ifindex; __u32 family; __u8 addr[16]}` (an IPv4 address in the first four bytes), valued `{__u64 expires; __u32 class; __u32 pad}` with `expires` in `bpf_ktime_get_ns` time. Like a remembered table it has no file, is adopted across a reload or an `fd` restart by its name through the manifest, takes no runtime writes, and `table list` counts what the map holds. A `dns` table no rule observes into, and that does not say `box_resolver = true`, is refused (every read of it would be a miss); one observed into and read by no rule is a warning.

**`observe dns_responses into <t> if <condition>`** is a non-terminal action, like `count` and `remember`: it learns and falls through, so the rules below it decide the response. It is allowed in the `@tc_egress` block of an `endpoints` zone (what that hook sees is traffic **toward** the endpoint, so a response is learned for the endpoint it is delivered to; `@tc_ingress` sees what the endpoint sends, and is refused) and in an ordinary zone's `@xdp` block, which learns for the client address a response is delivered to (§ On a gateway), and only with a condition, because one without would believe a response from anyone. The condition is the policy's statement of trust: in the shape f-agent writes, a response from the cluster's DNS servers to a flow the endpoint opened (`conntrack(pkt).state == established`).

**`ident(<address field>, <t>)`** reads a `dns` table in either tc hook: the class this endpoint learned the address under while the answer lasts, or 0 (a miss, as for every identity read). Any address field of either family reads it; the gate is the field's parse flag, as for every identity read. An endpoint-keyed `dns` table in an XDP block, a client-keyed one in a tc block, either in a shared helper, through `tunnel`, or as `pkt.dst_ip in <t>` is refused; so is an `fqdn` table read by any rule.

### Semantics

The observe parses the frame with `bpf_skb_load_bytes`, nothing of it on the stack, and **learns nothing** unless every step below holds; a later step failing keeps what earlier answers taught.

1. The frame is untagged IPv4 (version 4, IHL at least 5, neither more-fragments nor an offset) or IPv6 whose next header is UDP; UDP, from port 53.
2. The DNS header: QR set, opcode QUERY, RCODE NOERROR, exactly one question, at least one answer.
3. The question's name: uncompressed labels of 1 to 63 bytes ending in the root within 255 bytes and within the frame, no label holding a dot or a NUL, not the root itself. Letters A-Z fold to lowercase. Its class is the `names` trie's most specific entry for it; a name no entry covers teaches nothing.
4. The answers: the first `DNS_ANSWERS_MAX` (8) records, in order. Each owner name is skipped (labels to the root or a compression pointer, at most 32 labels) and the record's type, class, TTL and data length read; an A record of class IN with 4 bytes of data, or an AAAA of class IN with 16, is learned for this endpoint under the question's class, for its own TTL held between `ttl_min` and `ttl`. Any other record is skipped by its length. A record that cannot be read whole ends the parse.

A second answer for an address the endpoint holds **replaces** the first (class and expiry: BPF_ANY), so a fresh answer renews an address and the latest answer for an address shared by two names decides its class. An entry past its expiry reads as a miss and stays until LRU reclaims it.

The class and the policy table compose: `(pkt.endpoint, ident(pkt.dst_ip, resolved)) in pol_eg` admits an endpoint to an address by (its identity, the class, the protocol, the port), which names each endpoint may reach is table contents, not rule text, and changing it is a table write. A pod allowed a wildcard must be admitted for every class whose names the wildcard covers, because the trie gives a name its most specific entry; f-agent writes those entries (`agent/f_agent/fqdn.py`, `covers`).

### Why this form

The design's sketch was `observe dns_responses into resolved` beside `allow if pkt.dst_ip in resolved[allowed_names] for this src`. The first half is the grammar as it stands: a non-terminal action like `remember`, with `into` because the table is filled rather than tested (`in` after a name would read as membership). The second is refined three ways, each because the sketch's form would need machinery the language does not have and the refinement needs none:

- **"for this src" is the key, not a clause.** What a client was told is keyed by the endpoint the answer was delivered to (its interface, which is the same at both hooks of its veth) rather than by its address. An answer is often asked over one family and used over the other (an AAAA answer from an IPv4 resolver to a pod's IPv6 connection), which an address key cannot follow, and an endpoint key needs no clause because a tc program always knows its endpoint.
- **"[allowed_names]" is a class, not a parameter.** A table indexed by a set of names would make the name a key of every read. Instead the names are classed once, when the answer arrives (the `fqdn` trie), and a read returns the class, which is an identity like any other: `== 7`, `in [7, 8]`, `in <selector>` and `(<local>, <read>) in <policy table>` all work unchanged, and three oracles needed no new comparison.
- **Names are compared backwards in a trie.** Exact names and wildcards in one bounded lookup, with no hash a name could be crafted to collide with.

### What it costs, and the bounds

A name is copied once into the per-CPU scratch, walked once (lowercase, dots for lengths) and once more written backwards: two loops of at most 255 iterations, not unrolled, whose carried values live in the scratch and are read back fresh after each, so every path out of a loop reaches the rest of the program in one state. The answers are one loop of 8 with one of 32 inside. A read is one hash lookup with its key in the same scratch. On the widest dual-stack pod policy f-agent writes, the observing `@tc_egress` uses 448 of the verifier's 512 bytes of stack (400 without), and the reading `@tc_ingress` stays at 512, unchanged (`agent/tests/test_stack_budget.py`).

### What it does not see

- **DNS over TCP, DNS over TLS or HTTPS, and any resolver the condition does not trust.** Only UDP responses from port 53 are parsed. A client that resolves over TCP (a response too large for UDP) or over DoT / DoH learns nothing here and is refused the addresses it was told.
- **Answers past the eighth**, and records past one that cannot be read whole; **a fragmented response**; **a VLAN-tagged frame**; **an IPv6 response behind an extension header**.
- **A question name that is compressed**, or holds a label with a dot or a NUL; **more than one question**.
- **CNAME chains** are followed by not following them: every A / AAAA record in the answer section is learned under the class of the name **asked**, whichever name of the chain owns it. The names in the chain are not classed on their own.
- **A response that arrived before the name was in the table** taught nothing; the next one does.
- **What a reload or a policy edit does to learned entries:** they are kept (adopted by the table's name), and a `ttl` or `ttl_min` changed by the edit applies to answers learned after it.

### On a gateway: an `@xdp` block, keyed by the client

A gateway's clients are not endpoints: they are addresses on a zone's interfaces, and the gateway sees their DNS as it forwards it. The same `observe`, written in the `@xdp` block of the zone the responses **arrive on**, learns each answer for the client address the response is **delivered to**; a rule in any `@xdp` block reads it with the client's own address.

```fwl
table blocked_names {
  kind = fqdn
  max = 10000
  source = "/var/lib/f/tables/blocked_names.txt"
  writable = true
}

table resolved {
  kind = dns
  names = blocked_names
  max = 65536
  ttl = 86400
  ttl_min = 60
}

table dns_servers {
  kind = cidr4
  max = 16
  source = "/var/lib/f/tables/dns_servers.txt"
  writable = true
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
allow if conntrack(pkt).state in [established, related]
drop if ident(pkt.dst_ip, resolved) == 1
drop if ident(pkt.dst_ip6, resolved) == 1
masquerade
redirect to wan

@xdp(wan)
observe dns_responses into resolved
  if conntrack(pkt).state == established and pkt.src_ip in dns_servers
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

**The key.** Which block observes into a table decides how it is keyed, and the analyzer records it (`TableDecl.dns_key`, the manifest's `"key"`): a table observed into by an `@xdp` block is keyed by the client, one observed into by a `@tc_egress` block by the endpoint. One table is keyed one way: observing into it from both kinds of block is refused, as is reading a client-keyed table in a tc block and an endpoint-keyed one in an `@xdp` block. A client-keyed table's map is `fwl_dnc_<digest of the name>` (`MapScope.SHARED`, `MapLifetime.LEARNED`, adopted across a reload by its name like `fwl_dnl_`), keyed `{__u32 cfamily; __u8 client[16]; __u32 family; __u8 addr[16]}` (40 bytes, each IPv4 address in the first four of its sixteen), valued as an endpoint-keyed table is.

**Which hooks see the responses.** XDP sees what arrives on a zone's interfaces, so the block that observes is the one of the zone the resolver is behind: the uplink's for a public resolver, an internal zone's for a resolver on the network's own servers. Every `@xdp` program reverses the NAT before its rules (§ NAT, "Return traffic"), and the observe parses the frame as it then is, so behind a `masquerade` the response is learned for the client and not for the box's own address. The condition reads the packet as it arrived, as every condition does: `pkt.src_ip in dns_servers` is the resolver's address even when a `dnat` sent the client's query there. `conntrack(pkt).state == established` there is true only where the query made an entry: a masquerade's does, and otherwise the clients' zone must read conntrack for that family (a zone that reads none tracks nothing, § Conntrack), as an IPv6 query that is not translated needs `allow if pkt.proto == udp and pkt.dst_port == 53 and conntrack(pkt).state in [new, established]` or any other read. **The box's own resolver is not seen by an `observe`**: a response the box's forwarder (`set dns <zone>`, dnsmasq) sends a client leaves through the local stack, which no `@xdp` program is attached to. `box_resolver = true` on the table learns those (§ This box's own resolver, below). For a resolver elsewhere, `dnat to <resolver>:53 if pkt.proto == udp and pkt.dst_port == 53` in the clients' zone sends every client's port 53 there, whichever server the client was configured with, and the response comes back through the uplink's `observe`.

**The read.** `ident(<address field>, <t>)` in an `@xdp` block asks with the packet's **other** address as the client, of the same family: `ident(pkt.dst_ip, resolved)` on a client's packet is what that client (its source) was told about the destination; `ident(pkt.src_ip, resolved)` on a server's packet, what its destination was told about it. The emitter parses the other field whenever a read needs it. A client's answer never decides another client's connection, so two clients that resolved two names to one shared address (a CDN's) are each decided by their own answer.

**The families.** The client is its address in the family the response travelled over. An answer of the other family (an AAAA record asked over IPv4) is learned under that address and read by no connection, because an IPv6 connection comes from the client's IPv6 address: a dual-stack client that asks over IPv4 and connects over IPv6 is not decided by what it asked. A zone where that matters gives its clients a resolver of each family, or is IPv4 only.

**Capacity and eviction.** The map is an LRU hash of `max` entries, one per (client, address). An entry past its answer reads as a miss and is the first the LRU reclaims; nothing deletes it from userspace, because a delete could race the datapath renewing the same entry. When the answers that still last reach the cap, the LRU evicts the least recently used of them, and a client whose answer was evicted is decided as if it had not asked: a deny by class lets it through until it asks again, an allow by class refuses it. `fd` checks every table's fill every 30 seconds and logs a warning when the live answers first reach 90% of `max`, and a line when they fall under 75% again; `table list <t>` gives the live entries (`<client> <address>=<class>`), the seconds each has left, and how many have expired.

**What it costs.** The parse is the one above, run by `bpf_xdp_load_bytes` into the same per-CPU scratch, on the responses the condition admits; a read is one hash lookup with its 40-byte key in the scratch. Nothing of either is on the stack.

### This box's own resolver: `box_resolver = true`

A gateway that answers its clients' DNS itself (`einheit-f set dns lan`, dnsmasq) sends each answer from its own socket, through the local stack: no `@xdp` program sees it. `box_resolver = true` on a `dns` table learns those answers, for the client each is sent to:

```fwl
table blocked_names {
  kind = fqdn
  max = 10000
  source = "/var/lib/f/tables/blocked_names.txt"
  writable = true
}

table resolved {
  kind = dns
  names = blocked_names
  max = 65536
  ttl = 86400
  ttl_min = 60
  box_resolver = true
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if ident(pkt.dst_ip, resolved) == 1
drop if ident(pkt.dst_ip6, resolved) == 1
allow if pkt.dst_ip == 192.168.1.1
masquerade
redirect to wan

@xdp(wan)
allow if pkt.dst_ip == 198.51.100.7 and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

with `192.168.1.1` the box's LAN address, where its resolver answers, and `198.51.100.7` its uplink address, to which its own queries' answers return (a `redirect to lan` would send them on rather than to the box).

**Where it is read.** The answers leave by the egress of the interface the client is on, which is a zone's interface: the bundle's egress tracker (§ 6.9), at the clsact egress of every interface the bundle's XDP is on, runs the observe's parse (§ Semantics, steps 1 to 4, with `bpf_skb_load_bytes`) on every packet a socket of the box's sends, before its conntrack part, and learns each answer into every table that says `box_resolver = true`, keyed by the frame's destination (the client: nothing translates it on the way out), in either family. A unit with such a table has a tracker whether or not it reads conntrack; one that reads none gets a tracker that learns and tracks nothing (no `conntrack` map in it). A unit with no `@xdp` block has no such interface, and the attribute is refused there.

**What it trusts.** The answer is sent by a socket of the box (the tracker's `skb->sk` gate, § 6.9, so a response the box merely forwards is not read) from UDP port 53, a privileged port: the box's own resolver. No condition is written, because the box's resolver is the one the policy's author runs. What that resolver believes upstream is its own configuration (`set dns <zone> <upstream>...`).

**The key and the maps.** The table is keyed by the client, as an `@xdp` observe keys it, and may be observed into by `@xdp` blocks besides (a resolver behind the uplink for some clients, the box for others); one also observed into by a `@tc_egress` block is refused. Its learned map and its names trie are declared in every `@xdp` object (`ZoneProgram.box_dns`), so `fd` fills the trie and lists the table from a zone object as for any table, and the tracker, loaded after them with the same pin root, is given the same maps by their pins. `fwl compile` reports `this box's own resolver (the egress tracker) learns answers into '<t>'`.

**What it does not see**, beyond § What it does not see: an answer the box sends over TCP; one the box sends to a client on an interface no zone names (no tracker there); and a datagram large enough to be fragmented, which loses its socket on the fragments (§ 6.9, "Known residual"). An answer to a client from the box's own address on another interface is learned like any other.

**The oracles.** A `.pkt` sequence step with `from_box: true` is a packet the box's own stack sends out of the step's zone: it meets the egress tracker (`emit_egress_tracker`, run under `BPF_PROG_TEST_RUN` as `sched_cls`, whose test skb carries a socket, so the gate admits it), loaded onto the first object's bundle-wide maps, and in the interpreter `interpreter.box_egress`, which learns the answer and models the tracker's conntrack. Such a step asserts its `bpf_action` (`allow`) and `conntrack` only. `fwl/tests/corpus/66_dns_observe_box`: 7 sequences, all three oracles agreeing as root (an answer deciding its client and not another, over IPv6 too, expiry, a name not in the table, another source port, the box's own query upstream tracked beside it, and a unit that reads no conntrack); `fwl/tests/unit/test_dns_observe_box.py` plants defects in each oracle (learning nothing, keyed by the box, deaf to the port, always or never tracking, a reply left unreplied, the call left out). `tests/system/test_l7_gateway.py` `boxdns` runs a real dnsmasq on the box: what it answers a client decides that client's connections, IPv4 and IPv6, and a forwarded answer teaches nothing.

### What the oracles prove

The interpreter's half is `fwl/fwl/dns_model.py`, written from this section over the frame the program reads (the builder hands it as `_frame`), with its own clock: a `.pkt` sequence step's `advance` moves it as the BPF oracle moves the map's expiry times back (`bpf_runner.age_map`). `fwl/tests/corpus/47_dns_observe`: 39 sequences, every one on BPF as root with all three oracles agreeing (an answer admitting its address and no other; expiry at the answer's TTL, held to the floor and the ceiling; renewal; an established connection outliving its answer; names not in the table, of another class, under a wildcard, the wildcard's own name, a longer label, the exact name over a wildcard, the longest wildcard, `*`, case folded, a name added at runtime, a later answer reclassing an address; every answer learned and none past the eighth; AAAA over IPv4 and A over IPv6; a CNAME chain; full owner names; a record of another class and one of the wrong length; and nothing learned from another server, another port, a query, an error, another opcode, two questions, a compressed question, a dotted label, a cut question, while a cut answer keeps the ones before it) and 14 refusals. `fwl/tests/unit/test_dns_observe.py` plants defects, each red in the oracle it is in: in the interpreter, learning nothing, never expiring, believing every TTL, no wildcards, matching by suffix, trusting another port, reading every answer, keeping case, keying by address alone, reading a dotted label; in the program, never observing, ignoring the port, reading any message, no floor, no ceiling, never expiring, reading every answer, keeping case, reading a dotted label, ending the name in a dot, no AAAA, skipping owner names wrong; and in `fd`'s layout, a seed written forwards and a wildcard without its dot.

### PKT format additions

The `udp` and `udp6` builders take a payload: `payload_hex="..."`, any bytes, or a DNS message from `dns_name` (the question, default `www.example.com`), `dns_answers` (records separated by `;`, each `[<owner>] <A|AAAA|CNAME> <data> <ttl>`, the owner a compression pointer to the question when not given), `dns_rcode`, `dns_qr` (false for a query), `dns_opcode`, `dns_qdcount`, `dns_ancount` and `dns_compress` (false to write every owner name in full):

```yaml
- name: "the answer, delivered to the pod"
  hook: tc_egress
  builder: udp(src_ip="10.96.0.10", dst_ip="10.244.0.10", src_port=53, dst_port=40000, dns_name="www.example.com", dns_answers="A 192.0.2.10 300; AAAA 2001:db8::10 300")
  expected: { bpf_action: allow }
```

A sequence seeds and writes the tables of every block it runs, so a step may write a `names` entry only the zone's `@tc_egress` reads.

`state.dns: {<table>: ["<client> <address>=<class>", ...]}` gives the answers a `dns` table holds before the first packet, written as `einheit-f show table` lists them (`"<address>=<class>"` for an endpoint-keyed table, under the test run's interface), each lasting through the case: both oracles start with them (the interpreter's table, the learned map's entries with no expiry). It is how `show verdict` hands the interpreter what a live box's clients resolved (`fwl/tests/corpus/66_dns_observe_box/held_*`). For a source that is an endpoint (fd's endpoint list: an address recorded for it, or the interface the box routes the source by), `show verdict` writes the case at the endpoint's zone's `@tc_ingress` (`hook`), with the endpoint's addresses and identity (`endpoint_addrs`, `endpoint_ident`) and, of each endpoint-keyed table fd lists as `<ifindex>/<address>=<class>`, that endpoint's answers alone (`fwl/tests/corpus/47_dns_observe/held_answer_*_endpoint.pkt`; `tests/test_ui_policy_verdict.cc`).

A step may say `from_box: true`: its packet is one the box's own stack sends out of the step's zone, and meets the egress tracker (§ This box's own resolver).

A step of an `xdp` case that names its `ingress_zone` may name another zone with `zone: <name>`: its packet meets that zone's `@xdp` block, whose object is loaded onto the first one's bundle-wide maps, as `fd` loads a bundle (every object of a unit that translates anywhere then carries the NAT's reverse translation, as `emit_bundle` gives it). A gateway's sequence follows a client's query out of the LAN zone, the response into the WAN zone and the client's next connection out again:

```yaml
- name: "the answer, arriving on the WAN"
  zone: wan
  builder: udp(src_ip="198.51.100.53", dst_ip="192.168.1.20", src_port=53, dst_port=40000, dns_name="www.blocked.example", dns_answers="A 203.0.113.10 300")
  expected: { bpf_action: allow }
```

`fwl/tests/corpus/64_dns_observe_zones` holds the gateway's cases: 10 sequences, every one on BPF as root with all three oracles agreeing (a client refused the address it resolved and another client not; two clients, two classes for one shared address; expiry at the answer's TTL; AAAA over IPv6 for an IPv6 client; an A answer over IPv6 decides no IPv4 connection; nothing learned from an untrusted server or for an unlisted name; a CNAME chain; a read of the source asking for the destination; a masqueraded client's answer learned for the client) and 4 refusals. `fwl/tests/unit/test_dns_observe_zones.py` plants defects, each red in the oracle it is in: in the interpreter, keying by address alone, learning before the reverse NAT, asking with the field itself as the client, learning nothing; in the program, keying by the response's source (IPv4 and IPv6), asking with the field itself as the client, never observing.

## Endpoints: tc programs attached at runtime

A Kubernetes node's policy is about pods, and a pod is a veth that exists for as long as the pod does. The zone model of § 6 fixes a zone's interfaces when the policy is compiled, and XDP on a pod's host-side veth sees only what the pod sends and nothing of what is delivered to it. So a pod cannot be a `zone`, and its policy cannot be `@xdp`. An **endpoints zone** is the shape that fits: it names no interfaces, its blocks compile to one tc program per hook, and `fd` puts those same programs on each pod's veth when it is told to, with no compile and no reload.

### Construct

```fwl
table ipcache {
  kind = cidr4
  value = ident
  max = 65536
  source = "/var/lib/f/tables/ipcache.txt"
  writable = true
}

table sel_frontend {
  kind = ident
  max = 1024
  source = "/var/lib/f/tables/sel_frontend.txt"
  writable = true
}

table sel_api {
  kind = ident
  max = 1024
  source = "/var/lib/f/tables/sel_api.txt"
  writable = true
}

zone uplink = [eth0]
endpoints pods

@xdp(uplink)
allow

@tc_egress(pods)
allow if pkt.endpoint in sel_api and ident(pkt.src_ip, ipcache) in sel_frontend and pkt.proto == tcp and pkt.dst_port == 80
allow if conntrack(pkt).state == established
default drop

@tc_ingress(pods)
allow
```

- `endpoints <name>` declares an endpoints zone. It shares the zone namespace (its name may not repeat a zone's, and `pkt.zone` compares against it) and has no interface list.
- `@tc_ingress(<zone>)` and `@tc_egress(<zone>)` are the two clsact hooks of an endpoint's interface, named for that interface: on a pod's host-side veth, **ingress is what the pod sends and egress what is delivered to it**. Each is a Tier 1 rule sequence or a Tier 2 `def`, exactly as an `@xdp` block is, and a zone has at most one of each. Either may be omitted; an endpoint is then unpoliced in that direction.
- Conntrack is the node's one table, read by both hooks; a flow a `@tc_ingress` block opened is `new` to the `@tc_egress` block it is delivered to until that block admits it ([Conntrack](#conntrack-conntrackpktstate), "Delivery (tc blocks)").
- `pkt.endpoint` is the identity of the endpoint the program is running for: "which pod am I". It compares as `ident(...)` does: `== N`, `!= N`, `in [N, ...]`, `in <selector>` (a table of kind `ident`); `<`, `<=`, `>`, `>=` are errors, and so is a table of any other kind on the right.

### Decisions, and why

**A hook on the block, not a target attribute on the zone.** One endpoints zone has two programs, and the block is where a reader looks to see what a program does; `@tc_egress(pods)` says both which zone and which direction on the line that opens the policy. `@xdp` is unchanged, so no existing policy reads differently.

**An endpoints zone exists, and is the only thing a tc block may name.** Its members are attached at runtime, so it has no interface list for a load-time attach to walk; an `@xdp` block naming one is an error that says to write `@tc_ingress` / `@tc_egress`. A tc block on a zone with an interface list is an error too: that zone's interfaces are policed by its XDP program at load, and a second, tc, program on them is a different feature (box-local policy on a static port) that no CNI step needs yet. Refusing it now leaves the meaning free rather than guessing it.

**Hooks named for the interface, not for the pod.** `tc_ingress` / `tc_egress` are what the kernel calls them and what `tc` and `bpftool` show. A name like `from_pod` would describe a veth and be wrong for any other endpoint (a VM's tap, a host's own interface) while the hook name stays right for all of them.

**`pkt.endpoint`, not `ident(local)`.** It is a property of the hook the program is attached at, which is what `pkt.zone` already is, and so it is spelled like `pkt.zone`. It is not an `ident(<address>, <table>)` read: no packet address and no table the author declared are involved. But it is the same type (a u32 identity with 0 for "world") and is checked, emitted and interpreted by the same code as `ident(...)` (`Comparison.lookup` holds an `EndpointRef` where `ident` holds a `TableRef`).

**The miss rule is ident()'s.** An interface `fd` has no entry for reads identity 0, world: a value, so `pkt.endpoint == 0` is true for it and `in sel` is true exactly when `sel` holds 0. `fd` never writes 0 (an attach with identity 0 is refused), so 0 always means "fd knows nothing about this interface". The read is not gated on any parse flag: every packet on the interface belongs to its endpoint, IP or not.

**What a tc block cannot do.** `redirect to <listed zone>` is refused (the devmap XDP redirects through does not exist at this hook), and so is a redirect to an endpoints zone from an XDP block. `redirect to <endpoints zone>` from `@tc_ingress` is the one redirect a tc block may make: delivery to a local endpoint by lookup (§ Forwarding to endpoints below). NAT as a rule action (`masquerade`, `snat`, `dnat`) is refused: an endpoints zone translates addresses by its attributes, at a fixed place in its hooks (`services` (§ Services) and `masquerade` / `snat_remote` (§ Masquerade)), never at a place in the rule order. `pkt.endpoint` is refused in an `@xdp` block, which has no endpoint, and inside a shared helper, which may be called from one, the rule `pkt.zone` already follows. A redirect or a NAT action reached through a helper is refused as if written in the block. Everything else is available: every match, tables and `ident()`, counters, `log`, `rate_limit`, `remember`, `observe dns_responses` (in `@tc_egress`, § DNS-observed tables; an ordinary zone observes in its `@xdp` block), `flow.ttl`, geoip, and conntrack, which is the bundle's one shared map, so a flow a pod's egress rule admitted is `established` when its reply is delivered to the other pod, as the example above relies on.

### Semantics

A tc block evaluates exactly as an `@xdp` block does (the same parse prelude, the same non-IP early-out, the same first-match rules), with the verdicts `TC_ACT_OK` for `allow` and `TC_ACT_SHOT` for `drop` (under tcx these are `TCX_PASS` and `TCX_DROP`, the same values). A frame the prelude cannot parse as IP leaves the program with `TC_ACT_OK` before any rule, as it leaves an XDP program with `XDP_PASS`, so a pod can resolve its gateway under `default drop`.

An skb's headers need not all be in its linear part, and `data`..`data_end` reach only that part. Every tc program therefore first asks for the first `min(len, 160)` bytes to be linear (Ethernet, one 802.1Q tag, the largest IPv4 header, an ICMP header and the datagram an ICMP error embeds) with `bpf_skb_pull_data`, and only when they are not already, because the pull may unclone the skb, which is a copy. It runs before the prelude takes a packet pointer, so the pointers it invalidates are none.

### Compilation model

- Each tc block is its own object, `<zone>.<hook>.bpf.c` → `.bpf.o` (`pods.tc_ingress.bpf.o`), whose entry program is `fwl_tc_ingress` or `fwl_tc_egress` in `SEC("tc")` (`sched_cls`). A split one is `fwl_stage_N` programs in `SEC("tc")`, tail-calling through the object's own prog array, exactly as § 6.6 splits an XDP block.
- A tc object's private maps are qualified by `<zone>_<hook>` (`fwl_counters_pods_tc_ingress`), because one zone has two objects; a unit in which two objects would qualify alike (an XDP zone called `pods_tc_ingress` beside `@tc_ingress(pods)`) is refused.
- The endpoint map `fwl_endpoints` (hash, `__u32` ifindex → `__u32` identity, 4096 entries) is emitted into every tc object that reads `pkt.endpoint`, pinned under one name, so both hooks of a pod read one map. `MapScope.SHARED`, `MapLifetime.POLICY`: its contents are `fd`'s record of what it attached, written into the new bundle's map before any endpoint is moved onto the new programs; an adopted pin would carry identities for interfaces `fd` no longer has, and an ifindex the kernel has since reused would read as the old pod.
- **One body of C, two targets.** `struct xdp_md` and `struct __sk_buff` expose the packet at the same three field names (`data`, `data_end`, `ingress_ifindex`), so every line the emitter writes against a packet is the same at both hooks and is generated once. What differs is four tokens (the context type, the two verdicts, the section) and what only one hook has. The emitter writes XDP vocabulary throughout and rewrites the four tokens for a tc object in one place (`emitter.Target`, `emitter._retarget`), after which a tc object containing any XDP-only construct (`bpf_redirect_map`, `bpf_xdp_*`, `bpf_fib_lookup`, an `XDP_*` code) fails the compile, naming it, rather than reaching a verifier that would refuse it with less to go on. Threading a target through every emit function would have touched every one of them to change four words; the retarget touches none, and for XDP it is the identity. When it was introduced, the XDP C of every one of the 1275 corpus cases, single object and bundle, was compared byte for byte against the emitter before it, with no difference.
- The manifest carries the tc objects under `endpoints`, not `programs`, which is what `fd` attaches at load, so an older `fd` loads the XDP half and ignores the rest rather than attaching a tc object as XDP:

```json
"endpoints": {
  "zones": ["pods"],
  "programs": [
    {"zone": "pods", "hook": "tc_egress", "source": "pods.tc_egress.bpf.c",
     "object": "pods.tc_egress.bpf.o", "program": "fwl_tc_egress",
     "rules": {"form": "rules", "...": "..."}}
  ],
  "map": "fwl_endpoints",
  "max": 4096
}
```

`map` is `null` when no program reads `pkt.endpoint`; the whole block is `null` for a policy with no endpoints zone.

### Attaching at runtime

`fd` loads the endpoint objects with the bundle, under the same pin root, and attaches them to nothing. Three control opcodes then move one interface in or out (`include/f/protocol.h`, `src/endpoints.cc`), and `einheit-f` carries them as `endpoint attach <ifname> <identity> [<zone>] [ip <addr>]... [mac <mac>]`, `endpoint detach <ifname>` and `show endpoints`:

| Opcode | Payload | Effect |
|---|---|---|
| 25 | `{"ifname", "ident", "zone"?, "addrs"?, "mac"?}` | write the identity into `fwl_endpoints`, then put the zone's programs on both hooks, then each address into the endpoint address maps |
| 26 | `{"ifname"}` | take the programs off both hooks, then delete the identity |
| 27 | none | every attached endpoint, each hook asked of the kernel |

- **Order.** The identity goes in before the programs go on, and comes out after they come off, so no packet of an attached endpoint is ever judged as world.
- **All or nothing.** A refusal on the second hook takes the first back off and restores the map; the interface is left as it was found.
- **A second attach is a relabel.** The same interface under the same ifindex gets its identity changed in place (one map write, the programs untouched), which is what a pod changing identity is. The same name under a different ifindex is a veth deleted and made again for another pod: the old record is dropped and this is a new attach.
- **tcx, or clsact.** Where the kernel has tcx (Linux 6.6), programs go on with `bpf_prog_attach_opts` on `BPF_TCX_INGRESS` / `BPF_TCX_EGRESS`; where it does not, on a clsact qdisc at a fixed filter slot (handle and priority `0xf1`, apart from the egress tracker's). `fd.yaml` `endpoints: {tc: auto | tcx | clsact}` overrides the choice. Neither uses a BPF link, so, like an XDP attachment, an endpoint stays policed when `fd` dies, rather than failing open with it.
- **Somebody else's program is refused,** by the rule the XDP path uses (`IsFwlXdpProgramName`): any program on a hook whose name does not start `fwl_` makes the attach fail, naming its id and name, and is left where it is. `fd`'s own program left by a previous process is replaced atomically (`BPF_F_REPLACE` under tcx, `BPF_TC_F_REPLACE` under clsact). Under tcx the check covers every program on the hook, and a fresh attach names the hook's revision so that a program arriving between the check and the attach fails it; under clsact it covers the one slot `fd` uses, because legacy tc keeps no list to ask (a known residual).
- **Refusals,** each changing nothing: no endpoints zone in the running policy; several and none named; an interface that does not exist; an interface of a zone the policy attaches XDP to; identity 0, or past u32; the endpoint map full (`max`), never evicting; an interface already attached in another endpoints zone.
- **Reload.** A policy reload moves every endpoint onto the new bundle's programs while the old ones still exist: identity into the new map, then an atomic replace on each hook. An endpoint whose zone the new policy no longer declares, or whose hook now holds a foreign program, is taken off and dropped, and the reload says so; a hook the new policy no longer has is emptied.
- **Lifetime.** The set is API-authoritative: the agent that attaches endpoints is their source of truth and re-lists them after it restarts. `fd` keeps the set in memory and in `/run/f/endpoints.json`. After a crash the programs are still on the interfaces and the restarted `fd` adopts every recorded endpoint whose interface still has the recorded ifindex, moving it onto its bundle's programs.
- **A clean stop** is decided by `fd.yaml` `on_stop`:
  - `detach` (the default, and the appliance's): every endpoint is taken off and the record removed, and, as when XDP comes off, the node stops forwarding, IPv4 and IPv6 (§ 6.3, fail closed); the next start gives IPv6 forwarding back as it was.
  - `keep` (a Kubernetes node; `deploy/k8s/f-cni.yaml` sets it): the stop leaves the kernel exactly as a SIGKILL would. Every XDP and tc program stays attached and every pod stays policed by the last policy, the record stays, and `net.ipv4.ip_forward` is left as it is. `fd` writes `/run/f/datapath-kept`, and the next start, finding it (or, after a kill, a record with endpoints in it), does not lower forwarding under programs that are still filtering; it adopts the endpoints as after a crash. Without this a DaemonSet update was an outage for every pod on the node (forwarding lowered, every endpoint detached) until the new agent re-attached them. Measured in `tests/system/test_endpoint_robust.py` with a 1 kHz UDP stream between two pods across `SIGTERM` and a new `fd`: 0 ms longest gap under `keep`, against about 260–300 ms under `detach`.
  - An uninstall overrides `keep`: a stop that finds `/run/f/uninstalling` (written by f-agent's preStop hook when its DaemonSet is being deleted) detaches everything, whatever `on_stop` says, so nothing of `f` stays in the packet path once it is removed.
- **A vanished interface.** A pod deleted without a CNI DEL takes its veth, and the kernel the programs with it; what is left is `fd`'s record and its entries in `fwl_endpoints` and the address maps, and an address the next pod may be given would still be refused as the dead endpoint's. `fd` subscribes to RTNETLINK link notifications (`RTMGRP_LINK`, `include/f/link_watch.h`) and drops an endpoint the moment its interface is deleted, matched by ifindex so a veth made again under the same name keeps its new record, with an `endpoint audit: dropped` line. A netlink overflow (`ENOBUFS`) is answered by a rescan of every endpoint against the kernel, which also runs every 30 s as a backstop.
- **An endpoints-only bundle** (no `@xdp` block at all, a Kubernetes node's shape) loads and arms. "Armed" is "every kind of hook the bundle declares is in the packet path": a bundle with `@xdp` programs is armed when the kernel accepted one on at least one interface, exactly as before, and a bundle with endpoint programs and no `@xdp` block is armed when those programs are loaded. Its hooks are the pods' veths, each attach is all-or-nothing, so every endpoint `fd` attaches is policed from its first packet and a node with no pod yet has nothing unpoliced to forward. Counting attached endpoints instead would raise and lower `ip_forward` with the first and the last pod. `ip_forward`, systemd readiness and the bundle guard's commit all follow that one rule (`engine.h` `JudgeArming`). An endpoints-only bundle declares an egress tracker it has no XDP port to put on and needs none (every flow a pod is part of gets its conntrack entry from the `allow` in the pod's own program), so the tracker is skipped there, not a failed load. `fctl health` counts endpoints too: healthy when every XDP interface runs its program, every recorded endpoint whose interface exists runs the bundle's program on each hook it has one for (asked of the kernel; `endpoints.unpoliced` in `fctl status`), and there is something in the packet path at all.

Measured on Linux 6.12 in a network namespace (`tests/system/test_endpoints.py`): an attach is 50–70 ms under tcx and about 1 ms under clsact, and a detach 50–65 ms against about 1 ms, so the cost is the tcx attach and detach themselves, about 25–35 ms per hook, two hooks per endpoint. Why tcx is that slow here was not measured. A relabel is a map write, under 1.5 ms round trip in either mode. An agent attaching a pod per event under tcx should expect tens of milliseconds per pod, not microseconds.

### Source addresses: per-endpoint anti-spoofing

Every check after a pod's own hook knows the pod only by its source **address**: the receiver's `@tc_egress` program and every hook on another node read the sender's identity from the ipcache (`ident(pkt.src_ip, ipcache)`), an ipBlock peer is an address range, and conntrack is keyed by addresses. A pod that sent from another pod's address would be judged as that pod everywhere but at its own veth, and could inject packets into another pod's established connection. So the `@tc_ingress` program of an endpoints zone (what a pod sends) first checks the frame's source against the addresses `fd` recorded for **this veth** (`endpoint attach ... ip <addr>`, the entries of `fwl_ep_addr4` / `fwl_ep_addr6`, whose value names the ifindex), and drops and counts it otherwise, before the parse prelude and before any rule:

| Frame | Passes when |
|---|---|
| IPv4 | its source is the endpoint's recorded IPv4 address |
| ARP (Ethernet / IPv4) | its sender address is the endpoint's, or 0.0.0.0 (an RFC 5227 probe claims nothing) |
| IPv6, global or unique-local source | its source is the endpoint's recorded IPv6 address |
| IPv6 from `fe80::/10` | its destination is link-local or multicast: neighbour discovery, router solicitation, MLD, all to the node. A router never forwards a link-local source, and delivery would, so to anything else it is dropped |
| IPv6 from `::` | it is an ICMPv6 neighbour solicitation: duplicate-address detection |
| anything else | never: no other EtherType, no VLAN tag (in the frame or stripped into the skb) |

0.0.0.0 and 169.254/16 are not exceptions for IPv4: a pod is addressed by IPAM (f-cni's host-local, in process) and runs no DHCP client, and `169.254.1.1` is the pod's gateway, a route, never a source. A frame too short to hold its source is dropped too.

**On by default, for every endpoints zone; `endpoints <zone> { source_check = off }` turns it off.** The safe choice is the default because the attack needs no privilege a pod lacks (any process with `CAP_NET_RAW` in the pod, or the pod's own `ip addr add`), and the check costs one hash lookup per packet. It is a property of the zone, not of a block, and so it is spelled on the declaration: a zone whose policy writes no `@tc_ingress` block is given one by the analyzer (`ZoneProgram.implied`, `"implied": true` in the manifest) that checks and allows, so a pod cannot forge an address merely because nothing polices what it sends. The escape hatch exists for an endpoint that legitimately sends from addresses `fd` does not know (a pod that routes for others, a VM bridged behind its tap) and is visible in the policy text and the manifest (`endpoints.source_check` lists the zones that check). It is not per endpoint in this version.

An endpoint attached **without** addresses, in a zone that checks, can send no IP at all: `fd` attaches it and says so in the reply (`warning`), because an attach with an identity alone is still how a pod is isolated before its address is known. f-cni always attaches with the pod's address and MAC.

The tally is `fwl_ep_guard` (per-CPU, shared, POLICY lifetime): slots `src4`, `src6`, `arp`, `l2`, shown by `endpoint list` (`einheit-f show endpoints`) as `spoofed`. The address maps now exist whenever a zone checks sources or a program delivers; the manifest's `endpoints.addr_maps` gains `guard` and its `stats` is `null` when nothing delivers. A reload or an adoption writes an endpoint's addresses into the new bundle's maps **before** its programs are replaced (an attach still writes them after), because the new ingress program checks against them from its first packet.

The oracles: `endpoint_addrs: [...]` in a `.pkt` is what `fd` recorded for the endpoint the program runs for (the BPF oracle files it under loopback's ifindex for `BPF_PROG_TEST_RUN`); in an `endpoints:` case, `sender: <ifname>` names the listed endpoint the program runs for instead, and the endpoint oracle then attaches the program to that endpoint's own veth and sends from its pod. Neither: no address recorded. A `sequence:` step may carry its own `endpoint_addrs: [...]` (with `endpoint_ident`, another pod's veth on the same node, sharing its maps): it holds from that step on, in the interpreter and in the address maps of whichever object checks sources (a step on the other hook, which checks none, leaves the write to the next step that does); `32_endpoint_source/seq_each_step_holds_its_own_pod_to_its_address` is the check. Not in a case with `endpoints:` or `sender`, which name the sender once. `expected.spoof_stats` is the complete set of `fwl_ep_guard` slots that moved. The interpreter models the check from this section (`interpreter.check_endpoint_source`), never from the C. `fwl/tests/corpus/32_endpoint_source` holds 29 cases that agree across all three oracles on BPF, and `fwl/tests/unit/test_endpoint_source.py` plants the defects and requires red: the check removed from the interpreter, or from the object (every drop case on BPF); no address recorded (every pass case); a check that asks whether the source is **any** endpoint's rather than this veth's (only the endpoint oracle, on a real veth, can see it); the link-local, ARP-probe and VLAN rules each broken. `BPF_PROG_TEST_RUN` refuses a short IPv4 skb, so the short-header drop is the verifier's bounds check, untested by a case.

### What the oracles prove, and what they do not

A `.pkt` case names the block with `hook: tc_ingress` or `hook: tc_egress` (default `xdp`) beside `ingress_zone`, and the endpoint's identity with `endpoint_ident: N` (absent: no entry, world). A `sequence:` step may carry `endpoint_ident: N` to relabel the endpoint before its packet, or `endpoint_ident: detach` to delete its entry, applied by both oracles to the same loaded object or the same carried state. The interpreter evaluates the block with that identity as `pkt.endpoint`; the BPF oracle runs the object under `BPF_PROG_TEST_RUN` as `sched_cls` (the kernel builds the skb on the namespace's loopback device, Ethernet header included), writes the identity into `fwl_endpoints` under loopback's ifindex, 1, and reads `TC_ACT_OK` / `TC_ACT_SHOT` back as allow / drop, refusing any other code.

`fwl/tests/corpus/30_tc` holds 42 cases that agree across all three oracles on BPF, and `fwl/tests/unit/test_tc_target.py` plants each defect they exist to catch and requires red: the identity removed, a sequence's relabels removed, the case run on the other hook, the miss identity moved in both oracles, the identity written under the wrong ifindex (BPF alone must go red), and a tc return code read with XDP's numbering. The oracles prove the program: that given this identity and these tables, it enforces this policy. They cannot prove the attach path (order, refusal, the incumbent rule, reload, adoption, stop), which is `fd`'s, tested by `tests/test_endpoints.cc` against a fake kernel and, against the real one in network namespaces in both modes, by `tests/system/test_endpoints.py`.

## Forwarding to endpoints: delivery by lookup

Before delivery by lookup, a tc program on a pod's veth passed or dropped, and a packet from one pod to another reached it because the kernel had a /32 route per pod. Now the datapath delivers it: a `@tc_ingress` policy that admits a packet may hand it straight to the local pod that owns its destination address, and the node's routing table is not consulted. The policy still decides first. Delivery is what happens to a packet the policy admitted.

### Construct

```fwl
endpoints pods

@tc_ingress(pods)
drop if pkt.proto == tcp and pkt.dst_port == 22
redirect to pods

@tc_egress(pods)
allow if pkt.endpoint in [2000, 2001] and pkt.proto == tcp and pkt.dst_port == 80
allow if conntrack(pkt).state == established
default drop
```

- `redirect to <endpoints zone>` is a terminal action, a Tier 1 rule action or a Tier 2 statement, written in a `@tc_ingress` block. It admits the packet as `allow` does (an admitted NEW flow is tracked, as an `allow` tracks it) and then delivers it: if the packet's destination address belongs to an endpoint of the named zone, the frame is re-addressed and handed to that endpoint's veth; otherwise it goes to the host stack exactly as `allow` would have sent it.
- The zone named may be the block's own or another endpoints zone (`@tc_ingress(pods) redirect to vms`). Only an endpoint of the named zone is delivered to: an address that belongs to an endpoint of another zone is a miss.
- Refused, each with its reason: the same redirect in an `@xdp` block (below, "Uplink to pod") and in a `@tc_egress` block, which runs on what is already being delivered to its endpoint and from which the kernel cannot deliver into a pod; in a shared helper, which may be called from an `@xdp` block; and, as before, `redirect to <listed zone>` from any tc block.

### Where a pod lives: the endpoint address maps

**Decision: a separate map per family, keyed by address, written by the same attach.** `fwl_endpoints` stays as it is (ifindex → identity, read by `pkt.endpoint`). Beside it, `fwl_ep_addr4` (`__be32` → value) and `fwl_ep_addr6` (16 bytes → value) hold one entry per endpoint address, and the value is

| Field | Bytes | Meaning |
|---|---|---|
| `ifindex` | 4 | the node's side of the endpoint's veth: where the frame is handed |
| `ident` | 4 | the endpoint's identity, as in `fwl_endpoints` |
| `zone` | 4 | `zone_id` of its endpoints zone (FNV-1a, the manifest's `zone_ids`) |
| `mac` | 6 | the pod's own MAC: the frame's new destination |
| `host_mac` | 6 | the MAC of the node's side of the veth: the frame's new source |

(`struct fwl_ep_addr` in the emitter, `EndpointAddrValue` in `include/f/types.h`, pinned by `tests/test_types.cc`.) Both maps are `MapScope.SHARED` and `MapLifetime.POLICY`, the classification `fwl_endpoints` has and for the same reason: `fd` rewrites them from its own record into a new bundle's maps before it moves an endpoint, so an adopted pin could only carry entries for interfaces that are gone. 4096 entries each. A third shared map, `fwl_ep_stats` (per-CPU), counts what deliveries did: `delivered`, `miss`, `ttl`, `not_ip`.

Why separate and not one map keyed by address that also serves `pkt.endpoint`: the two questions have different keys. `pkt.endpoint` asks about the interface the program runs on and has no address to ask with (an ARP frame, a packet from an address the pod does not own); delivery asks about a destination address and has no interface yet. One map keyed by ifindex cannot answer the second, one keyed by address cannot answer the first, and a pod with an IPv4 and an IPv6 address is two delivery keys and one identity. Writing both from the one attach keeps them consistent by construction.

The attach carries the addresses: `endpoint attach <ifname> <identity> [<zone>] [ip <addr>]... [mac <mac>]` on the CLI, `{"ifname", "ident", "zone"?, "addrs": [...], "mac"}` on the wire (opcode 25, unchanged). At most one address per family; `mac` is required with addresses, because a delivered frame must carry the pod's MAC and `fd` cannot read it from the node (it lives in the pod's namespace); `host_mac` is read by `fd` from the veth (`SIOCGIFHWADDR`).

- **Order.** Identity, then the programs, then the addresses; on detach the reverse: addresses out first. Another pod's delivery reaches this veth once its address is in the map, and a delivery into a policed zone runs this veth's egress program, so that program must already be on.
- **Ownership.** An address belongs to one endpoint: an attach naming an address another endpoint has is refused before anything is written. Capacity is refused, never evicted.
- **Relabel and readdress.** A second attach on the same interface and ifindex rewrites every address entry with the new identity; if it names addresses (`addrs`, even empty) they replace the set: new entries in, then dropped ones out; without `addrs` the set is kept, so a relabel is unchanged.
- **Reload, crash, stop.** The record in `/run/f/endpoints.json` carries the addresses and both MACs. A reload or a cold-boot adoption writes them into the new bundle's maps before the endpoint's programs are replaced (`RebindEndpoints`; the hook is never empty in between, and the new ingress program's source check reads them from its first packet); an endpoint whose addresses cannot be written is taken off and dropped, as one whose hook cannot be is. A policy that does not deliver has no address maps: the addresses are still recorded, for the reload that brings one. A clean stop takes them out with everything else.

### The datapath

`fwl_ep_deliver` (emitted into an object that delivers, and only there), after the policy admitted the packet:

1. Untagged IPv4 or IPv6 only; anything else is the stack's (`not_ip`).
2. Look up the destination address. No entry, or an entry of another zone: the stack's (`miss`).
3. TTL (hop limit) of 1 or less: the stack's (`ttl`), which drops it and sends the time-exceeded a router owes.
4. Decrement the TTL with the RFC 1141 incremental checksum update (the header's ones' complement sum is unchanged, so an skb with `CHECKSUM_COMPLETE` stays valid), or the hop limit; destination MAC := `mac`, source MAC := `host_mac`, the frame a kernel router would have put on that veth.
5. Hand it over, and return `TC_ACT_REDIRECT`:
   - **into a zone with no `@tc_egress` block: `bpf_redirect_peer(ifindex)`**, into the pod's own namespace. The node's stack and the veth's egress hook are both skipped; nothing polices delivery into that zone, so nothing is skipped that would have.
   - **into a zone with a `@tc_egress` block: `bpf_redirect(ifindex, 0)`**, to the egress of the node's side of the veth. That hook runs (the destination's own policy, with `pkt.endpoint` the destination's identity) and the frame then crosses the veth into the pod. The node's IP stack (route lookup, netfilter, the forward path) is still skipped.

The packet pointers are re-derived from the context at step 1, so a delivery in the last stage of a split pipeline works as one in a single program. The choice in step 5 is made at compile time from the destination zone's declaration (`EndpointsDecl.hooks`, stamped by the analyzer), and is a constant at the call site.

**Why not `bpf_redirect_peer` everywhere.** Measured on Linux 6.12 in network namespaces: a frame `bpf_redirect_peer` hands to a veth's peer never meets that veth's egress hook (a `TC_ACT_SHOT` program there did not stop it), while one `bpf_redirect` hands to the veth's egress does. In this language the policy of what a pod receives *is* that egress hook, so `bpf_redirect_peer` into a policed zone would deliver what the destination's policy never saw. Planting exactly that defect (`peer` forced on) turns `tests/system/test_endpoint_forward.py` check 2 red: tcp/22, a reverse connection and a non-frontend sender all connect. Cilium solves the same problem by running the destination's policy in the sender's program before `bpf_redirect_peer`; that is a compile of the `@tc_egress` block into the `@tc_ingress` object, keyed by the destination's identity, and it is not done here.

**Kernel support.** `bpf_redirect_peer` is Linux 5.10, `bpf_redirect` from tc much older; the documented floor is 6.6 (`docs/container.md`), so neither needs a fallback. `bpf_redirect_peer` refuses a peer in the caller's own namespace, which a pod never is.

### Uplink to pod: the stack's, in this version

An `@xdp` program on the uplink could look the destination up the same way and `bpf_redirect` the frame to the pod's veth. It is refused, and traffic from the uplink to a pod takes the host stack (the uplink's XDP program `allow`s it, the kernel routes it by the pod's /32, the veth's egress program polices it). Investigated on Linux 6.12, XDP on one veth redirecting to another (`ndo_xdp_xmit`):

| The pod's side of the veth | Result |
|---|---|
| nothing (the default) | frame silently dropped: `xdp_xmit` counted on the node's side, nothing received in the pod |
| GRO turned on (`ethtool -K eth0 gro on`) | delivered |
| an XDP program (`XDP_PASS`) attached | delivered |
| GRO on, a `TC_ACT_SHOT` program on the node side's egress | delivered; the egress hook never ran |

So the XDP path is (a) a black hole unless the CNI has turned on NAPI inside every pod's namespace, which `fd` cannot observe from the node, and (b) a bypass of the destination's `@tc_egress` policy whenever it works. Making it safe means both a per-endpoint statement that the pod side is XDP-ready and the destination's egress policy compiled into the uplink's object, the same work as Cilium-style `bpf_redirect_peer` above. The cost of not doing it is the host stack on the uplink → pod path: one FIB lookup, the forward path and netfilter hooks, per packet. On this test bed that path was not slower than delivery (below), and a real NIC is where it would show; XDP NodePort acceleration (Part IV rank C) is the place to measure and win it.

### Pod to off-node

A destination that is not a local endpoint (another node's pod, the world, the node itself) is a `miss` and goes to the stack, exactly as `allow` sends it, and the kernel routes it. `bpf_redirect_neigh` (a FIB lookup and neighbour resolution from tc) would skip the stack for it too; it is not used in this version because the routing decision is the stack's either way and the measured gain on pod → pod was nil (below). It is the obvious next step for native routing on one L2.

### What the oracles prove, and what they do not

A `.pkt` case with `hook: tc_ingress` may carry an `endpoints:` block (the endpoints `fd` has attached with addresses (`fwl/fwl/endpoint_addrs.py`)) and assert `delivered_to: <ifname> | none`, `endpoint_stats: {...}` (the complete set of `fwl_ep_stats` slots that moved), and the rewritten header in `output_packet` (`eth_dst`, `eth_src`, `ttl`, and `hop_limit` for IPv6; the IPv4 builders take `ttl=` and the IPv6 ones `hop_limit=`). A TC_ACT_REDIRECT verdict reads as `bpf_action: redirect`.

- The **interpreter** models delivery from this spec (`interpreter.deliver_to_endpoint`), never from the C: owner by address and zone, the TTL rule, the rewrite, the stat.
- The **BPF oracle** runs the object, as root, in network namespaces (`fwl/fwl/endpoint_oracle.py`): one veth per endpoint with the pod's side in a namespace of its own, a sender pod, the address maps filled with the ifindexes the kernel gave out. `BPF_PROG_TEST_RUN` yields the verdict, the rewritten frame and the stats; then the program is attached (tcx) to the sender's veth, the frame is sent from inside the sender pod, and the oracle reports which pods received exactly that frame. A delivery is therefore what the kernel did. A sequence case runs under `BPF_PROG_TEST_RUN` only, and identifies the endpoint by the rewritten destination MAC.

`fwl/tests/corpus/31_endpoint_forward` holds 22 cases (17 single packets that are delivered or declined, 3 sequences, 2 refusals) that agree across all three oracles on BPF. `fwl/tests/unit/test_endpoint_forward.py` plants the defects and requires red: the endpoints removed (every delivery case), a delivery model that took the verdict for the delivery (interpreter), each endpoint's addresses filed under the next endpoint's ifindex with MACs untouched (only the endpoint oracle can see it, and it does), the TTL or hop-limit decrement, the MAC rewrite, the zone check and the TTL guard each cut from the emitted helper (BPF), and a delivery that opens no conntrack flow (both oracles).

What the oracles cannot prove: that the destination's `@tc_egress` program runs on a delivered frame (the endpoint oracle attaches one program), and anything of `fd`'s write path. The first is `tests/system/test_endpoint_forward.py` check 2, with its planted defect above; the second is `tests/test_endpoints.cc` against a fake kernel and the same system test against the real one.

### Measured

`tests/system/test_endpoint_forward.py`, as root on Linux 6.12, the real `fd` in a node namespace, three pods on veths, the node's /32 routes to the pods deleted: with `api` attached without an address `frontend → api` cannot connect and `ip route get` on the node says `Network is unreachable`; re-attached with its address (a map write, about 0.5 ms) it connects and `fwl_ep_stats.delivered` counts it, with the routing table unchanged. tcp/22, `api → frontend` and a non-frontend sender stay denied. A third pod attached with an address is reachable on its first connection with no compile; detached, it is not. A reload and an `fd` SIGKILL and restart keep delivering. From outside the cluster `api` is reachable only with its /32 route back.

frontend → api, the same `fd` and the same hooks, `redirect to pods` with no routes against `allow` with the routes, alternated (delivered, routed, delivered, routed) in each attach mode; iperf3, one TCP stream for 5 s; 32-byte TCP request/response, 5000 round trips over one connection:

| | throughput, Gbit/s | RR p50, µs | RR p99, µs |
|---|---|---|---|
| delivered, tcx | 93.7, 95.9 | 7.0, 6.6 | 20.7, 17.0 |
| routed, tcx | 91.3, 91.7 | 13.1, 15.7 | 74.6, 46.1 |
| delivered, clsact | 93.1, 94.1 | 7.1, 10.0 | 14.4, 22.1 |
| routed, clsact | 91.9, 90.1 | 6.8, 8.0 | 11.2, 23.7 |

Delivery carried 2–4 % more in every paired run. The latency figures are within the run-to-run noise of a shared machine (earlier runs put routed p50 at 6.6–6.9 µs as well). On veths, where a GSO skb crosses the node as one object, the host stack's forward path is a small part of a packet's cost; the point of delivery is that the datapath, not the routing table, decides where a pod's packet goes, which is what the next steps (service maps, identity-aware routing) need. Small-packet rates on real NICs were not measured.

## Services: a ClusterIP translated at the pod's veth

A Kubernetes Service is a frontend (an address and a port that belong to no machine) and a set of backends that changes while connections run. f translates it in the datapath, at the veth of the pod that sends to it, so a cluster running f needs no kube-proxy for its pods. This section is the language half; `docs/kubernetes.md` § Services is how f-agent fills it.

### Construct

```fwl
table services {
  kind = service                  # <vip>:<port>/<tcp|udp> -> a service number
  max = 4096
  backends = svc_backends         # the backend table its numbers index
  slots = 1021                    # optional: each service's selection table
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_backends {
  kind = backend                  # <service number>/<address>:<port>
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

endpoints pods { services = services }

@tc_ingress(pods)                 # translated BEFORE these rules
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == tcp and pkt.dst_port == 8080    # the backend's port
default drop
```

A `service` entry is `10.96.0.10:53/udp=7`: the frontend, and the service number its backends are filed under; `=7+affinity` is ClientIP session affinity, with the timeout its number has in the frontend table's affinity table if it names one (§ Affinity timeouts). A `backend` entry is `7/10.244.1.20:5353`. Both are runtime tables like any other (§ Tables): written through `fd`'s `table` verbs and `table batch`, file-first, adopted across reloads. Neither may be read by a rule (`pkt.dst_ip in services` is a compile error) because what reads them is the zone.

### Why a zone attribute, and not a verb

LAYER7_SEGMENT.md sketched `balance to web by src_ip`, a rule action. A NetworkPolicy, though, is about the backend pod, never the ClusterIP: every rule of the policy must read the translated packet, and so must conntrack and delivery. A translation that is one rule among others would make "which rules see which address" depend on rule order, and would break the invariant § NAT states: conditions read the packet as it arrived. Translation is therefore a property of the hook, like conntrack's lookup: the zone's `@tc_ingress` program translates before the prelude parses the packet, and its `@tc_egress` program translates the reply back behind every pass, after its rules. Between a client's socket and its veth the frontend exists; everywhere else the flow is the backend. A zone with `services` is given both blocks (empty, `allow`) when its policy writes only one, because without the egress half a reply reaches the client from the backend's own address and its socket refuses it.

A verb remains the right shape for what LAYER7_SEGMENT.md calls remembered, first-packet decisions (SNI); a ClusterIP is not one.

### Origins: a frontend's sources classified (`origins = <table>`)

A Kubernetes LoadBalancer address is a frontend whose meaning depends on who sends to it. `loadBalancerSourceRanges` admits some sources and refuses the rest; `externalTrafficPolicy: Local` sends a client from outside the cluster to this node's backends only, so that it keeps its own address, while a pod or the node reaching the same address is short-circuited to every backend, as a ClusterIP would be (kube-proxy's firewall chain and the `--cluster-cidr` / `--src-type LOCAL` rules of its external chain). Both are one decision taken by source, before the selection: which backends may this source reach, if any. A frontend table may name a table that takes it:

```fwl
table services {
  kind = service
  max = 4096
  backends = svc_backends
  origins = svc_origins           # optional: kind = origin
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_origins {
  kind = origin                   # <number>/<source prefix> -> a number
  max = 65536
  source = "/var/lib/f/tables/svc_origins.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

endpoints pods { services = services }

@tc_ingress(pods)
allow
```

An origin entry is `<number>/<prefix>=<number>`: `7/203.0.113.0/24=7` admits sources in 203.0.113.0/24 to service 7's own backends, `7/0.0.0.0/0=8` sends every other source to service 8's backends. A bare address is one host. `kind = origin6` holds IPv6 prefixes and is named by a `service6` table's `origins`. The key is an LPM trie key whose first 32 bits are the number, `{__u32 prefixlen (32 + the prefix's); __u32 number (host order); address (network order)}` (`struct fwl_svc_origin_key`, `fwl_svc6_origin_key`), so one trie holds every frontend's prefixes and a lookup never crosses from one number to another.

A frontend opts in with its value's flag: `192.0.2.80:80/tcp=7+origins` (bit 30; `+affinity` beside it is `7+affinity+origins`). For such a frontend, after its lookup and before anything else:

- the longest prefix under its number that covers the packet's source gives the number whose backends are selected from (and which `fwl_svc_fwd` remembers), and the flow goes on as for any frontend: remembered backend, selection, refusal with none, the reply's tuple, hairpin;
- a source no prefix of its number covers is **dropped** and counted `filtered` (slot 6 of `fwl_svc_stats`, defined only in a bundle with origins), as kube-proxy's firewall drops it.

A frontend without the flag never reads the table, and a policy whose frontend tables name no origins emits exactly what it did before origins existed: the corpus is held to that byte for byte (4675 files). The socket programs (§ The node's own sockets) read the frontend's own number and ignore the flag: the node's own processes reach every backend, as kube-proxy's short circuit sends them, and source ranges are not applied to them.

Refused: `origins` on a table that is not a frontend table, naming an undeclared table or one of another kind (`service` takes `origin`, `service6` takes `origin6`); `value` or `ttl` on an origin table; an origin table read by a rule.

`fwl/tests/corpus/40_origins`: 29 cases (a source in range translated, out of range dropped and counted, an empty origin table, another number's prefixes not admitting, an unmarked frontend ignoring the table, the number an origin gives used and remembered, the longest prefix deciding, a number with no backend refused, a remembered flow kept and one of the frontend's own number reselected, affinity beside origins, a `Local` address from the wire reaching this node's backend and keeping the client (IPv4 and IPv6), a ranged address sent on to a remote backend from the node's address, out of range and with no local backend dropped at the uplink, the IPv6 cases, an IPv4 origin not classifying IPv6, and 2 sequences (a range written and removed at runtime, a frontend switched from every backend to a local set)), 22 on BPF as root with all three oracles agreeing, plus 7 refusals. `fwl/tests/unit/test_origins.py` plants 13 defects, each red in its oracle: in the interpreter, origins ignored, the frontend's own number kept, the shortest prefix taken; in the program, the check removed, a miss let through, the origin's number not used, the flag misread, the number left out of the key, the destination classified instead of the source, an IPv6 key matching nothing, the IPv6 source never copied, the IPv6 origin's number not used, and the trie seeded with the number in the wrong byte order.

### Affinity timeouts (`affinity = <table>`)

ClientIP session affinity without a timeout is a hash: the flow hash with the source port left out (§ Selection, below), so every connection of one client lands on one slot and one backend for as long as that backend lives. Kubernetes' `sessionAffinityConfig.clientIP.timeoutSeconds` says more: a client keeps its backend while it keeps using the Service, and once it has been silent for that long its next connection may go elsewhere. That needs a memory per client, and a frontend table may name the table that switches it on:

```fwl
table services {
  kind = service
  max = 4096
  backends = svc_backends
  affinity = svc_affinity         # optional: kind = affinity
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_affinity {
  kind = affinity                 # <service number> -> seconds
  max = 4096
  source = "/var/lib/f/tables/svc_affinity.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

endpoints pods { services = services }

@tc_ingress(pods)
allow
```

An affinity entry is `<number>=<seconds>`, 1 to 86400 (Kubernetes' bounds): `7=10800` gives the frontend numbered 7 a three-hour timeout. Its key is a host-order u32 and its value a host-order u32; the key holds no address, so a `service6` table may name the same table, and the agent names one for both families. A frontend marked `+affinity` whose own number has an entry chooses a new flow's backend through `fwl_svc_choose`:

- `fwl_svc_aff` (LRU, 65,536; `fwl_svc6_aff` for an IPv6 client) holds, per (the number the backend is chosen from, the client's address), the backend, the generation it was chosen at, and when the client was last seen: `{__u32 number; __be32 client}` (`client[4]` for IPv6) -> `{__u64 seen; __be32 ip; __be16 port; __u16 gen}` (`ip[4]` and four bytes of padding for IPv6), `seen` on `bpf_ktime_get_ns`'s clock.
- A client seen within the timeout whose backend is still in the backend table gets that backend, and the entry is refreshed.
- A client silent for longer is chosen again with the generation one higher. The generation stands in for the source port in the flow hash (affinity leaves the port out), so generation 0 is the stateless hash exactly (a first choice is what it always was), and each later one an independent draw over the same selection table: the backend **may** change after the timeout, which is all kube-proxy promises (its `recent` module draws at random), and every oracle can say which backend it is.
- A remembered backend that has left the backend table is chosen again at the same generation: the backend the hash now gives, never one that is gone.
- Every packet of a flow that already has that backend refreshes the entry (`fwl_svc_aff_touch`): a client sticks while it keeps using the Service, not merely while it keeps opening connections. kube-proxy's iptables mode refreshes only on a new connection; a long-lived connection here keeps its client, which is the stated intent of the timeout.
- An established flow keeps the backend `fwl_svc_fwd` remembers whatever its client's entry says: a timeout chooses for new flows, it never moves a connection.

The timeout is the frontend's: it is read for the frontend's own number, before an origin may send the flow to another number's backends, and the entry is keyed by the number chosen from. State is per frontend, as the stateless hash is (the frontend's address is in the hash): a client of a ClusterIP and of the same Service's NodePort is two clients, where kube-proxy's affinity is per Service port. A frontend without `+affinity`, or whose number has no entry, chooses exactly as before, and a policy whose frontend tables name no affinity table emits exactly what it did before this existed: the corpus is held to that byte for byte, the bundles' manifests included (8494 outputs).

`fwl_svc_aff` and `fwl_svc6_aff` are FLOW maps, named in the manifest's `persistent_maps` exactly when a frontend table of their family names an affinity table: a reload and an `fd` restart keep every client's backend, and a policy that no longer has affinity timeouts sweeps the state. The socket programs choose through the same function over the same maps (§ The node's own sockets), so a node socket and a pod's packet from one client address are given one backend.

Refused: `affinity` on a table that is not a frontend table, naming an undeclared table or one of another kind; `value` or `ttl` on an affinity table; an affinity table read by a rule.

### Selection: rendezvous-filled slots

Each service number has a table of `slots` backends (default 1021, at most 16381), which `fd` derives from the backend table (at every load before any program attaches, and after every write to the backend table, inside the map change) into `fwl_svclb_<id>`. The program hashes the flow (MurmurHash3's finaliser over the 5-tuple; the source port left out under affinity) modulo `slots` and reads the backend in that slot. One hash and one lookup per new flow, whatever the number of backends.

The table is filled by **rendezvous hashing**, not Maglev's permutation: slot *s* goes to the backend with the highest `score(s, backend)`, ties to the smaller (address, port). Maglev balances to within a slot but moves some slots between surviving backends when one leaves; here removing backend N changes exactly the slots N held and adding one exactly the slots it wins, so **removing backend N moves only N's flows**, exactly, and an addition moves flows only to the newcomer. The price is balance: each backend's share is binomial, ±√(slots/n), about 5 % at 1021 slots and three backends. `fwl/fwl/service_lb.py` is the one definition; `src/services.cc` is held to it by golden vectors (`tests/test_services.cc`, `fwl/tests/unit/test_services.py`).

### Flow state

- `fwl_svc_fwd` (LRU, 65,536): each translated flow's backend and service number, and in what was its pad the source port it leaves with when it was given another (§ A 4-tuple two flows would share, below; 0 for its own). A later packet keeps that backend while it is still in the backend table, so a scale-up moves no established connection. Once it has left, an established TCP connection keeps it and every other flow of it is chosen for afresh on its next packet (§ A backend that leaves, below).
- `fwl_svc_rev` (LRU, 65,536): the reply's 5-tuple → the frontend to give it back; flags `FWL_SVC_REV_HAIRPIN` (1), `FWL_SVC_REV_DSR` (2), `FWL_SVC_REV_DIRECT` (4, a direct flow given another source port: its address and port are the backend's own).
- `fwl_svc_life` (LRU, 65,536): the same reply tuple → how long that reverse entry lives and the client's own port, `{__u64 seen; __u8 state; __u8 pad; __be16 cport; __u8 pad2[4]}`: when the flow last sent a packet either way (`bpf_ktime_get_ns`), what its packets showed (§ Flow lifetimes, below), and, for a flow that leaves with another source port, the port its client sent from (0 otherwise; it was pad, so an entry an older datapath wrote reads 0).
- `fwl_svc_port` (LRU, 65,536): a direct flow given another source port, as the client sent it → that port, `{__be16 port; __u16 pad}`.
- `fwl_svc_aff` (LRU, 65,536), only with an affinity table: each client's backend under ClientIP affinity with a timeout (§ Affinity timeouts, above).

All are `FLOW` maps: kept across a reload and an `fd` restart, and the four flow maps keep the sizes and layouts 0.12 pinned, so an upgrade adopts what a node holds. LRU, so a node with more concurrent translated flows (or affinity clients) than that loses the oldest; nothing sweeps them, and a reverse entry past its lifetime is removed by the next packet that finds it. A client whose entry LRU evicted is chosen at generation 0 again: the stateless hash, never a black hole.

### Flow lifetimes

A reply carries only its own 5-tuple, never the address its flow was sent to, so `fwl_svc_rev` is keyed by the reply alone; and a pod that reaches a backend's own address from the port a Service flow to that backend used has, as the backend sees it, the same 4-tuple twice. A headless Service beside a ClusterIP does exactly that, and so does connection churn that reuses source ports quickly. Before 0.8.2 the Service flow's entry, which nothing ended, gave the direct flow's replies the frontend as their source, and the pod's socket, connected to the backend, never took them: the connection timed out, and every retry met the same entry (docs/performance.md, "Kubernetes CNI", finding 2). So an entry ends with its flow, as conntrack's does, and a tuple whose flow has ended is free for the next flow that takes it; while its flow lives, a newer flow on the same tuple leaves with another source port (§ A 4-tuple two flows would share, below):

- **Every reverse entry has a lifetime**, kube-proxy's conntrack timeouts, from its flow's last packet in either direction: a TCP flow not answered yet 60 seconds, answered 86,400, closed (a FIN from each side, or a RST from either) 10; UDP not answered yet 30, answered 120. Each translated packet refreshes the entry and adds what it shows to `state`: `replied` (a packet from the backend), `fin_out` and `fin_in` (the client's and the backend's FIN), `rst` (bits 0x01, 0x02, 0x04, 0x08). A later fragment has no TCP flags and shows only `replied`.
- **An entry past its lifetime translates nothing**: a reply finds it, removes it and its lifetime, and goes on untranslated; the hairpin reply and the ICMP-error reverse read it as absent (an error refreshes nothing, as it is about a flow and not of it).
- **A SYN starts the flow over.** At the frontend, a SYN without ACK writes the entry anew with an empty state, whatever the entry held; and a SYN whose remembered backend's entry is closed or past its lifetime is a new flow and is chosen for afresh (through the selection or the client's affinity state) rather than kept on that backend, as a new conntrack entry would be. Any other packet keeps the remembered backend, as before, so a connection silent past its lifetime still reaches its backend; only its replies are no longer given the frontend.
- **An entry with no lifetime** (written by a bundle from before this section, and adopted across the upgrade) lives as every entry did, until its flow's next packet, which gives it one. That is why the lifetime is a map of its own rather than two more fields of `fwl_svc_rev_val`: the reverse entries a node holds keep the layout they were pinned with, so an upgrade cuts no connection made through a Service.

IPv6 is the same over `fwl_svc6_rev` and `fwl_svc6_life` (the same value). A masqueraded or `snat_remote` flow needs none of this: its mapping is anchored in conntrack, which already ends a closed flow sooner (`closed_timeout_s`) and an idle one after `conntrack.timeout_s`, and its ports (61440-65535) are never a node socket's, so no direct flow shares its tuple.

### A backend that leaves

A backend leaves a frontend's backend table where kube-proxy takes it out of its rules: its pod is deleted or scaled away, turns not ready (or `publishNotReadyAddresses` is turned off for a pod that is not), or starts terminating while the Service has ready endpoints (the agent writes the ready endpoints, and the terminating ones that still serve only when none is ready: `agent/f_agent/services.py`). What then becomes of the flows it carries is kube-proxy's, in its iptables and nftables modes alike (Kubernetes' `pkg/proxy/conntrack/cleanup.go`, and the rules each mode writes):

- kube-proxy translates a connection's first packet only; conntrack carries every later one to the backend it was given, whatever the rules say since. So a TCP connection keeps its backend until conntrack ends it (closed, or idle for `tcp_timeout_established`), and the REJECT of a Service with no endpoint is matched for new connections only (`--ctstate NEW`, `ct state new`).
- After every sync, kube-proxy deletes the conntrack entries of **UDP** flows, and of UDP only, to a frontend (ClusterIP, externalIP, LoadBalancer address, NodePort) whose backend is no longer a serving endpoint of the Service, every entry of a Service that has none or was deleted: the flow's next datagram is new, and is chosen afresh or refused. A terminating endpoint that still serves is not stale: its entries stay. TCP entries are never deleted.

f does the same at each packet of a flow `fwl_svc_fwd` remembers (`fwl_svc_keeps`, `fwl_svc6_keeps`; `interpreter._svc_keeps`):

- **A backend still in the table** is kept, except by a SYN that reopens a closed or ended flow (§ Flow lifetimes).
- **A backend that has left** is kept by a TCP packet that is not a SYN, of a flow whose reverse entry (under the tuple the flow leaves with: § A 4-tuple two flows would share) records this frontend and still lives (§ Flow lifetimes; an entry with no lifetime lives). A client sends such a packet only on a connection it has open, so the connection goes on reaching the backend that served it, its last ACKs after a close included, for as long as its entry lives: a day of silence, an unanswered one a minute, ten seconds after it closed. Its replies are given the frontend back as before.
- **Anything else is chosen afresh**: a UDP datagram (kube-proxy clears its entry), a SYN (a new connection, never sent to a backend that left), a packet of a flow whose entry has ended, records another frontend or is gone (LRU). With no backend left it is refused (§ Semantics).

Until this was so (0.17), a backend that left was given up at its flow's next packet: the established connection was sent to another backend, which reset it, or, with none left, refused with ICMP port unreachable, which Linux TCP takes as a soft error on an established connection and does not end it for, so the connection hung while its pod still ran. Kubernetes' conformance test "Services should create endpoints for unready pods" met that now and then: a request that reached its backend a few milliseconds before `publishNotReadyAddresses` was turned off hung until the pod's grace period ran out.

**The address is not asked whether it is still a pod.** kube-proxy does not ask either: conntrack sends a connection to its backend's address whatever now holds it. A pod deleted with connections open takes its sockets with it; packets to its address go where the node routes the pod range, and nothing answers. If the address is given to a new pod first, that pod has no socket for the connection and answers with a RST, which ends it (closed, the entry ends ten seconds later); the connection was lost with the old pod either way, and the packets meet the new pod's NetworkPolicy as any do. Asking would cost a lookup in the node's endpoint addresses on every such packet, and could answer only for a backend on this node: another node's pods are not in it.

**Where it differs from kube-proxy.** A UDP flow to a backend that left by terminating while the Service has ready endpoints is chosen afresh, where kube-proxy keeps its entry (the endpoint still serves): f's backend table has no place for a backend that keeps its flows and takes no new one. A SYN of a remembered flow whose backend left (an unanswered connection's retransmission) is chosen afresh, where conntrack sends it to the backend that left until the entry's `SYN_SENT` timeout.

**Elsewhere.** The node's own sockets are translated at `connect()`, so a TCP socket is connected to its backend and keeps it as conntrack keeps it, and a UDP socket's next datagram to a backend that left is chosen afresh (§ The node's own sockets). With direct server return, the backend's node accepts the option of such a connection's packet for a local backend that has left its frontend (§ Direct server return). The XDP NodePort look decides through the same function (§ XDP NodePort).

`fwl/tests/corpus/33_services`, `38_services6`, `50_dsr` and `53_xdp_nodeport` hold it: an answered connection, a closed one's last ACK, an entry with no lifetime, a moved connection and an IPv6 one keep the backend that left; an ended flow, one with no reverse entry, another frontend's entry, a SYN and UDP (both families) are chosen afresh; sequences take a connection through its backend's removal (the data and the answer still flowing, a new connection going to a backend left, a SYN on its tuple chosen afresh), and through a Service scaled to zero (a new connection refused, the open one closing and its entry ending ten seconds later); the backend's node accepts a DSR option for such a connection and refuses a SYN's, a datagram's and one with no entry; and a connection sent on at XDP keeps its remote backend there. `fwl/tests/unit/test_svc_keep_established.py` holds the rule over a table of situations and plants 14 defects, each red in the oracle it is in: in the interpreter, every flow reselected, every flow kept, the DSR receiver refusing; in the programs, a backend that left never kept, the moved port not read, another frontend's entry taken, an ended flow kept, a SYN keeping, UDP kept (IPv4), never kept and UDP kept (IPv6), the DSR receiver refusing and accepting a datagram, and the XDP look reselecting.

### A 4-tuple two flows would share

The backend sees a flow by its 4-tuple. Two flows of one pod that would be one 4-tuple there (a connection through a ClusterIP from port P and one to the backend's own address and port from P, in either order, or two ClusterIPs with one backend reached from P) would be one connection to the backend: its SYN for the newer one is a SYN on an established connection, its answer a challenge ACK, which the client's newer socket answers with a reset the backend takes for the older connection's. Through 0.12 the newer flow took the tuple, and the older connection died that way in either family (a direct flow took a ClusterIP connection's tuple; a ClusterIP flow, which recorded its reply anew, a direct connection's). Nothing in the pod chooses this: Linux reuses an ephemeral port for another destination and walks the ports one destination at a time, so a pod that keeps a ClusterIP connection open while it opens new connections to a backend's own address and port (a Prometheus scraping a pod it also reaches through a Service) meets the open connection's port by chance. Netfilter's NAT, under kube-proxy, gives a clashing tuple another source port; so does f, at the client's `@tc_ingress`, before the rules, with the reverse at its `@tc_egress`:

- **Who moves: the newer flow, in either order.** A flow that *opens* (a TCP SYN without ACK, any UDP datagram) on a reply tuple another flow *holds* leaves with another source port; the client's address is unchanged. A flow holds its tuple while its reverse entry lives and has not closed (`fwl_svc_held`: both FINs or a RST is closed, whose entry still translates for its ten seconds; an entry with no lifetime holds). A TCP packet that opens nothing (an ACK, a FIN, a stray retransmission) moves nothing and takes nothing, so a late packet of a connection cannot cut a live one.
- **A direct flow after a Service flow** (a packet to no frontend, whose reversed 5-tuple a live flow's entry records): given a port, written in `fwl_svc_port` under the flow as the client sent it, and its reply tuple recorded in `fwl_svc_rev` flagged `FWL_SVC_REV_DIRECT` (the backend's own address and port as the "frontend", which its replies keep) with a lifetime as any entry's and the client's port in `fwl_svc_life.cport`. Every later packet of the flow is given that port and refreshes the entry as a Service flow's packet does (a SYN, an ended entry or another's is written anew); an opening packet that finds the entry ended (its flow closed, or past its lifetime) forgets the port and is decided anew, so a new connection on a tuple no flow holds any more leaves from its own port.
- **A Service flow after a direct flow**: f keeps no entry for a direct flow it did not move, so it asks the node's conntrack. When a frontend's flow is given a backend afresh and no reverse entry records its tuple, a `conntrack` (`conntrack6`) entry for that tuple as it would leave (the client to the backend) that has not closed (`state` with both `fin_forward` and `fin_reverse`, or `reset`: § Conntrack, "The state byte") is a direct flow's, and the Service flow is given a port. Only an object that reads conntrack state declares the map, so only there are direct flows known; elsewhere a Service flow takes an open direct flow's tuple as through 0.12. Every pods `@tc_ingress` the agent writes reads it. A conntrack entry the GC has not reaped yet after its flow went idle, or an older flow of the same pod, moves a flow that need not have moved: harmless, as the move is the same either way.
- **A Service flow after another Service flow** (two frontends with one backend, reached from one port): the older one's entry holds the tuple, and the newer leaves with another port.
- **The Service flow's port** is kept in its `fwl_svc_fwd` entry's pad (network order; 0 for its own), so its later packets leave from it and its retransmitted SYN keeps it; a SYN that finds the flow over (§ Flow lifetimes) chooses afresh and decides the port anew. Its reverse entry is written under the moved tuple with the client's port in `cport`, and is the flow's only while that port matches.
- **The port**: the first of `FWL_SVC_PORT_TRIES` (4) ports, from `FWL_SVC_PORT_MIN + (h mod FWL_SVC_PORT_SPAN + i) mod FWL_SVC_PORT_SPAN` (61000 to 65535), `h` the flow's hash as the client sent it (`fwl_svc_flow_hash` without affinity, the same function the selection uses) and `i` 0 to 3, whose reply tuple is free: no live flow's entry records it and conntrack holds no open flow on it. The range is above Linux's default ephemeral range (32768-60999), so a pod's own later choice seldom lands on one; one it does choose meets the moved flow's entry and is moved in turn. Four tries is plenty: a port is held only by a flow between the same two endpoints and port. `service_lb.move_candidates` is the same arithmetic.
- **No port free**: the newer flow takes the tuple as through 0.12 (a direct flow removes the entry; a Service flow writes its own), counted `clash`. Each move is counted `moved`.
- **Replies**: at `@tc_egress`, a reply whose entry has a `cport` is given that port as its destination as well as the frontend as its source (a direct flow's frontend is its own source: only the port changes). An ICMP error about a moved flow (§ Semantics, below) gets the client's port back as the embedded datagram's source port, and the ICMP checksum for it; a direct flow's error keeps its own source and embedded destination. ICMPv6 errors are not translated in this version, moved or not.
- **Lifetime and memory**: a move lives exactly as long as its reverse entry (§ Flow lifetimes); nothing sweeps `fwl_svc_port`, which is LRU, and an entry of it whose reverse entry has ended is inert until its flow's next opening packet forgets it. A node whose LRU evicts a moved flow's `fwl_svc_port` entry sends that connection's next packets from the client's own port, as an evicted `fwl_svc_fwd` entry reselects a backend.
- **What sees the port**: everything after the translation sees the packet as it leaves, as it sees the backend rather than the ClusterIP: the rules (a NetworkPolicy reads addresses and the destination port, so no verdict changes; the identity is the address's, which did not change), conntrack (the entry is the moved tuple's, so the destination's `@tc_egress` on this node reads its forward key as undelivered and delivers it: § Conntrack, "Delivery"), the flow record (the moved port, as the backend's node records it; a moved direct flow's record names no Service, its entry being `FWL_SVC_REV_DIRECT`), the masquerade at the uplink (which translates the moved tuple and gives it back before the pod's `@tc_egress` gives the port back).
- **Where it is not done**: a `snat_remote` zone (the uplink) moves nothing: a direct flow arriving there may be passing through to another node, whose replies would never come back through this node to be given their port back, and its own Service flows to remote backends leave with the node's address and a masquerade port, which no direct flow shares. Where the shared 4-tuple would be at an address of this node's (one `fd` records in `fwl_ep_addr4`/`fwl_ep_addr6`: the node's own, a pod's here), the older flow keeps it and the newer one's opening packet is dropped, counted `clash`, as netfilter refuses a conntrack entry whose reply tuple another holds: a direct flow to such an address on a tuple a live Service flow's entry holds (that of a LoadBalancer or NodePort connection to a backend here, or a direct server return entry); a Service flow whose backend is such an address on a tuple another frontend's live entry holds, or, with no entry, that a direct connection holds: one the node's conntrack holds open, where the object reads conntrack, or, at the node's own address (one `fd` records for the uplink's own zone: the node's, a hostNetwork pod's), one a TCP socket of the node's owns, which the uplink asks the kernel for and which needs no conntrack ("The node's sockets", below). Held is, for a backend just chosen, any entry not closed and any socket of a live connection; for a backend the flow kept (its `fwl_svc_fwd` entry outlives the reverse entry a direct flow took once the flow ended), one past its SYN (`opening` cleared; a socket past its handshake), which the flow's own SYN sent again never finds. The client's SYN is retransmitted and dropped again until the older flow ends, and from another port it is translated. Through 0.18 the newer flow took the tuple there too, and the older connection was reset by the challenge ACK exchange above, or stalled with its reverse entry gone: a client outside the cluster that reached a Gateway's LoadBalancer address and a node's own address at the Gateway's node port from one source port lost the older connection (`tests/e2e/kind_gateway.py` G11 and G12 under a flood of new connections, which walk the client's ports; G13 makes the clash on purpose). A direct flow to an address that is no local endpoint's still takes the tuple as before. Direct server return (an uplink attribute) is otherwise unchanged; its backend node's `fwl_dsr_in` holds a tuple the same way: a flow's opening packet (a SYN, any datagram) on a tuple another frontend's live entry holds or, with none, a direct connection holds (conntrack's, where the object reads it, or a socket of the node's at its own address) is dropped, counted `clash`, where through 0.18 it recorded its entry over the other and its SYN met the direct connection's socket. The node's own sockets translated at `connect` (`sockets = host`) never clash: the kernel picks their port after the translation, knowing the backend.
- **The node's sockets**: the agent's uplink reads no conntrack, so a direct connection to the node's own address and port (a Gateway's node port, a hostNetwork pod) is known there only by the node's socket of it. Before it records a Service flow's reverse entry for a backend at such an address (its `fwl_ep_addr4`/`fwl_ep_addr6` entry is of the uplink's own zone, `ep->zone`), on a TCP SYN that finds no entry, the uplink asks the kernel whether a socket of the node's network namespace owns the 4-tuple the SYN would have there (`fwl_svc_sk_held`: `bpf_skc_lookup_tcp`, `BPF_F_CURRENT_NETNS`, the socket released at once); `fwl_dsr_in` asks the same for the flow another node sent. The lookup finds an established socket, a request socket (a handshake the node is answering) or a TIME_WAIT one, and with none of them the listener at the address and port. A listener owns no 4-tuple, a TIME_WAIT socket takes a new SYN itself, and one past both FINs (`CLOSING`, `LAST_ACK`, `CLOSE`) is over: none holds. Every other state holds the tuple for a backend just chosen; for a backend the flow kept, the states past the opening (`ESTABLISHED`, `FIN_WAIT1`, `FIN_WAIT2`, `CLOSE_WAIT`), as conntrack's `opening` decides it there. Only TCP is looked up: a UDP server's socket is seldom connected and owns no 4-tuple, so where the uplink reads no conntrack a UDP Service flow still takes a direct UDP flow's tuple at the node's address. A pod's sockets are in the pod's network namespace, out of the uplink's reach, so a direct connection to a pod's address is known only where the uplink reads conntrack. The helpers are in Linux 5.2 for tc and XDP alike; the XDP NodePort object, which takes no flow to a local backend, carries none of it (`_SVC_SK_CLAUSE` in fwl/fwl/emitter.py). The cost, measured on 6.12 with BPF_PROG_TEST_RUN on one CPU (5,000 new flows, one run each, the median of three rounds twice): a LoadBalancer SYN to a backend at the node's own address 671 ns against 721 with the lookup, about 50 more, a listener at the port or none; an established packet 47 against 47; a flow to a pod's backend asks nothing. `.pkt` cases seed the sockets (`node_sockets`, docs/PKT_V02_SPEC.md).

IPv6 is the same over `fwl_svc6_port`, `fwl_svc6_rev`, `fwl_svc6_life` and `conntrack6`. The cost: a packet to no frontend from a pod of a moving zone looks up `fwl_svc_port` (one LRU hash lookup) before anything else, where a TCP packet that opens nothing looked up nothing; a moved flow's packet also reads and refreshes its reverse entry; a frontend's new flow whose reply tuple no entry records reads conntrack once. docs/kubernetes-internals.md has the measurement.

### Semantics

At `@tc_ingress`, after the zone's source check and before anything else, for an untagged IPv4 TCP or UDP packet with no options (a fragment included: § IP fragments):

1. a reply to a hairpinned flow (below) whose entry lives is translated back and handed to the pod;
2. a packet to no frontend is left alone, but one that opens a flow on a tuple a live flow holds leaves with another source port, and one of a flow given a port before keeps it; one that opens on a tuple whose flow has ended takes it (§ A 4-tuple two flows would share);
3. the remembered backend, if still a backend and not that of a closed or ended flow a SYN reopens, or one that has left kept by an established TCP connection (§ A backend that leaves), or the slot's; a frontend with no backend **refuses**, as kube-proxy's REJECT does: the packet is rebuilt in place as ICMP port unreachable from the frontend, carrying the refused packet's IP header and first 8 transport bytes, and handed back into the pod as a hairpin is, so a TCP connect fails at once with `ECONNREFUSED` and a connected UDP socket learns the same. A `snat_remote` zone (the uplink, a NodePort) still **drops** it: there is no pod to hand it to, and a frame sent back out would meet the uplink's own egress program;
4. the reply tuple is recorded and its lifetime refreshed (a SYN begins it again) or, for a flow that opens on a tuple another live flow holds, recorded under another source port, and the destination address and port rewritten, and the source port when the flow was given one (`bpf_l3/l4_csum_replace`, correct for CHECKSUM_PARTIAL);
5. a pod whose Service chose itself (hairpin) gets the frontend as its source too and is handed straight back into its namespace with `bpf_redirect_peer`: the kernel drops a packet from its own address, and the stack would route it through the pod's egress program, which never admitted it. A pod talking to itself is not policed.

At `@tc_egress`, every TC_ACT_OK (rule, default, Tier 2 statement, split stage) returns through the reverse translation: a packet whose 5-tuple is a recorded reply that still lives gets the frontend as its source, and the client's own port as its destination port when its flow left with another, and refreshes the entry's lifetime.

**An ICMP error about a translated flow** (types 3, 4, 5, 11 and 12: fragmentation needed and the other destination-unreachable codes, source quench, redirect, time exceeded, parameter problem) is translated back at `@tc_egress` too, as RFC 5508 § 4.2 has a NAT do and as § NAT's ICMP-error translation does at XDP. The datagram it carries is the one the client's packet became, to the backend, so that datagram reversed is the reply tuple `fwl_svc_rev` holds. On a pass, an untagged IPv4 ICMP error with no options and not a fragment, carrying a whole embedded IPv4 header with no options (not a later fragment's) and 8 transport bytes of TCP or UDP, sent to the datagram's own source, whose reversed tuple is a recorded reply's that still lives and not a hairpin's, gets:

- the frontend as the embedded datagram's destination, address and port, so the client's socket (connected to the frontend) takes it: fragmentation needed lowers its path MTU to the ClusterIP, port unreachable is `ECONNREFUSED`;
- the frontend as the error's own source, whoever sent it (the backend, or a router or node between), as a reply has it and as Linux's NAT gives it: the client can take one peer for the flow.

and, for a flow that left with another source port, the client's own port back as the embedded datagram's source port (a direct flow's error gets only that).

Three checksums: the outer header's for its source, the embedded header's for its destination (which absorbs the change exactly, so the ICMP checksum moves only for the embedded ports), and the ICMP checksum for the ports. The embedded transport checksum is not touched: it covers a payload the error does not carry. All three are a plain replacement in a field (`bpf_l3_csum_replace`): ICMP has no pseudo-header, so it does not matter what the skb's checksum state is. Counted `reversed`. Errors about a NodePort flow are the uplink's, through the same reverse, on its way out to the client (§ Masquerade has an error about a flow sent on to another node's backend translated back to the client first).

Everything else (ICMP that is no error, an ICMP error that names no translated flow, a later fragment whose first fragment was not seen (§ IP fragments)) is not translated. IPv6 is translated by `services6` (§ IPv6 Services, below), never by `services`; an ICMPv6 error about an IPv6 Service flow is not translated in this version.

**The stack.** The refusal is built (56 bytes, 96 for IPv6), and the IPv6 flow being translated read (40 bytes), in a one-slot per-CPU array of the object's own (`fwl_svc_scratch`, `fwl_svc6_scratch`: private, never pinned, nothing in them outlives the packet), not on the stack. An endpoints zone's `@tc_ingress` holds both families' translation and the zone's whole policy in one frame, and Linux 6.6 counts each frame of a chain in 32-byte steps against the verifier's 512 bytes: with them on the stack the agent's dual-stack pods hook was refused there (544). A `snat_remote` zone, which drops instead of refusing, has no refusal and no IPv4 slot.

### IPv6 Services: `services6`

```fwl
table services {                  # the IPv4 tables, as above
  kind = service
  max = 4096
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

table services6 {
  kind = service6                 # [<vip6>]:<port>/<tcp|udp> -> a service number
  max = 4096
  backends = svc_backends6
  source = "/var/lib/f/tables/services6.txt"
  writable = true
}

table svc_backends6 {
  kind = backend6                 # <service number>/[<address6>]:<port>
  max = 65536
  source = "/var/lib/f/tables/svc_backends6.txt"
  writable = true
}

endpoints pods { services = services services6 = services6 }

@tc_ingress(pods)                 # both families translated BEFORE these rules
allow
```

An IPv6 frontend is `[fd00:10:96::a]:53/udp=7` and an IPv6 backend `7/[fd00:10:244:1::14]:5353`, the address in brackets as a URL writes it. A `service6` table's numbers index its own `backend6` table: an IPv4 and an IPv6 frontend may share a number and still have their own backends. `services6` needs `services` in this version (the IPv6 translation uses the IPv4 one's helpers and counts in the same `fwl_svc_stats`), and refuses a table of the other kind either way round.

The translation is the IPv4 one, step for step, on an untagged IPv6 frame whose upper-layer protocol is TCP or UDP, with no extension header or with a fragment header alone (§ IP fragments), after the IPv4 translation at `@tc_ingress` and beside it at `@tc_egress` (every pass returns through both reverses, `fwl_svc_out46`). What differs:

- **Its own maps**, compiled in only when a zone names `services6`, as `conntrack6` is: the frontend and backend tables, the selection map `fwl_svclb_<id>` (20-byte slots, `{__be32 ip[4]; __be16 port; __u16 pad}`), and the FLOW maps `fwl_svc6_fwd`, `fwl_svc6_rev`, `fwl_svc6_life` and `fwl_svc6_port` (LRU, 65,536 each, kept across reloads; the lifetimes and a flow moved off a shared tuple are IPv4's, § Flow lifetimes and § A 4-tuple two flows would share). A policy without `services6` emits exactly what it did before this section existed; the IPv4 corpus is held to that byte for byte.
- **The selection** is the same rendezvous fill and flow hash with each address fed to the hash chain as its four 32-bit words, most significant first, where IPv4 feeds its one (`service_lb.score6`, `flow_hash6`; `SvcScore6` / `SvcFlowHash6` in `fd`, held to the same golden vectors).
- **Checksums**: there is no IP header checksum; an address rewrite fixes the L4 checksum by `bpf_csum_diff` over the 16 bytes and `bpf_l4_csum_replace(.., 0, diff, BPF_F_PSEUDO_HDR)`, correct for CHECKSUM_PARTIAL, which is what a pod's packet is.
- **No backend** answers ICMPv6 destination unreachable, port unreachable (type 1, code 4) from the frontend, carrying the refused packet's IPv6 header and first 8 transport bytes, its checksum over the pseudo-header, handed back into the pod. A connected UDP socket fails at once with `ECONNREFUSED`. A TCP connect does too, after its SYN's first retransmission (about 1 s): the error arrives while the connecting socket is still locked by its own `connect()`, and the kernel's IPv6 TCP drops an error it cannot take then (`TcpExtLockDroppedIcmps`); the retransmitted SYN's error is taken.
- **On a `snat_remote` zone** (the uplink, NodePort) a backend on this node (an address with an `fwl_ep_addr6` entry, a pod or the node's own) sees the client's address, and one elsewhere is marked as IPv4's is: once the rules pass the packet it is given the zone's IPv6 address as its source and sent on by the IPv6 FIB, so its reply comes back through this node (§ Masquerade, "IPv6").

Stats, the `.pkt` additions and the oracles are as for IPv4: a flow in `state.services` / `expected.service_flows` with IPv6 addresses is written `"[fd00::10]:40000 > [fd00:96::10]:80 tcp"`, a backend `"[fd00::20]:8080"`, and `expected.output_packet` takes `src_ip6`, `dst_ip6`, `icmp6_type`, `icmp6_code`, `inner_src_ip6` and `inner_dst_ip6`. The BPF oracle decodes an IPv6 output frame and recomputes its TCP, UDP or ICMPv6 checksum over the pseudo-header (the `tcp6` / `udp6` builders write valid ones).

`fwl/tests/corpus/38_services6`: 52 cases (selection to each of three backends, the declared slot count, TCP and UDP, affinity, everything left untranslated (another address, port or protocol, ICMPv6, an IPv4 packet to the IPv4 address an IPv4-mapped frontend spells), a forged source dropped first, the rules reading the backend, no backend (TCP and UDP), another number's backends and IPv4 backends of the same number not used, hairpin both ways, remembered and reselected backends, a backend that left kept by an established connection and not by UDP, the reply translated back (under Tier 2, an implied block, a dropping rule), IPv4 translated as before beside it, NodePort to a local backend (TCP, UDP, the node's own address) and with none, its reply, a pod's IPv6 not masqueraded without `masquerade6`, and 5 sequences (a removal moving only its flows, an addition moving none, scale to zero and back, a frontend written and deleted at runtime, an established connection keeping a backend that left)), 46 on BPF as root with all three oracles agreeing, plus 6 refusals. An IPv6 NodePort to a remote backend is `39_masquerade6`'s (§ Masquerade). `fwl/tests/unit/test_services6.py` holds the golden vectors and plants 21 defects, each red in the oracle it is in: in the interpreter, no translation, no IPv6 reverse, the rules handed the ClusterIP, the source port left out of the hash; in the program, the call removed, the reverse routed through IPv4's alone, the source port, affinity, a word of the address left out of the hash, the liveness check, the remembered backend never used or used for another number, no backend read as "leave it", the refusal's type, its pseudo-header, the bytes it carries, the hairpin's source and port, the L4 checksum left alone, the reverse's address, and a selection map filled by the IPv4 score.

### NodePort

An endpoints zone on the node's uplink, `endpoints uplink { services = services source_check = off }`, with the uplink attached to it (`endpoint attach eth0 1 zone uplink`), translates what arrives from the wire exactly as a pod's zone translates what a pod sends, and its egress program translates the replies back as they leave. Frontends `<node address>:<nodePort>/<proto>` with backends on this node are `externalTrafficPolicy: Local`: the backend sees the client's own address. A backend on another node needs the source translated too, so that the reply returns through this node: that is the zone's `snat_remote` (§ Masquerade), and it makes `externalTrafficPolicy: Cluster`.

### Stats and the `.pkt` additions

`fwl_svc_stats` (per-CPU): `translated`, `selected` (a new choice), `no_backend`, `reversed`, `hairpin`, `error`, `filtered` (a source an origin table refused; 0 in a bundle without origins), `moved` (a flow given another source port) and `clash` (no port free: the tuple taken). A bundle through 0.12 had six slots, seven with origins; `fd` names a map's slots by position. A `.pkt` may seed `state.services: {fwd: [{flow, backend, number}], rev: [{flow, frontend, hairpin}]}` (a flow is `"<src>:<sport> > <dst>:<dport> <tcp|udp>"`) and assert `expected.service_stats` (the complete set of slots moved) and `expected.service_flows` (the complete contents of both maps afterwards). `table_data` seeds the frontend and backend tables, and the BPF oracle writes the selection map `fd` would derive from them (`runner._service_lb_init`); a sequence step's `table_add`/`table_del` rewrites it as `fd` does.

A reverse entry in `state.services.rev` may give `state` (a list of `replied`, `fin_out`, `fin_in`, `rst`) and `age` (seconds since its flow's last packet): then it is seeded with a lifetime, its state empty or its age 0 when only the other is given; with neither it has none, as an entry from before lifetimes. An expected reverse entry may give `state`, compared where given (an entry with no lifetime matches none); its age never is. A flow given another source port shows as `moved_to: <port>` on its `fwd` entry, `moved_from: <the client's port>` on its `rev` entry (and `direct: true` for a direct flow's), and a direct one in `ports: [{flow, moved_to}]`, which `service_flows` compares as a complete set always (none when it names none); a seed may give all three, and a `rev` entry with `moved_from` has a lifetime. A step's `advance` ages the lifetimes as it ages the affinity entries, below. The program's clock (`bpf_ktime_get_ns`) starts at boot and the BPF oracle cannot move it, so it ages an entry by moving its timestamp back, which cannot go before boot: on a host up for less time than a case asks an entry to be old (a seeded `age`, or the `advance`s since the entry's last packet), the BPF oracle skips the case and says so ("bpf_ktime_get_ns cannot read a time before boot", `bpf_runner.ClockBeforeBoot`), and the specification and the interpreter still decide it. Running it with a moved clock would mean compiling another program than the one under test. A sequence step may name `hook:` (the other tc hook of the case's zone) and its packet then meets that block's program: the BPF oracle loads that object onto the first one's maps of every name both declare that is bundle-wide (`MapScope.SHARED`), as `fd` loads a zone's two objects onto one pin, and the interpreter carries every piece of state across, so a sequence follows a flow out through the client's `@tc_ingress` and its reply back through `@tc_egress`. A case with `endpoints` runs one hook.

Affinity timeouts add `state.services.aff: [{number, client, backend, gen, age}]` (`age` the seconds since the client was last seen) and `expected.service_flows.aff: [{number, client, backend, gen}]`, the complete set when named, the age left out (the two oracles' clocks differ by how long a run takes). The oracles have no clock to move: a sequence step's `advance: <seconds>` makes every affinity entry that much older before its packet: the interpreter adds to each entry's age, and the BPF oracle moves each entry's `seen` back in the loaded object's map (`bpf_runner.age_map`), so the program reads its own `bpf_ktime_get_ns` against a stamp that is that much older. Cases keep every age well away from a timeout, so how long a run takes never decides one.

### What the oracles prove, and what they do not

`fwl/tests/corpus/33_services`: 70 cases (selection to each of three backends, the declared slot count, UDP, TCP and UDP on one port, affinity, everything left untranslated, no backend, another number's backends, a forgery dropped before translation, rules reading the backend's identity and port, hairpin both ways, remembered and reselected backends, a backend that left kept or not (§ A backend that leaves), the reply translated back after an established rule, under Tier 2 and an implied block, ICMP errors given the frontend back (fragmentation needed and port unreachable from a backend, time exceeded from a router) and left alone (about an untranslated flow, cut short, about a hairpin), and 7 sequences (adding a backend moves no flow, removing one moves only its flows, scale to zero and back, a frontend written and deleted at runtime, affinity switched on, an established connection keeping a backend that left, and the last one leaving)), 60 run on BPF as root, all three oracles agreeing, plus 10 refusals. `fwl/tests/unit/test_services.py` holds the stability property over random backend sets and plants 36 defects that each go red in the oracle they are in: no translation, no reverse, rules handed the untranslated packet, forgotten flows, the source port left out of the hash (both oracles); the xlate call removed, the reverse routing removed, affinity ignored, the liveness check skipped, a remembered backend never used or used for another number, no-backend read as "leave it", the hairpin's source or port wrong, the L4 checksum left alone (caught by the oracle's checksum recomputation), and a selection map filled by a modulo instead of rendezvous (BPF); for ICMP errors, no reverse and a hairpin's reversed (interpreter), and in the program no reverse, the embedded destination, its header checksum, the embedded port, the ICMP checksum for it, the error's source, the outer checksum for it, a hairpin's reversed, and fewer than 8 transport bytes.

`fwl/tests/corpus/41_affinity`, affinity timeouts: 37 `.pkt` cases (a first flow remembered at generation 0, a client within its timeout kept on a backend the hash would not give it, one past it chosen at the next generation (from 0 and from 2), a remembered backend that left replaced at the same generation, a number with no timeout and a frontend without `+affinity` both the stateless hash, another client's and another Service's entries not used, UDP, an established flow kept past its client's timeout, a NodePort, a LoadBalancer address, the timeout read for the frontend while the entry is the origin's number's, the IPv6 cases, an IPv6 and an IPv4 frontend sharing the timeout table and not their clients, and 9 sequences (sticky within the timeout and chosen again after it, a client kept fresh by a flow's packets and by new flows, a removed backend replaced, a timeout written and one removed at runtime, two Services with their own timeouts, IPv6)), 29 on BPF as root with all three oracles agreeing, plus 8 refusals; and 6 `.sock` cases in which the kernel's socket programs and the socket model agree (the node's sockets kept until the timeout, a bound client kept and one chosen again, a UDP socket kept fresh by its datagrams, a removed backend replaced, IPv6), one of them the twin of a `.pkt` case: one client's socket and its packet, from one state, reach one backend. `fwl/tests/unit/test_affinity.py` holds the selection's properties (generation 0 is the hash, a client within its timeout survives a backend added, past it the next generation chooses and every backend is reached over generations, a backend that left is never kept), the map layout, and that a socket bound to a client's address and that client's SYN reach one backend over random backend sets and states on BPF; and it plants 31 defects, each red in the oracle it is in: in the interpreter, no state, no expiry, no new generation, no refresh, a backend that left kept, the timeout read for the origin's number; in the program, choosing statelessly, never and always expiring, the timeout in the wrong unit, the generation not moved on or not used, a dead backend kept or its generation lost, no refresh by a new flow or by a flow's packet, the number or the client left out of the key, the timeout read for the origin's number, the IPv6 expiry, generation, liveness, key and refresh, and the oracle's seed in another layout; in the socket object, choosing statelessly (both families), no refresh by a datagram, a dead backend kept; and the socket model without state.

`fwl/tests/corpus/45_tuple_reuse`, a 4-tuple two flows would share and how long a reverse entry lives: 57 cases, every one on BPF as root with all three oracles agreeing (and the XDP NodePort oracle where it applies). At the uplink, 16, of which 7: a direct connection to the node's own address on a live LoadBalancer connection's tuple dropped and taking it once that is reset, and a LoadBalancer connection to a backend at the node's address on a live direct connection's tuple dropped and translated from another port, in both families (4); a second frontend's SYN on a live tuple dropped; a LoadBalancer connection whose backend was kept from an ended flow dropped on a direct connection past its SYN; a direct SYN to an address that is no local endpoint's taking the tuple as before. And 9 with no conntrack in the uplink's program, the node's own sockets seeded (`node_sockets`): a LoadBalancer connection to a backend at the node's address on a direct connection's socket dropped (sent again, dropped again) and translated from another port, and one whose backend was kept with no reverse entry dropped the same, both families (4); a listener at the address and port holding nothing, both families; a TCP socket holding no UDP query, both families; a socket at a pod's address never asked about. For the shared tuple, 19 cases: a direct connection or query while a ClusterIP one is open and a ClusterIP connection or query while a direct one is open, both live, TCP and UDP in both families (8); the cases that through 0.12 had the direct flow take an open ClusterIP flow's tuple, now moved (4, rewritten with a note); two ClusterIPs with one backend from one port, a retransmitted SYN keeping its port; a moved connection ending with its flow and a new one on its tuple leaving from its own port; a direct flow conntrack has closed moving nothing; without conntrack, a ClusterIP flow taking the tuple; a held port passed over, a closed flow's port free, and with all four held the tuple taken (`clash`); an ICMP error about a moved direct flow and about a moved ClusterIP flow; a moved flow new where it is delivered (51_ct_delivery); and a moved flow's records. For the lifetimes, 14 sequences that follow flows through both of the zone's programs (a ClusterIP connection and then a direct one on its 4-tuple, closed first and still open, TCP and UDP, both families, the ClusterIP taking the tuple back; a direct ACK taking nothing; a closed flow, a reset one and an IPv6 closed one translating for 10 seconds and no longer; an answered flow through an hour of silence and not a day of it; an unanswered SYN for a minute; UDP for 120 seconds answered and 30 not, and IPv6 UDP for 30 not answered; a new connection on a closed tuple beginning its state again; an entry from before lifetimes living until its next packet), and 8 single packets (a SYN on a closed or an expired flow chosen afresh, on an open flow and a non-SYN on a closed one kept; an ICMP error about an ended flow left alone, about a live one given the frontend; a direct SYN from another port and a backend's own reply leaving the entry). `fwl/tests/unit/test_tuple_reuse.py` holds the lifetimes to the program's constants and the layouts to the pins they must keep, the loader to what it refuses, the oracle's sharing to the bundle-wide maps and no others, and plants defects, each red in the oracle it is in: in the interpreter, a direct flow taking nothing, nothing ending, no FIN or RST seen, no refresh, a finished flow's backend kept, no port ever found, no conntrack read, a closed direct flow holding its tuple, no port given back, a closed flow holding its port, a moved flow forgetting its port, a moved direct flow's record naming a Service; in the runner, two objects sharing nothing; in the program, a direct flow taking nothing (both families), an ended flow's reply translated (both families) and its ICMP error, no FIN, no RST, no answer noted, no refresh, the lifetime in milliseconds, an entry without a lifetime read as ended, a SYN keeping a finished flow's backend, a SYN keeping a closed state, a moved direct flow forgetting its port and a direct flow never moved (both families), a Service flow reading no conntrack (both families), another Service flow's live entry not holding, a closed conntrack entry holding, a closed flow's port held, the ports from another hash, no `clash` counted, a reply not given its port back (both families), an ICMP error's datagram not given it (direct and Service), a direct flow's error given a frontend, a Service flow's port never written, and a moved direct flow's record naming a Service. It also holds the layouts (the life value's `cport` in what was pad, the forward value's pad) and the port range to the model's. At the uplink it plants, each red in its oracle: a direct flow and a Service flow taking a held tuple (in the interpreter, and in the program in both families), every address taken for the node's, and conntrack read only for a backend just chosen; and of the node's sockets: none asked (in the interpreter; in the program in both families and in `fwl_dsr_in`), every local address asked about, a listener holding, a UDP flow asked about, `fwl_dsr_in` writing over another frontend's live entry or reading no conntrack (in the interpreter and the program), and the oracle making no socket. `fwl/tests/unit/test_node_sockets.py` holds the `node_sockets` key to what it refuses, the interpreter's answer to the kernel's, and, as root, the seeded sockets to what the kernel then holds. `tests/system/test_service_tuple_reuse.py` runs the real `fd` with a client and a backend pod on veths: through a ClusterIP from a port and then straight to the backend from it, TCP (once and four times over) and UDP, both families, where 0.8.1's datapath timed out in all six; and both open at once from one port, a direct connection opening while a ClusterIP one is open and the other way round, both carrying data afterwards, both families.

They cannot prove `fd`'s derivation of the selection map (`tests/test_services.cc`, against the same golden vectors), the real checksum states of a veth, delivery through the stack, or LRU behaviour under pressure. `tests/system/test_services.py` runs the real `fd` with pods on veths, including a 60000-byte upload through a ClusterIP to a backend behind a 1280-byte route, which completes only if the node's fragmentation needed reaches the client with the ClusterIP restored, and LoadBalancer addresses with origins (a `Local` split, source ranges written at runtime, an external IP, both families) from the other side of the uplink, and ClientIP affinity with a timeout of a few seconds (a client fetching twice a second stays on one backend for twice the timeout, one silent past it moves within a few tries, and a reload keeps it on the backend it moved to; both families): 29/29 under tcx and clsact, with the IPv6 checks.

### The node's own sockets: `sockets = host`

A pod's packet to a frontend meets the translation at its veth. The node's own processes (the kubelet, a hostNetwork pod, the CNI's own agent) have no veth: their packets leave through the node's stack and its uplink and never cross a pod's `@tc_ingress`. Without kube-proxy nothing translates a ClusterIP for them. `sockets = host` translates the zone's frontends for them too, at the socket:

```
endpoints pods { services = services sockets = host }
```

The bundle gains one object, `fwl_sock.bpf.o`, beside the zone objects: four cgroup `sock_addr` programs over the zone's frontend, backend and selection maps, pinned by the same names as the `@tc_ingress` object's, so `fd`'s one table write and one selection-map derivation serve both. The manifest names it under `sockets` (the zone, the programs per attach type, the configuration map); `fd` attaches the programs to one cgroup v2 directory, the node's root by default (`sockets: { cgroup: ... }` in fd.yaml), so every process beneath it is covered (`include/f/sockets.h`).

| hook | program | what it does |
|---|---|---|
| `connect4` | `fwl_sock_conn4` | a TCP or UDP connect to a frontend goes to one of its backends instead; a frontend with no backend refuses the call (`EPERM`) |
| `sendmsg4` | `fwl_sock_send4` | the same, per datagram, for an unconnected UDP socket |
| `recvmsg4` | `fwl_sock_recv4` | a datagram from a backend the socket was translated to reads as from the frontend |
| `getpeername4` | `fwl_sock_peer4` | the peer of a translated socket reads as the frontend |
| `connect6`, `sendmsg6`, `recvmsg6`, `getpeername6` | `fwl_sock_conn6`, `fwl_sock_send6`, `fwl_sock_recv6`, `fwl_sock_peer6` | the same for IPv6 sockets, over the zone's `services6` tables, when it names them |

With `services6` the object has eight programs: the IPv6 four choose through the IPv6 selection (`fwl_svc6_select`, the same text the per-packet translation has) and keep their own `fwl_sock6_fwd` / `fwl_sock6_rev`, keyed by the socket's cookie and a 16-byte address. An IPv4 address written as an IPv4-mapped IPv6 one (`::ffff:10.96.0.10`) on an IPv6 socket is not a frontend: neither the IPv4 programs (the kernel runs connect6 for it) nor the IPv6 ones (the `service6` table holds no mapped address) translate it. `fd` attaches the eight; an attach of a bundle without IPv6 Services takes fd's own programs off the IPv6 hooks.

**Choosing.** The programs choose through the very functions the per-packet translation uses: the flow hash, the selection table's slot, the liveness check (`fwl_svc_select`, `fwl_svc_alive`, emitted from one template into both objects). What differs is the flow. At `connect4` the kernel has chosen neither the socket's source address nor its port: it picks them after the hook, by routing to the destination the hook returns. So the socket path hashes the tuple as the socket knows it at the hook: its bound address (or the source a `sendmsg` names), its bound port, and for a port the kernel has not chosen yet a stand-in drawn from the socket's cookie, so that the node's connections spread over the backends as a pod's do. For a socket bound before it connects, and every UDP socket past its first send (the kernel binds it before `sendmsg4` runs), that is the 5-tuple its packets carry, and **the choice is exactly the per-packet path's for that 5-tuple**. With ClientIP affinity, which leaves the port out, every unbound socket of the node hashes the same empty source: the node is one client and keeps one backend. With an affinity timeout the programs choose through `fwl_svc_choose` over the per-packet path's own `fwl_svc_aff`, keyed by the same source (the bound address, or the empty one for the node's unbound sockets), and a socket's reuse of its remembered backend refreshes its client as a flow's packet does: a node socket bound to an address and a pod's packet from it are one client.

**Memory.** `fwl_sock_fwd` (LRU, 65,536) keeps each socket's backend per frontend, keyed by the socket's cookie, for as long as that backend is still in the backend table; a long-lived UDP socket stays where it was sent, as a flow does in `fwl_svc_fwd`. `fwl_sock_rev` (LRU, 65,536) maps (socket, backend) to the frontend recvmsg and getpeername give back. Both are FLOW maps, kept across reloads and restarts; nothing deletes an entry when its socket closes, so LRU is what ends it.

**Whose sockets.** Only sockets in the network namespace `fd` runs in. `fd` writes that namespace's cookie into the object's own `fwl_sock_cfg` before the programs go on, and the programs compare it with `bpf_get_netns_cookie`; until it is written, nothing is translated. A pod's process sits in a cgroup under the node's root too, but its socket is in the pod's namespace, so the programs leave it alone (`other_netns`) and the pod's veth translates its packets: NetworkPolicy is then judged at the sender's hook with the pod's identity, as before. Why pods stay on the per-packet path:

- it is the path where the pod's identity, its source check and the destination's ingress policy are judged before the packet leaves the pod's veth (docs/kubernetes.md, "Where each direction is enforced"), with the translated backend in hand, and it is the path the three oracles prove;
- the socket path covers sockets only (not raw sockets, not a pod that forwards for others, not a process outside the cgroup the programs are on), so the per-packet path has to stay for pods anyway, and one translation per pod packet is one place to reason about;
- a mesh sidecar that redirects a pod's connections inside the pod's namespace (and reads the original destination) expects to see the ClusterIP, which a socket translation would have replaced (Cilium's `bpf-lb-sock-hostns-only` exists for this);
- what the socket path saves (a rewrite per packet) is small beside the rest of a pod's datapath; it is the node's sockets that had no path at all.

**Not translated twice.** A socket translated at connect sends its first packet to the backend. The per-packet translation at a veth looks for a frontend and finds a backend, so it leaves the flow alone; the reply is the backend's to the node's own address, which no reverse entry names. `tests/system/test_socklb.py` counts it: 37 node connections and a datagram through the socket programs, and the per-packet `translated` unchanged.

**Policy.** The packets of a socket-translated flow carry the node's own address (the kernel routes to the backend and picks the source as for any connection of the node), so the backend's NetworkPolicy reads the node's identity: host on the backend's own node, remote-node on another (by address natively; carried in the VXLAN header through a tunnel, where a node's own address is stamped remote-node).

**Stats.** `fwl_sock_stats` (per-CPU): `connect`, `sendmsg` (translated), `selected` (a new choice), `no_backend`, `reversed` (recvmsg and getpeername), `other_netns` (a frontend asked for from another namespace, left for its veth).

**Refused.** `sockets` other than `host` or `off`; `sockets = host` without `services`; two zones with it (one set of programs on one cgroup translates one frontend table).

### What the socket oracle proves

`BPF_PROG_TEST_RUN` cannot run a `sock_addr` program: the kernel has no test run for the type, and what it rewrites only exists inside the system call. `fwl/fwl/sock_oracle.py` makes the system calls. In a child process in a fresh network namespace it puts the case's backends on `lo` and serves each on TCP and UDP (answering with its own address and port), loads the object, seeds the maps `fd` would write, creates a cgroup of its own (`/sys/fs/cgroup/fwl-sock-oracle.<pid>`, removed when the run ends; never the root), attaches the four programs to it, and runs a worker process that joins that cgroup before it opens a socket and performs the case's operations: `connect`, `sendto`, then `recv`/`recvfrom`/`getpeername`, reporting the socket's cookie and bound address, the backend that answered and what the application was told. A second worker in a namespace of its own is a pod's socket. A frontend is on no interface and routed nowhere, so a call left untranslated fails rather than reaching something by accident.

`fwl/fwl/socklb.py` is the reference model: the programs step for step in Python, with `service_lb` doing the selection, writing the state the programs write (each socket's backend, the reverse entries, the stats) and predicting every choice exactly from the cookie and bound address the kernel reported. Corpus `fwl/tests/corpus/36_socklb`: 18 `.sock` cases (TCP and UDP, connected and not, bound and unbound, affinity, no frontend, another protocol, a pod's socket, no backend, another number's backends, one socket and two frontends, TCP and UDP on one port, a removal moving only its sockets, an addition moving none, frontends and backends written at runtime) in which the kernel and the model agree on every step and on the stats and both meet the case's expectations; plus 4 refusals and a `.pkt` showing the per-packet translation unchanged with `sockets = host`.

A `.sock` case may also seed `state: {aff: [...]}` (as a `.pkt`'s `state.services.aff`) and hold `advance: <seconds>` steps, which age the model's entries and, in the kernel run, the loaded object's `fwl_svc_aff` / `fwl_svc6_aff` (`fwl/tests/corpus/41_affinity`, § Affinity timeouts).

IPv6: 11 more `.sock` cases (a connect and a bound connect taking its tuple's backend, UDP connected and not, no backend, a pod's socket, no frontend, affinity, an IPv4 and an IPv6 frontend side by side on one node, a removal moving only its sockets, a frontend written at runtime) run as IPv6 system calls, and `test_socklb.py` plants the same 12 defects in the IPv6 programs (plus a word of the source left out of the hash), each red in the kernel, and holds the IPv6 socket path to the IPv6 per-packet path for the same 5-tuple.

`fwl/tests/unit/test_socklb.py` plants 12 defects, each red in the kernel: pods translated at the socket, recvmsg or getpeername not reversed, sendmsg or connect untranslated, no backend let through, a socket's backend not remembered, a dead remembered backend kept, the bound port or the bound address not hashed, the frontend hashed as the source, and the cookie stand-in removed (every unbound socket on one backend). And it holds the two paths to each other: over random backend sets, a socket bound to `src:sport` connecting to a frontend reaches the backend `@tc_ingress` gives a SYN with the same 5-tuple under BPF_PROG_TEST_RUN, before and after a backend is removed, and only the removed backend's tuples move.

What it cannot prove is `fd`'s attach (`tests/test_sockets.cc` against a fake cgroup; `tests/system/test_socklb.py` for real, 14/14 under tcx and clsact) and a node's whole life with the kubelet, hostNetwork pods and DNS (`tests/e2e/kind_socklb.py`).


## Masquerade: a node's uplink translates sources

A pod's address is the cluster's: nothing beyond the nodes routes it back. So what a pod sends out of the cluster must leave with its node's address, and the reply must be given the pod back on its way in. The same holds for a Service flow a node sends on to a backend on another node (a NodePort with `externalTrafficPolicy: Cluster`) whose reply would otherwise go from the backend straight to the client, which never spoke to it. Both are source NAT at the node's uplink, and both are attributes of the endpoints zone the uplink is attached to.

### Construct

```fwl
table cluster {                   # every range inside the cluster
  kind = cidr4
  max = 4096
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}

table services {
  kind = service
  max = 4096
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

endpoints uplink { services = services source_check = off masquerade = cluster snat_remote = on }

@tc_ingress(uplink)               # replies translated back BEFORE these
allow                             # rules; a remote backend's flow sent
                                  # on after them
@tc_egress(uplink)                # masqueraded AFTER these rules
allow
```

- `masquerade = <table>` names a `kind = cidr4` set (no `value`, not written by rules): the addresses inside the cluster, which are never masqueraded: f-agent writes every node's podCIDR and InternalIP into it, and the operator's `cluster-cidrs`.
- `masquerade6 = <table>` names a `kind = cidr6` set, the same for IPv6 (§ IPv6, below). Either attribute may be given without the other.
- `snat_remote = on` (default `off`) needs `services`: it is about the flows the zone's own Services translation sends elsewhere.
- Any of them gives the zone both hooks (an empty `allow` block where the policy writes none): the translation is in one and its reverse in the other.

The zone's address (the source both translate to) is not in the policy. It is the IPv4 address `fd` recorded for the endpoint attached to the zone, `endpoint attach <uplink> 1 zone uplink ip <node address> mac <its MAC>`, which `fd` writes into slot 0 of each of the zone's objects' `fwl_nat_cfg_<object>` (the manifest names them under `endpoints.nat`) on the attach and before a reload's programs go on. A zone with no address translates nothing and counts `no_address`.

### Semantics

At the zone's **`@tc_egress`**, after the rules and after the Services reverse (so a Service reply already carries its frontend), a packet is masqueraded when all of these hold:

1. it is untagged IPv4 with no options (a fragment included: § IP fragments), and TCP, UDP, or an ICMP echo request;
2. its source is an address `fd` recorded for a local endpoint of **another** zone (`fwl_ep_addr4`): a pod on this node, never the node itself, never a forwarded stranger;
3. its destination is outside the `masquerade` table.

It then gets the zone's address as its source, and TCP and UDP a port from **61440–65535**, chosen from the flow by the XDP NAT's hash (§ NAT): up to 64 ports are probed, starting at the hash's low 12 bits and stepping by a stride of the flow's own, odd and so a full cycle of the range, from its high 16 bits. The flow's own mapping is looked for on every one of them first (a later packet of the flow, or a retransmitted SYN), and only then is the first free one claimed, so a flow that took a later port keeps it when an earlier one is freed. The original port is never kept: those ports are above Linux's default ephemeral range (32768–60999), so a masqueraded flow never takes a tuple the node's own sockets use; the replies of both arrive addressed to the node. An echo request has no port; its mapping is keyed on ports 0, and a second pod pinging the same address at once is refused. A refused mapping (every probe taken, the table full) drops the packet, counted in `fwl_nat_stats`.

Every flow of every pod on the node to one destination address, protocol and port draws on the same 4,096 ports, and a mapping is freed only once its flow is over: its conntrack anchor (the translated flow, written here) gone and the mapping idle for the grace window (§ NAT, "Mapping lifetime": 30 s, swept with conntrack every 30 s). The anchor is marked as the XDP NAT's is, here for the pod's segments (`opening` from a SYN to its first segment without SYN, its FIN, a RST) and at `@tc_ingress` for the server's (its FIN, a RST), so a finished connection's anchor reads `closed` and goes after `closed_timeout_s`, and its port is free again 30 to 60 s after the connection ends with the default timeouts; a SYN alone on an anchor that reads closed (the pod reused its port before the collector took the old one) starts it again as `opening`. So a node masquerades a sustained 60 or so new connections a second to one destination before ports run short (4,096 held for up to a minute); past that, the claims refused grow with the share of the range held, and a refused SYN is refused again when the client retransmits it, since it probes the same ports. Before this, the anchor was never marked, read `established` (a day), and held its mapping and port that long; and the probe was the XDP NAT's 8 tries with one stride for every flow, whose taken ports gathered in runs: a pod's rapid connections to one server were refused, a few in a thousand, once some 2,000 ports were held.

NetworkPolicy is not involved here: the pod's own veth judged the packet (its egress policy on `pkt.endpoint`, the destination's ingress by address) before the stack routed it to the uplink. By the time the masquerade rewrites the source every check that reads it has run.

At the zone's **`@tc_ingress`**, before the Services translation and before any rule, a packet whose 5-tuple is a recorded reply (`fwl_nat`) is given its original destination back: for ICMP, an echo reply only; an error carries somebody else's datagram, and its own ports-0 key would read as an echo's. The rules then read the reply as the pod will receive it, and the stack routes it to the pod.

At the same place, **an ICMP error about a masqueraded flow** (types 3, 4, 5, 11 and 12) is translated back to the pod off the datagram it carries (RFC 5508 § 4.2, as § NAT does at XDP), never off its own 5-tuple: an error sent to the zone's address carrying a datagram from the zone's address names its mapping by that datagram's reversed tuple: for TCP and UDP with its ports, for an echo request (type 8) on ports 0, as the echo was translated. Fragmentation needed above all: without it a pod behind the node never learns a smaller path MTU, and its large TCP segments to a server behind a narrower link stall, because the router's error reaches a node that has no socket for it. The error is given:

- the pod as its destination;
- the pod's own address and, for TCP and UDP, its port as the embedded datagram's source, so the pod's socket takes it.

Only an error carrying a whole embedded IPv4 header with no options (and not a later fragment's) and 8 transport bytes is read; anything less names no flow and goes on untouched, as does one with no mapping, a datagram not from the error's destination, or (in a zone without `snat_remote`) a mapping to an address no local endpoint holds, as IPv6 has it. With `snat_remote`, an error about a NodePort flow sent on to another node's backend is given its client back the same way and sent back out by the FIB, past the rules, as the flow's reply is; the egress hook's Services reverse then gives it its frontend (§ Services). Checksums: the outer header's for the destination, the embedded header's for the source (the change cancels in the ICMP checksum), the ICMP checksum for the port, each a plain field replacement; the embedded transport checksum is not touched. Counted in `fwl_nat_stats` as `denat` and `icmp_error`.

With **`snat_remote = on`**, at the zone's `@tc_ingress`:

- a packet the Services translation gives a backend with no `fwl_ep_addr4` entry (not a pod on this node, not the node's own address) is marked; once the rules pass it, it is given the zone's address as its source (port and mapping as above) and **sent on by the FIB**: `bpf_fib_lookup` on the translated packet, TTL one less (RFC 1141), the next hop's MACs and `bpf_redirect` to the egress of the route's interface, or `bpf_redirect_neigh` when the kernel has no neighbour entry yet. The stack cannot do it: it drops a packet arriving with the node's own address as its source. A packet to a local backend is not marked, and keeps the client's address;
- the reply of such a flow, translated back, has a destination that is no local endpoint (the client) and is sent back out the same way, past the rules. Its egress hook gives it its frontend (the Services reverse) and leaves it alone (its source is the node's own endpoint);
- with no route (forwarding off, no entry, a TTL that would expire) the packet is the stack's, counted `no_route`.

Every translated flow is tracked in conntrack under its translated 5-tuple, which is the anchor `fd`'s NAT collector asks before it frees a mapping (§ NAT, "Mapping lifetime"): the tc NAT shares the XDP NAT's `fwl_nat`, its key and value, its tally and its collector.

Rewrites use the skb checksum helpers, as the Services translation does: a packet on a veth is usually `CHECKSUM_PARTIAL`, whose L4 checksum holds only the pseudo-header sum.

### IPv6

The same two translations for IPv6, compiled in only when a zone translates IPv6: `masquerade6 = <cidr6 set>`, or `snat_remote = on` with `services6` (§ IPv6 Services). A zone that names neither carries none of it, and an IPv4-only policy emits exactly what it did before this section existed.

```fwl
table cluster6 {                  # every IPv6 range inside the cluster
  kind = cidr6
  max = 4096
  source = "/var/lib/f/tables/cluster6.txt"
  writable = true
}

table services {
  kind = service
  max = 4096
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

table services6 {
  kind = service6
  max = 4096
  backends = svc_backends6
  source = "/var/lib/f/tables/services6.txt"
  writable = true
}

table svc_backends6 {
  kind = backend6
  max = 65536
  source = "/var/lib/f/tables/svc_backends6.txt"
  writable = true
}

endpoints uplink { services = services services6 = services6 source_check = off masquerade6 = cluster6 snat_remote = on }

@tc_egress(uplink)                # both hooks given; IPv6 masqueraded
allow                             # after these rules
```

- **The zone's IPv6 address** is slot 0 of each of its objects' `fwl_nat6_cfg_<object>` (16 bytes; the manifest names them under `endpoints.nat6`), which `fd` writes from the IPv6 address recorded for the zone's endpoint (`endpoint attach <uplink> ... ip <IPv4> ip <IPv6>`), as it writes the IPv4 slot. With none, nothing IPv6 is translated, counted `no_address`.
- **Masqueraded** at `@tc_egress`, after the rules and both families' Services reverse: an untagged IPv6 frame whose upper-layer protocol is TCP, UDP or ICMPv6, with no extension header or a fragment header alone (§ IP fragments), TCP and UDP or an echo request (128), from an address `fd` recorded for a local endpoint of another zone (`fwl_ep_addr6`), to a destination outside the `masquerade6` set and **never** link-local (`fe80::/10`) or multicast (`ff00::/8`), whatever the set says. Ports from 61440-65535 by the same probe, with the hash fed each address as its four 32-bit words; an echo request keyed on ports 0, a second pod pinging the same address at once refused. The anchor in `conntrack6` is marked as IPv4's is.
- **Translated back** at `@tc_ingress`, after the IPv4 reverse and before the Services translation: a reply whose 5-tuple is a recorded mapping (`fwl_nat6`), TCP, UDP or an echo reply (129).
- **ICMPv6 errors** (types 1-4: destination unreachable, packet too big, time exceeded, parameter problem) about a masqueraded flow are translated back too, as IPv4's are (above): an error sent to the zone's address carrying a datagram from the zone's address names its mapping by that datagram's reversed tuple, and is given the pod as its destination and the pod's own address and port inside, so the pod's socket takes it. IPv6 routers never fragment, so packet too big is how a pod behind the node learns a smaller path MTU at all. Only an error whose mapping leads back to a local endpoint is translated; the embedded datagram's own L4 checksum is not touched (no receiver reads it), the error's ICMPv6 checksum is kept right. Counted in `fwl_nat_stats` as `denat` and `icmp_error`.
- **`snat_remote`**: an IPv6 Service flow given a backend with no `fwl_ep_addr6` entry is marked, and once the rules pass it gets the zone's IPv6 address as its source and is sent on by `bpf_fib_lookup` with `AF_INET6`: hop limit one less (no checksum covers it), the next hop's MACs, or `bpf_redirect_neigh` with no neighbour entry; with no route, the stack's, counted `no_route`. Its reply is translated back and sent back out the same way.
- **Checksums**: no IP header checksum, but TCP's, UDP's and ICMPv6's cover the pseudo-header, so an address rewrite fixes the L4 checksum by `bpf_csum_diff` over the 16 bytes with `BPF_F_PSEUDO_HDR`, ICMPv6's included, which ICMPv4's never needed. A UDP checksum is never left 0 (invalid over IPv6): the helpers' mangled-zero marking keeps it 0xFFFF.
- **Maps**: `fwl_nat6` (hash, 65,536; key `{__u32 src[4], dst[4]; __u16 sport, dport; __u8 proto, pad[3]}`, 40 bytes; value `{__u64 last_seen_ns; __u32 new_addr[4]; __u16 new_port; __u8 nat_type, pad[5]}`, 32 bytes; FLOW, kept across reloads), anchored in `conntrack6` under the translated flow's 5-tuple (declared by the uplink's objects even when their rules read no conntrack state) and swept by `fd`'s collector on `fwl_nat`'s rule. The tallies are IPv4's: `fwl_masq_stats` and `fwl_nat_stats` count both families.

### Not translated

A later fragment whose first fragment was not seen, and a fragmented ICMP error (§ IP fragments); an IPv6 extension header other than one fragment header; an ICMP error whose embedded datagram is cut short or carries IP options; an ICMPv6 error about a NodePort flow sent on to another node's backend (IPv4's is sent back to the client); an echo request colliding with another pod's to the same address, in either family (the identifier is not translated).

### Stats and the `.pkt` additions

`fwl_masq_stats` (per-CPU, packets): `masqueraded`, `forwarded` (a Service flow sent on to a remote backend), `reply_forwarded`, `no_route`, `no_address`. A `.pkt` for a translating zone's block takes `endpoints:` as the address maps the program asks (in `hook: tc_egress` as well as `tc_ingress`), the zone's address as `state.nat.masq_ip` (and its IPv6 one as `state.nat.masq_ip6`) and reply mappings as `state.nat.mappings`, and asserts `expected.masq_stats` (the complete set of slots moved) and `expected.nat_mappings` (the complete contents of `fwl_nat` and `fwl_nat6` afterwards, in `state.nat.mappings` form; an IPv6 mapping is written with IPv6 addresses and proto `tcp`, `udp` or `icmp6`). The `icmp6` and `icmp6err` builders write a valid ICMPv6 checksum, so the BPF oracle's recomputation checks an ICMPv6 rewrite as it does TCP's and UDP's.

### What the oracles prove, and what they do not

`fwl/tests/corpus/34_masquerade`: 58 cases (masquerade of TCP, UDP and an echo request, everything left alone (the cluster's ranges, the node's own traffic, a stranger's, another ICMP type, IPv6, no endpoints, no address), port probing and refusal (a ninth probe taken past eight held ports, every one of the 64 held, a flow on its second port keeping it when the first is freed), the rules' place on both sides, Tier 2 and an implied block, a Service reply given its frontend and not masqueraded, replies translated back, an ICMP error not read as an echo, ICMP errors translated back to the pod (fragmentation needed about a TCP flow, a UDP flow and a ping, time exceeded, port unreachable) and left alone (no mapping, cut short inside the embedded datagram, a mapping to no pod, a datagram from another address), an error about a NodePort flow sent back to its client and given its frontend on the way out, NodePort to a remote backend translated both ways (TCP, UDP, established), to a local backend and to the node's own address left with the client, a remote backend's reply sent back, and a sequence of two pods on one port), 52 run on BPF as root with all three oracles agreeing, plus 6 refusals. The oracles' world has no route, so every send is `no_route`; the BPF oracle runs such an object in a network namespace of its own, so the answer is not the test machine's routing table.

`fwl/tests/unit/test_masquerade.py` plants 36 defects, each red in the oracle it is in (no masquerade, no reverse, no send, the port kept, the cluster ignored, the node masqueraded, the zone check, the table check, the source check, every ICMP type, an ICMP error read as an echo, the reply left to the stack, a refused claim translated anyway, a flow's own port not recognised, a flow moved to the first free port, the L4 checksum left alone, the remote mark gone, the address maps left empty; and for ICMP errors, in the interpreter no translation, one for no pod, the error's own key read, and in the program no translation, the outer destination, the embedded source, its header checksum, the embedded port, the ICMP checksum for it, an echo keyed on its identifier, a mapping to no pod, a datagram from another address, fewer than 8 transport bytes, a NodePort client's error left to the stack); runs the NAT round trip both ways through the BPF maps themselves (what the egress object left in `fwl_nat`, byte for byte, translating the reply in the ingress object; fragmentation needed about a masqueraded TCP flow, UDP flow and ping; a NodePort flow and its backend's reply), checking the conntrack anchor and its marks both ways (`opening`, open, each end's FIN, a RST, a SYN on a closed anchor; the same in `test_masquerade6.py`); and sends a translated packet through a real FIB in a namespace: a route with a known neighbour (`TC_ACT_REDIRECT`, the hop's MACs, TTL 63, valid checksums; a NodePort client's fragmentation needed the same) and one without (`bpf_redirect_neigh`).

They cannot prove that a redirect leaves the interface, that the egress hook then gives a remote backend's reply its frontend, or `fd`'s writes. `tests/system/test_masquerade.py` runs the real `fd` on a node namespace with a second node and an "internet" behind a router, whose link to the internet is 1280 bytes, so a pod's 60000-byte upload completes only if fragmentation needed reaches the pod: 12/12 under tcx and clsact on the IPv4 policy (`--ipv4-only`), 21/21 dual-stack.

IPv6: `fwl/tests/corpus/39_masquerade6`, 47 cases (masquerade of TCP, UDP and an echo request, everything left alone (the cluster's IPv6 ranges, link-local, multicast, the node's own traffic, a stranger's, an echo reply, no IPv6 zone address), IPv4 masqueraded beside it and left alone by `masquerade6` alone, port probing and refusal, a second pod's ping refused, the rules' place on both sides, Tier 2 and an implied block, replies translated back (TCP, UDP, echo), an echo request to the node left alone, packet too big, port unreachable and an error about a ping given back to the pod, an error with no mapping or with a mapping to no pod left alone, NodePort to a remote backend translated both ways (TCP, UDP, established, no IPv6 address), its reply sent back, a local backend keeping the client, the rules dropping it, and a sequence of two pods on one port), 44 run on BPF as root with all three oracles agreeing, plus 3 refusals. `fwl/tests/unit/test_masquerade6.py` plants 33 defects, each red in the oracle it is in (7 in the interpreter, 26 in the program: among them the ICMPv6 checksum left as ICMPv4's, a word of the destination dropped from the cluster lookup, the hash reading one word, the error's embedded address, port or checksum left alone, the remote mark gone or asking about the client, IPv4's send falling through without IPv6's); runs the round trip through the BPF maps (TCP, ping, packet too big about a masqueraded flow, a NodePort flow), checking the conntrack6 anchor; and sends through a real IPv6 FIB in a namespace (a known neighbour: hop limit 63, the hop's MACs; none: `bpf_redirect_neigh`; a hop limit of 1: the stack's).

## IP fragments: through the address translations and the rules

A UDP datagram larger than the path's MTU leaves its sender as fragments, and so does a ping that size; IPv6 has the sender cut it, IPv4 the sender or a router. Only the first fragment carries the transport header (the ports, or the ICMP type), and the translations need it to find their flow. So both of them, the Services translation and its reverse (`services`, `services6`) and the masquerade with its reverse and the send to a remote backend (`masquerade`, `masquerade6`, `snat_remote`), read a fragment through one table, `fwl_frag`. So do the rules of a tc block, which need the ports to judge a later fragment by port at all (§ "The rules", below).

### Semantics

- **A first fragment** (IPv4: offset 0 with more fragments; IPv6: a fragment header straight after the fixed header, offset 0) is read as any packet is, its transport header after the fragment header in IPv6, and translated as any packet of its flow is: addresses, ports, checksums. Its first four transport bytes are remembered in `fwl_frag` under the datagram: the family, both addresses, the identification (16 bits in IPv4, 32 in IPv6) and the protocol. The transport checksum covers the whole datagram, and it sits in the first fragment, which is where it is updated, by the same differences as an unfragmented packet's.
- **A later fragment** (offset not 0) carries no transport header. Its datagram's entry gives it the first fragment's ports (or ICMP type), and it is translated as its first fragment was (the same remembered backend, the same mapping, the same reverse), with its addresses rewritten and, in IPv4, its header checksum; it has no port and no transport checksum to change.
- **Each read remembers under the addresses it read**, before its own rewrite: a datagram's fragments cross the same reads in the same order, so a later one finds at each what its first left there. A NodePort fragment sent on to another node's backend is read three times on the uplink's way in and out: by the Services translation (the client's addresses), the send to the remote backend (the backend's) and the Services reverse on egress (the node's), and each read keys its own entry.
- **A later fragment that arrives before its first** finds nothing and is left alone, as every fragment was before this: dropping it would drop the fragments of every flow nothing translates, and the table cannot tell those apart. Its datagram cannot be reassembled where it arrives, untranslated, and is lost; the sender's retry recovers it. Linux sends a datagram's fragments in order, so this is reordering on the way. A later fragment of another datagram (another identification) is not this one's.
- **A frontend with no backend** refuses an IPv4 first fragment as it refuses any packet, with ICMP port unreachable carrying its header and 8 transport bytes; a later fragment has none to carry and is dropped, as is every IPv6 fragment (the refusal would carry the fragment header and no ports, which names no socket). Counted `no_backend` each.
- **An ICMP error that is a fragment** is not read by the masquerade (its embedded datagram is not all there), whichever fragment it is.
- **The rules** read a fragment after the translation, as below.

### The rules

The rules of an `@xdp` block read a fragment as the parse prelude does (§ Parse-through): a first fragment's transport header is read, a later fragment has no port, TCP flag or ICMP field (FWL_V01_SPEC's tiny-fragment rule), and an IPv6 fragment's protocol is its upper layer's, wherever its fragment header sits in the chain. A tc block's rules (a pod's NetworkPolicy) read one as its datagram:

- **An IPv6 fragment** has the upper layer's protocol: `pkt.proto == udp` holds for every fragment of a UDP datagram, as it does in IPv4. A first fragment's transport header is read behind the fragment header (ports, TCP flags, ICMPv6 type and code), as an unfragmented packet's is.
- **A first fragment that is admitted** (by an `allow`, a delivery (`redirect to` an endpoints zone), the default, or a Tier 2 `allow`: whatever would create conntrack state) is remembered for its datagram's later fragments, when it is untagged, IPv4 with no options or IPv6 as above, and its transport header is whole (TCP's 20 bytes; at least the four bytes of ports, or ICMP type and code, of UDP, ICMP and ICMPv6). What is remembered is what the rules read: the first four transport bytes and the TCP flags, under the addresses the rules read the fragment with; behind the Services translation, the backend's.
- **A later fragment** of a datagram whose first fragment was remembered is read with its ports, TCP flags or ICMP type and code, so it meets the rules (and conntrack, whose flow its ports now name) as its first fragment did. A rule that admits by port admits it; a large DNS answer to a pod isolated for ingress is established in every fragment.
- **Anything else** is read as before: a later fragment whose first was not seen, was dropped, was cut short (a TCP first fragment too short for its flags) or arrived after a reload has no transport field, and a rule that admits by port drops it. So the tiny-fragment rule holds for every fragment the rules could not judge by its first: what it carries cannot choose the ports it is read with, which come only from a first fragment these rules admitted. A fragment can overlap no port: the ports are in the first eight bytes of the datagram, and a later fragment starts at eight or more.

Judging a later fragment by its first fragment's fields is what reassembly would give the receiver: the ports, flags and ICMP fields of a datagram are its first fragment's. Remembering only what was admitted, rather than what was seen, keeps a dropped first fragment from lending its ports to fragments the rules decide on after something changed: a table write, a rate limit's budget. These entries are the rules' own (`rules` set in the key): a translation remembers every first fragment it reads, admitted or not and cut short or not, and the rules do not read those.

`fwl_frag` is an LRU hash of 8,192 entries, key `{__be32 saddr[4], daddr[4]; __be32 id; __u8 proto, family, rules, pad}` (an IPv4 address in the first word; `rules` 1 for the rules' entries, 0 for the translations'), value `{__u8 b[4]; __u8 flags; __u8 pad[3]}`, the four bytes and, in a rules entry for TCP, byte 13 of the header. It is one map per node (SHARED), declared by every tc object of a zone with Services or a masquerade, and by every tc object whose prelude parses a transport header (its rules read a port, a TCP flag, an ICMP field or conntrack), and by no other; it is a POLICY map: an entry lives for the milliseconds between a datagram's first fragment and its last, and a reload loses at most the datagrams in flight, which, under a rule by port, are dropped until the sender's retry. An `@xdp` object is unchanged by this section, and so is a tc object with neither translation whose rules read no transport field, but for the protocol it reads in an IPv6 fragment.

### `.pkt` additions

The `tcp`, `udp`, `icmp`, `tcp6`, `udp6` and `icmp6` builders take `frag_id` (the identification: making the frame a fragment), `frag_offset` (bytes, a multiple of 8; 0, the default, is the first fragment) and `more_fragments` (set by default on a first fragment, clear on a later one). The datagram is the transport header and zeros, 40 bytes in all (`pkt.FRAG_DATAGRAM_LEN`), with the whole datagram's length and checksum in its header; a first fragment carries the first 24, a later one 16 zeros. The decoded fields are what an `@xdp` prelude reads (no ports in a later fragment, an IPv6 one's protocol its upper layer's) and, underscored for the translations and a tc block's rules, `_frag_id`, `_frag_offset`, `_frag_more`, the upper-layer `_frag_proto`, a first fragment's `_frag_l4` (source port, destination port, ICMP type) and its `_frag_fields`, every transport field the prelude reads of a whole header. The interpreter reads a tc block's fragment through `frag_rules_view`, never through the decoded fields alone. The BPF oracle reads no ports in a later fragment and reads them after an IPv6 fragment header; it checks a first fragment's transport checksum over the pseudo-header for the 40-byte datagram, and that a later fragment's payload is still zeros, so a translation that wrote a port or a checksum into a later fragment is caught.

### What the oracles prove, and what they do not

`fwl/tests/corpus/43_fragments`: 19 sequences, every one on BPF as root with all three oracles agreeing: for the Services translation a UDP and a TCP datagram's fragments following their first to a ClusterIP's backend, a later fragment arriving first left alone and the rest following once the first is seen, another datagram's fragment left alone, a reply's fragments given the frontend, a frontend with no backend refusing the first fragment and dropping the rest; the same over IPv6, including a backend at a node's own address (a hostNetwork pod, the shape of the upstream DualStack failure) and every IPv6 fragment dropped with no backend; for the masquerade a pod's UDP datagram and ping in fragments, and a reply's fragments reaching the pod, in both families; and a NodePort datagram for another node's backend translated and sent on in every fragment, in both families. `fwl/tests/unit/test_fragments.py` holds the builders to the wire format, the model to its table, the oracle's fragment checks to what they must notice, and plants defects, each red in the oracle it is in: in the interpreter, no fragment read, no identification in the key, a first fragment's old ports carried on; in the program, first fragments not remembered, a later fragment never resolved or rewritten as if it had ports (in both families), the identification out of the key (both families), the IPv6 fragment header read as the transport header, a first fragment's ports written into its fragment header, a later fragment refused instead of dropped, an IPv6 fragment refused, an echo's later fragment not read as an echo (both families), and a masqueraded first fragment's checksum left alone.

For the rules, 7 more sequences, every one on BPF with all three oracles agreeing (`seq_policy_*`): a rule by port admitting a UDP datagram's later fragment and dropping one whose first was never seen, one whose first it dropped, and the same identification to another destination; the same over IPv6, with `pkt.proto` read through the fragment header; a first fragment dropped while its source was banned and its later fragment still dropped once the ban was lifted, in a zone whose Services translation had remembered that first fragment; a TCP datagram's later fragment read with its first's SYN; a ClusterIP's later fragment judged by the backend's port; a ping's later fragment by its ICMP type and code; and a reply's later fragment established through conntrack. `test_fragments.py` plants defects there too, each red in its oracle: an interpreter that reads no later fragment (every case), that remembers what it did not admit, or that gives a later fragment no flags; an object that never notes a first fragment (every case), whose note writes nothing, that reads the translations' entries, that keys no identification (both families), that remembers no TCP flags or no ICMP type, that parses a later IPv6 fragment's payload as a transport header, that reads an IPv6 fragment's protocol as 44, or that reads the wrong flag.

They cannot prove what the kernel does with the fragments after the program: the reassembly at the backend, or a router's own fragmentation on the way. `tests/e2e/kind_conformance.py --dual-stack` sends a 2000-byte UDP request to an IPv6 ClusterIP with hostNetwork endpoints through real veths (docs/conformance.md).

## Encapsulation: a tunnel zone carries the sender's identity

Native routing needs every node on one L2, or a network that routes the pod ranges; most cloud networks are neither. With encapsulation a pod's packet to another node's pod crosses the network inside UDP between the two nodes' own addresses, which is all the network has to carry. And because the sender's node puts the sender's identity in the header, the receiving node judges its policy on who sent the packet rather than on what its own ipcache says of the address. This section is the language half; `docs/kubernetes.md` § Routing is how f-agent drives it.

### Construct

```fwl
table nodes {                       # the node map
  kind = cidr4
  value = ipv4                      # podCIDR or node address -> the node
  max = 8192
  source = "/var/lib/f/tables/nodes.txt"
  writable = true
}

table ipcache {
  kind = cidr4
  value = ident
  max = 65536
  source = "/var/lib/f/tables/ipcache.txt"
  writable = true
}

table s_frontend {
  kind = ident
  max = 1024
  source = "/var/lib/f/tables/s_frontend.txt"
  writable = true
}

endpoints pods
endpoints overlay { tunnel = nodes }

@tc_ingress(overlay)                # decapsulated, checked and stamped
redirect to pods                    #   BEFORE these rules

@tc_egress(overlay)                 # given its key AFTER these rules
allow

@tc_egress(pods)                    # a remote sender, as its node carried it
allow if ident(pkt.src_ip, ipcache, tunnel) in s_frontend and pkt.proto == tcp and pkt.dst_port == 80
```

- `tunnel = <table>` names the node map: a fed `cidr4` (or `ipv4`) table with `value = ipv4`, holding every node's podCIDR and every node's own address (as a `/32`), each mapped to that node's address. The same on every node: a node is in its own map.
- The zone's endpoint is a **collect_md tunnel device** (`ip link add f_vxlan type vxlan external dstport 8472 nolearning`, ARP off), attached like any endpoint (`endpoint attach f_vxlan 2 zone overlay`, as remote-node, with no address). The kernel does the UDP/IP encapsulation, GSO and checksums; the programs only say where each packet goes and what it carries.
- A tunnel zone checks no source in the pods' sense (its decapsulation is the check; `source_check = on` is refused), translates no Service and masquerades nothing (`services`, `masquerade`, `snat_remote` beside `tunnel` are refused): what crosses it was already judged and translated at the pods' and the uplink's zones. It is given both hooks.
- `tunnel6 = <table>` names the IPv6 node map, beside or instead of `tunnel` (§ IPv6 over the tunnel, below). A zone that names either is a tunnel zone, and every rule of this list holds for it.
- `ident(pkt.src_ip, <table>, tunnel)` is the identity a tunnel carried for this packet, when a tunnel zone on this node decapsulated it, and `ident(pkt.src_ip, <table>)` otherwise; `ident(pkt.src_ip6, <table>, tunnel)` the same for an IPv6 sender. Only a source address (a tunnel carries the sender's identity), only in a tc block (the stamp is on an skb), never in a helper (which an `@xdp` block may call).

### Decisions, and why

**A kernel tunnel device in collect_md mode, driven from tc, not encapsulation in BPF.** `bpf_skb_set_tunnel_key` on an `external` VXLAN device is Cilium's arrangement. Building the outer headers in the program (`bpf_skb_adjust_room` and four header writes) would have made GSO, the outer checksum, the outer route and the neighbour of the next hop the program's problem; the device does all of them, and segments a 64 KB GSO packet after encapsulation. The cost is one device per node and a route per remote podCIDR into it, both the agent's.

**VXLAN, not GENEVE.** The identity fits a VXLAN network identifier: 24 bits, and every identity that travels is a pod's (256 .. 2^24-1) or remote-node; the ipBlock identities (0x01000000 and up) are read from the receiver's own cidrcache by address and never travel. VXLAN is what every cloud network and NIC offloads already know, and needs no option parsing at either end; GENEVE would carry the identity in a TLV option (`bpf_skb_set_tunnel_opt`), worth it once something beyond 24 bits has to travel. UDP 8472, Linux's VXLAN default and Flannel's and Cilium's, not IANA's 4789: a node running another VXLAN on 4789 is left alone.

**Encapsulate at the device's egress, not at the pod's veth.** A pod's packet for another node's pod is admitted at its veth (its egress policy, the destination's ingress policy, conntrack), routed by the node into `f_vxlan`, and given its key there. One place gives every packet into the tunnel its key: a pod's, the node's own (kubelet, a host process, a NodePort sent on to a remote backend by `snat_remote`, whose FIB lookup lands on the device), with the same identity rule for all of them. Redirecting from the pod's veth straight into the device would skip the node's forward path for pod traffic (Cilium does), at the price of a second place that must agree; it is an optimisation left for later.

**The receiver stamps the identity on the skb mark.** Decapsulation happens on the device; the receiver's policy runs at the destination pod's veth. The mark is the one per-packet field that survives from one tc hook to another on the node (`bpf_redirect` to the veth's egress (delivery) and the stack's forward path both keep it) and is scrubbed when the packet crosses into the pod's namespace, so no pod can forge it in either direction. The encoding leaves bits 12-15 alone, where kube-proxy's iptables marks live.

**A node vouches for its own pods and nothing else.** A decapsulated packet's inner source must be an address the node map files under the node the outer header came from. Without the check, anything that can reach a node's UDP 8472 could claim any identity for any address; with it, it can claim one only for a pod of the node it impersonates, which needs the underlay to let it spoof that node's address. That is the same trust Cilium's unencrypted VXLAN has; WireGuard or IPsec on the underlay (out of scope) is what removes it. `host` is never accepted from a tunnel: it is the receiving node's own.

### Semantics

At the tunnel zone's **`@tc_egress`**, behind every pass of its rules (the prelude's non-IP early-out included, so a frame that is not IP is refused and counted rather than reaching a device that drops it uncounted), a packet is given its key when:

1. it is untagged IPv4 (`not_ip` otherwise);
2. the node map covers its destination, by longest prefix (`no_node` otherwise): the node is the outer destination;
3. its source is a node's own address (the node map files it under itself), then the identity is **remote-node** (2), which is what the receiving node calls this one, even though the uplink zone records the node's address as host; or an address `fd` recorded for a local endpoint (`fwl_ep_addr4`), whose identity it carries (`no_source` otherwise: a stranger routed through this node, another node's pod sent onward);
4. the destination's node is not the source's (`local`: a route into the tunnel for this very node is a loop);
5. the identity fits 24 bits and is not 0 (`bad_ident`).

Then `bpf_skb_set_tunnel_key` with the node as `remote_ipv4`, the identity as `tunnel_id` and TTL 64 (`error` if it fails), counted `encapsulated`, and the packet goes on to the device. Anything refused is dropped: a collect_md device drops a packet with no key anyway, and a packet the receiver would refuse should not cross the network.

At the tunnel zone's **`@tc_ingress`**, before its rules: the mark is cleared; `bpf_skb_get_tunnel_key` (`no_key` without one); the inner packet must be untagged IPv4 (`not_ip`); the node map's node for its source must be the key's `remote_ipv4` (`bad_source`); the identity may be neither 0 nor host (`bad_ident`). Then the identity is stamped on the mark, the frame made `PACKET_HOST` (its destination MAC is the sending node's device's, and the stack would otherwise drop it as another host's), counted `decapsulated`, and the rules run. `redirect to pods` delivers it to the pod (TTL one less, the pod's MACs, through the veth's egress hook, where the pod's policy reads the stamp); a miss is the stack's, stamp and all.

One packet goes on to the stack before all of that: where the zone's `@tc_egress` holds the box's own flows (§ "The box's own connections: the park at `@tc_egress`"), a TCP RST that carries f-l7's mark and has no key (`fwl_tun_own_rst`: IPv4 with no options and not a fragment, or IPv6 with no extension header). That is the park's fail-closed RST to the box's socket, which the park puts into this device's ingress as the server's own reset would arrive; every packet of the device's own was decapsulated and has a key, so nothing from the wire meets the test, and the mark is set only by f's own sockets and programs. Anything else with the mark and no key is refused (`no_key`), as every packet with no key is: the park puts nothing else there. It is not stamped and not counted. A zone whose `@tc_egress` holds nothing emits no such test.

The stamp: `mark = (ident & 0xFFFF) << 16 | 0x0A00 | (ident >> 16) & 0xFF`; a mark whose bits 8-11 are not `0xA` carries none. `ident(pkt.src_ip, t, tunnel)` reads it with `fwl_tun_carried`, and falls back to `ident(pkt.src_ip, t)`; it is gated on `v4_ok` as every read of `pkt.src_ip` is. A carried identity is the answer whatever it is; the table is not consulted.

MTU: the outer IPv4, UDP and VXLAN headers and the inner Ethernet header are 50 bytes, so a device on a 1500-byte uplink has an MTU of 1450 and so do the pods (f-cni's `mtu`, which the agent sets).

### IPv6 over the tunnel: `tunnel6`

```fwl
table nodes {                       # the IPv4 node map, as above
  kind = cidr4
  value = ipv4
  max = 8192
  source = "/var/lib/f/tables/nodes.txt"
  writable = true
}

table nodes6 {                      # the IPv6 node map: IPv6 podCIDR or
  kind = cidr6                      # node address -> the node's IPv4
  value = ipv4                      # tunnel endpoint
  max = 8192
  source = "/var/lib/f/tables/nodes6.txt"
  writable = true
}

table ipcache6 {
  kind = cidr6
  value = ident
  max = 65536
  source = "/var/lib/f/tables/ipcache6.txt"
  writable = true
}

table s_frontend {
  kind = ident
  max = 1024
  source = "/var/lib/f/tables/s_frontend.txt"
  writable = true
}

endpoints pods
endpoints overlay { tunnel = nodes tunnel6 = nodes6 }

@tc_egress(pods)                    # a remote IPv6 sender, as its node carried it
allow if ident(pkt.src_ip6, ipcache6, tunnel) in s_frontend
```

A dual-stack cluster's pods send IPv6 across the same device and the same IPv4 underlay as IPv4: the inner packet is IPv6, the outer header IPv4 between the two nodes' addresses, the VNI the sender's identity. `tunnel6` names a fed `cidr6` (or `ipv6`) table with `value = ipv4`: every node's IPv6 podCIDR and every node's own IPv6 address (as a `/128`), each mapped to that node's IPv4 tunnel endpoint, the value `tunnel`'s map gives the same node. A zone may name `tunnel6` alone; each family crosses only if its map is named, and the other is refused (`not_ip`). A zone with `tunnel` alone emits exactly what it did before `tunnel6` existed, and so does every policy that reads no `ident(pkt.src_ip6, t, tunnel)`.

At **`@tc_egress`**, an untagged IPv6 frame is given its key when:

1. the IPv6 node map covers its destination (`no_node` otherwise): the node is the outer destination;
2. its source is an address `fd` recorded for a local endpoint (`fwl_ep_addr6`) with any identity but host: the identity it carries; or, failing that, an address the IPv6 node map covers: **remote-node** (2), a node's own address, which the uplink zone records as host or which nothing records (`no_source` for neither);
3. the destination's node is not the source's (`local`), and the identity fits 24 bits and is not 0 (`bad_ident`).

Then the key is IPv4's: the node as `remote_ipv4`, the identity as `tunnel_id`, TTL 64, flags 0.

Why the identity rule differs from IPv4's. IPv4 recognises a node's own address because the node map maps it to itself; the IPv6 map's value is an IPv4 address, never the IPv6 source, so that test cannot be written. The endpoint record says who a pod is; anything else the IPv6 map covers is carried as remote-node. That includes a packet of another node's pod routed through this one (IPv4 refuses it as `no_source`): it is carried as remote-node from this node, and the receiver, whose node map files that source under the other node, refuses it as `bad_source`. A node still vouches only for its own pods and its own address, end to end.

At **`@tc_ingress`**, the key is read as for IPv4 (an IPv4 underlay: flags 0); an IPv6 inner packet's source must be an address the IPv6 node map files under the key's `remote_ipv4` (`bad_source`), and the identity, the stamp and `PACKET_HOST` are IPv4's. `redirect to pods` delivers it by its IPv6 destination (§ Forwarding to endpoints).

MTU: the outer header is IPv4, so the overhead is IPv4's 50 bytes for an IPv6 inner packet too.

**The underlay family is the node map's value family.** `value = ipv4` is an IPv4 underlay. An IPv6 underlay (nodes with IPv6 addresses only) is a node map with `value = ipv6` (16 bytes), keyed with `BPF_F_TUNINFO_IPV6` and `remote_ipv6`, read back the same way at `@tc_ingress`, with 70 bytes of overhead (outer IPv6 40, UDP 8, VXLAN 8, inner Ethernet 14); the collect_md device already opens both an IPv4 and an IPv6 socket. Designed, not built: `value = ipv6` does not parse, and `fd`'s table values are u32s.

`fwl/tests/corpus/44_encap6`: 38 cases (16 encapsulations (TCP, UDP, ICMPv6 echo, the node's own IPv6 address recorded as host and not recorded at all, another node's IPv6 address, the longest IPv6 prefix, IPv4 beside it, every refusal, the rules first, Tier 2, a `tunnel6`-only zone carrying IPv6 and refusing IPv4), 9 decapsulations (delivered with the stamp, UDP, remote-node, to the stack stamped, another node's source and no node's, host, IPv4 refused by a `tunnel6`-only zone and delivered beside IPv6), 3 stamp reads by `ident(pkt.src_ip6, t, tunnel)`, 10 refusals), 28 run on BPF as root (on a real VXLAN device, `tunnel_oracle` now building IPv6 inner frames) with all three oracles agreeing. `fwl/tests/unit/test_encap6.py` plants defects and requires red in their oracle: an interpreter that reads the IPv6 node map as IPv4's, carries the uplink's host record, never stamps, trusts any node, or ignores the stamp; an object that sets no key, never decapsulates, carries a constant VNI, carries the uplink's host record, refuses the node's own unrecorded address, names the wrong node, loops, carries a stranger, refuses IPv6 with `tunnel6`, carries IPv4 without `tunnel`, believes a node about another's pods, checks the source against nothing, accepts host, stamps nothing, or leaves the frame another host's. `tests/system/test_encap.py` carries IPv6 between its two real `fd`s too (checks 10-13).

### Encryption, later

Out of scope here, and designed to slot in without changing how identities travel. The boundary is the key: the tunnel zone's programs only decide the outer destination and the VNI, and the kernel device does the encapsulation. Encryption belongs below that boundary (IPsec transport mode or WireGuard between the nodes' underlay addresses, selected by the outer UDP 8472 flow, or a device that encrypts what the VXLAN device emits), so the VNI, the receiver's `bad_source` check against the outer source and the stamp stay as they are, with the outer source then authenticated rather than merely routable. A design that moved encapsulation into BPF would have to carry the identity itself; this one does not.

### Not done in this version

An IPv6 underlay (designed above); GENEVE; encapsulation straight from the pod's veth; encryption (above); a key for traffic the stack routes into the device from a pod of another node over IPv4 (refused, `no_source`: a node does not transit for others; over IPv6 the receiver refuses it, above).

### Stats and the `.pkt` additions

`fwl_tun_stats` (per-CPU, shared, POLICY lifetime): `encapsulated`, `decapsulated`, `no_node`, `no_source`, `local`, `no_key`, `bad_source`, `bad_ident`, `not_ip`, `error`. A `.pkt` case of a tunnel zone's `@tc_ingress` takes `tunnel: {remote: <address>, ident: N}`, the key the device decapsulated the packet with; any tc case may take `carried_ident: N`, the stamp the packet arrived with. Both may assert `expected.tunnel_stats` (the complete set of slots moved), `expected.encap` (`{remote, ident}` or `none`, the key a tunnel zone's `@tc_egress` gave the packet) and `expected.carried_ident` (the stamp after the program, or `none`). A tunnel zone's `@tc_egress` case takes `endpoints:` as the address maps it asks who sent a packet.

### What the oracles prove, and what they do not

The interpreter models both steps from this section (`interpreter.decapsulate`, `interpreter.encapsulate`), never from the C. `BPF_PROG_TEST_RUN` cannot run a tunnel zone's programs meaningfully: its skb carries no tunnel key to read, and the key a program sets is never seen, because nothing encapsulates. So a tunnel zone's case runs on a **real VXLAN device** (`fwl/fwl/tunnel_oracle.py`): a node namespace with a collect_md device and an underlay to a peer namespace that owns every node address. An encapsulation case runs the program once under `BPF_PROG_TEST_RUN` for its verdict and stats, then attaches it to the device's egress, writes the case's frame onto the device with a packet socket, and reports what the peer received on UDP 8472: the outer destination (`IP_PKTINFO`), the VNI, and the inner frame, which must be the case's own. A decapsulation case attaches the program to the device's ingress, has the peer send the case's frame inside VXLAN from `tunnel.remote` with `tunnel.ident` as the VNI, and reports the stats, the pod that received the frame, and the mark: as an observer program on the pod's veth egress saw it, or for a frame passed to the stack as a raw socket on the node received it (`SO_RCVMARK`). A pod zone's read of the stamp runs under `BPF_PROG_TEST_RUN` with the mark in the skb context (`ctx_in`), and reads the mark back.

`fwl/tests/corpus/35_encap`: 43 cases (15 encapsulations (TCP, UDP, ping, the node's own traffic as remote-node, another node's address, the longest prefix, every refusal, the rules first, Tier 2, an implied block), 13 decapsulations (delivered with the stamp, remote-node, to the stack stamped, an expiring TTL, every refusal, the rules reading the carried identity over the ipcache's, an implied block), 5 stamp reads in a pod's zone, 10 refusals), 33 run on BPF as root with all three oracles agreeing. `no_key` cannot be produced on a real device, which always builds a key; `tests/unit/test_encap.py` holds the model to it. That file plants defects and requires red in their oracle: an interpreter that carries host, never stamps, trusts any node, or ignores the stamp; an object that sets no key, never decapsulates, carries a constant VNI, carries the node as host, names the wrong node, loops, carries a stranger, believes a node about another's pods, accepts host, stamps nothing, leaves the frame another host's, or ignores the mark; and an oracle that stamps nothing.

What the oracles cannot prove: that the stamp survives from the device to the pod's veth across `fd`'s real attachment, routing between real nodes, MTU and GSO, or the agent's node map. `tests/system/test_encap.py` runs the real `fd` on two nodes joined only by a router: 10/10 under tcx and clsact.

## Handoff: replies that arrive on an L3 device

With `snat_remote` (§ Masquerade) a node's uplink sends a NodePort flow on to a backend on another node from its own address, at a port of the masquerade's, and translates the reply back when it arrives. With WireGuard between the nodes (`docs/kubernetes.md` § Encryption between nodes) the backend's node should send that reply back through its WireGuard device rather than in the clear, but then it arrives on the first node's WireGuard device, addressed to the node itself, and never meets the uplink's `@tc_ingress`, which alone holds the translation back. The stack would deliver it locally, to no socket. A handoff zone puts it where it belongs.

### Construct

```fwl
table cluster {
  kind = cidr4
  max = 4096
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}

table services {
  kind = service
  max = 4096
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

endpoints uplink { services = services source_check = off masquerade = cluster snat_remote = on }
endpoints wg { handoff = uplink }

@tc_ingress(uplink)
allow
```

- `handoff = <endpoints zone>` names the zone the replies are handed to: another endpoints zone that translates addresses (`masquerade`, `masquerade6` or `snat_remote`) and is not a handoff zone itself.
- The zone's endpoint is an **L3 device** (`fd` attaches it like any other (`endpoint attach f_wg 2 zone wg`, no address)) whose packets have no Ethernet header: at its tc ingress the skb's data starts at the IP header. A policy that writes no block for the zone gets its **fixed** program alone: the analyzer gives it one implied `@tc_ingress`, and it has no `@tc_egress`. A policy that writes one gets both hooks with its rules on them, read from the IP header (§ L3 devices), and the handoff runs first at its `@tc_ingress`, whatever the block says.
- A handoff zone does nothing else: `services`, `services6`, `masquerade`, `masquerade6`, `snat_remote`, `tunnel`, `tunnel6`, `sockets`, `drop_events`, `stats` and `flow_records` are refused on it, and so is `source_check = on` (the default is off: the device records no address, and what arrives through it comes from other nodes). The refusal says why: with no block of its own, its program is fixed; with blocks of its own, each for the reason an L3 device's zone refuses it (§ L3 devices: its flows are recorded at the pods' zone, its drops there too, and so on).

### Semantics

At the device's tc ingress, a packet is **handed** when all of these hold:

1. it is a bare IP packet: `skb->protocol` IPv4 with a version-4 header of no options, or IPv6 with a version-6 header, whose total length (IPv6: payload length plus 40) is the skb's length;
2. its destination is an address `fd` recorded for an endpoint of the named zone (`fwl_ep_addr4` / `fwl_ep_addr6`, filed under that zone's id): the uplink's own address;
3. the named zone's reverse translation holds a mapping that gives it its destination back (`fwl_nat` / `fwl_nat6`, `nat_type` DNAT), looked up as that reverse looks it up: TCP and UDP by their own 5-tuple, a later fragment with its first fragment's ports (`fwl_frag4` / `fwl_frag6`, § IP fragments); an echo reply (ICMP 0, ICMPv6 129) on ports 0; an IPv4 ICMP error (types 3, 4, 5, 11, 12), not itself a fragment, by the reversed tuple of the datagram it carries, which must be from the error's destination and be TCP, UDP or an echo request, with a whole header of no options and not a later fragment. IPv6 only when the named zone translates IPv6, and no ICMPv6 error: the uplink translates none about a flow it sent on.

A handed packet is given an Ethernet header (the named zone's endpoint's own MAC (`host_mac` of its address map entry, which `fd` read from the interface) as the destination, so that interface's stack takes the frame as its own, `mac` as the source, the packet's EtherType) by `bpf_skb_change_head`, and is redirected into that interface's **ingress** (`bpf_redirect` with `BPF_F_INGRESS`). There the named zone's `@tc_ingress` program runs on it as on any frame from the wire: the reverse translation gives the reply its client back and sends it out by the FIB (§ Masquerade, `snat_remote`), where the `@tc_egress` program gives it its frontend. Nothing is translated or judged on the device itself. When the header cannot be added, the packet goes on to the stack, counted `failed`.

Everything else goes on to the stack where it arrived, untouched (`TC_ACT_OK`): the device's ordinary traffic, and a packet to the uplink's address at a masquerade port with no mapping: a pod's own connection to a port of that range on this node. Only a mapping makes a packet the uplink's: handed without one, the packet would reach the stack on the uplink, whose reverse-path filter judges a source it routes through the device.

### Decisions, and why

- **Hand off, do not translate here.** The translation back is the uplink's, verified there by every oracle; a second copy of it on another object would be a second thing to keep right. Redirecting into the uplink's ingress runs exactly that code on exactly the frame it would have seen from the wire.
- **Check the mapping here.** Handing every packet for the uplink's address to the uplink would be simpler and wrong: what has no mapping reaches the uplink's stack, which drops it under a strict reverse-path filter.
- **A fixed program, and rules only where written.** The handoff alone is the same object whatever else the policy says, and a policy that writes no block for the device gets exactly that. Rules at an L3 offset (§ L3 devices) came later, for what the node sends through the device; they run after the handoff, which hands a reply on before any rule could judge it.
- **Routing cannot do it.** The reply is addressed to the node itself; the kernel delivers it locally before any routing rule could send it to the uplink's hook.

### Not done in this version

An ICMPv6 error about a flow the uplink sent on (the uplink translates none, § Masquerade); a packet larger than 64 KiB after GRO (BIG TCP: its header's length is 0, so it is not a bare packet by rule 1 and stays).

### Stats and the `.pkt` additions

`fwl_handoff_stats` (per-CPU, shared, POLICY lifetime): `handed`, `failed`. A `.pkt` case of a handoff zone (`hook: tc_ingress`, `ingress_zone` the handoff zone) is run on the IP datagram of its frame, without the Ethernet header; it takes `endpoints:` as the address maps the program reads and `state.nat.mappings` as the reply mappings, and may assert `expected.handed_to` (the interface the packet was handed to, or `none`) and `expected.handoff_stats` (the complete set of slots moved). A handed packet's `bpf_action` is `redirect` and its `output_packet` the frame the interface received, Ethernet header included; one left to the stack is `allow`.

### What the oracles prove, and what they do not

The interpreter models the program from this section (`interpreter.evaluate_handoff`), never from the C. `BPF_PROG_TEST_RUN` cannot run it: it reads every input as an Ethernet frame, and would not show where a redirect went. So a handoff case runs on a **real L3 device** (`fwl/fwl/handoff_oracle.py`): a node namespace with a TUN device (ARPHRD_NONE, as WireGuard's is) and one veth per `endpoints:` entry, each with a packet socket on its node side. The program is attached to the TUN device's ingress (tcx), the case's datagram is written into the device, and the oracle reports which interface received a frame (and whether as its own (`PACKET_HOST`) or another host's, which fails the case), the frame itself, the stats, and, for a packet no interface received, whether the namespace's IP input counter moved (left to the stack) or not (dropped).

`fwl/tests/corpus/48_handoff`: 34 cases (10 handed (a TCP reply, an established one, UDP, an ICMP error about the flow, an echo reply, a first fragment, IPv4 on an IPv4-only policy, IPv6 TCP, UDP and echo reply), 16 left to the stack (no mapping, the ports swapped, another source, another protocol, a mapping that restores the source, a pod's address, an address no endpoint holds, an error with no mapping, about another address's datagram, read by its own key, an echo request, IP options, IPv6 with no mapping, an ICMPv6 error, an IPv6 pod's address, IPv6 on an IPv4-only policy) and 8 refusals; the two that refused any block for the zone went with § L3 devices, and the one refusing a rule by name at its `@tc_ingress` is agent-written), every one on the real device as root with all three oracles agreeing. `fwl/tests/unit/test_handoff.py` holds each refusal to its message, as the runner does (`compile_error_pattern`), and plants defects that must go red in their oracle: an interpreter that hands nothing, hands to any endpoint, takes any mapping, or reads an error by its own key; an object that hands nothing, drops what it should leave, redirects to the interface's egress, addresses the frame to another host, gives it the wrong EtherType, hands to any zone's endpoint (both families), takes any mapping, reads the ports the wrong way round (both families) or an error's datagram the wrong way round, takes an error about another address's datagram, takes any ICMP with a mapping, or hands no IPv6; and, off the corpus, the length check and the oracle's reading of a drop.

They cannot prove that the uplink then translates the handed reply, that WireGuard delivers it, or the agent's routes on the backend's node. `tests/system/test_wireguard.py` runs both nodes' real `fd` and real WireGuard devices: a NodePort from outside via node A to node B's pod, in both families, answered with nothing but WireGuard on node B's uplink once node A says it hands off, and in the clear before.

## L3 devices: rules on a device with no link layer

A node's connections to another node's pods, and its hostNetwork pods', go into its WireGuard device with their socket when the nodes encrypt (`docs/kubernetes.md` § Encryption between nodes), and leave the uplink only encrypted, inside the node's own UDP. The device's `@tc_egress` is the one place f sees them in the clear, as the tunnel's device is for VXLAN (§ "The box's own connections: the park at `@tc_egress`"). But a WireGuard device is an L3 device: its packets have no Ethernet header, and every parse of this language read one. An L3 device's zone has blocks of rules read from the IP header.

### Construct

```fwl
table blocked { kind = fqdn max = 10000 source = "/var/lib/f/tables/blocked.txt" }
table agents { kind = cgroup max = 64 source = "/var/lib/f/tables/agents.txt" }

endpoints pods
endpoints wg { l3 = on }

@tc_ingress(wg)                     # what arrives for the box, tracked
allow if pkt.to_box and conntrack(pkt).state != invalid

@tc_egress(wg)                      # what the box sends, before it is encrypted
drop if pkt.cgroup in agents and not (conntrack(pkt).state in [established, related]) and pkt.proto == tcp and pkt.dst_port == 25
drop if pkt.dst_port == 443 and tls.sni in blocked
allow
```

- `l3 = on` says the zone's endpoint is an L3 device: its packets start at the IP header, and the stack says which in `skb->protocol`. A handoff zone's endpoint is one whatever it says (`l3 = off` beside `handoff` is refused), and a handoff zone that writes a block of its own is such a zone, its handoff first at its `@tc_ingress` (§ Handoff).
- `fd` attaches the device like any endpoint (`endpoint attach f_wg 2 zone wg`, as remote-node, with no address). A zone that writes no block has no program: the device is attached and runs nothing of f's.
- The zone does nothing but its rules: `services`, `services6`, `masquerade`, `masquerade6`, `snat_remote`, `dsr`, `accelerate`, `tunnel`, `tunnel6`, `sockets`, `drop_events`, `stats` and `flow_records` are refused on it, and so is `source_check = on` (the default is off: the device records no address, and what arrives by it comes from other nodes).
- Its blocks are rules (a `def` body is refused) that allow, drop, count and log, and read the IP and transport headers, conntrack, tables, `pkt.endpoint`, the socket's cgroup (`pkt.cgroup`) and the box's own addresses (`pkt.to_box`). Refused there, because each reads or writes a link-layer header the device does not carry: a VLAN field, `reject` (its answer is built as a frame), `redirect to` (a delivery is a frame into a veth), the NAT rewrites and `proxy to`. A rule by name is refused at its `@tc_ingress` (f-l7 holds the box's own connections where they leave, and nothing that arrives by the device); at its `@tc_egress` the park holds the box's own connections as at the uplink's.
- A zone with blocks is given both hooks, as a tunnel's is.

### Semantics

Each block is the language's, on the packet from its IP header: where the parse asks where the network header starts and what it is (`fwl_l3_of`), an L3 device's object answers offset 0 and the protocol of `skb->protocol` (`parse_through.L3_OF_L3`), and the few places that read an untagged frame's Ethernet header directly (the prelude's EtherType and its test for an untagged frame, the note a first fragment's transport bytes are kept by) read the packet's start and its protocol instead. The emitter fails the compile where anything left in the object reads an Ethernet header (`emitter._l3_rewrite`): an object that read one at the wrong offset would judge every packet by the wrong bytes. Nothing else changes: conntrack, the tables, the cgroup walk, the box's addresses and the verdicts are every zone's.

**The park at its `@tc_egress`** holds the box's own connections (a packet with a socket and without f-l7's mark) as the uplink's and the tunnel's do, and passes and consumes as they do. Three things are the device's:

- **No link.** There is no MAC to record and no frame f-l7's packet socket could send there: each held flow's record in `fwl_l7_hop` is taken out, and f-l7 sends the flow's bytes by the raw socket, which routes them into the device (the copy names it as the interface they left by, `IP_PKTINFO`) with f-l7's mark, which skips the block (`EGRESS_SKIP`). The link guard on the device needs nothing of its own: no record names it, so any frame of f-l7's packet socket there is refused (`no_link`, or `not_ip` where its first bytes read as no EtherType).
- **The fail-closed RSTs are IP packets.** A pending flow's data met while f-l7 is gone is consumed and both ends are reset: the server's RST out of the device (`bpf_clone_redirect` to its egress, where it meets the block again, marked, and passes), the box's socket's into the device's ingress (`BPF_F_INGRESS`), as the server's own would arrive. A segment with IPv4 options or IPv6 extension headers is consumed without RSTs (`l7park._TC_L3_RESET`).
- **f's RST goes on at its `@tc_ingress`.** Where the zone's `@tc_egress` holds, its `@tc_ingress` lets a TCP RST with f-l7's mark (IPv4 with no options and not a fragment, or IPv6 with no extension header: what the park sends) go on to the stack before the server-facing check and the rules (`fwl_l3_own_rst`). Nothing from the device carries the mark: WireGuard clears the mark of what it decrypts (`wg_reset_packet`, `skb_scrub_packet` across namespaces), and a TUN device's packets are new. A zone whose `@tc_egress` holds nothing emits no such test.

The server-facing check runs in its `@tc_ingress`, where the servers' replies to the box come back through the device (on a Kubernetes node, the other node's pods answer the node through WireGuard), as at the uplink's.

**MTU.** The device's: a held segment fitted it, and f-l7 sends back the bytes it held, by a route into the same device.

### Decisions, and why

- **The packet's protocol from the skb, and offset 0, not a header pushed in front.** Giving the packet a fake Ethernet header (`bpf_skb_change_head`) and taking it off again would cost two helper calls per packet on a device that carries a node's every packet to the other nodes, and a GSO packet's segments are cut after the hook. `skb->protocol` is what the device's driver and the stack already decided the packet is.
- **The rewrite and the refusal, not a second emitter.** Every rule, conntrack probe and helper is the one the other zones run; what differs is where the header starts, and that is asked in one place. The compile refuses what is left over rather than trusting that nothing is.
- **Let f's RST by on the mark, as the tunnel does.** The tunnel's device refuses a packet with no key (§ Encapsulation); this device refuses nothing of its own, but its block may (a policy's `default drop`, or a rule that drops RSTs), and the RST is the box's own socket's answer to a flow the egress block already judged.

### Stats and the `.pkt` additions

None of its own. A `.pkt` case of an L3 device's zone is written as any tc case, with Ethernet frames; the oracles run its IP datagram (a tagged frame is refused).

### What the oracles prove, and what they do not

The interpreter models the zone from this section: the rules on the parsed packet, the handoff before them (`interpreter.evaluate_handoff`, then the rules for what is not handed) and f's RST at the `@tc_ingress` (`interpreter._own_rst`). `BPF_PROG_TEST_RUN` cannot run the objects: it gives a tc program an skb that starts with an Ethernet header, which an L3 object would read as IP. So an L3 device's case runs on a **real L3 device** (`fwl/fwl/l3_oracle.py`): in a network namespace of the run's own, a TUN device (ARPHRD_NONE, as WireGuard's is) with the zone's two objects attached at its tcx hooks, as `fd` attaches them. An egress packet is sent on the device by a packet socket (so it has a socket, in the oracle's cgroup) and is passed if it came out of the device's file descriptor; an ingress packet is written to that descriptor and is passed if the namespace's IP input counter moved. The oracle also counts what else the device sent and the stack took in, and a Layer 7 case's RSTs must be the ones the park counted: each `tc_rst_server` a TCP RST the device sent, each `tc_rst_client` a packet the stack took in. A handoff zone's `@tc_ingress` case with blocks of its own runs on the handoff oracle, with its endpoints (§ Handoff).

`fwl/tests/corpus/71_l3_device` (agent-written): 16 cases. A hostNetwork pod's packets decided by its cgroup and tracked; a socket outside the table left alone; a connection to the box tracked as it arrives and the pod's answers established, both families; the box's own flows held, decided and denied, both families; fail closed with both RSTs seen on the device, through an `@tc_ingress` that drops everything; a handoff zone with a block: a reply handed before the rules, what is not handed dropped and allowed by them; and eight refusals. `fwl/tests/unit/test_l3.py` holds each refusal to its message, the fixed handoff object to what it was, the objects to reading no Ethernet header, and plants defects that must go red: an object at Ethernet's offsets on the device, the same case run by `BPF_PROG_TEST_RUN`, an `@tc_ingress` without `fwl_l3_own_rst`; and on the device the link guard refuses a frame of f-l7's packet socket. `fwl/tests/unit/test_l7_wg_box.py` runs a node and a peer joined by real WireGuard devices over a veth, both families: a port the park does not hold is answered; with f-l7 gone the node's socket and the server are reset within a second, the server reading nothing, also through an `@tc_ingress` that drops every RST; planted, without `fwl_l3_own_rst` the node's socket waits, and the Ethernet reset of the other parks sends no RST at all; and a frame marked with f-l7's mark on the underlay arrives at the device's `@tc_ingress` unmarked.

What they cannot prove: the agent's routes and peers on a real cluster, or f-l7's raw socket through the device. `tests/e2e/kind_l7.py` L23 and L24 run them on kind with WireGuard, and L25 a NodePort through it, its replies handed back at `f_wg` with and without the zone's blocks.

## Direct server return: a NodePort answered by the backend's node

With `snat_remote` (§ Masquerade) a NodePort or LoadBalancer flow that a node's uplink sends on to a backend on another node leaves from the node's own address, so that the reply comes back through it: every byte of the answer crosses the network twice, the first node holds a mapping and a masquerade port for the flow (4,096 per backend address and port, the ceiling `rig-evidence/FLOW_RATE_2026-08-23.md` measured), and the backend sees the node, not the client. Direct server return sends the client's own packet instead, carrying the frontend it was addressed to; the backend's node gives the reply that frontend as its source and sends it straight to the client.

### Construct

```fwl
table services {
  kind = service
  max = 4096
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

table dsr_peers {                 # the backends answered directly
  kind = cidr4
  max = 65536
  source = "/var/lib/f/tables/dsr_peers.txt"
  writable = true
}

endpoints uplink { services = services source_check = off snat_remote = on dsr = dsr_peers }

@tc_ingress(uplink)
allow
```

- `dsr = <table>` names a `kind = cidr4` set (no `value`, not written by rules): the backends' addresses (the nodes whose uplinks read the option, their pod ranges and their own addresses) that a flow is sent to directly. f-agent writes the nodes that say they read it (`docs/kubernetes.md` § Direct server return); a backend outside the set is reached the `snat_remote` way.
- It needs `snat_remote = on`: it is about the flows that attribute sends on, and a flow it does not take is that attribute's.
- IPv4 only: an IPv6 flow keeps `snat_remote` (§ Not done in this version), and a `cidr6` set is refused.

### Semantics

**The option.** Eight bytes after the fixed IPv4 header, the header's length 7 words: type `0x9E` (RFC 4727's experimental option number 30 with the copied flag, so a router that fragments the packet copies it into every fragment), length 8, the frontend's port and its address, both in network order. The header checksum covers it; no transport checksum does.

**Sending, at the zone's `@tc_ingress`.** The Services translation gives the packet its backend and, for a backend that is not local, marks it and remembers the frontend it was addressed to (§ Masquerade). Once the rules pass it, a packet whose backend address the `dsr` set covers is not given the zone's address:

1. a fragment of a UDP datagram (first or later) goes the `snat_remote` way, counted `snat`: a datagram's fragments must all go one way, and a later fragment has no ports for the backend's node to read;
2. a TCP SYN without ACK, and every whole UDP datagram, gains the option: TCP needs it once, since the backend's node then holds the flow; UDP has no first packet that says it is one. A packet that 8 more bytes would not let through the route's MTU (`bpf_fib_lookup` with the longer length, `BPF_FIB_LKUP_RET_FRAG_NEEDED`), or that the kernel cannot grow (`bpf_skb_adjust_room` at the network header), is not sent this way: a datagram goes the `snat_remote` way (`snat`), a SYN is dropped (`dropped`): only a SYN that carries data (TCP Fast Open) can be that large, and its retry without data fits;
3. every other packet of the flow (a later TCP segment) is sent as it is;
4. each is then sent on by the FIB as `snat_remote` sends one (the route, the TTL one less, the next hop's MACs, `bpf_redirect`) with the client's own source address, counted `sent` (and `option` when it gained one). With no route it is the stack's.

No mapping is claimed and nothing is written to conntrack for such a flow: it never comes back. The Services translation's own reverse entry is written as for any flow, and lives out its lifetime unused, unless a datagram of the flow went the `snat_remote` way, whose reply then needs it.

**Receiving, at the zone's `@tc_ingress`, before the Services translation.** An untagged IPv4 packet whose header is 7 words long and whose options are exactly this option:

1. is refused (dropped, counted `refused`) unless it is a whole TCP or UDP packet, its frontend (the option's address and port, the packet's protocol) is one of this zone's own frontends, and its destination address and port is a backend of that frontend's number here and an address `fd` recorded for a local endpoint (`fwl_ep_addr4`). A local endpoint that has left the frontend's backends is accepted for a TCP packet that is not a SYN whose reverse entry, written by the option for this frontend, still lives: the sending node keeps an established connection on the backend it was given (§ Services, "A backend that leaves"). A frontend whose value carries `+origins` classifies the client first, as the translation would (§ Origins): a source it does not admit is dropped, counted `filtered` in `fwl_svc_stats`. So an option forged by anyone on the network can make a backend answer only as one of its own Service's frontends;
2. is dropped, counted `clash` in `fwl_svc_stats`, when it opens a flow (a SYN, any datagram) on a 4-tuple another flow holds here: another frontend's entry that lives and has not closed, or, with no entry, a direct connection, one the node's conntrack holds where the object reads it, or, at the node's own address (an endpoint of this zone's), one a TCP socket of the node's owns (§ Services, "A 4-tuple two flows would share", "The node's sockets"). The older flow keeps the tuple, as at the frontend's own uplink; through 0.18 the entry was written over the other and the SYN met the direct connection's socket, whose challenge ACK ended it;
3. records the reply's reverse entry, `fwl_svc_rev` keyed by the reply's 5-tuple (the backend to the client), the frontend as its value and `FWL_SVC_REV_DSR` (2) in its flags, with a lifetime as every reverse entry has one (§ Flow lifetimes): a SYN begins it again, and an entry of the same frontend that still lives is refreshed with what the packet shows; anything else is written anew;
4. loses the option (`bpf_skb_adjust_room` takes the 8 bytes out, the header's length, total length and checksum are fixed, and the skb's checksum state follows (`BPF_F_RECOMPUTE_CSUM`)) and goes on to the rules as the frontend's flow already translated, not through the translation: the rules read the client and the backend, as a `Local` NodePort's do.

A packet with other options, or none, is left to the translation as before.

**The reply.** The zone's `@tc_egress` gives every pass the Services reverse (§ Services): the reply's 5-tuple is a recorded reply, whose entry gives it the frontend as its source, address and port. It is not masqueraded (its source is now no local endpoint's) and leaves for the client from this node. An ICMP error about the flow is given the frontend inside and out by the same reverse.

**The client's later segments.** A TCP segment that opens nothing (not a SYN), addressed to a backend here with no option, whose reversed 5-tuple is a live entry flagged `FWL_SVC_REV_DSR`, refreshes that entry with what it shows (`fin_out`, `rst`): the frontend's node's translation would have, and without it a closed flow would live a day rather than ten seconds. A SYN or a UDP datagram without the option on such a tuple, while its flow holds it (lives and has not closed), is dropped and counted `clash`: the backend is here, so the two would be one 4-tuple at its socket, and a `snat_remote` zone moves no flow to another port (§ Services, "A 4-tuple two flows would share"). Once that flow has ended it takes the tuple: the client reached the backend's own address. Through 0.18 it took the tuple at once.

### Decisions, and why

- **An option, not encapsulation.** The backend's node needs the frontend and nothing else; the option carries it in the packet that opens the flow, adds nothing to any later TCP segment, needs no device, and takes no MTU from every flow as a tunnel header would. Encapsulation (IPIP, Geneve) is what a network that drops options needs, and is the way to carry this over the tunnel and WireGuard (below).
- **The set, not a switch.** A node that does not read the option would hand the pod a packet whose reply leaves from the pod's own address, which the client refuses. Naming the backends a flow may be sent to directly lets the agent name only the nodes that say they read it, so a rolling upgrade, a node in another mode or one whose `fd` has not loaded the policy is reached the old way.
- **Check the frontend and the backend on the receiving side.** Without it the option is a way for anyone who can reach a pod to have it answer from any address and port they name.
- **The reverse entry the translation already has.** The reply, its ICMP errors, lifetimes and a tuple changing hands are the Services reverse's, verified there; the option only writes an entry, with a flag that says who wrote it.

### Not done in this version

IPv6 (an extension header would carry the frontend; `snat_remote` serves IPv6); the tunnel and WireGuard (the inner packet would carry the option, but the tunnel's receiver refuses a source that is not the sending node's, and WireGuard's allowed IPs drop a client's address: f-agent does not set `dsr` there); an ICMP error about the reply path sent to the frontend's node (a router between the backend's node and the client sends it to the frontend's address, where no mapping names the flow: the backend never learns a smaller path MTU towards the client); a SYN too large for the option (dropped).

### Stats and the `.pkt` additions

`fwl_dsr_stats` (per-CPU, shared, POLICY lifetime): `sent`, `option`, `snat`, `dropped`, `accepted`, `refused`. A `.pkt` builder takes `dsr: "<address>:<port>"`, which writes the option (and the IHL); `expected.output_packet` takes `ihl` and `dsr` (the frontend the frame's option names, or `null`); `expected.dsr_stats` is the complete set of slots moved; `state.services.rev` and `expected.service_flows.rev` take `dsr: true` for an entry the option wrote.

### What the oracles prove, and what they do not

The interpreter models this section (`interpreter.dsr_in`, `dsr_send`, `_svc_direct`), never the C. `fwl/tests/corpus/50_dsr`: 42 cases (sending (a SYN, a later segment, every UDP datagram, a LoadBalancer address, a backend outside the set, a local backend, a UDP first fragment, the rules dropping it, no zone address, a SYN-ACK), receiving (accepted over TCP, UDP and a LoadBalancer address; refused for no frontend, another Service's backend, a backend on another node, the wrong protocol, a fragment, ICMP; other options and a zone without `dsr` left alone; the rules reading the packet without its option; a live entry refreshed, a SYN beginning it again; a backend that left accepted for an established connection and refused for a SYN, a datagram and a packet with no entry; a SYN on another frontend's live entry dropped), the reply and an ICMP error given the frontend, and 7 sequences (a connection from its SYN to its close, a direct SYN dropped while the flow lives and taking the tuple once it is reset, UDP kept alive by its datagrams, a sent connection's option once, a fragmented datagram going one way, a SYN on a direct connection's socket at the node's own address with no conntrack, and on one conntrack holds, each dropped and accepted from another port)), 38 on BPF as root with all three oracles agreeing, plus 4 refusals. `fwl/tests/unit/test_dsr.py` plants the defects and requires red in the oracle they are in: in the interpreter, no option read, nothing sent directly, any option trusted, no refresh by the client's segments; in the program, no option added, the source translated anyway, the frontend not stashed, port and address swapped, the IHL or the checksum not fixed, a first fragment given the option, every segment given it, the set not asked, no option read, the option left in, the entry unflagged, the option read with port and address swapped, any Service's backend or any node's accepted, any frontend accepted, a fragment's option read, a SYN keeping an entry's state, a live entry rewritten, no refresh by the client's segments. It also sends the option through a real FIB in a namespace: a SYN redirected with its option, the TTL one less and valid checksums; a datagram that would not fit the uplink's MTU with it sent the `snat_remote` way, one that fits carrying it; a SYN that would not fit dropped.

They cannot prove that the backend's node delivers the packet, that the reply reaches the client from there, or the agent's tables. `tests/system/test_dsr.py` runs two nodes' real `fd` and a client on one L2: a NodePort answered by node B straight to the client, the client's address seen by the pod, 1 MB with none of it sent by node A, UDP, and the `snat_remote` way once node B is out of the set: 8/8 under tcx and clsact.

## XDP NodePort: a NodePort sent on before the stack sees it

Today a NodePort, LoadBalancer or externalIP packet is translated at the uplink's tc hooks: the driver has built an skb, GRO has run, and the packet is one of everything the node's stack receives. Translating a flow whose backend is on another node in XDP instead (before the skb exists, and sent on from there) is what Cilium calls NodePort acceleration. f is an XDP-first datapath (the rig forwards with a FIB lookup per packet at 3.87 Mpps at 64 bytes, docs/performance.md), so the part to design is not XDP; it is keeping the one translation the three oracles verify the only translation there is.

### Construct

```
endpoints uplink { services = services source_check = off snat_remote = on dsr = dsr_peers accelerate = xdp }
```

`accelerate = xdp` (needs `snat_remote`; `off` is the default) gives the zone a third object, `uplink.xdp.bpf.o`, entry `fwl_xdp_accel`, which `fd` attaches to the uplink's XDP hook in driver mode when it attaches the endpoint, and not at all where the driver refuses (generic XDP runs after the skb is built, and would only add work): the tc objects then do everything, exactly as without the attribute. f-agent sets it from `nodeport-acceleration: xdp` in `f-cni-config`. Refused: any other value (`accelerate is xdp or off`), and the attribute without `snat_remote`.

The object is built only where it can be the same work: a zone whose `@tc_egress` block does more than `allow` (an unconditional `allow` with no modifier, or no rules and an `allow` default; the agent's own, and any FirewallPolicy with no uplink egress block) gets none, because an XDP send never passes the egress interface's tc hook and those rules would be skipped; nor does a zone whose `@tc_ingress` block is a Tier 2 body, delivers to endpoints (`redirect to`), or is split into a tail-call pipeline, or whose code reads a context field an XDP frame does not have. The manifest's `endpoints.accelerate` says, per zone that asks, whether the object was built and if not why, and `fd` reports that reason for the zone's endpoints.

### The object

Its C is the zone's own `@tc_ingress` source, emitted by the same emitter from the same AST in the XDP vocabulary the emitter writes anyway (`fwl/fwl/accel.py`), with:

- the tc helpers that code calls given XDP bodies: loads and stores by direct packet access, bounded for the verifier; the checksum replacements as RFC 1624's incremental update of the field (`BPF_F_MARK_MANGLED_0` keeps a UDP checksum of 0 at 0, and writes 0xFFFF for a result of 0, as the kernel does); `bpf_skb_adjust_room` at the network header (the DSR option, 8 bytes in or out) as `bpf_xdp_adjust_head` and a move of the 34 bytes of Ethernet and IPv4 header; `bpf_redirect` to the interface the frame came in on as `XDP_TX`; the skb's control block, which carries what the translation decided to the send after the rules, as per-CPU words (`fwl_xa_cb`); `bpf_redirect_neigh` and `bpf_redirect_peer`, which the look never lets a packet reach, as XDP_PASS and XDP_DROP;
- the zone's egress Services reverse and masquerade (`fwl_svc_out`, `fwl_masq_out`) beside it, run on a packet the ingress code sends back out of the uplink, as the egress hook a tc redirect passes through runs them;
- a look in front of all of it.

Its maps are the `@tc_ingress` object's own: in a bundle the same names, pinned by name, so `fd` loads both onto one kernel map of each: counters, the zone's address slot, the Services and NAT state, conntrack.

### Semantics

The object takes a packet only where the whole of what the tc objects would do to it is known to end in a send back out of the uplink; everything else is `XDP_PASS`, untouched, and the tc objects run on it as they would without the object. The decision is made **before anything is written**: a look (`fwl_xa_peek`) that reads and never writes, in the order the ingress code decides:

1. **Shape.** Untagged IPv4 TCP or UDP with no options, not a fragment, its ports (and TCP's flags) in the frame, a TTL above 1.
2. **A reply** (`fwl_nat` holds a mapping for the tuple, the masquerade reverse's first question): taken when the mapping is a `snat_remote` flow's (DNAT) to a client that is no local endpoint, and the FIB, asked as the send will ask it (the backend's address to the client's), answers with a neighbour on the interface the packet came in on. Any other mapping (a pod's masquerade reply, above all) is passed.
3. **A frontend's flow**: no reverse entry under the tuple (a hairpin's reply), a frontend of the zone (`svc_map`) without ClientIP affinity or origins, a backend (the one the flow has (`fwl_svc_fwd`, kept as the translation keeps it: `fwl_svc_alive`, `fwl_svc_keeps`) or else the one the selection picks (`fwl_svc_select`), the very functions the translation calls on the same maps) that is not the client (a hairpin) and not a local endpoint; then the source the send will have (the zone's address under `snat`, which must be set; the client's for a backend in the `dsr` set), the length (8 more for a packet that gains the DSR option: a SYN, a UDP datagram), and the FIB's answer for them: a neighbour on the same interface.

A taken packet then runs the ingress code (the masquerade reverse, the DSR option's read, the Services translation, the zone's rules, conntrack as the rules create it, the send), whose send returns `XDP_TX`; the egress code runs on the sent frame, and the object returns `XDP_TX`, or `XDP_DROP` where the rules, a refusal or the egress code dropped it. What the look has read could change between the look and the work, on another CPU (a table write, a flow's first packet on two CPUs at once): a taken packet whose work then does not end in a send is handed to the stack as the work left it, and counted `fallback`.

**The changes from the design as approved** (2026-12-04, "designed, not built"), each found while building it:

- *The decision before the work.* The design had the object translate, evaluate the rules and create conntrack, then pass where the FIB lookup did not succeed. By then the maps have been written: the tc objects would run the same work on the translated packet again, and the equivalence the oracles hold the object to would fail. The look asks the FIB first, with what the send will ask.
- *Only `XDP_TX`.* The design allowed `bpf_redirect` to another interface. A redirect skips that interface's tc egress hook as XDP_TX skips the uplink's, needs the target's driver to take XDP frames (`ndo_xdp_xmit`), and the uplink's egress code is the only egress code the object can stand in for: a route by another device is the tc objects'. With the tunnel or WireGuard, a flow to another node's pod leaves by their device, so the object accelerates there only what leaves by the uplink (a hostNetwork backend).
- *Affinity and origins are passed* in this version: the look would need their per-client state read without the translation's write of it. A frontend with either goes through the tc objects.
- *A veth* (`fd`'s, not the object's): a veth hands XDP the frames of the stack on its far side with their checksum left to hardware (`CHECKSUM_PARTIAL`, which an XDP frame does not carry), so the object's sends would leave with the pseudo-header's sum where their checksum should be; and a veth's XDP_TX frames are delivered by its peer only when the peer runs an XDP program (with GRO alone they wait in its ring). `fd` attaches the object to a veth only with fd.yaml `endpoints.xdp_on_veth: true` and a peer that takes XDP frames (`NETDEV_XDP_ACT_NDO_XMIT`); otherwise the endpoint's state says why, and the tc programs do everything. A kind node's uplink is such a veth.

**Checksums.** A frame from a NIC carries complete checksums, which the incremental update keeps complete; the tc path's `CHECKSUM_PARTIAL` care does not apply.

### Stats and the `.pkt` additions

`fwl_xdp_stats` (per-CPU, shared, POLICY lifetime): `forwarded` (a frontend's flow sent on), `replied` (a reply sent back), `passed` (left to the tc objects), `dropped`, `fallback`. A `.pkt` case (and a sequence step) takes `expected.xdp`: what the zone's XDP object did with the packet in the oracle's routed world: `tx`, `pass` or `drop`.

### What the oracles prove

The property is equivalence: for every packet and state, **the XDP object followed (on `XDP_PASS`) by the tc ingress object leaves the packet, the verdict, the maps and the tallies exactly as the tc ingress object alone does**, the send standing for the tc path's redirect, and the egress object run after a redirect in both. The oracles' own world has no route, where the object would take nothing, so the XDP oracle (`fwl/fwl/accel_oracle.py`) builds the world where it does take: a private network namespace whose uplink, one end of a veth pair, has a default route through a gateway with a permanent neighbour entry, and forwarding on. Each case runs there twice, on objects loaded fresh and seeded the same way: the tc chain (`@tc_ingress` on that uplink; on a redirect, `@tc_egress` on the frame) and the XDP chain (the XDP object on the `@tc_ingress` object's maps; on `XDP_PASS`, the tc chain on the frame it left). Verdict, frame, the Services flow maps, `fwl_nat`, conntrack, every tally and the rule counters must agree, step by step; and `expected.xdp`, where a case states it, must be what the object did, which is what fails an object that takes nothing, and one that takes a packet whose work then does not end in a send (`fallback`, which no case expects: the tc objects' second pass over such a packet often agrees).

Every case of the corpus on the `@tc_ingress` block of a zone with `snat_remote` runs it, built as if the zone asked (`34_masquerade`, `38_services6`, `39_masquerade6`, `40_origins`, `43_fragments`, `46_encrypted_uplink`, `50_dsr`: 73 cases, 16 steps sent at XDP), and `fwl/tests/corpus/53_xdp_nodeport`: 26 cases: sent at XDP (a SYN, a UDP datagram with and without a checksum, a reply, a DSR SYN with its option, a DSR later segment, past the rules), dropped there (the rules), left to tc (a local backend, a local pod's reply, no frontend, TTL 1, a first fragment, ICMP, no zone address, affinity, origins, an incoming DSR option, an egress block that could drop), refused (no `snat_remote`, another value), and 5 sequences (a connection SYN to FIN, every packet and reply at XDP; a backend that moves here, its unanswered SYN sent again; a connection whose remote backend left, kept on it at XDP while a new one is left to tc and refused; a remembered local backend kept when a remote one joins; a UDP flow's backend kept). `fwl/tests/unit/test_xdp_nodeport.py` plants twelve defects and requires the XDP oracle red: a look that takes everything, the rules skipped, the remembered backend ignored, a checksum half left out, a UDP checksum of 0 rewritten, the egress code skipped, an egress block that drops ignored, a look that writes, any TTL let through, the DSR option's room made without moving the headers, an object that takes nothing; and holds the tc objects byte-identical with and without the attribute.

They cannot prove what a driver does with the frame. `tests/system/test_xdp_nodeport.py` runs two nodes' real `fd` and a client in namespaces, under `snat` and `dsr`: node A's uplink carries the object in driver mode and node B's falls back (its peer runs no XDP program); a fetch, 1 MB and UDP are answered with node A's tally moving and nothing falling back; a reload into an uplink egress rule takes the object off and the tc objects answer; a reload back puts it on; a detach takes it off.

### Not done in this version

IPv6 (the same over `services6`); a frontend with ClientIP affinity or origins; a send by another interface than the uplink; a veth whose senders leave their checksum to hardware. An ICMP error about a flow is the tc objects' in every case.

## Drop events: why a pod's packet was dropped

A counter says how many packets a policy dropped; it cannot say whose. A zone declared with `drop_events` has its programs record each packet a rule or the zone's default drops, with the rule, the program and the packet, into one ring buffer for the bundle, so a consumer (`fd`, and through it `einheit-f show drops` and the dashboard on a firewall, f-agent on a Kubernetes node) can say which packet was refused, by what. The zone is an `endpoints` zone, whose programs are tc and whose drops are a pod's, or (*since 0.16*) an ordinary zone, whose program is XDP and whose drops are a firewall's. The log action (§ 6.8) is not this: it is a rule of its own, evaluated beside the drop, and its record names neither the hook nor an IPv6 address.

### Construct

```
endpoints pods { drop_events = on }       # at most 100 records a second
endpoints pods { drop_events = 20 }       # at most 20
endpoints pods { drop_events = off }      # the default: nothing recorded

zone wan = [wan0] { drop_events = on }    # the same, of an XDP zone
```

`on` is 100. A number is records per second, 1 to 1000000. Refused: any other value (`drop_events is on, off, or records per second ...`, naming the declaration: `endpoints 'pods': ...` or `zone 'wan': ...`); the attribute on a tunnel zone, whose drops are its decapsulation's; on a zone with a Tier 2 block, which has no rule for a record to name; on a `zone` with no `@xdp` block, which runs no program; and two zones asking for two rates, `zone` or `endpoints` alike, because the rate is the node's (below).

### What is recorded

A packet dropped by a `drop` rule of the zone's block (`@xdp`, or `@tc_ingress` / `@tc_egress`; a `drop ... limited by` rule when it fires), or by the block's `default drop`. Nothing else: the source check's drops (§ Source addresses) have their tally, `fwl_ep_guard`; a Service with no backend, a masquerade refusal and a tunnel's refusals have theirs (`fwl_svc_stats`, `fwl_masq_stats`, `fwl_tun_stats`); and in an XDP block, a NAT rule that could claim no reply mapping (`fwl_nat_stats`) and a `redirect` the routing refused (`fwl_route_stats`) have theirs. A frame that is neither IPv4 nor IPv6 leaves the block before its rules and is never a policy drop. A packet a rule allows, a default allows or a `redirect` sends on writes nothing and touches none of the three maps: the helper is reached only through a drop's `return`.

The record is the packet as the frame says it at the drop, read by the helper the drop returns through, not from the block's own parse: an IPv6 packet at an IPv4 policy's default is recorded with its IPv6 addresses. In a tc block that is after a Services translation, so a refused connection to a ClusterIP names the backend the rules judged. In an XDP block it is after the address translations that ran before the drop: a reply translated back before the rules is recorded with the inside host it was for, and a packet a `dnat` rule rewrote and a later rule dropped with the translated destination. XDP sees an 802.1Q tag the tc hook does not; the XDP helper steps over one tag, as the zone's parse does, so a tagged packet is recorded with its addresses.

### The record (v3)

`fwl/fwl/drop_abi.py` states the layout once, for the C the emitter writes and for every consumer (`include/f/drop_events.h` in `fd`). 72 bytes, little-endian:

| offset | field | |
|---|---|---|
| 0 | `magic` u32 | `0x46445250` ("FDRP"); a consumer refuses any other |
| 4 | `version` u16 | 3 (a consumer reads 1 and 2 as well, below) |
| 6 | `event_size` u16 | 72 |
| 8 | `timestamp_ns` u64 | `bpf_ktime_get_ns()` (CLOCK_MONOTONIC) |
| 16 | `zone_id` u32 | the zone's id (§ 6.8, `manifest.json` `zone_ids`) |
| 20 | `rule_index` u32 | the rule's position in its block, every rule counted; `0xFFFFFFFF` for the default |
| 24 | `ifindex` u32 | the interface the program ran on (a pod's veth; for an XDP zone the interface the packet arrived on) |
| 28 | `hook` u8 | 1 `tc_ingress`, 2 `tc_egress`, 3 `xdp`, 4 `l7` (f-l7 refused a held connection: § Layer 7, "f-l7 and fwd") |
| 29 | `family` u8 | 4, 6, or 0 |
| 30 | `proto` u8 | the IP protocol (the IPv6 next header) |
| 31 | `tcp_flags` u8 | the TCP header's flags byte (FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20, ECE 0x40, CWR 0x80); 0 unless TCP with the byte in the frame; versions 1 and 2 padded this byte |
| 32 | `src_port`, `dst_port` u16 | host order; 0 unless TCP or UDP (and an IPv4 packet's first fragment) |
| 36 | `src`, `dst` 16 bytes each | network order, an IPv4 address in the first four |
| 68 | `policy_id` u32 | the first 32 bits of the SHA-256 of the policy text the object was compiled from (the manifest's `policy_source.sha256`); version 1 padded these bytes |

**Versions.** The size and every earlier field's offset are the same in all three, so a consumer reads them by the header's `version`. Version 1 padded offsets 68-71: its policy id reads 0, "unknown". Versions 1 and 2 padded offset 31 and knew two hooks: their TCP flags read "not recorded" (`None` from `drop_abi.decode`, `null` in `fd`'s JSON), which is not the empty set of a version 3 record of a segment with no flag set. A version this consumer does not know is refused, never guessed at. Every recording object of this compiler writes version 3, the tc ones included, so a bundle recompiled by it has the flags on a pod's drops too; a bundle compiled before it keeps writing version 2 and `fd` keeps reading it.

The rule index is the one the manifest's rule table and `fd`'s `rules` give: `(policy_id, zone_id, hook, rule_index)` names a rule of one compilation. The policy id is what makes the index safe to resolve after the fact: `fd` names a record from the running bundle only when the ids agree (`policy_match`: `match`, `differs`, or `unknown` when either side has none), so a reload between a drop and its read cannot pin the drop on another policy's rule of the same index. It is a constant stamped into the one shared helper: a recording object is two instructions longer and its stack is unchanged (the 101-policy benchmark's pods' objects: 2,389 to 2,391 and 2,420 to 2,422 instructions, verifier stack depth the same); an object that records nothing is byte-identical.

**The rule that decided, for every verdict.** The interpreter reports the rule that decided every packet, not only the dropped ones (`EvalResult.rule`, `decided_by`: a rule, the default, or a stage before the rules), and what the rules read on the way (`evaluate_full(..., trace=[])`: each identity, each table membership, each policy-table pair with the entry that admitted it). The BPF object names a rule only when it drops with drop events on, so `fwl/tests/unit/test_verdict_provenance.py` turns every single-packet tc case of the corpus into one where the deciding rule drops (that rule rewritten to `drop`, the default to `default drop`, the zone recording) and requires the object's record to name the rule the interpreter named. The rules before it did not match and still do not; it did and still does. An interpreter naming the next rule, an object recording the next rule, and a flip of a neighbouring rule all go red. This is what `f-agent explain` ([explain.md](explain.md)) rests on when it names the rule that admitted a packet.

### The rate, and the tally

One window for the node (`fwl_drop_rl`, shared by every recording program, XDP and tc): it opens at the first drop after the last one closed, lasts a second, and holds the rate's records; a drop past them is dropped all the same and counted `suppressed`. The ring (`fwl_drop_events`) is 256 KiB, about 3200 records; a record it has no room for is counted `lost`. `fwl_drop_stats` (per-CPU) counts `recorded`, `suppressed` and `lost`, so the three add up to every policy drop of the recording zones. The window's count is read and raised without a lock, so concurrent CPUs may record a few more than the rate.

Said exactly, for a flood of dropped packets at an XDP zone: the first `rate` drops of a second are **recorded** (a 72-byte record each, the cost of a ring reservation); every other drop of that second is **suppressed**: still dropped, counted in `fwl_drop_stats`, and what it costs is the window check (one array lookup and the clock) and the tally, with no ring access; a record is **lost** only when `fd` has not drained the ring for about 3200 records, which at the default rate is half a minute of an `fd` that is not running. Nothing is sampled: which drops of a second are recorded is the first ones, so a flood from one source can use the budget of a quieter one within its second, and the next second starts even. § Verdict counters has what this costs per packet.

### Byte identity

A zone without the attribute (or with `off`) emits exactly what it did before the attribute existed: no map, no helper, every drop a plain `return TC_ACT_SHOT;` (`return XDP_DROP;` in an XDP block). Held over the corpus by comparing every emitted object's source with the previous compiler's. When XDP zones gained the attribute and the record its version 3, of the 1,982 corpus policies that compile (8,738 emitted sources, each as a bundle's and as the single object the BPF oracle runs), 1,963 emitted byte for byte what the compiler before it did; the 19 that changed are the `42_drop_events` policies whose endpoints zones record drops (44 sources: the helper's flags read and the version constant).

### `.pkt` additions

`expected.drop_events` is the complete list of records a packet wrote, each with every field: `zone`, `hook` (`xdp`, `tc_ingress`, `tc_egress`), `rule` (an index, or `default`), `family`, `proto`, `src`, `dst`, `src_port`, `dst_port`, `tcp_flags` (the set flags by name in the header's bit order, comma-separated: `"syn,ack"`; `""` for none and for a packet that is not TCP). `expected.drop_stats` is the complete set of `fwl_drop_stats` slots it moved (`{}` for a packet no rule dropped). Both are read by the plain run of the block's object, XDP or tc, so a case with `endpoints:`, `topology:` or `tunnel:` cannot carry them. A sequence's `advance` moves the window as it ages affinity entries.

### What the oracles prove, and what they do not

The interpreter models the record from the packet's fields (for an XDP block, as the NAT steps before the drop left them) and the window as a clock moved by `advance`; the BPF oracle reads the ring and the tally after each run, and resolves the zone through the compilation's own table. `fwl/tests/unit/test_drop_events.py` plants the defects (an object that records nothing, one naming the next rule, the wrong hook, the ports at the wrong offset, IPv6 addresses cut short, a window that never reopens, a record counted as suppressed, a model without the rate) and requires the corpus (`fwl/tests/corpus/42_drop_events`) to go red. A ring filling up (`lost`) is not reachable from one test run.

For XDP zones the corpus is `fwl/tests/corpus/54_zone_drop_events` (29 cases): a rule's drop, the default's, a table rule's, a rate-limited rule's (a sequence: allowed under its budget, recorded when it fires), IPv6 (and an IPv6 packet at an IPv4 policy's default), UDP, ICMP, every TCP flag, a VLAN-tagged packet, a drop below a `dnat`, a reply dropped after it was translated back, the rule index over `count` and `log` rules, the rate and its window; that an allowed packet, a `default allow`, a table miss, a frame that is not IP, a zone without the attribute, with `off`, and the other zone of a policy record nothing; and eight refusals. `fwl/tests/unit/test_zone_drop_events.py` plants the defects there (the ones above, and: an object that records on every packet whatever the verdict, flags read from the wrong byte or not at all, a helper blind to the VLAN tag, a model that ignores the translation) and requires red.

## Flow records: which connections pods make

A drop event says what a policy refused; a flow record says what it allowed. An endpoints zone declared with `flow_records` has its tc programs record each flow a rule or the zone's `default allow` admits, **once, as the flow opens**: the packet whose admission makes the flow's conntrack entry. A later packet of the flow, either way, reads `established` and never reaches the insert, so an established flow costs nothing: not a call, not a map access. The cost is per new flow, which is the cost model of the per-flow record (`flow.<field>`): the map operation is cheap, the allocation is not, and only a new flow allocates.

### Construct

```
endpoints pods { flow_records = on }                  # at most 100 records a second
endpoints pods { flow_records = 1000 flow_sample = 8 }  # one flow in 8, at most 1000 a second
endpoints pods { flow_records = off }                 # the default: nothing recorded
```

`on` is 100. A rate is records per second, 1 to 1000000; `flow_sample` is one flow in N, 1 (every flow, the default) to 1000000. Refused: any other value (`flow_records is on, off, or records per second ...`, `flow_sample is one flow in N ...`); `flow_sample` without `flow_records`; the attribute on a tunnel zone, whose admissions are its decapsulation's, and on a handoff zone; on a zone with a Tier 2 block, which has no rule for a record to name; on a zone none of whose blocks reads `conntrack(pkt).state`, which opens no flow; and two zones asking for two rates or two samples, because both are the node's (below).

### What is recorded

A flow is recorded where a block of the zone admits a packet of a NEW flow (an `allow` rule (a rate-limited one when it fires), a `redirect to <endpoints zone>` delivery, or the block's `default allow`), and that admission inserts the flow's forward 5-tuple into `conntrack` (`conntrack6` for IPv6, in a block that tracks IPv6). The insert is `BPF_NOEXIST`: the record rides on the insert making the entry, so it is made exactly once per flow and node. Not recorded: a packet of a tracked flow, forward or reply (`established`); an ICMP error about one (`related`); a TCP segment with no SYN for an untracked flow (`invalid`: admitted by a `default allow`, but no entry is made); a frame that is neither IPv4 nor IPv6; an IPv6 packet in a block that tracks no IPv6. A flow between two endpoints of one node is recorded once, by the block that admitted it (the sender's `@tc_ingress`): the receiver's `@tc_egress` reads it established, because conntrack is the node's one map.

The record is the packet as the rules saw it, read from the frame by the helper, after a Services translation, so a flow to a ClusterIP names the backend the rules judged. **The Service** is recorded beside it: in an object whose zone translates (`services`, `services6`), the helper looks the record's reply tuple up in the translation's reverse map (`fwl_svc_rev`, `fwl_svc6_rev`), and an entry there that is not a hairpin's gives the frontend the client addressed. One lookup per recorded flow, in a per-CPU key slot (`fwl_flow_key`), never on any other packet. A NodePort flow translated at the uplink is recorded at the backend's `@tc_egress` with the NodePort as its Service.

### The sample, the rate and the tally

**The sample first.** `flow_sample = N` keeps a flow whose tuple hashes to 0 modulo N (`flow_abi.sample_hash`): MurmurHash3's finaliser over 32-bit words (the source address's bytes as the frame carries them, four at a time, each read little-endian; the destination's likewise; `src_port << 16 | dst_port` (0 unless TCP or UDP and the transport header is there); the protocol number) from the seed `0x2F1E3D4C`. The hash is of the tuple, not of the node, so a flow sampled on one node is sampled on every node that sees it: both ends of a sampled connection between two nodes are recorded. A flow the sample leaves out is counted `unsampled` and spends nothing of the rate.

**Then the rate.** One window for the node (`fwl_flow_rl`, shared by every recording program), as for drop events: it opens at the first sampled flow after the last one closed, lasts a second, and holds the rate's records; a flow past them is admitted all the same and counted `suppressed`. The ring (`fwl_flow_events`) is 256 KiB, about 2500 records; a record it has no room for is counted `lost`. `fwl_flow_stats` (per-CPU) counts `recorded`, `suppressed`, `lost` and `unsampled`, so the four add up to every flow the recording zones opened: a new-connection rate whatever the sample and the rate.

### The record (v1)

`fwl/fwl/flow_abi.py` states the layout once, for the C the emitter writes and for every consumer (`include/f/flow_events.h` in `fd`). 96 bytes, little-endian:

| offset | field | |
|---|---|---|
| 0 | `magic` u32 | `0x46464C57` ("FFLW"); a consumer refuses any other |
| 4 | `version` u16 | 1 |
| 6 | `event_size` u16 | 96 |
| 8 | `timestamp_ns` u64 | `bpf_ktime_get_ns()` (CLOCK_MONOTONIC) |
| 16 | `zone_id` u32 | the zone's id (§ 6.8, `manifest.json` `zone_ids`) |
| 20 | `rule_index` u32 | the admitting rule's position in its block, every rule counted; `0xFFFFFFFF` for the default |
| 24 | `ifindex` u32 | the interface the program ran on |
| 28 | `hook` u8 | 1 `tc_ingress`, 2 `tc_egress` |
| 29 | `family` u8 | 4 or 6 |
| 30 | `proto` u8 | the IP protocol (the IPv6 next header) |
| 31 | `flags` u8 | bit 0: `svc` and `svc_port` hold the frontend |
| 32 | `src_port`, `dst_port` u16 | host order; 0 unless TCP or UDP (and an IPv4 packet's first fragment) |
| 36 | `src`, `dst` 16 bytes each | network order, an IPv4 address in the first four |
| 68 | `svc` 16 bytes | the frontend's address, network order |
| 84 | `svc_port` u16 | the frontend's port, host order |
| 88 | `policy_id` u32 | the first 32 bits of the SHA-256 of the policy text, as a drop event's |
| 92 | pad u32 | |

`(policy_id, zone_id, hook, rule_index)` names the admitting rule of one compilation, exactly as a drop event's names the dropping one, and `fd` names it from the running bundle only when the ids agree.

**The cost in code.** Each admitting insert becomes `if (insert == 0 && fwl_flow_sampled(ctx)) fwl_flow_event(ctx, rule);`. `fwl_flow_event` (the window, the ring, the Service lookup) and, with a sample, `fwl_flow_sampled` (the hash) are `__noinline`, one copy per object, called side by side from the insert so that the deepest chain of frames is the deeper of the two and not their sum: on the agent's widest dual-stack pods program, at the verifier's 512 bytes with `fwl_frag_note` beside it, `fwl_flow_event` takes 16 bytes and `fwl_flow_sampled` 4, and the program's own frame is unchanged (`agent/tests/test_stack_budget.py`).

### Byte identity

A zone without the attribute (or with `off`) emits exactly what it did before the attribute existed: no map, no helper, every insert a plain statement. A test holds `off` and absent to the same bytes and neither to any `fwl_flow` symbol.

### `.pkt` additions

`expected.flow_records` is the complete list of records a packet wrote, each with every field: `zone`, `hook`, `rule` (an index, or `default`), `family`, `proto`, `src`, `dst`, `src_port`, `dst_port`, `service` (`addr:port`, `[addr]:port`, or `""`). `expected.flow_stats` is the complete set of `fwl_flow_stats` slots it moved (`{}` for a packet that opened no flow). Both are read by the plain tc run, so a case with `endpoints:`, `topology:` or `tunnel:` cannot carry them. A sequence's `advance` moves the window.

### What the oracles prove, and what they do not

The interpreter models the record from the conntrack table's own insert (`ConntrackTable.create` says whether it made the entry), the packet's fields, the Services state the translation left, the sample's hash (`flow_abi.sample_hash`, written apart from the C) and the window as a clock moved by `advance`; the BPF oracle reads the ring and the tally after each run. `fwl/tests/corpus/50_flow_records` (39 cases) covers a rule's and the default's admission, established and reply packets, a drop, an invalid segment, both hooks, IPv6 (and an IPv6 packet in a block that tracks none), UDP, ICMP, a rate-limited allow, a split block, a non-IP frame, Services (TCP, UDP, IPv6, and a direct flow to a backend that names none), the sample both ways and before the rate, the rate, and twelve refusals. `fwl/tests/unit/test_flow_records.py` plants the defects (an object or a model that records nothing, one recording every admitted packet rather than every opened flow, the next rule named (both oracles), another policy id, a window that never reopens, a record counted as suppressed, a model or an object without the rate, without the sample, with another seed or the ports' word in the wrong order, without the Service, the reverse key's ports swapped, the wrong hook, the ports at the wrong offset, IPv6 addresses cut short) and requires the corpus to go red; it also compiles the C hash for the host and holds it to the Python. A ring filling up (`lost`) is not reachable from one test run.

## Verdict counters: what each zone allowed and dropped

*Since 0.16.*

A `count` rule counts what its condition matches; nothing in a policy counted what the policy as a whole did with the traffic, so "how much did this zone let through, and how much did it drop" was answered with the kernel's interface counters, which count what arrived and say nothing of what became of it. A zone declared with `stats = on` has its program count the packets and bytes of every verdict it returns.

### Construct

```
zone wan = [wan0] { stats = on }          # an XDP zone
endpoints pods { stats = on }             # both of an endpoints zone's programs
zone lan = [lan0] { stats = off }         # the default: nothing counted
```

Refused: any other value (`stats is on or off`); `stats` on a `zone` with no `@xdp` block; and on a handoff zone or an L3 device's (§ L3 devices). A Tier 2 block counts as a rule sequence does: a verdict needs no rule to name.

### What is counted

Every packet the program returns a verdict for, once, by what it returned:

| row | the program returned | |
|---|---|---|
| `pass` | `XDP_PASS`, `TC_ACT_OK` | handed on to the stack: the box's own traffic at an XDP zone, a pod's admitted packet at its veth |
| `drop` | `XDP_DROP`, `TC_ACT_SHOT` | |
| `redirect` | `XDP_REDIRECT`, `TC_ACT_REDIRECT` | sent on to another interface without the stack: `redirect to <zone>`, a delivery to an endpoint |
| `other` | anything else | nothing the language returns today (`XDP_ABORTED`, `XDP_TX`); counted so the rows add up to every packet the program saw |

Each row is packets and bytes. The bytes are the frame's as the hook's context gives its length: at XDP the bytes between the data pointers (the Ethernet frame as the wire carried it, a VLAN tag included, no FCS), at tc the skb's length (the same frame as the stack holds it).

The count is of what the **program** returned, whatever decided it: a rule, the default, the frame leaving before the rules because it is not IP, a NAT or routing refusal, the source check, a Service with no backend. So the rows are the denominator the others are numerators of: `drop` is at least the drop events' `recorded + suppressed + lost` of that zone, and the difference is the drops no rule made. What a consumer calls "allowed" is `pass + redirect`.

### The map and the code

`fwl/fwl/verdict_abi.py` states the layout once. `fwl_verdicts` is a per-CPU array of four rows, each `{ __u64 packets; __u64 bytes; }` (16 bytes, little-endian), zone-private like `fwl_counters`: `fwl_verdicts_<zone>` in a bundle, `fwl_verdicts_<zone>_<hook>` for each of an endpoints zone's two programs, whose packets are different packets. Its lifetime is the policy's: a reload starts it again, as it starts the zone counters, so a consumer computing a rate must take a counter that went down as a restart and not as a negative rate.

The program is not rewritten rule by rule. Its body becomes an inlined function and the program proper runs it and counts what it returned:

```c
static __always_inline int fwl_prog_body(struct xdp_md *ctx) { ... }

SEC("xdp")
int fwl_prog(struct xdp_md *ctx) {
  int r = fwl_prog_body(ctx);
  fwl_verdict_count(ctx, r);
  return r;
}
```

so every exit is counted, the ones in helpers and the prelude's included, by one lookup and two additions on a row the CPU owns: no atomic, no shared cache line. The frame's length at XDP is asked of the kernel (`bpf_xdp_get_buff_len`) and not computed from the data pointers: subtracting packet pointers needs a loader that may leak pointers, which no emitted program required before, and a compiler free to fold the subtraction into the addition would turn it into arithmetic on the packet's end, which the verifier refuses. The counting adds 4 to 8 bytes to the program's stack (the lookup's key). Each stage of a tail-call pipeline (§ 6.6) is wrapped the same way: a tail call that is taken never returns, so a stage that hands the packet on counts nothing and the stage that returns the verdict counts it once. The XDP NodePort object (§ XDP NodePort) is built from a zone's `@tc_ingress` text without the wrapper and has its own tally.

The manifest names the map on the program's entry (`"verdicts": "fwl_verdicts_wan"`), and an XDP zone's `drop_events` rate beside it, only where the zone asks: every other manifest is the one it was.

### Byte identity, and why it is not always on

A zone without the attribute (or with `off`) emits exactly what it did before the attribute existed: no map, no helper, the program under its own name. Always-on was considered and not chosen. Measured (below), the counters cost about a nanosecond a packet on a development machine, inside the benchmark's own noise. But the datapath's headline figure, 98.7% of 10 GbE line rate at IMIX on a small ARM board ([performance.md](performance.md#firewall)), was measured without them and there was no board and no NIC to measure it again with them; always-on would also have changed the object of every existing policy, the endpoints zones' widest programs at the verifier's 512 bytes of stack among them. So the default costs nothing by construction, and turning them on is one word per zone.

### What it costs

Measured with `fwl/fwl/tools/zone_cost.py`: one `@xdp` program in five configurations, run with `BPF_PROG_TEST_RUN`; the figures and what they are a share of are in [performance.md](performance.md#what-the-verdict-counters-and-drop-events-cost-a-firewall-zone).

### Per-rule hit counts

Not this. A verdict counter says what the zone did; which **rule** did it is `count <name>` beside the rule (free to place, and already served by `show counters`), or, for drops, the drop events' rule index, which is a sample past the rate. Counting every rule automatically would be a second per-CPU array of one row per rule and the default, and an increment at each rule's terminal `return`: the emitter already rewrites exactly those returns for drop events (`_record_drops`), `rulemeta` already gives every rule its index, and `fd`'s rule table (`rules`, opcode 13) is where the counts would be joined to the rule text. What it would cost is one more lookup and add per packet on the matching rule's path (about what the verdict counters cost), and a decision this change does not make: whether a rule that is rate-limited or non-terminal (`count`, `log`, a NAT rewrite) counts matches or firings.

### `.pkt` additions

`expected.verdict_stats` is the complete set of rows a packet moved, each `{packets: n, bytes: n}`, by `pass`, `drop`, `redirect`, `other`; `{}` for a zone that does not count. Read by the plain run of the block's object, as drop events are, and by the topology oracle (§ 6.3), because a redirect is only carried out, and so only counted as one, in a network; a case with `endpoints:` or `tunnel:` cannot carry it.

### What the oracles prove, and what they do not

The interpreter says which row from the verdict it reached (after the routing's, with a topology) and the bytes from the case's frame; the BPF oracle reads the object's map before and after each run, in a topology after the run that returns the verdict and before the one that transmits. `fwl/tests/corpus/55_verdict_stats` (23 cases) covers a pass, a rule's and the default's drop, a redirect carried out in a network (and one the routing refused, counted as the drop it became, and one left to the stack, counted as a pass), a frame that leaves before the rules, IPv6, a VLAN tag's bytes, a Tier 2 block, a split block (the verdict from its last stage and from an early one), a rate limit's sequence, both hooks of an endpoints zone, a source-check drop, a zone that counts beside one recording drops, zones without the attribute, and three refusals. `fwl/tests/unit/test_verdict_stats.py` plants the defects (an object or a model that counts nothing, the next row, a packet counted twice, bytes one short or never counted, pass and drop swapped, a redirect not known as one, a pipeline counting at a stage that hands on) and requires red. Not reachable from a test run: two CPUs counting at once (the rows are per-CPU by construction), and `other`.

## Layer 7: names, decided once per flow by f-l7

*Design: `f.planning/LAYER7_REDESIGN.md`.*

A rule that reads a `tls.*` or `http.*` field (an **L7 rule**) is decided once per connection, by the userspace daemon f-l7, on the connection's opening bytes. The datapath never parses them: for a connection an L7 rule could apply to, the zone's `@xdp` program passes the handshake, holds the client's first data segments (the **park**, `fwl/fwl/l7park.py`), copies them to f-l7 and drops them; f-l7 reads the name, decides, writes the verdict into the connection's conntrack entry, and on allow sends the held bytes on itself. Every later segment meets the decision in conntrack. The guide is `docs/fwl/11-layer7.md`.

### Fields and operators

| field | type | value |
|---|---|---|
| `tls.present` | bool | a well-formed TLS ClientHello opened the connection (TCP) or its Initials (QUIC) |
| `tls.sni` | name | the ClientHello's first `host_name` server name, normalised as `fqdn` entries are (lowercase, no trailing dot, labels of 1 to 63 of `[a-z0-9_-]`, at most 253 bytes); absent if none, not a valid name, or an IP literal |
| `tls.alpn` | list of strings | the offered ALPN protocols (the first 32) |
| `tls.ech` | `present`, `none` | an `encrypted_client_hello` extension was offered (real or GREASE) |
| `quic.version` | `v1`, `v2`, `other` | the version of a QUIC flow's first long header: 1 (`0x00000001`) or 2 (`0x6b3343cf`), which f-l7 reads, or another, whose ClientHello it cannot read; absent for a flow whose first datagram is no long header (TCP, a short header, not QUIC) |
| `http.present` | bool | the connection opened with an HTTP/1.0 or 1.1 request line |
| `http.host` | name | the host the first request names, its port removed, normalised: the authority of an absolute-form target (`GET http://a.example/ HTTP/1.1`), else the first `Host`; absent if neither or not a name |

On a name: `==`, `!=`, `ends_with "<suffix>"` (the suffix starts with a dot, so the match is by whole labels), `in <table>` with a `kind = fqdn` table (an entry covers a name by the name itself, `*.` and a proper suffix of it, or `*`). On `tls.alpn`: `contains "<protocol>"`. On `tls.ech`: `==` and `!=` with `present` or `none`. On `quic.version`: `==` and `!=` with `v1`, `v2` or `other`; a rule on it holds UDP alone (`pkt.proto == tcp` beside it, or `http.*`, is refused). The bools are read bare: `tls.present`, `not http.present`. A literal name is normalised as the field is, and one that is not a valid name is refused. An absent field makes every comparison on it false, `!=` included; `not` negates the comparison's result.

**An absolute-form request target.** A server that gets `GET http://a.example/ HTTP/1.1` takes the host from the target and ignores `Host` (RFC 9112 § 3.2.2), so `http.host` is the target's authority, with or without a `Host` beside it. A request whose `Host` names another host than its target (ports aside, letter case and one trailing dot ignored) has no `http.host` and no `http.present`: one server routes it by the target and another, or a proxy on the way, by the `Host`, and no conforming client sends it (RFC 9112 § 3.2 says the `Host` is the target's authority). Judging one of the two names would let a client show f an allowed name and the server another; judging both would make a rule's meaning depend on which name it is asked about. Unreadable, the request goes where every malformed opening goes: an allow-list drops it, and a block that lists names to drop says what to do with a request it cannot read, as for any other, with `drop if pkt.dst_port == 80 and not http.present`. A target with userinfo (`http://a.example@b.example/`, which RFC 9110 § 4.2.4 forbids) is unreadable the same way. `CONNECT`'s authority-form target is not read.

Of QUIC, `quic.version` is read besides the ClientHello, whose fields are `tls.*` as on TCP (§ "QUIC" below); another `quic.*` field is refused. `drop if pkt.dst_port == 443 and quic.version == other` above the rules by name refuses the QUIC versions whose names f-l7 cannot read, which a rule by name alone lets through (decided at the flow's first datagram, as any flow with no ClientHello is). `http.path`, `http.method` and every other header and response field are refused, naming `proxy to`: they are per request, a keep-alive connection carries many, and f decides once per connection.

`l7` (a bare word in a rule; still a name everywhere else) is true for a packet of a connection the block holds: the block's hold predicate. `allow if conntrack(pkt).state in [established, related] and not l7` is an established shortcut that leaves held connections to their decision; without `and not l7` such a shortcut above the L7 rules is refused (rule 9). `l7` in a block without L7 rules is refused.

### The rules the analyzer applies

`fwl/fwl/l7_rules.py`; each refusal names the rule and says what to write.

1. **Flow scope is inferred.** An L7 rule's condition is the conjunction of a packet part (conjuncts over addresses, ports, protocol, `pkt.zone` and fed tables of those) and Layer 7 conjuncts (any `and`, `or`, `not` over L7 fields). An `or` or `not` mixing the two is refused. The packet parts of a block's L7 rules, each with the protocols it holds where it names none (TCP and UDP for a rule on `tls.*` in an `@xdp` block, TCP otherwise), joined by `or`, are the block's **hold predicate**.
2. **No flow state, no L7 field.** Refused in the `@tc_egress` block of an endpoints zone that also holds at its `@tc_ingress`, or that says `proxy to` (§ "The box's own connections: the park at `@tc_egress`" below: elsewhere a `@tc_egress` block holds what the box's own sockets send, and nothing it forwards), in the `@tc_ingress` block of an endpoints zone that is a tunnel's, an L3 device's (a handoff's among them, § L3 devices), an uplink that masquerades, one with `snat_remote` or one accelerated in XDP (each with its reason: what such a zone does to a packet after its rules, a re-injected segment would not meet; § "Endpoints zones" below), in a `def` body and in a shared helper. Every `@xdp` block has conntrack, and so has every tc block.
3. **Per-packet and per-flow do not mix.** A TCP flag, `pkt.ttl`, `pkt.vlan_*`, an ICMP field, `flow.ttl`, `conntrack(pkt).state`, `count(...)` and `limited by rate_limit` are refused in an L7 rule.
4. **L7 rules name their ports.** The packet part bounds `pkt.dst_port` with `==`, a list, a range or a `port` table; otherwise the error says how many TCP ports the rule would hold. A protocol named is `pkt.proto == tcp` or `pkt.proto == udp` (QUIC: `tls.*` alone); another is refused.
5. **What follows the first L7 rule is decided by f-l7 for a held connection.** The rules from the first L7 rule on, and the default, must be `allow`, `drop`, `reject` or `redirect`, without a rate limit, on what f-l7 can read from the connection's tuple: the protocol, the ports, the addresses (literals, prefixes, fed tables of kinds `cidr4`, `cidr6`, `ipv4`, `ipv6`, `port`, read with `in`: a `value = ident` one by its keys, f-l7 reading no identity), `pkt.zone`, at a `@tc_egress` park `pkt.cgroup in` a cgroup table (which the park reads for f-l7, § `pkt.cgroup`), and L7 fields. Anything else is refused with "move it above line N" (and, between two L7 rules, "or below the last"); after the last L7 rule, rule 10 says what else may stand. Rules above the first L7 rule decide every packet, held or not. At most 253 rules from the first L7 rule on, the default included (`l7_rule` is a byte).
6. **The cliff is visible.** `fwl compile` prints, per zone that holds connections, the held protocol and ports by rule, the rules f-l7 decides and the fail mode (`fwl/fwl/l7ruleset.py` `report`).
7. **Warnings.** A zone whose `tls.sni` rules hold TCP alone (`pkt.proto == tcp`) and that may pass UDP/443: QUIC reaches those names uninspected; leave the protocol out, or `drop if pkt.proto == udp and pkt.dst_port == 443`. A forwarding L7 rule on `tls.sni` with no `observe dns_responses` in the unit (Encrypted Client Hello hides the real name).
8. **Rewrites come before L7 rules.** `masquerade`, `snat` and `dnat` after the first L7 rule are refused: the park copies the frame as the block's rewrites left it, and f-l7 never translates.
9. **No established shortcut past a decision.** The park passes a held connection's handshake and holds its first data segments, which conntrack already calls established, as it does every later segment. An `allow` or `redirect` above the first L7 rule that tests `conntrack(pkt).state` and may match a held connection's established packets would forward them before f-l7 decides, and a connection f-l7 denied would get through all the same; it is refused, naming its line and the first L7 rule's, and saying to add `and not l7`. Whether the rule may match is read three-valued over a held packet (TCP, or UDP where the block holds QUIC, to one of the ports the block holds, established, `l7` true): a rule the protocol, the destination port, the state or `not l7` rules out is accepted (`... and pkt.proto == udp`, `... and pkt.dst_port == 22` where the block holds 443, `conntrack(pkt).state == related`), and every other test (an address, a table, ports held by a `port` table) is taken to be possibly true. So `conntrack(pkt).state != new` and `in [new, established]` are refused like `in [established, related]`. A rule that does not test the state at all forwards the connection's handshake too, so it is never held, and is not this rule's. Through 0.17 this was a warning: the check is the compiler's (`fwl check`, `fwl compile`, and so `reload`, `commit` and the console's apply), and a bundle compiled before it loads and boots as it did, since `fwd` loads a compiled bundle without compiling it again. The next compile of a policy with such a shortcut is refused until it carries `and not l7`; the running policy stays until then.
10. **After the last L7 rule, what the datapath reads (the datapath tail).** *Since 0.18.* The rules after the block's last L7 rule (its tail) may read, beside what rule 5 allows, what only the datapath reads: `pkt.endpoint`, an identity by `ident(...)`, a policy table pair, a table with no `source` (one a `remember` fills), `geoip(...)`. They are still `allow`, `drop`, `reject` or `redirect` without a rate limit, and still read nothing that differs between the packets of one connection (rule 3's list: refused as "per-packet and per-flow do not mix"). Such a tail is decided once per connection like the rest, by the park's reading of it rather than f-l7's (§ "The datapath tail" below). A zone with one fails closed: `l7_unavailable = bypass` is refused beside it, since a connection forwarded uninspected would pass what only the datapath reads unread.

### Zone attributes

```fwl
zone lan = [lan0] { l7_unavailable = bypass l7_names = all }
zone wan = [wan0]

@xdp(lan)
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
drop if pkt.proto == udp and pkt.dst_port == 443
redirect to wan
```

An endpoints zone takes the same two attributes on its declaration (`endpoints pods { l7_unavailable = bypass }`).

`l7_unavailable = closed | bypass` (default `closed`): what a held connection's data meets while f-l7's heartbeat is older than a second. `closed` drops it (and counts `unavailable_drop`) and resets both ends (§ "The tc companion" below); `bypass` turns the connection ALLOW and forwards it uninspected. A forwarded connection needs an action, so `bypass` is accepted only where the rules from the first L7 rule on, and the default, forward one way (`allow`, or `redirect to` one zone); with several the error lists them, and with none a bypassed connection is denied by the default. `l7_names = drops | all` (default `drops`): whether f-l7 records the name of a connection it allows as well as of one it drops (f-l7 sends `fwd` a drop event, hook `l7`, for every connection it refuses, with the name). With `all`, each allowed connection's name is a flow record: `fwd` keeps it with the datapath's flow records (control opcode 30, `flows`) as hook `l7`, with the rule f-l7 decided by (its index in the block, as a drop event names it), the client's tuple as it sent it and `name`, and the opcode's `enabled` is true for such a bundle. f-l7 sends at most 100 of them a second per zone (`f-l7 --names-per-s`; a token bucket per zone, as many at once), and counts the rest (`names_suppressed`); the names of denied connections are drops and never held back.

### What the datapath does with a held connection

At the first L7 rule's place among the block's rules, after every rewrite, a packet the hold predicate matches meets the park (§ Conntrack, "The value's other half"; `fwl/fwl/l7park.py`). A segment the park lets through then never reaches the rules after it:

- a segment of a connection f-l7 allowed is forwarded by the action of the rule f-l7 decided it by (`l7_rule`, the index in the zone's ruleset, below, and the rule's tag beside it): the compiled program is a `switch` over the pair, with a case for the fail mode's bypass, and drops a segment whose pair is none of its cases (`rule_moved`: a reload moved or took out its rule, "A decided flow across a reload" below);
- a segment of a connection nobody has decided (the handshake, a pending connection's ACK, a connection from before the park) takes the rules from the first L7 rule on with every L7 rule that drops left out and every L7 rule that forwards reduced to its packet part: the handshake goes the first way the connection could be allowed. Route by destination address where the rules forward more than one way (`redirect to dmz if pkt.dst_ip in dmz_nets and ...`), so that way is the right one.

A packet the hold predicate does not match takes the rules after the park as written, with every L7 rule false: a connection the block does not hold has no Layer 7 facts, and its L7 rules' packet parts are false for it anyway.

**A verdict is one connection's.** A SYN makes the connection's entry PENDING, its `l7_base` the client's ISN + 1, whatever the entry held before (`syn`). On an entry f-l7 allowed, only the allowed connection's own SYN again, a retransmission (its sequence number is the one the entry was held from, and neither end's FIN nor a RST is marked), is that connection's: it passes and the entry stays allowed (`syn_live`; the server answers it with a challenge ACK). Any other SYN there starts a connection of its own and is held and decided by its own bytes, whatever the entry's close marks say (`syn_reheld`, counted instead of `syn`): a client that opens its next connection from the same port finds the last one's entry still there, and its marks can read open when the connection is over, a mark lost (below, "The state byte") or reset by a NAT anchor on the same key (a `masquerade` before the park: the anchor starts again on a SYN, § Conntrack). Through 0.18.0 a SYN on an allowed entry that did not read closed was given the old connection's verdict, unread: behind a `masquerade` at a gateway every reused tuple's next connection was, whatever its name; at a pod's veth on GKE about one connection in a hundred thousand, its entry left reading open. `fwl_l7_terminate` and `fwl_l7_term_wire` read a SYN on an allowed entry the same way. A QUIC connection has no such SYN: a new connection on an allowed tuple begins with an Initial, which is copied to f-l7 and decided by its own ClientHello (the guard, below).

**A held connection whose entry is gone is an orphan, never passed unread.** A TCP segment without SYN that the hold predicate matches and that has no entry is a connection the park lost (reaped or evicted while held, or deleted by `fwd`'s collector) or one from before it: one with data is dropped (`orphan`), one without passes. Where a rewrite comes before the park in the block (a `masquerade`, `snat` or port forward), the rewrite makes the flow's anchor on any segment, so the park meets an entry with no L7 state that the segment itself made. The rewrite tells the park so, in the same run of the program on the same CPU (`fwl_l7_anchored`, through the park's per-CPU scratch): it made the anchor for this segment, or found it as one other segment without SYN left it (one packet, not `opening`, § Conntrack, "The state byte": the same lost flow's segment on another CPU a moment before, whose park had yet to refuse it), and the segment has no SYN either. Such an entry is an orphan too: the segment is dropped, with or without data, and the entry is DENY from then on (`l7_rule` none), so that its next segments, which the anchor counts, and the server's answers are dropped as a denied connection's (`deny_drop`, `reply_deny_drop`) until a SYN holds a new connection on the tuple. An entry with no L7 state that has counted more packets, or that a SYN made, is a connection from before the park, and goes on unheld (`untracked`). The park reads the entry's count and marks itself only where the rewrite said nothing (its condition left the segment alone): read there, after the segment's own rewrite counted on it, another CPU's segment of the flow, or a store landing late on the anchor ("Conntrack entries are changed in place", below), could have made a fresh orphan's anchor read as a flow from before the park. Through 0.18.1 the orphan behind a rewrite went on as `untracked`, its bytes unread; through 64bec477 one whose anchor another CPU's segment counted on, or a late store counted on or marked `opening`, between the rewrite and the park did (`TestTranslations` in fwl/tests/unit/test_l7_park.py injects each before the park's read). `fwd`'s collector reads each idle entry again just before deleting it, and keeps one a new connection on the tuple has used since its walk read it. Between that read and the delete the datapath may still use the entry (a held connection's hello copied, its verdict written, a new connection's SYN); the delete then takes a live entry, and the flow's next segments are this paragraph's: an orphan, dropped, never passed unread, whatever L7 state the entry had (a held, allowed or denied connection's is lost so; a QUIC flow's next datagram makes a new entry PENDING and is read). Putting a deleted entry back would be no remedy: it would write an older state over whatever the datapath wrote meanwhile.

**A verdict is written into its own connection's entry, never a newer one's.** f-l7 writes a verdict only into the entry of the connection it decided (the same `l7_base`) while that is PENDING, or allowed and decided again, and never over a newer connection's or a denied entry. A client that gives up a held connection and opens another from the same port makes the entry PENDING again with the new connection's base while f-l7 may be deciding the old one, so for a TCP flow the check and the write are made one: f-l7 reads the entry, and if it is the decided connection's, takes it out of the map (BPF_MAP_LOOKUP_AND_DELETE_ELEM), decides on what it took, and puts an entry back only where the key has none (BPF_NOEXIST): the verdict, or what it took if that is another connection's after all (an entry with no L7 state, an anchor the park had yet to refuse as an orphan, goes back refused). The park, for its part, asks before it lets a new connection's SYN on whether the entry is that connection's, under the same lock: it makes a new entry for the SYN with the map's own update (BPF_NOEXIST), which makes one only where f-l7 has the entry out, and otherwise reads the entry there, which must be PENDING from the SYN's own base. The take, the put and that update are each made under the lock of the key's bucket, so a SYN written before the take is what f-l7 decides on (another base: put back as it was), one written after the put finds its own state there, and one in between finds no entry and makes the new connection's, which f-l7 then does not write over; where its stores went into the entry f-l7 had already taken and f-l7 put an older connection's decided state back, the SYN is dropped (`syn_raced`) and the client sends it again. While f-l7 has the entry out, for the microseconds between two system calls, the flow's segments are a lost flow's (above), dropped; a held connection waiting for its verdict sends few. Behind a rewrite such a segment makes an anchor, which the park refuses as an orphan: f-l7's put takes that anchor out again and puts the verdict in its place (an anchor with no base that a segment without SYN made, never a new connection's entry, which its SYN made PENDING from its own base), so the segment costs a retransmission, not the connection. Through 0.18.2 f-l7 read the entry, checked it and wrote it back (BPF_EXIST), and a new connection's SYN between the read and the write was given the old connection's verdict: its SYN-ACK ended the old guard and its bytes went on unread. On a test bench (`TestVerdictsAcrossCpus` in fwl/tests/unit/test_l7_park.py, one CPU sending new connections' SYNs on one tuple and another writing verdicts into its entry, each as fast as it goes), 42,333 of 1,000,000 new connections were left so; with the new write and without the park's second update, 5; with both, none, and 276 SYNs dropped as `syn_raced`. A record of a stall release (`l7_released`) is written the same way.

**Conntrack entries are changed in place.** `conntrack` and `conntrack6` are preallocated hash maps, and the kernel hands an element it takes out of one (a delete, or an update that puts a value whole over an existing key) to the next update that needs an element, for any key, without waiting for programs on other CPUs that looked the element up a moment before: their stores through that pointer then land in another connection's entry (fwl's bench shows it across two CPUs). The park therefore never deletes an entry and never puts one whole over another: it writes entries field by field in place, makes new ones with BPF_NOEXIST, and asks a SYN's entry as above. What every datapath store does if it lands late in another connection's entry: the time stamp, the packet count and the close and `opening` marks move that entry toward reaped or refused (a fresh orphan's anchor is told to the park by the rewrite that made it, above, and not read off its count and marks); a SYN's new state, an orphan's refusal and a terminated flow's state hold it (PENDING, DENY, TERMINATE); the copy counts bring it nearer its cap, which drops; the guard ended while f-l7 is gone, and the fail mode's bypass, are what that connection's own next segment does then. A server's acknowledgment past the guard ends it by a compare-and-swap of the entry's 64 bits from `state` on (`fwl_l7_guard_end`), made only where the reverse key's entry is still the element the check looked up after it read them, and undone where it no longer is just after the swap: through 64bec477 the check stored `l7_guard = 0` through the pointer its lookup gave it, and an element the map gave another connection's entry in between had that connection's guard ended, another hello's, whose client could then send other bytes in place of the decided ones (`TestAGuardAndAnElementGivenOn`, the check paused after its lookup while user space writes two entries whole on another CPU: C2's guard ended through 64bec477, never now). What is left: the element changes hands between the check's second lookup and the swap, or between the swap and its third lookup, and the other entry's 64 bits are this one's to the bit (the same marks, guard length, copies, rule and tag); then its guard is ended for the nanoseconds until the swap is undone, which matters only if its client's bytes reach the server in that moment and before f-l7's own copy of the decided ones, sent as the verdict is written. A reset of the marks (`v->state = 0x81`) would clear a closed allowed connection's close marks; it also sets `opening`, which no allowed connection's entry reads (its hello ended it), and an allowed entry that reads `opening` is never the allowed connection's own SYN again (`syn_live`): a SYN there is held. Elements are still taken out by `fwd` (the collector's deletes) and f-l7 (its TCP verdict and stall-release writes, its QUIC verdict writes, and a reload's relabel where `fwd` handed f-l7 no relabel program, "A decided flow across a reload"): a late store there needs a program interrupted for the microseconds of two system calls between its lookup and its store. A QUIC flow's verdict is read, checked and written back as before: a new QUIC connection on the tuple begins with an Initial, which the park copies to f-l7 whatever the entry says (the guard, below).

### QUIC: a connection's Initials, held and read

*Since 0.18. Design: `f.planning/LAYER7_REDESIGN.md` § 4.* A rule on `tls.*` that names no protocol, in an `@xdp` block or an endpoints zone's `@tc_ingress` (Kubernetes pods, since the second QUIC milestone), holds UDP to its ports as well as TCP: TLS in QUIC (HTTP/3) is decided by the same rules as TLS on TCP. `pkt.proto == tcp` holds TCP alone, and `pkt.proto == udp` QUIC alone (with `tls.*` fields only: `http.*` is HTTP/1 on TCP and refused beside it). f-l7 reads a QUIC client's ClientHello the way the server does, with keys anyone can derive and nothing else: the Initial keys come from the Destination Connection ID of the client's first Initial and a salt each QUIC version publishes (RFC 9001 § 5.2; RFC 9369 § 3.3 for version 2), header protection comes off with AES-128 over a 16-byte sample, the payload opens with AES-128-GCM, and the CRYPTO frames are placed by offset into one stream, which carries the ClientHello as a bare handshake message, parsed by the TLS parser of TCP flows. Nothing is terminated or decrypted beyond what QUIC leaves readable on purpose. The cryptography is the system's libcrypto (OpenSSL), which f-l7 loads before its seccomp filter.

**At the park** (`fwl/fwl/l7park.py`, `fwl_l7_park_udp`). There is no handshake to pass: the first datagram of a held UDP flow the park meets makes its conntrack entry PENDING (the entry made, counted `udp_new`, or one with no L7 state taken over: a flow from before the park is held from its next datagram, where a TCP one passes undecided) with `l7_base` a stamp of the time, and is copied to f-l7 and dropped; so is each datagram after it while the flow is pending, at most 4 (`l7_abi.COPIES_UDP`, then `copy_cap`). A QUIC flow has no handshake of its own for the link it leaves by to be learnt from, as a TCP flow's ACK is (§ "f-l7 and fwd", "On the link the datapath forwarded the flow by"), so a held datagram learns it itself (`fwl_l7_hold`): it goes on through the block's rules as the flow's own would (the rules for a pending flow, or the decided rule's action for a guarded one), the program's end records the link they sent it by in `fwl_l7_hop`, then puts its copy in the ring (so f-l7 never reads the record before it is written), and then drops it, whatever the rules did. The rules therefore count, log and rate-limit a held datagram once, as the one packet it is: what f-l7 sends of it later meets no `@xdp` program. The copy event says the protocol (`proto`, the former padding at offset 36). After f-l7's ALLOW a datagram passes, forwarded by the rule f-l7 decided by, as a TCP segment is, except one whose first packet is a QUIC long header that is not a version 1 or 2 0-RTT or Handshake packet (an Initial, or another version's): that one is still copied to f-l7 and dropped (`guard_copy`), for the guard below. A DENY drops the flow's datagrams and the server's (`deny_drop`, `reply_deny_drop`). With f-l7 gone a pending flow's datagram is dropped (`unavailable_drop`; QUIC has no reset a box could send, so the client waits out its own timeout) or the flow is allowed uninspected (`bypass`); a guarded datagram is dropped or passed the same way. A bundle whose `@xdp` blocks hold no UDP has the UDP code compiled out (`FWL_L7_UDP`), and its server-facing check costs a datagram nothing.

**At f-l7** (`src/l7/quic.cc`, `src/l7/daemon_quic.cc`). The datagrams of a pending flow are read one by one (`quic::InitialReader`): the first Initial names the connection (its DCID and version), each byte of the CRYPTO stream is kept from the first frame that brought it, Initials whose frames are split and shuffled (Chrome's chaos protection) and arrive in any order are placed where they belong, and coalesced packets are walked past. As soon as the stream is a whole ClientHello, or cannot become one, the zone's rules decide, with `tls.present`, `tls.sni`, `tls.alpn` and `tls.ech` from it; a flow whose first datagram is no QUIC Initial of version 1 or 2 (another version, a short header packet, not QUIC) is decided at once with its fields absent, as a TCP flow that is neither TLS nor HTTP is. The verdict is written before anything is sent. Allowed: the held datagrams go to the server as they came, the TTL or hop limit one less and the checksums made again, the way a TCP flow's bytes go (§ "f-l7 and fwd"): as a frame on the link the rules sent the datagram by, or into the port it came in by where the kernel forwards the flow (so `ip rule iif` and netfilter's NAT apply to it as to the rest of the flow), else through the raw socket on the interface the park's FIB lookup named; a datagram whose CRYPTO bytes disagree with the ones read, or an Initial of the connection that does not open, is never sent (`quic_unsent`). Denied: the verdict, a drop event with the name (protocol `udp`, as are the flow records of allowed names and the flows `show l7 flows` lists), and nothing sent. Five seconds after the first datagram a connection is decided by what came. The per-client and global caps are TCP's: a flow over one is denied at once (its entry DENY). Counters: `quic_flows`, `quic_sent`, `quic_guard_sent`, `quic_guard_dropped`, `quic_unsent`, besides `allowed`, `denied`, `absent`, `deadline` and the caps.

**The guard does not end.** A QUIC server tells connections apart by their connection IDs, not by the tuple: a client may open a second connection on a tuple f-l7 allowed, with another DCID and another name, and every packet of the tuple passed at full speed would let it reach the server undecided. Measured on the gateway bench with the guard taken out: a second connection from the same port to a denied name connected and the server read its hello, every time. So every Initial (and every other version's long header) on an allowed QUIC flow goes to f-l7, while the flow lives, and is checked: one of the decided connection, by its DCID or by the server's (which the client takes after the server's first answer, while its Initial keys stay the first DCID's, so the connection's keys open it) whose CRYPTO bytes agree with the ones decided, is sent on (`quic_guard_sent`); one that disagrees is dropped (`quic_unsent`); another connection's (another DCID the connection's keys do not open: a new connection, or the client's Initial after a server's Retry, which carries the Retry's connection ID and is protected with keys of that) is read and decided for itself, its datagrams sent on or dropped by that decision (`quic_guard_dropped`), the tuple's entry left as the first connection's. At most 4 connections are decided on one tuple. An honest client sends Initials only during its handshake, a few datagrams, so the guard costs a handshake one or two trips through f-l7 and nothing after it. f-l7 keeps a decided flow 10 seconds (`Limits::retain_ns`); a guarded Initial after that, or after f-l7 restarted, starts a connection of its own, decided by its own hello. This is the QUIC form of the overlap guard of TCP (§ "What the datapath does with a held connection"): a retransmission of the decided connection with other bytes, which would reach the server first if the re-injected Initial were lost after the box or slower than the client's next one, is dropped, not replaced; QUIC's own loss recovery then resends the data the server lacks (a client's probe timeout resends every unacknowledged CRYPTO byte, not only the first, so there is no stall release for QUIC either).

**Retry and migration.** After a server's Retry the client's next Initial carries the Retry's connection ID and a token and is protected with keys of that ID: f-l7 derives keys from each new connection's own DCID, reads it and decides it as above (the gateway test: the connection completes through an aioquic server that sends a Retry to every connection). Connection migration moves a connection to a new tuple with no Initial on it: the new path is a flow of its own whose first datagram is a short header packet, decided at once with its fields absent, by what the policy says of those. A rule allow-listing by name cuts migration; a deny-list does not.

**Costs, measured** (Linux 6.12, the gateway's `@xdp(lan)` with one rule by name, `BPF_PROG_TEST_RUN`, median of 7 runs of a million packets on one core): a block holding QUIC verifies 15,145 instructions against 7,858 holding TCP alone (6,629 before this release), its stack is 320 bytes on 6.6 and 240 on 6.12 (288 and 224 holding TCP alone), maps unchanged (13); a datagram of another UDP flow costs 34 ns against 26 (the server-facing check's lookup, in a bundle that holds UDP), a datagram of an allowed QUIC flow 60 ns, a TCP segment of an allowed held flow 56 ns as before. f-l7 reads a flow's Initials in single-digit microseconds: the keys 0.8 µs, one 1,200-byte Initial read whole (keys, header protection, AES-GCM, frames, the hello) 2.5 to 6 µs, Chrome's two-Initial post-quantum hello 7 µs (`tests/test_l7_quic.cc`, `CostPerFlow`). Through the gateway bench's veths, an allowed HTTP/3 handshake took a median 12.4 ms against 9.8 ms with no rule by name (aioquic; curl 4.6 against 2.3), the same as a held TLS-on-TCP handshake there (curl 5.3 against 3.0): re-injection adds no probe timeout, where holding by drop would add about a second (RFC 9002's initial PTO).

**At an endpoints zone's park** (Kubernetes pods, `l7park._TC_PARK_UDP`). The same machine at the pod's `@tc_ingress`, after the Services translation, with one difference: a held datagram is copied and dropped at once, the way in it came by recorded first as for TCP (below, "Into the pod's veth"). The server-facing check of a denied flow's replies runs at the pods' `@tc_egress` as for TCP (`FWL_L7_UDP` is set in every object of a bundle where any block holds UDP). What the park would otherwise hold on its stack is in its per-CPU scratch (the datagram's first bytes for the guard among it), and it reads no map the TCP park does not: measured with `agent/tests/test_stack_budget.py` (Linux 6.6 / 6.12 counting), the widest pods' `@tc_ingress` holding QUIC (dual-stack, NodePorts, drop events, sampled flow records, an FQDNPolicy's `tls` with eight sets of names and a FirewallPolicy whose rules by name hold QUIC) is at most 448 / 432 bytes, and at most 480 / 464 with a FirewallPolicy holding TCP alone beside the FQDNPolicy's `tls` (the 480 kept for it), at most 63 of the verifier's 64 maps (64 with that FirewallPolicy, as before QUIC). The agent writes QUIC-holding rules: an FQDNPolicy with `tls` holds a QUIC connection on a UDP port it lists (`{protocol: UDP, port: 443}`), and a FirewallPolicy's rule on `tls.*` that names no protocol holds QUIC as on a gateway ([kubernetes.md § Names in TLS](kubernetes.md#names-in-tls)). Tested: `fwl/tests/unit/test_l7_tc.py` (`TestQuic`, the BPF against `l7_model.park_udp`), the agent's `test_fqdn.py` and `test_firewall_l7.py`, and `tests/e2e/kind_l7.py` (L15, L16: QUIC Initials from pods on both nodes, both families, routed and over the tunnel with WireGuard).

The oracles: corpus `58_l7` (UDP to 443 held for QUIC, rules for TCP alone leaving it, `http.host` on UDP refused) and `59_l7_sequences/seq_quic_*` (another version refused by `quic.version == other`, two Initials with chaos protection held and allowed, a short header following the decision, a guarded Initial, a denied flow both ways, QUIC version 2 over IPv6, a datagram that is not QUIC, fail closed and bypass), each through all three oracles: the interpreter's park model (`l7_model.park_udp`) and stand-in for f-l7 read the Initials with `fwl/fwl/l7_quic.py`, an independent reader (AES and GCM written out in Python), and the `.pkt` builders `quic(sni=, alpn=, ech=, pq=, version=1|2, initials=, part=, chaos=, pn=, dcid_hex=)` and `quic6(...)` build real Initials. `tests/test_l7_quic.cc` holds f-l7's reader to RFC 9001's and RFC 9369's test vectors and to captured Initials of Chrome and Chromium (post-quantum, two Initials, chaos protection), curl and OpenSSL 3.5 (two Initials), and aioquic in versions 1 and 2 (`tests/fuzz/capture_quic.py`); `tests/fuzz/differential.py` holds it to `l7_quic.py` over those captures reordered, cut and changed a byte at a time; `fuzz_l7_quic` fuzzes it, the frames under real packet protection included; `tests/test_l7_daemon.cc` (`QuicDaemonTest`) the state machine, the guard and the caps; `tests/system/test_l7_gateway.py` (`quic`) all of it with real HTTP/3 clients and servers through a real `fwd` and `f-l7`; `tests/e2e/l7_browsers.py` with headless Chromium and Firefox connecting through them ([conformance.md](conformance.md#http3-through-f-l7-with-real-browsers)).

### The datapath tail

*Since 0.18* (rule 10). f-l7 reads a held connection's tuple and its opening bytes, never an identity, a policy table or a table it has no file of. A block whose rules after its last L7 rule read one of those has a **datapath tail** (`ast.L7Park.tail`): at the park, on every segment of a held connection, the program evaluates the tail's rules in order on the segment as the rules before the park left it, and the entry of the first that matches (the default's if none does) goes, plus one, into the copy event's `tail` (the event's former `pad`, 16 bits at offset 30; 0 for none; `include/f/l7_abi.h`). `l7.json` names the entry the tail starts at (`zones.<name>.tail`) and writes the tail's `when` as `{"any": []}`, which f-l7 never evaluates. f-l7 evaluates the entries before it as ever; a connection none of them decides is decided by the entry the latest copy's `tail` names, and denied by no rule (`l7_rule` 0xFF) if it names none of the tail's entries. The decision is written and dispatched as any: every later segment is forwarded or dropped by that entry's action, once per connection. A packet the block does not hold meets the tail's rules per packet, as written.

```fwl
table blocked { kind = fqdn max = 16 source = "/var/lib/f/tables/blocked.txt" }
table ipc { kind = cidr4 value = ident max = 16 source = "/var/lib/f/tables/ipc.txt" }
endpoints pods

@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related] and not l7
drop if pkt.dst_port == 443 and tls.sni in blocked
allow if pkt.dst_port == 443 and tls.sni == "www.good.example"
allow if ident(pkt.dst_ip, ipc) == 7
drop
```

The last two rules are the tail: f-l7 decides a connection to 443 by the two rules by name, and one neither decides by the entry the park picked, the `allow` where the destination's identity is 7 and the `drop` elsewhere.

This is how the Kubernetes agent puts a FirewallPolicy's drops by name and an FQDNPolicy's `tls` at the one park of the pods' `@tc_ingress` (`agent/f_agent/translate.py`, `_sni_lines`): a connection a NetworkPolicy admits is held when a rule by name may apply to it, its name meets the drops first, and its admission is read by the park for f-l7. What it costs: the tail's conditions on every held segment (here map lookups the rules before the park make already), a 16-bit field the event had spare, and no map. The oracles: corpus `61_l7_endpoints/seq_pods_the_datapath_tail_decides` (three oracles: the tail's allow and its drop each deciding, a drop by name deciding whatever the tail admits, a connection not held meeting the tail per packet), `fwl/tests/unit/test_l7_analyzer.py` (`TestTheDatapathTail`, and a planted defect in each oracle: the park picking nothing, the park picking one fixed entry), `test_l7_syntax.py` (rule 10's refusals), `test_l7_ruleset.py` (the ruleset), and the C++ reader and evaluator (`tests/test_l7_eval.cc`, `tests/test_l7_daemon.cc`, against `tests/data/l7/tail.json`, which `tests/fuzz/check_ruleset_fixture.py` holds to the compiler).

**A connection to the box itself is not held.** A rule by name is about the connections the box forwards. A segment the hold predicate matches whose destination, as the block's rewrites left it, is one of the box's own addresses (the console on the LAN address, SSH, a DNS forwarder over TCP) meets the park, which leaves it alone and counts it `local`: it takes the rules after the park with every L7 rule false, as a connection the block does not hold. So `drop if tls.sni ends_with ".tiktok.com"` never touches the console, and an allow-list by name (`allow if tls.sni in allowed`, then `drop`) needs a rule admitting the box's own services after it or before it. The box's addresses are what the kernel lists for it, on every interface, both families: `fwd` writes them into two pinned maps (`fwl_l7_local4`, `fwl_l7_local6`; `src/l7_local.cc`) at every load and once a second after, so an address a DHCP client gains counts within a second. A port forwarded to a server behind the box (`dnat`) is held: the park reads the destination after the rewrite. Before this, such a connection was held and decided, but the box's answers never pass an `@xdp` program, so the datapath never saw the server acknowledge past the guard, and f-l7 kept the decided bytes until its retain timeout (10 s). The same maps are what `pkt.to_box` reads (§ `pkt.to_box`). The oracles: a case's `box_addresses: [<address>, ...]` (`l7_local`, its older name) is the list `fwd` would write; `fwl/tests/corpus/59_l7_sequences/seq_the_box_itself_is_not_held` (`@xdp`, both families, beside a flow through the box that is held and denied) and `61_l7_endpoints/seq_pods_the_node_itself_is_not_held` (`@tc_ingress`), and `fwl/tests/unit/test_l7_local.py`, which plants a defect in each oracle.

A connection held by the park is tracked even where the rule that forwards it (`redirect`) tracks nothing (`LAYER7_PHASE1.md` finding 4): its replies read `established`. `fwd` loads a bundle with an `l7` section only with `l7: enabled: true` (below).

### The tc companion: Fast Open, and resets while f-l7 is gone

Two things the park needs cannot be done in XDP: XDP has no checksum helpers to take data off a SYN, and it sends one answer at most. So each zone with a park has a second program, its tc companion (`<zone>.l7tc.bpf.o`, `fwl/fwl/l7_companion.py`), which `fwd` attaches to clsact ingress on each of the zone's interfaces before the zone's XDP program and takes off with it (manifest `l7.companions`; `src/l7_companion.cc`), in either XDP mode. XDP passes a segment up to it with a tag in the XDP metadata (`l7_abi.META_*`, 32 bytes) and with the segment's IP length field overwritten, which the companion puts back: a tagged segment on a port without its companion is dropped by the stack, as the park dropped it before the companion existed, and is never forwarded with its data unseen.

- **TCP Fast Open.** A SYN with data is a SYN to the park: the connection pends from the client's first data byte. Where the rules forward it, the forward is handed to the companion instead: `allow` (on to the stack), or a `redirect` (the port the redirect chose, the frame already addressed and its TTL lowered by XDP). The companion takes the data off with `bpf_skb_change_tail` and the checksum helpers, keeping the header and its options, and sends the SYN on; the server acknowledges the SYN alone, and the client sends the data again as ordinary segments, which are held and decided as any. A Fast Open SYN the rules drop or reject stays dropped or rejected. A redirect that floods a zone of several interfaces (a bridged frame) cannot be handed over: that SYN is dropped (`tfo_drop`), and the client sends a plain SYN on its timer.
- **Resets while f-l7 is gone.** In a zone that fails closed, a pending connection's data segment met while the heartbeat is stale is dropped (`unavailable_drop`) and goes up to the companion, which sends a RST to the server and one to the client with `bpf_clone_redirect`. The server's comes from the tuple as the box routes it, at the client's first data byte (what the server expects: no byte of a pending connection has reached it), and leaves by the port and next hop `bpf_fib_lookup` names; the client's comes from the tuple the client sent to, at the sequence number the client acknowledged, back out of the port the segment came in by. Both are built as f-l7 builds its RSTs: RST alone, no options, a window of 0, a TTL or hop limit of 64. A client therefore fails at once instead of waiting out its own timeout, and the server keeps no established socket. Where the driver keeps no XDP metadata, or the segment carries IPv4 options or IPv6 extension headers, XDP sends the client's RST alone by `XDP_TX` (`reset_tx`); a segment that came with a VLAN tag the kernel left in the frame (the inner tag of a doubly tagged one) gets the client's RST alone.

The tally counts both halves (`tfo_strip`, `reset_up`, `reset_tx`, `tc_strip`, `tc_rst_server`, `tc_rst_client`, `tc_fail`). Checks: `fwl/tests/unit/test_l7_park.py` (the tag, against the model), `fwl/tests/unit/test_l7_companion.py` (both halves on real interfaces in network namespaces, native and generic XDP: the strip's checksums in both families, from raw frames and from a client's own stack, to the stack, by a redirect and through a masquerade; both RSTs' tuples and sequence numbers; a tagged segment with no companion; planted defects), `tests/test_l7_companion.cc` (the attach's lifecycle), and `tests/system/test_l7_gateway.py` (`fastopen`, with curl; `failmode`).

### Endpoints zones: the park at a pod's veth

L7 rules in an endpoints zone's `@tc_ingress` block hold the zone's endpoints' connections where they enter the node: at the host side of each pod's veth (`LAYER7_REDESIGN.md` § 2.1 and § 8). The zone is given both hooks, an empty `allow` block on the one its policy writes none for.

```fwl
table services {
  kind = service
  max = 4096
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}

table svc_backends {
  kind = backend
  max = 65536
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

table cluster {
  kind = cidr4
  max = 4096
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}

endpoints pods { services = services l7_unavailable = closed }
endpoints uplink { source_check = off masquerade = cluster }

@tc_ingress(pods)
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
allow
```

- **Where.** After the source check and the Services translation, before the rules after the first L7 rule: a connection to a ClusterIP is held, copied and decided on its backend's tuple, and the hold predicate reads the backend's port. f-l7 re-injects into the node's output path, which meets what a forwarded packet meets after the pod's veth: the route, the uplink's `@tc_egress` and its masquerade, a destination pod's veth and the Services reverse there. The flow's key is the tuple between the two translations, as at a gateway.
- **GSO.** A pod's stack sends TSO segments of several MSS through its veth, and GRO may merge what a NIC received. Such an skb is one copy, with the size its segments are cut to in the copy event (`gso_size`), and is dropped whole; f-l7 re-injects what it holds of it in segments of that size. At most `COPY_MAX` bytes of it are copied (marked truncated); the client sends the rest again, as it sends any segment the park dropped.
- **No companion.** A tc program can rewrite and send, so the park does what the companion does behind an XDP park, with the same code: a Fast Open SYN the rules forward loses its data where it stands (`tfo_strip`) and goes where the rules sent it; a fail-closed connection's data is dropped (`unavailable_drop`) and both ends are reset from the park (`tc_rst_server`, `tc_rst_client`): the server's by the FIB, the client's back out of its veth, where the zone's `@tc_egress` gives a Service connection's RST its frontend as it gives any reply. A segment with IPv4 options or IPv6 extension headers is dropped without RSTs. The manifest says `"hook": "tc_ingress"` for such a zone in `l7.zones` and names no companion for it; `fwd` attaches nothing beside the zone's two objects.
- **f-l7's mark at `@tc_egress`.** Every `@tc_egress` object of a bundle with a park, at a gateway or at a pod's veth, skips its policy for a packet carrying f-l7's mark (fd.yaml `l7.mark`, which `fwd` writes into `fwl_l7_cfg`): f-l7's re-injected segments and RSTs, and the RSTs of a park at `@tc_ingress`. The connection they belong to was judged where it entered. What the hook translates it still translates: the Services reverse and the masquerade (`fwl_zone_out`) run for a marked packet as for any packet the policy passes. A bundle without a park emits the `@tc_egress` objects it did.
- **The server-facing check** runs in the holding zone's `@tc_egress`, after the mark's skip: every reply to one of the zone's endpoints passes there last, after the uplink's reverse translation and before the Services reverse, so on the tuple the park keyed the connection by. A reply from a server pod on the same node also meets it in that pod's own veth's `@tc_ingress`, before the hold predicate, as at a gateway.

The Kubernetes surface: FQDNPolicy's `tls` (`requireSNIMatch`, `sniSuffices`) since 0.18, which the agent writes as rules by name at the end of the pods' `@tc_ingress` (`docs/kubernetes-internals.md` § "`tls`: the name the connection says"), with f-l7 in the f DaemonSet's pod; and since 0.18 a FirewallPolicy's drops by name, which the agent writes at the same place, after every per-packet check, selecting the policy's pods by `l7_only` tables of their addresses (`docs/kubernetes.md` § "Dropping by name"). Both on one node are decided at the one park, the drops by name first, with the sender's admission in the datapath tail (§ "The datapath tail"). Checks: `fwl/tests/unit/test_l7_tc.py` (the text; the BPF segment by segment against the model with the skb's mark, ingress interface and GSO size; on veths, a client stack's TSO segments, both RSTs through a `@tc_egress` policy that drops them unmarked, a client's Fast Open SYN; planted defects), corpus `61_l7_endpoints`, and `tests/system/test_l7_endpoints.py` (a real `fwd` and `f-l7` on a node whose uplink masquerades).

### The box's own connections: the park at `@tc_egress`

L7 rules in an endpoints zone's `@tc_egress` block hold the connections the box's own sockets open out of the zone's interfaces: on a Kubernetes node, its processes' and its hostNetwork pods' connections, out of its uplink. No earlier hook of f's sees them: they come from the node's own stack, past its route, its neighbour table and netfilter, and the uplink's `@tc_egress` is where they first meet f. The zone is given both hooks: the server-facing check runs in its `@tc_ingress`, where the servers' replies to the box arrive.

```fwl
table blocked { kind = fqdn max = 10000 source = "/var/lib/f/tables/blocked.txt" }
table cluster { kind = cidr4 max = 4096 source = "/var/lib/f/tables/cluster.txt" }

endpoints uplink { source_check = off masquerade = cluster }

@tc_egress(uplink)
drop if pkt.dst_port == 443 and tls.sni in blocked
allow
```

- **Only the box's own.** The park holds a packet that has a socket (`skb->sk`, the egress tracker's gate, § 6.9) and does not carry f-l7's mark. A forwarded packet has none (the stack orphans what it receives): a pod's connection leaving by the uplink, which its own veth's park decided if any rule held it, is not held again, and every L7 rule is false for it, as for a connection to the box itself. f-l7's own packets carry its mark and skip the block (`EGRESS_SKIP`), as at every `@tc_egress`.
- **What the hook sees.** The block reads packets as they leave the interface, as every rule of it does: a connection the box routes into another device (a pod on the same node behind its veth, another node's pod through the tunnel or WireGuard) leaves the uplink encapsulated, or not at all, and is not held there. The zone's masquerade, after the rules, translates no packet of the box's own (their source is the box's address).
- **At a tunnel's device.** A tunnel zone's `@tc_egress` holds too: the box's own connections to other nodes' pods are routed into its device with their socket, and the park reads them there, after the rules and before the key (§ Encapsulation), as the uplink's reads what leaves it. A forwarded pod's packet into the tunnel has no socket and is not held (its own veth's park decided it). What the park lets by is given its key as every pass is, and so are f-l7's copies and RSTs, which carry its mark: they skip the rules (`EGRESS_SKIP`) and are encapsulated, whether f-l7 sends them as frames into the device (the device has no ARP: the stack's MACs are the device's own, and the link guard admits the frame as it does at the uplink) or by the raw socket, which routes them into the device. Such a packet loses the link guard's bit (fd.yaml `l7.link_mark`, `fwl_l7_cfg` slot 2) before its key (`fwl_tun_unlink`): the device's envelope keeps the packet's mark, and with both bits the guard at the uplink would take the envelope for one of f-l7's frames, find no link of its tuple and refuse it (`no_link`), as it did every copy on kind before. The fail-closed RST to the server goes out of the device and meets its `@tc_egress` again, marked, and is encapsulated; the box's socket's goes into the device's ingress, where it has no key and the zone's `@tc_ingress` lets it by to the stack (`fwl_tun_own_rst`, § Encapsulation) where it would refuse it as `no_key`. The servers' replies come back to the box's own address, by the route the remote node has to it (on a Kubernetes node, its uplink, whose `@tc_ingress` holds the server-facing check where its `@tc_egress` holds too); the tunnel zone's `@tc_ingress` holds the check as well, after the decapsulation. The MTU inside the tunnel is the device's: a held segment fitted it, and f-l7 sends back the bytes it held.
- **A held segment is consumed, not dropped.** TC_ACT_SHOT at egress is NET_XMIT_DROP to the socket, which TCP reads as never sent: it would not take the server's acknowledgment of f-l7's copy of the bytes and would send them again only on its probe timer. The park's drops are `bpf_redirect(0, 0)` instead (`fwl_l7_consume`): no device has index 0, so `skb_do_redirect` frees the skb and the socket is told NET_XMIT_SUCCESS, as a pod is when its segment is dropped behind its veth. Under tcx a TC_ACT_STOLEN would read as TCX_NEXT and pass the segment. A `@tc_egress` block redirects nowhere else (§ "Forwarding to endpoints"), so the oracles read the park's redirect as the drop it is.
- **The link.** The frame the park sees is the one leaving, with the stack's own MACs: each held flow's record in `fwl_l7_hop` is this interface and those MACs, without `HOP_INGRESS`, and f-l7's frame goes out of it past the link guard as the stack's own did (an untagged Ethernet frame; otherwise the raw socket). Nothing forwards it, so the copies say so (`FLAG_LOCAL`) and f-l7 sends the bytes with the TTL or hop limit the socket gave them, not one less.
- **Fail closed.** A pending connection's data met while f-l7 is gone is consumed and both ends are reset (`unavailable_drop`, `tc_rst_server`, `tc_rst_client`): the server's out of the interface with the frame's MACs, the box's socket's into the interface's ingress, as the server's own RST would arrive. A segment with IPv4 options, IPv6 extension headers or no Ethernet header is consumed without RSTs.
- **At an L3 device.** An L3 device's zone (§ L3 devices: a WireGuard device's, a handoff zone with blocks of its own among them) holds there too: on a Kubernetes node that encrypts, the box's own connections to other nodes' pods are routed into the WireGuard device with their socket, and leave the uplink only encrypted. Its packets start at the IP header, so its park records no link (f-l7 sends by the raw socket, routed into the device), its fail-closed RSTs are IP packets (the server's out of the device, the box's socket's into its ingress, where `fwl_l3_own_rst` lets a TCP RST with f-l7's mark by before the server-facing check and the rules), and the link guard refuses any frame of f-l7's packet socket there, which no record names.
- **Refused:** in a zone that holds at its `@tc_ingress` too (one zone, one ruleset for f-l7), and `proxy to` (the box does not hand its own connections to a proxy). The manifest says `"hook": "tc_egress"` for such a zone in `l7.zones`, with no companion; `fwd` names an f-l7 drop or flow record of the zone by its `@tc_egress` block.

The Kubernetes surface: a FirewallPolicy's drops by name in `@tc_egress(uplink)`, which the agent writes at the end of the uplink's `@tc_egress`, after every per-packet check (`docs/kubernetes.md` § "Dropping by name"). Checks: corpus `67_l7_box_egress` (held, decided and denied both families, a denied flow's replies dropped at the zone's `@tc_ingress`, fail closed with both RSTs), `70_l7_tunnel_egress` (agent-written: the same at a tunnel zone's `@tc_egress`, its passes given their key), `71_l3_device` (agent-written: the same at an L3 device's, on a TUN device, § L3 devices), `fwl/tests/unit/test_l7_tc.py` `TestTheTunnel` (the park before the key, `fwl_tun_own_rst` before the decapsulation and only beside a park, and on BPF only a marked TCP RST with no key let by: a marked data segment, ACK, SYN or datagram is refused), `fwl/tests/unit/test_l7_wg_box.py` (the same on real WireGuard devices, § L3 devices), `fwl/tests/unit/test_l7_tunnel_box.py` (on a real VXLAN device, f-l7 gone: the node's socket and the server reset within a second, the device refusing nothing; planted, a `@tc_ingress` without `fwl_tun_own_rst` refuses the RST as `no_key` and the socket waits), `agent/tests/test_firewall_l7_node.py` (the node's text through the oracles), and `tests/system/test_l7_endpoints.py` `boxegress` (a real `fwd` and `f-l7`: the node's own curl decided by name both families, its bytes out of the uplink as frames with the socket's TTL, a pod's forwarded connection to the same name not held there, fail closed).

### Tables f-l7 alone reads (`l7_only`)

```fwl
table srcs_a { kind = cidr4 max = 64 source = "/var/lib/f/tables/srcs_a.txt" l7_only = true }
table srcs_b { kind = cidr4 max = 64 source = "/var/lib/f/tables/srcs_b.txt" l7_only = true }
table names_a { kind = fqdn max = 64 source = "/var/lib/f/tables/names_a.txt" }
table names_b { kind = fqdn max = 64 source = "/var/lib/f/tables/names_b.txt" }
table held { kind = port max = 64 source = "/var/lib/f/tables/held.txt" }

endpoints pods

@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related] and not l7
allow if pkt.dst_port in held and pkt.src_ip in srcs_a and tls.sni in names_a
allow if pkt.dst_port in held and pkt.src_ip in srcs_b and tls.sni in names_b
drop
```

A fed set of addresses or ports (`kind = cidr4 | cidr6 | ipv4 | ipv6 | port`, no `ttl`, no `value`) declared `l7_only = true` is read by f-l7 alone. It may be read only by `in`, in the packet part of an L7 rule, in a conjunct of its own: alone, or with other such reads joined by `or` (`(pkt.src_ip in a or pkt.src_ip6 in a6)`). Anywhere else, under a `not`, beside another read in one `or`, or by `ident(...)`, it is refused. The datapath reads such a conjunct as true: the hold predicate is the rule's packet part without it, and so is the reduced rule a pending connection's handshake takes; no object declares a map of the table, and the manifest says it is not `referenced`. f-l7 reads it, from its file, when it decides (`fwd` gives it a map in memory that takes runtime writes, as for a name table: `AdoptL7Tables`). So the block above holds every connection to a `held` port and f-l7 tells the sources apart: any number of such sets costs the program no map, where a plain table costs one each against the 64 a program may use. The price is that the datapath holds what the rule might decide, a connection from a source in no set included, which the rules after the L7 rules then decide as f-l7 reads them (here, `drop`). Rule 4 reads the conjuncts the datapath reads: an `l7_only` port table bounds nothing. The Kubernetes agent writes FQDNPolicy's `tls` this way. The oracles: corpus `61_l7_endpoints/seq_pods_sets_of_sources_read_by_f_l7_alone` (three oracles: each source decided by its own set, a source in no set held and denied, another port not held), `fwl/tests/unit/test_l7_only.py` (the declaration and every refusal, the hold, no map, the ruleset, the decision).

### Parse-through in a block with a park

The hold predicate is read on the parse prelude's fields, which read past two tags, IPv4 options and the IPv6 extension-header chain (§ Parse-through), and the park's own parse reads past the same, so a segment behind them is held as an untagged one is. Two things only a block with a park does:

- **A first fragment is dropped.** A first fragment (offset 0, the M flag set), IPv4's or IPv6's wherever its fragment header sits in the chain, is read through to its transport header, so a held port's is held, and the park drops it and counts `frag_drop`: the box does not reassemble, and overlapping fragments are the other classic evasion. A later fragment carries no transport header, so nothing holds it; its datagram cannot be put together without the first fragment. An IPv6 atomic fragment (offset 0, no M flag) is a whole segment and is held as one.
- **What the parse cannot reach is dropped.** At the park's place among the rules, before the hold predicate is read, a segment that may be TCP and whose TCP header the parse cannot reach is **dropped and counted `unreachable`**: an IPv6 chain longer than five headers or cut short by the frame, a TCP header past the end of the frame, an IPv4 header length below 20. Whether the block holds it cannot be read, and passing it would pass bytes f-l7 never saw. That is every such segment, whatever its port; an honest client sends none. A rule before the park still decides such a segment as it is written.

The walks are global BPF functions (`fwl_l3_of`, `fwl_ip6_chain`, `fwl_l4_lost`), each verified once: the verifier then sees one unknown offset where it would otherwise walk the rest of the program once per tag count and per chain length. An object carries the ones it calls.

The oracles: `fwl/tests/corpus/60_l7_parse` (a TLS flow held and denied behind a hop-by-hop header, behind five headers and decided, double-tagged with 802.1ad and with two 802.1Q tags; a chain of six dropped as `unreachable`, UDP behind five not; first fragments of both families dropped, a later one not held; and a block without a park reading through, as a deny-list and an allow-list), each through all three oracles. The builders' `ext="hbh,dst,rt"` on the IPv6 builders and `outer_tpid=0x88a8` (§ VLAN 802.1Q, "Builder additions") make the frames. `fwl/tests/unit/test_l7_parse_through.py` plants a defect in each oracle and turns each case red; `fwl/tests/unit/test_l7_park.py` holds the BPF to the park's model segment by segment through every header above, both families, and plants five defects in the parse.

### What the oracles prove

The interpreter (`fwl/fwl/interpreter.py`, `_l7_holds`, `_l7_park_step`, `_l7_reply`, `l7_decide`) works out which connections a block holds from its rules, runs the park's state machine (`fwl/fwl/l7_model.py`) on its conntrack table, and evaluates the rules f-l7 decides over the facts its own parser (`fwl/fwl/l7_parse.py`) reads from the bytes the case sends. The BPF oracle runs the compiled object segment by segment (`fwl/fwl/l7_bench.py`), hands the copies it puts in the rings to the same stand-in for f-l7 (`fwl/fwl/l7_standin.py`, deciding by the interpreter's evaluation) and writes the decision into the entry before the next segment. `.pkt` builders `tls(sni=, alpn=, ech=, records=, pq=, split_at=, part=)` and `http(host=)` (and `tls6`, `http6`) send real ClientHellos and request heads; a sequence step's `expected.l7` checks the park's tally, the entry's L7 state, the deciding rule and the guard (and for `proxy to`, a `TERMINATE` entry's onward source, `onward`, and the datapath tail's pick it keeps, `tail`), and `l7_heartbeat: stale` stands f-l7 down. Corpus `fwl/tests/corpus/58_l7` and `59_l7_sequences` (held, decided, established segments following the decision; guarded, server ACK, plain forwarding; deny both ways; bypass and fail closed; dispatch to two redirects; a masquerading gateway; IPv6 and `http.host`); `fwl/tests/unit/test_l7_syntax.py` every refusal; `test_l7_analyzer.py` the hold predicate, the warnings, the emitted dispatch and planted defects in both oracles; `test_l7_parse.py` the parser; `test_l7_ruleset.py` every ruleset against its schema. Not proved here: what f-l7 does with the bytes (re-injection, the guard's resend, RSTs), which milestones 3 and 4 test against a running daemon, and which zone a redirect reached in the BPF oracle (`BPF_PROG_TEST_RUN` aborts a redirect with no device; the interpreter checks the zone and the dispatch's C is checked as text).

### f-l7 and fwd

`f-l7` (`cmd/f_l7.cc`, `src/l7/daemon.cc`; what it makes of `fwd`'s handoffs and table updates, `src/l7/intake.cc`) is the daemon that decides held connections, shipped in `f-firewall-core` beside `fwd` and run as `f-l7.service`. It opens nothing and has no capability (a dynamic user, an empty capability set, `@privileged` system calls refused but `bpf`): `fwd` makes its two raw sockets (`IPPROTO_RAW`, `SO_MARK` set to fd.yaml `l7.mark`) and, unless fd.yaml `l7.link` is false, a packet socket (`AF_PACKET`, `SOCK_RAW`, protocol 0, so it receives nothing; the same mark), listens on `l7.socket` (`/run/f/l7.sock`, group `l7.group`, `f-l7`), and hands a connecting f-l7 the copy rings, `conntrack`, `conntrack6`, `fwl_l7_cfg`, `fwl_l7_stats`, `fwl_l7_hop` with the packet socket (both or neither: a bundle compiled before `fwl_l7_hop` has no such map, and f-l7 then sends by the raw sockets alone), the sockets, a datagram socket for drop events and a document with `l7.json` and the entries of every table it names, by `SCM_RIGHTS` (`src/l7/handoff.cc`, `src/l7_host.cc`). It hands them again after every load, so a reload changes f-l7's rules; the rings and conntrack are pinned and adopted, so a reload keeps the connections f-l7 holds. f-l7 connects again whenever `fwd` restarts.

```yaml
# fd.yaml
l7:
  enabled: true        # a bundle with an l7 section is refused without it
  mark: 0x10000000     # the SO_MARK bit of f-l7's sockets
  socket: /run/f/l7.sock
  group: f-l7
  link: true           # held bytes as frames on the link forwarding used
  link_mark: 0x20000000  # the packet socket's second bit (the link guard)
```

For each held connection, f-l7 places every copy against `l7_base`, reads the contiguous prefix with `src/l7/facts.cc`, and as soon as it is a whole ClientHello or request head, or cannot become one, evaluates the zone's rules (`l7.json`). It writes the verdict into the conntrack entry (`BPF_EXIST`: a reaped entry is not made again) **before** it sends anything. Allowed: the held bytes go to the server in the client's own segments (each byte from the first copy that brought it, its headers, its GSO cut, the TTL one less, checksums computed), the way the flow's own segments were forwarded (see "Where f-l7's packets leave", below); the decided bytes stay in f-l7 as the guard until the server acknowledges past them, and a guarded copy is answered with them. Denied: a RST to the server (from the routing view, at the client's first data byte, and past a released prefix) and one to the client (from the tuple it sent to, at its own acknowledgment), and a drop event. A prefix that has not grown for 30 ms is sent on and frozen (the stall release), and its length written into the entry (`l7_released`, which the SYN of a new connection on the tuple clears). Five seconds after its first copy a connection is decided by what its bytes say by then, the fields they cannot give absent. A client address with 64 connections pending, or 8,192 pending in all, has its next one reset at once (`f-l7 --per-source`, `--global`, `--hello-timeout-ms`, `--stall-ms`). A guarded copy of a connection f-l7 does not hold (it restarted) is decided again from the client's retransmission; so is a pending one, whose head the client sends again. A pending connection whose head an f-l7 before this one had released (the entry's `l7_released`) cannot be: the server has those bytes, the client will not send them again, and what it might send in their place is not what the server got. It is decided at its first copy by the zone's fail mode, as if f-l7 had been gone: reset at both ends, the server's RST past the released bytes (closed, counted `lost_head_reset`, a drop event of rule `refused`), or allowed uninspected with what is held past the head sent on (`bypass`, `lost_head_bypass`). Before this it waited for the deadline and was then decided with no name, which in a policy that drops by name let it through, closed or not. A copy behind IPv6 extension headers is read past them; the segments f-l7 sends carry the fixed header and TCP, not the extension headers. f-l7 writes the heartbeat every 100 ms while every worker turns. Its workers drain the four rings between them (worker i rings i, i + N, ...): `f-l7 --workers` 1 to 4, by default one for each CPU it may run on (its affinity mask), at most four; they are what decide held connections, so their number is the box's ceiling on new ones a second.

The egress tracker (§ 6.9) of a bundle with a park reads the mark from `fwl_l7_cfg` and leaves a packet carrying it alone: f-l7's segments have a socket, and would otherwise read as the box's own connections.

#### Where f-l7's packets leave

A segment f-l7 sends is not forwarded: it is the box's own output, and the output path's route lookup has no input interface. A policy rule that selects by input interface (`ip rule iif lan0 lookup 100`, the usual way to send one LAN out of a second uplink) matches the forwarded segments of a connection and would not match f-l7's: the main table has no route out of that uplink, the kernel takes the destination to be on that link, and asks for it there in vain. So f-l7 sends the way the flow's own segments went, where it can know it:

- **On the link the datapath forwarded the flow by.** For each segment of a held connection the park lets through (a pending connection's ACKs, the handshake's last the first; a guarded connection's segments; not the SYN, which a spoofed flood sends by the thousand; and each datagram of a QUIC connection it holds, which goes through the rules before it is dropped, § "QUIC") and the block's rules then redirect by XDP to one port, the client-facing program records that port and the MACs the frame left with (the next hop's that `fwl_route_l2` wrote from the FIB, after every policy route, `iif` ones included), keyed by the connection's tuple as the box routes it (`fwl_l7_hop`, an LRU hash of 16,384 entries, pinned and kept across a reload; `fwl/fwl/l7park.py` `fwl_l7_want_hop`, `fwl_l7_hop_of`). Any other end for such a segment (handed to the stack, flooded to a zone's ports, a tagged frame, dropped) takes the record out. When f-l7 sends to the server (the held bytes, a guard's resend, a released prefix, a deny's RSTs to the server), it reads the record and sends a whole frame on that link through the packet socket: those MACs, the EtherType of the packet's family, the packet. It leaves as the forwarded frames did, translated already (the park sits after the block's rewrites), and meets the port's tc egress as the raw socket's packets do, with the mark; it meets no netfilter hook, as a frame XDP redirects meets none.
- **Into the port it came in by, where the kernel forwards the flow.** For such a segment that the block's rules hand to the kernel's forwarding (XDP_PASS: an `allow` at a gateway), the record is the port the segment came in by, flagged (`l7_abi.HOP_INGRESS`, the top bit of the record's ifindex, so the value keeps its 16 bytes and the pinned map its shape), and the MACs it arrived with: the port's own as destination, the client's as source. f-l7 sends the frame the client sent on that port through the packet socket, the TTL or hop limit as the client sent it (one more than for a frame that leaves, the IPv4 header's checksum made again), and the link guard turns it into the port's ingress (`bpf_redirect` with `BPF_F_INGRESS`). The kernel receives it as it received the flow's own segments and forwards it the same way: the route lookup with its input interface (`ip rule iif`), netfilter's prerouting, forward and postrouting hooks, its conntrack entry and NAT (a `masquerade` or `snat` in nftables on the uplink translates it as it translates the rest), the TTL one less. `fwd` writes every zone port into `fwl_l7_inject` (a hash of ifindexes, pinned and kept across a reload) at every load, once the XDP modes are settled, with the mode its XDP runs in (`l7_abi.INJECT_NATIVE`, `INJECT_GENERIC`); the park records a flow through any other port as nothing, and the guard refuses such a frame (`no_inject`). It takes a port out when it takes the port's XDP off, and when the link is deleted under it (`RTM_DELLINK`, read by the link guard's interface watch; after the watch lost events, every port that is no longer there): a deleted link takes its XDP with it but not its entry, and the kernel gives its ifindex to a later link (`ForgetDeletedInjectPorts`, `src/l7_local.cc`). Native XDP does not run on a frame that enters by a redirect. Generic XDP does (the redirect goes through `netif_rx` and the receive path that runs it), and the park would hold f-l7's bytes again, so into a port running it the frame goes **sealed**: the guard appends the 16 bytes of `fwl_l7_seal` after the IP packet, where an Ethernet trailer is (in place of any padding; IPv4 and IPv6 cut a frame to the length their header gives, so the stack never reads them), and every entry of a zone's `@xdp` object first asks whether a frame is exactly that much longer than its IP packet and ends in the seal (`l7park.SEALED_HELPER`); such a frame is passed up untouched, the seal cut off (`bpf_xdp_adjust_tail`), before the rules, their rewrites and the park, as native XDP would never have seen it, and counted (`sealed`). The seal is 16 random bytes `fwd` draws (`getrandom`) into an array of two slots, pinned and kept across reloads, never handed to f-l7 and not readable without the box's root; all zero is no seal, and nothing passes by it (the guard then refuses into a generic port, `no_inject`). The guard seals with slot 0; the zone's program takes a frame ending in either slot's seal (`fwl_l7_seal_is`). `fwd` draws a new seal on its loop's first turn after it starts and every ten minutes after (`SealRotation`, `src/l7_local.cc`): it writes the seal in use into slot 1, then the new one into slot 0, and clears slot 1 two seconds later. So a frame the guard sealed just before a draw, still queued for the port, goes up rather than being held, and a seal that ever left the box (a sealed frame on a wire) is worth something for ten minutes at most. Two seconds is the window because the only place such a frame waits is the receiving CPU's backlog, which the kernel drains within a softirq round (`netdev_budget_usecs`, 2 ms by default, before `ksoftirqd` takes the rest): three orders of magnitude over that, short beside the interval, and twenty turns of `fwd`'s loop. A frame the guard seals while the slot is being written can carry half of each seal (a map write is a copy, not atomic to a reader); it is then held as a host's copy is, which costs the flow what a segment lost after the box costs it (the client's retransmission brings the decided bytes again). The second slot costs no map (the verifier's 64 are unchanged) and a few instructions on a frame exactly the seal's length longer than its IP packet: the LAN objects with a park verified in 8,954, 10,006 and 42,434 instructions on 6.12 (8,822, 9,997, 42,619 with one slot). The map's shape changed with the second slot: `fwd` discards the one-slot pin on its next start, as it does any reshaped pin at a cold boot, and draws a new seal; a reload of a newer compiler's bundle by an `fwd` that has not restarted is refused for the reshaped pin, and the running policy stays. A host on the LAN that sends the very frame f-l7 sent cannot know it: its copy, bare, with a guessed trailer, the seal a bit off, a byte longer or shorter, or behind padding, goes on to the rules and the park as every frame does and is held (`fwl/tests/unit/test_l7_seal.py`). Nothing about the check is shared between the guard's write and the park's read but the frame itself, so it does not matter which CPU the frame is received on (a redirect into ingress is queued to the backlog of the CPU RPS picks, which need not be the guard's, and behind whatever else is queued there). For a frame the check does not match, it costs a few loads and a compare of two lengths: at `BPF_PROG_TEST_RUN` on a LAN object with a park, a segment the park does not hold took a median of 0 to 1 ns more than without the check, paired over 101 rounds (about 50 ns a packet in all; the code is the same in either XDP mode).
- **Into the pod's veth, at an endpoints zone.** A Kubernetes node's pods are held at their veth's `@tc_ingress`, and the node forwards what that program passes (an `allow` hands it to the stack; a `redirect to` an endpoints zone delivers it to a local pod's veth). Where the zone checks sources (fwl's default, and the agent's pods zone), the park records for each such segment (and each held QUIC datagram's copy) the veth it came in by, flagged `HOP_INGRESS`, with the MACs it arrived with (the pod's as source, the veth's as destination), once the address map the source check reads (`fwl_ep_addr4`, `fwl_ep_addr6`) puts the segment's source behind that very veth; written at once, as what the rules then do does not change the way in (`l7park._TC_WANT_HOP_LINK`). It reads no map the source check does not: the widest pods' `@tc_ingress` (`agent/tests/test_stack_budget.py`) is at the 64 maps it was. f-l7 sends the frame the pod sent on that veth through the packet socket, and the link guard at the veth's egress turns it into the veth's ingress, admitted not by `fwl_l7_inject` but by the same address map (the frame's source must be the pod behind that veth). The frame keeps `l7.mark` (the guard takes the link bit off), which no frame from a pod can carry (a veth clears the mark of what crosses from the pod's namespace), and the pods' program lets a frame with it by before anything else (`l7park.INJECTED_HELPER`, counted `sealed`): no seal is needed. The node then forwards it as it forwarded the flow's own segments, by its input interface and source (a source or `iif` policy route, which the raw socket's output lookup misses), past reverse-path filtering as they passed it, through netfilter's forward hooks rather than output, out of the uplink, whose masquerade translates it as it translates the rest, or into the tunnel and WireGuard, IPv4 and IPv6 alike. A flow a `redirect to` delivered to a local pod by its veth is forwarded by the stack to that veth instead (its route to the pod), which is where the raw socket sent it too. The RSTs to the pod still go by the raw socket.
- **By the raw socket otherwise**, with `IP_PKTINFO` (`IPV6_PKTINFO`) naming the interface the park's FIB lookup chose for the copy (`egress_ifindex`) and the packet's own source, so a source policy route (`ip rule from <address>`) still sends it where forwarding would: in an endpoints zone that checks no sources (whose tc park records nothing), where its next hop had no neighbour entry when its segments went (they went to the stack), where nothing was recorded yet, where the kernel refuses the frame (counted `link_fallback`), and with `l7.link: false`. The RST to the client always goes this way, out of the interface the client came in by.

f-l7 counts what it sent on the link, out of a port or into one, as `link_sent` (and the `f_l7_counter_total` series of that name).

**The link guard.** A packet socket can send any frame on any interface, so what may leave by it is enforced in the datapath, not trusted to f-l7. `fwd` marks the socket with `l7.mark` and a second bit, `l7.link_mark` (default `0x20000000`, which must share no bit with `l7.mark`; fwd writes it into `fwl_l7_cfg` slot 2), and f-l7 cannot change a socket's mark (`SO_MARK` needs a capability, and `setsockopt` is off its seccomp list), so every frame it sends that way carries both. A bundle with an `@xdp` park, or with an endpoints zone's park that records the way in (above), carries `fwl_l7_guard.bpf.o` (`fwl/fwl/l7_guard.py`; manifest `l7.link_guard`), which `fwd` attaches at the tcx egress (Linux 6.6) of every interface of the box, before any other program there, before it hands the socket, and at every interface that appears later (it watches `RTM_NEWLINK`); each attachment is pinned under `<pin_path>/l7_guard/`, so it outlives `fwd`, and the next load replaces them. Short of every interface, the socket is not handed (f-l7 sends by the raw sockets), and an interface that appears and cannot be guarded is an error in fwd's log and `show l7`'s `handoff.link_guard.unguarded`. A frame without both marks goes on untouched; one with both goes on only if it is untagged IPv4 or IPv6 to a unicast MAC, TCP or UDP and not a fragment (no IPv6 extension header), on the interface `fwl_l7_hop` names for its tuple with that record's two MACs, and of a flow whose conntrack entry of that protocol has an L7 state (pending or allowed, guarded or not; of a denied TCP flow its RST alone, of a denied UDP flow nothing). Where the record is a port's ingress, such a frame does not leave: it enters that port if the port is in `fwl_l7_inject`, sealed where the port runs generic XDP (above), with `l7.link_mark` taken off its mark (so that, forwarded out of another interface, it meets the guard there as a raw socket's packet does, and is not judged again), and is refused otherwise (`no_inject`: a port fwd did not write, no seal written, or a frame shorter than its IP header says). In a bundle whose endpoints zones record the way in, a port that is not in `fwl_l7_inject` is admitted where the address map puts the frame's source behind it (a pod's veth), with no seal. `fwd` attaching or detaching a pod's programs (`attach endpoint`) leaves the guard where it is, first at the veth's egress. Anything else is dropped, counted in the park's tally (`link_refused`, in `show l7`'s datapath counters and `f_l7_datapath_total`), and kept as the last refusal (`fwl_l7_refusal`: the interface, why, the MACs and the tuple), which `fwd` logs and records as a drop event of hook `l7` named `link guard: <why>` (`not_ip`, `group_destination`, `not_tcp` (neither TCP nor UDP, or a fragment), `no_link`, `other_macs`, `not_held`, `no_inject`, and for `proxy to` `not_terminated`, below). The sender sees `ENOBUFS`; f-l7 then sends that packet by the raw socket. The guard verifies in about 1,100 instructions with a 120-byte stack, and costs a packet without a mark one load and a compare. Where a bundle terminates flows for `proxy to`, `fwd` attaches it whether or not it hands a packet socket, for its terminate pin: a TCP segment with `l7.mark` alone, of a socket that is not a raw one (a forwarded packet has none), goes on only where conntrack holds its tuple as `TERMINATE` ("Handing a connection to a proxy", "Privilege").

The tests: `tests/test_l7_daemon.cc` (the state machine with fake maps and a fake raw socket; which link each send names), `tests/test_l7_raw_socket.cc` (the frame on the link, the frame into a port with the client's TTL, the fallback), `fwl/tests/unit/test_l7_hop.py` (where `fwl_l7_hop` is written and taken out, a port's ingress in either XDP mode, a pod's veth and the frame its program lets by; BPF, with a route chosen by an input-interface rule), `fwl/tests/unit/test_l7_guard.py` (the guard: what goes on, what enters a port, sealed or not, what enters a pod's veth, what is refused, TCP and QUIC; BPF), `tests/system/test_l7_endpoints.py` (`compare`: every held hello of a pod sent as a frame into its veth and forwarded through the uplink's masquerade, field for field with the TTL one less, none by the raw socket, none refused), `tests/e2e/kind_l7.py` (L17: the same on both nodes of a kind cluster, routed and through the tunnel with WireGuard), `fwl/tests/unit/test_l7_seal.py` (the seal: the guard's frame let by once, untouched, before the rules; a host's copy of it held, bare, with a guessed seal and the rest; and on a real port in generic and native XDP, f-l7's frame forwarded and the client's same frame held), `tests/test_l7_local.cc` (the ports and modes fwd writes into `fwl_l7_inject`, the seal it writes once), `tests/test_l7_handoff.cc` and `tests/test_l7_host.cc` (the handoff over a socket pair and a real listening socket), `fwl/tests/unit/test_l7_egress.py` (the FIB call in the copy; the tracker's mark, BPF), and `tests/system/test_l7_gateway.py`: a real `fwd` and a real `f-l7`, as `nobody` with no capability, on a masquerading gateway between client and server namespaces, with curl, Python's ssl and raw TCP clients. Its gateway also has a second uplink chosen by a source policy route, and by an input-interface one (`ip rule iif lan0`, with the provider answering ARP for its own address only, so the box's own output cannot reach the internet by it), port forwards on both uplinks to a DMZ server and the LAN reaching that forward by the public address (`multiwan`, `portfwd`, `hairpin`: the right uplink and source, the destination translated once, field for field, every frame the second provider got from the uplink's MAC to its own, the held bytes sent on that link and none by the raw socket, a provider whose neighbour entry is gone, and each deny's RSTs from the tuple its receiver knows), IPv6 by the XDP redirect (`ipv6route`), the kernel's forwarding with nftables' masquerade on each uplink and the second chosen by `ip rule iif lan0`, IPv4 and IPv6 (`kernelfwd`: f-l7's frames entering the LAN port, every held hello at the second provider from its address, field for field with the TTL or hop limit one less, a deny's RST to the server the same way, none by the raw socket; a LAN host's forged copy of such a frame, bare or with a guessed seal, held and denied, and with the seal read from the pin let by, the control; with `--lan-generic` the LAN port runs generic XDP, and the same holds with f-l7's frames sealed), HTTP/3 by the source route, by the input-interface rule and through the kernel's forwarding (`multiwan`, `kernelfwd`, with aioquic and curl: the allowed name at the second provider from the uplink's address, the held Initials sent on the link, none by the raw socket; the denied name read by neither provider), a spoofed SYN flood beside real clients and the per-source and global caps filled from several clients, with f-l7's memory measured (`synflood`, `capflood`), and f-l7 killed after it released a head (`restart`).

### What fwd says of f-l7, and asking what a name decides

f-l7 tells `fwd` two things besides its drop events, over the same datagram socket, each a JSON document behind a four-byte tag (`include/f/l7/report.h`): once a second its counters and limits (`FL7S`), and for every connection it decides with a name the name and both tuples (`FL7N`): every denied one, and an allowed one only in a zone with `l7_names = all`. `fwd` keeps the last two reports and the most recent 4,096 names, and says them through control opcode 36 (`kGetL7`, `include/f/protocol.h`), whose answer `GetStatus` also carries under `l7` (`src/l7_status.cc`):

- `state`: `off` (fd.yaml `l7.enabled` false), `idle` (on, and the running bundle holds nothing), `up` (holding, and the heartbeat in `fwl_l7_cfg` is under a second old), `waiting` (holding, and no heartbeat was ever written), `stale` (holding, and the heartbeat is older than a second: each zone's `l7_unavailable` decides);
- each holding zone's held ports in `fwl compile`'s words (`tcp/443`, `tcp/80,8080`, `tcp/table web`), its fail mode and its `l7_names`;
- decisions a second (from the two reports), allowed and denied, decided at the deadline, decided with no name; pending connections against the per-client and global caps; guarded connections, stall releases, late re-injections, resends; packets sent as frames on the link a connection was forwarded by and such sends the kernel refused (`link`, "Where f-l7's packets leave"); resets by reason (a rule, the per-client cap, the global cap, a zone the ruleset lacks, a head an earlier f-l7 released: `head_lost`), and connections allowed uninspected for that reason under `bypass` (`decided.head_lost_bypassed`); allowed names recorded as flow records and left out by the rate (`allowed_names`), and runtime table updates taken and refused (`table_updates`; deltas among those taken, deltas refused for a generation f-l7 did not hold, and the times its standby policy was copied whole are raw counters, `table_deltas`, `table_delta_gaps`, `table_standby_copies`); and the datapath's own `fwl_l7_stats`, summed over the CPUs, with the drops by reason (fragment, orphan, copy cap, guard cap, ring full, a denied connection's later segments, fail closed, Fast Open, conntrack full, malformed) and the tc companion's counts (Fast Open data stripped, resets of both ends while f-l7 was gone). f-metrics exports the same as the `f_l7_*` families (docs/observability.md § The appliance's metrics).

`{"flows": true, "name": "<pattern>"}` lists the conntrack entries with an L7 state (`pending`, `allowed`, `denied`, `bypassed`) of both families, the most recently active first, each with the rule it was decided by and the name where one is kept. The rule is named where it is in the policy, as a drop event names it: `rule_at` (`rules.fw:56`, `zones/lan.fw:12` in a policy directory), `rule_line`, `rule_file`, `rule_text` and `zone`, from the running bundle's rule tables (`PlaceL7FlowRules`, `src/l7_status.cc`); `rule` stays the place in the zone's `l7.json` rules that the conntrack entry holds, and `rule_index` is the rule's index in its block. A flow whose zone nothing says (no name notice, and more than one zone holds flows) has no `rule_at`; a pattern keeps the named ones that match it (`*.example.com`, or a part of a name). Opcode 37 (`kSetL7`) turns the handoff on or off at once and writes fd.yaml `l7: enabled:`; turning it off is refused while the running bundle holds connections. A bundle that holds connections on a box where it is off is refused before a single `bpf()` call with one sentence that says so and names `einheit-f set l7 on`, and, like a table feed that cannot be read, the refusal does not count against the bundle at a cold boot.

`fwl interpret --sni <name>` (`--host`, `--alpn`, `--ech`) answers for a connection its block holds as f-l7 would decide it (`fwl/fwl/l7_explain.py`, by `interpreter.l7_decide`): the first line is that decision, in `fwl interpret`'s form, and a second line `l7: {...}` names the rules whose answer depends on the name, what decides when none of them matches, the decision, and whether the name is an Encrypted Client Hello provider's outer name (`cloudflare-ech.com`). Without a name it lists the rules the name would decide between; for a connection nothing holds (another port, or a rule above the park decided the SYN) it says `l7: {"held": false}` when a name was asked about. `einheit-f show verdict <zone> tcp from <a> to <b>:443 sni <name>` asks it, and `udp` instead of `tcp` asks it of a QUIC connection (`host` goes with `tcp` alone).

A rule by name written by the console's form or `einheit-f set rule` (`adapters/common/src/policy_builder.cc`) names no protocol for `tls.sni` unless one is chosen, so it holds TLS on TCP and QUIC alike (`drop if pkt.dst_port == 443 and tls.sni ends_with ".example"`; `tcp` or `udp` holds the one), and `pkt.proto == tcp` for `http.host`; its port is 443 or 80 unless others are given, and the zone's held ports read `tcp/443, udp/443` for it. The form reads such a rule back as it wrote it. Adding one (`SettleNameShortcut`) also adds ` and not l7` to a one-line `allow` or `redirect` of established connections above it (before a comment on its line), so a held connection's first bytes are not let through as established before f-l7 reads them; removing the zone's last rule by name takes it off again, since `l7` is refused in a block that holds nothing. A shortcut with an `or`, or written over several lines, is left as it is, and rule 9 refuses the policy, naming its line.

### Limits

- **QUIC** (§ "QUIC" above): versions 1 and 2 only; another version, a packet that does not open, or a flow that moved to a new tuple (connection migration) has its fields absent. A ClientHello over 4 datagrams or 16 KiB of CRYPTO data is not read whole (decided at the deadline with what came). A held QUIC flow's datagrams leave the way a TCP flow's held bytes do (on the link the rules sent them by, or into the port they came in by; "Policy routes by input interface", below, applies to them as to TCP). A denied QUIC connection gets no reset: the client waits out its own timeout. `quic.version == other` refuses the versions whose names cannot be read. Every Initial on an allowed QUIC flow goes through f-l7 (the guard), which costs a handshake a trip or two through it.
- **`http.host` judges the first request only**, and **`tls.sni` cannot see HTTP/2 connection coalescing**: f decides a connection once, by the name it opened with.
- **Encrypted Client Hello.** `tls.sni` is the name the client puts in the clear in its TLS ClientHello. Most clients put the name they are connecting to there. A client using Encrypted Client Hello (Chrome and Firefox do, for sites whose DNS publishes an ECH key, which today means most sites on Cloudflare) puts the name of the provider there instead, such as `cloudflare-ech.com`; the real name is encrypted and f does not see it. For those connections a rule on `tls.sni` cannot tell one site from another on the same provider. Pair name rules with `observe dns_responses` on the clients' DNS, and keep the clients on a resolver the policy trusts; then f knows the name from the client's own DNS question. f never decrypts anything: if a name is hidden from f, it stays hidden. On a gateway the observe is written in the `@xdp` block of the zone the responses arrive on and keyed by the client (§ DNS-observed tables, "On a gateway"); the recipe, with its limits, is [howto/filter-by-name-with-ech.md](howto/filter-by-name-with-ech.md).
- **Policy routes by input interface, in an endpoints zone.** Where the block's rules redirect a held connection by XDP (a gateway's `redirect to`), f-l7 sends its bytes on the link its own segments left by; where they hand it to the kernel's forwarding (`allow` at a gateway), its bytes enter the port it came in by as its own segments did, sealed where that port runs generic XDP. Either way an `ip rule iif` route, and netfilter's conntrack and NAT, apply to them as to the rest ("Where f-l7's packets leave"). In an endpoints zone the tc park records nothing, so there f-l7 sends through the box's output path, whose route lookup has no input interface: an `ip rule iif lan0 lookup 100` matches the forwarded packets and not f-l7's, the main table has no route out of that uplink, and the kernel takes the destination to be on that link. There, redirect the zone's traffic with `redirect to <zone>`, or route the second uplink by source (`ip rule from <that uplink's address> lookup 100`, with `snat to` that address for the clients that leave by it).
- **`proxy to`**: a gateway's `@xdp` blocks only, with a `masquerade` or `snat` above the rule but no `dnat`; `mode = transparent` only to a proxy on the box or behind a zone's port other than the client's, and for connections of the proxy's family; IPv4 and IPv6 ("Handing a connection to a proxy", above).
- **A connection to the box itself is not held** ("What the datapath does with a held connection", above): a rule by name never decides a connection to one of the box's own addresses, and a `tls.sni` rule cannot keep a client off the box's console by name. Rules by address and port do.
- **Not inspected:** fragments of a held connection, IPv4's and IPv6's (the first is dropped), a TCP segment behind more than five IPv6 extension headers or a third VLAN tag (dropped as `unreachable`, or not IP to the block), a segment behind an authentication or ESP header (not TCP to the block), TCP Fast Open data on a SYN (taken off it by the tc companion; the client sends it again as ordinary data, which is held).

### Handing a connection to a proxy: `proxy to`

A rule by name decides once; a policy that wants every request judged (paths, methods, a WAF, a malware scanner, a cache) hands the connection to the user's own proxy (Envoy, HAProxy, Squid), which f never becomes. An `upstream` declares it; `proxy to <upstream>` hands it the connections a rule matches:

```fwl
table blocked_names {
  kind = fqdn
  max = 100000
  source = "/var/lib/f/tables/blocked_names.txt"
}

upstream squid {
  address = 10.0.2.5
  port = 3128
  mode = proxy_v2
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if pkt.src_ip in [192.168.1.66]
drop if pkt.dst_port == 80 and http.host in blocked_names
proxy to squid if pkt.dst_port == 80
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

`upstream <name> { address = <IPv4 or IPv6> port = <1-65535> mode = proxy_v2 | transparent }`: `address` and `port` are required; `mode` defaults to `proxy_v2` (a PROXY protocol v2 header from the box's own address); `transparent` connects from the client's own address and port and sends no header ("Transparent mode", below). Attributes may end with `;`. `proxy` and `upstream` are reserved words. An upstream no rule names is a warning. One address and port declared twice with two modes is refused (fwd tells the modes apart by the proxy's address and port).

**The rule.** `proxy to <upstream>` is terminal and decided once per flow by f-l7, with or without L7 fields (rule 9): it is an L7 rule for every analyzer rule above (it names its ports, rule 4; what follows the first L7 rule is decided by f-l7, rule 5). It is kept off `terminal_action`, so `default proxy to x` is a syntax error, and it is not written in a `def`. Refused: a protocol other than TCP (`pkt.proto == udp`, a `quic.*` field); an upstream not declared; at an endpoints zone's `@tc_ingress`, what its own rules refuse (below, "At an endpoints zone"); a `dnat` above it in its block (a port forward's client connects to the box's own address, and f-l7's listener takes only connections through the box: forward the port to the proxy itself, `dnat to <proxy>:<port>`, which then sees the client's address); a rule that forwards (`allow`, `redirect`) between the block's first `masquerade` or `snat` and its first L7 rule (below, "Below a masquerade"); and, decision 9, a `proxy to` that reads a name on a port another rule by name decides (that rule would be decided on connections f-l7 terminates, not parked): hand the whole port to the proxy (a `proxy to` without a name, which rules by name may precede), or decide by name on another port.

**Terminated ports.** A TCP port some `proxy to` rule's packet part can match is *terminated* for every flow the block holds to it; the other held ports are parked as before. `fwl compile` lists the two apart (rule 6):

```
l7: zone 'lan' terminates tcp/80 (rule 2) in f-l7 for proxy to squid (proxy_v2 to 10.0.2.5:3128): the box answers every SYN to those ports, f-l7 connects onward to the original destination for a flow its rules allow and resets one they drop
l7: zone 'lan' holds no port beside those it terminates for f-l7; f-l7 decides rules 1-3 and the default once per flow; fail closed: held while f-l7 is gone
```

A zone with rules by name on other ports lists those as it always did (`holds tcp/443 (rule 4), udp/443 (rule 4) for f-l7`).

On a terminated port the box answers the SYN itself (a port scan sees the port open) and f-l7 holds the connection by sockets. f-l7 reads the opening bytes (the ClientHello or the request head), decides the block's rules from the first L7 rule on, as for a parked flow, and acts:

- a `proxy to` decides: f-l7 connects to the upstream from the box's own address and sends a PROXY protocol v2 header first: the client's address and port as the source, the destination the client asked for as the destination, and the SNI (else the Host) as `PP2_TYPE_AUTHORITY`; then the bytes, both ways. To a `mode = transparent` upstream the leg leaves from the client's own address and port instead, and no header is sent;
- an `allow` or `redirect` decides: the connection goes on to the original destination, from the client's own address and port (a socket with `IP_TRANSPARENT`, which fwd makes and connects to that destination), or, below a `masquerade` or `snat`, from the address the rewrite would have given the flow; f-l7 relays; the zone a `redirect` names is the box's routes' to choose;
- a `drop` or `reject` decides: the client is reset, and a drop event names the rule and the name.

Rules that need no name are acted on before a byte is read (`proxy to squid if pkt.dst_port == 80` with no rule by name before it): a protocol whose server speaks first works, and a connection handed to a proxy waits at most a quarter of a second (`f-l7 --authority-wait-ms`) for a name to put in the header. One that needs a name and sends none within the deadline (`hello_timeout`, 5 s) is reset, as the park resets.

**Transparent mode.** `mode = transparent` is for a proxy that reads no PROXY header (nginx without `proxy_protocol`, HAProxy without `accept-proxy`, Squid's `accel` port without `require-proxy-header`, an appliance): fwd's broker connects the leg to it from the client's own address and port (`IP_TRANSPARENT`, f-l7's mark, bound to the client's tuple) and f-l7 sends the client's bytes from the first, so the proxy's peer is the client. What the proxy learns of the destination is what the protocol says (the Host, the SNI); the socket's destination is the proxy's own address. A connection the rules hand it without reading a name is connected at once: there is no header to wait for a name for.

The proxy answers the client's address, so its answers must come back to the box, and that holds in two places only, which fwd checks per connection by the kernel's routes (`RTM_GETROUTE`, as the leg's socket is routed): **the proxy on the box** (a `local` route to its address), and **the proxy behind a port of the box with the tc companion** (every `@xdp` zone's port in a bundle that terminates flows) **that is not the port the client's address is routed by** (a proxy beside its clients answers them directly). Anything else (the clients' own segment, a port of no zone, no route) is refused: `EXDEV` on the broker pair, counted in fwd's `broker_refused_transparent`, and f-l7 resets the client and reports a drop by the `proxy to` rule (`term_proxy_refused`, `f_l7_terminated_total{result="proxy_refused"}`). So the routing requirement, which f cannot check from the box: the proxy's own route to the clients' addresses goes through the box (on the box, or a default route via it). How the answers are caught:

- **Behind a port**: before connecting, fwd makes a `TERMINATE` conntrack entry for the leg's own tuple (client address and port to the proxy's address and port, of either family, the flow's zone as its `l7_base`). The proxy's answers then meet the server-facing check (`fwl_l7_reply`) in that port's `@xdp` program, before its rules, and go up to the box with the companion's `l7.terminate_mark`, where table 247 makes them local and the stack finds the leg's socket by its 4-tuple; the leg's own segments leave past the link guard's terminate pin by the same entry. An entry another flow holds on that tuple is not taken (`EADDRINUSE`, a refusal: a client that reuses one source port for two connections at once that go to one proxy); an earlier leg's `TERMINATE` entry is kept, and a leg in TIME_WAIT on it is taken over or destroyed as for an onward leg ("TIME_WAIT", below). A claim made for a connect that failed at once is taken out again.
- **On the box**: the proxy's answers are the box's own packets, which no `@xdp` program sees. fwd adds a reply rule per transparent upstream, `ip rule add iif lo from <address> ipproto tcp sport <port> lookup 247 pref 2471` (`iif lo` is every locally made packet's input interface in the route lookup), so they are routed to table 247's local route and delivered to the leg's socket. The rule takes everything the box sends from that address and port, so the proxy's port is f's alone: a client that connects to it directly gets no answer. The box's own connections to it are local either way. The rules follow the loaded ruleset (added and taken out at each load), leave with the terminate routes when a bundle terminates nothing, and with fwd; fwd clears rules at that priority in table 247 a daemon before it left, at its first load. A loopback address is refused by the compiler: the kernel routes no answer from 127.0.0.0/8 or ::1 to a client's address.

The compiler refuses besides: a `proxy to` a transparent upstream in a rule that could match connections of the other family (a client's address connects only to a proxy address of its own family): the rule's packet part must compare `pkt.src_ip` or `pkt.dst_ip` (an IPv4 upstream), `pkt.src_ip6` or `pkt.dst_ip6` (an IPv6 one) with `==` or `in`; an unspecified, multicast, broadcast, IPv6 link-local or IPv4-mapped address; and any `proxy to` a transparent upstream at an endpoints zone: in a cluster the proxy pod's answers to a pod's address are routed to that pod, never back through the node that connected from it (the Kubernetes agent refuses `mode: transparent` in `spec.upstreams` likewise). `l7.json` carries the mode (`upstreams.<name>.mode`, `docs/reference/l7-ruleset.schema.json`), and fwd reads it from its own copy of the ruleset, never from f-l7's request.

**The datapath.** In the zone's `@xdp` program the park meets a held segment to a terminated port first: a SYN makes the flow's conntrack entry `TERMINATE` (`l7_state` 4, its `l7_base` the zone's id, which f-l7 reads) and goes up to the box's stack tagged for the zone's tc companion (the XDP metadata, its IP length overwritten so that without a companion the stack drops it), as does every later segment of the flow. The companion gives it fd.yaml's `l7.terminate_mark`, and fwd's policy route for that mark (`ip rule fwmark <mark>/<mark> lookup 247`, `local 0.0.0.0/0 dev lo` and `local ::/0 dev lo` in table 247) makes it local. The namespace's `sk_lookup` program (`fwl_l7_lookup.bpf.o`) then gives a SYN whose entry is `TERMINATE` to f-l7's listener, refuses an unrecognised SYN to an address that is not the box's, and leaves a lookup on `lo` or to the box's own addresses alone: the box's own services on a terminated port are untouched. Established connections are found by the stack's own 4-tuple lookup. The server-facing check (`fwl_l7_reply`, in every `@xdp` program) passes up the far side of a terminated flow (what the server sends to f-l7's onward socket) the same way; so a bundle that terminates flows has a companion on every `@xdp` zone. A flow to the box itself is not terminated (it is not held). A segment to a terminated port without an entry goes up too: the stack finds f-l7's socket, or drops it.

**At an endpoints zone** (a Kubernetes node's pods: `@tc_ingress(pods)`, *since 0.18*). `proxy to` stands in an endpoints zone's `@tc_ingress` too, where the park is the tc program's own (§ "The datapath tail" has the shape of that block): a pod's connection is handed to the proxy from the node. Two things differ from a gateway's.

- **The onward leg leaves from the node, and only where the node would have given the destination its address anyway.** A pod's connection connected onward from the pod's own address would leave through the node's stack, and the replies, addressed to the pod, would be forwarded to the pod and never reach f-l7. So at an endpoints zone fwd's broker connects a terminated connection's onward leg (an `allow`, or no rule after the `proxy to` taking it) from the node's own address, a port the kernel picks and no mark: the node's own connection, as the leg to the proxy is. A destination would then see the node where it would have seen the pod, which matters wherever the node's address is trusted more than a pod's: a pod on the node (a node's traffic to its own pods is always admitted), another node's listeners, a link-local service such as a cloud's metadata server (whose hop limit stops a pod, not the node), any range admitting the nodes. So the broker connects one only to a destination the node's masquerade would have given the node's address anyway: of a family some endpoints zone masquerades (`masquerade`, `masquerade6`), outside that zone's table of ranges it leaves untranslated, not one of the box's own addresses, and not unspecified, loopback, link-local (169.254.0.0/16, fe80::/10), multicast, broadcast or IPv4-mapped. And only where the kernel would route the leg out of an interface attached to such a zone (the uplink, where the masquerade it stands in for would have applied): fwd asks the kernel's route for the destination as the leg's own socket would be routed (`RTM_GETROUTE`, an output lookup), and refuses one that is not a unicast route out of one of those interfaces, so a destination the ranges miss (another node's address the API does not list, reached through the tunnel or WireGuard; a pod's address, through its veth; the node's own) is refused too. fwd reads those from its own bundle (the manifest's `l7.terminate.onward`: the masquerade tables, and the masquerading zones in `zones` and `zones6`, whose attached endpoints are the interfaces; the masquerade tables' maps, its own address maps), never from f-l7; anything else is refused (`EPERM` for the destination, `EXDEV` for the route; `broker_refused_onward` in `fctl l7`, and of it `broker_refused_onward_route`), and f-l7 resets the connection and reports it as a drop by the rule that allowed it (`term_onward_refused`, and of it `term_onward_refused_route`). The Kubernetes agent writes its `proxy to` by name so that it never terminates such a destination at all (below, and kubernetes.md). So a `proxy to` there may read a name (`tls.*`, `http.*`) and the destination as at a gateway, and the rules from the block's first L7 rule on may allow.
- **The terminate predicate is the rule's packet part.** At a gateway it is TCP to the ports a `proxy to` names; here it is each `proxy to`'s packet part as the datapath reads it at the SYN: its ports, its client addresses (`pkt.src_ip`, `pkt.src_ip6`) and its destination (`pkt.dst_ip`, `pkt.dst_ip6`), against literals and tables. So a connection no `proxy to` can take (another pod, another destination, an allow above it carried into the rule as `not (...)`) is parked as before (or not held at all) and keeps the pod's address; only one some `proxy to` can take is terminated, and of those f-l7 hands to the proxy what the rule's name takes and connects the rest onward from the node. A destination in a table f-l7 alone reads (`l7_only`) is left out of the predicate (the datapath reads no such map), which then terminates the rule's port, and f-l7 reads the table; a table a `proxy to` selects its clients by cannot be `l7_only` (refused: the predicate would take every pod's connections). No source rewrite may stand above it (none is built at a tc hook). A destination table read with `in` may be a `value = ident` table (an ipcache): the datapath asks the trie it already loads for any covering entry, and f-l7 reads the table's keys from its file, the identities unread, so both read the same set and the bound costs the program no map beyond the table's own. The Kubernetes agent bounds its `proxy to` by name this way, `not pkt.dst_ip in ipcache` (kubernetes-internals.md). `ident(...)` itself is refused in such a rule, as in every rule f-l7 decides (rule 5: f-l7 reads no identity).
- **The datapath tail's pick is kept.** A terminated connection makes no copy events, so the terminate step keeps the pick of the block's datapath tail (§ "The datapath tail", rule 10) for the SYN in the `TERMINATE` entry, in its `l7_copies` (the tail's entry plus one, 0 without a tail), and f-l7 reads it when it accepts the connection: one the rules before the tail do not decide (the proxy does not take it, no name admits it) is decided by that entry, as a parked connection is by its copy's. The same at a gateway's park, and at a gateway's terminate step below a source rewrite (`fwl_l7_term_wire`, at the block's first `masquerade` or `snat`), which takes the SYN before the park: it computes the same pick there, since the tail's rules read the packet as it arrived wherever they run (§ Semantics, "Conditions read the original packet"), and keeps it alike. Until this, that step kept 0, and the decision changed: f-l7 denies a connection whose entry names none of the tail's entries, so every connection on a terminated port that the rules before the tail left undecided was reset, where the tail would have forwarded it onward (corpus `65_l7_proxy/seq_proxy_below_a_masquerade_keeps_the_tail_pick`, a `drop if pkt.dst_ip in geoip(RU)` and a `redirect to wan` after a `proxy to` by name below a `masquerade`; `test_l7_proxy.py` `TestTailPickBelowARewrite`; `tests/system/test_l7_gateway.py` `proxymasq`).

```fwl
upstream squid { address = 10.96.0.50 port = 3128 }
table proxied { kind = cidr4 max = 1024 source = "/var/lib/f/tables/proxied.txt" }
endpoints pods

@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related] and not l7
drop if pkt.dst_port == 443 and tls.sni == "evil.example"
proxy to squid if pkt.src_ip in proxied and pkt.proto == tcp and pkt.dst_port == 443 and tls.sni ends_with ".corp.example"
allow
```

Here the pods in `proxied` have every connection to 443 terminated: a name under `.corp.example` is handed to `squid`, `evil.example` is reset, and the rest are connected onward from the node by the final `allow`. A pod not in `proxied` is not terminated (its 443 is parked for the drop by name, and keeps its own address). Written `proxy to squid if pkt.dst_ip in [203.0.113.0/24] and pkt.dst_port == 443`, only connections to that range are terminated, and every one of them goes to the proxy.

A SYN the terminate predicate takes makes the entry `TERMINATE` and is given fd.yaml's `l7.terminate_mark` by the park itself (the tc program writes the skb's mark; there is no companion), and goes on to the node's stack, where fwd's policy route and `sk_lookup` program take it to f-l7's listener as at a gateway; every later segment of the flow likewise. Where no terminate mark is written (fwd has not routed it) the segment is dropped. f-l7's own end of the connection carries f-l7's mark, which the pods' `@tc_egress` passes as judged (`fwl_l7_marked`, its skip of what f sends on its own). The pods' rules above the park (the Services translation, the egress and ingress checks of the agent's text) have decided the SYN first: a connection NetworkPolicy refuses is refused before it is terminated, and one to a ClusterIP is terminated with its backend as the destination. The oracles: `fwl/tests/corpus/65_l7_proxy/seq_pods_*.pkt` (handed to the proxy, by name, by destination, an allow by name above the proxy, the tail's pick kept in the entry). The Kubernetes side, which writes such a block for a FirewallPolicy: [kubernetes.md § Handing connections to a proxy](kubernetes.md#handing-connections-to-a-proxy).

**Below a masquerade.** The typical IPv4 home gateway masquerades in its LAN block, above the rules by name:

```fwl
upstream squid { address = 192.168.1.5 port = 3128 }

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
allow if pkt.dst_ip == 192.168.1.1
masquerade if pkt.src_ip in [192.168.1.0/24]
proxy to squid if pkt.dst_port == 80
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
```

A flow the block terminates is taken *before* its rewrites, as the client sent it: the terminate step runs where the block's first `masquerade` or `snat` is (on the packet as it arrived, for a segment the hold and terminate predicates match), and a segment it takes is not rewritten by the rewrites between it and the park, where it goes up. So the connection f-l7's listener accepts is the client's own, the PROXY v2 header carries the client's own address, and no NAT mapping or conntrack anchor is made for it. The source the rewrites would have given the flow is noted in its `TERMINATE` entry (the masquerade's address, or a `snat`'s; the last that applies, as for a forwarded packet; none for IPv6, which the XDP NAT does not translate). A flow its rules allow then goes on from that address: fwd binds the onward leg to it on a port the kernel picks, makes a `TERMINATE` entry for the leg's own tuple (so the server's replies go up to the box) and holds the leg's reply key in `fwl_nat` (`show nat` lists it as `proxy`), so that no masqueraded flow is given the same 4-tuple; the server sees the masquerade's address, as for a forwarded flow. Rules above the first rewrite decide every packet as before; rules between it and the first L7 rule may drop or count but not forward (refused: a terminated packet they forwarded would leave untranslated). A flow that reached the park rewritten (one the fail mode let through while f-l7 was gone, or parked before the policy terminated its port) is parked as before.

**TIME_WAIT.** When the server closes first, f-l7's client-side socket keeps the TIME_WAIT; a new SYN on that 4-tuple takes the stack's `TW_SYN` path, whose listener lookup runs the `sk_lookup` program, so the connection is taken over with TIME_WAIT's protections intact. When the client closes first on an onward connection, its TIME_WAIT is on the onward leg, which the kernel takes over at the next connect when the old connection used TCP timestamps; a server that sends none (Windows' default) makes that connect fail with `EADDRNOTAVAIL`, and fwd destroys the TIME_WAIT socket (`SOCK_DESTROY`) and connects again. An onward leg from a rewritten source is on a fresh port each time.

**Privilege.** f-l7 still runs with no capability, and opens no connection itself. fwd makes the listeners (`IP_TRANSPARENT`, f-l7's mark, a reuseport group per family, one listener per f-l7 worker, fd.yaml `l7.terminate_workers`) and hands them over with the rest. Both far legs are fwd's, asked for over a `SOCK_SEQPACKET` pair handed with the rest (include/f/l7/broker.h), and answered only for a 4-tuple conntrack holds as `TERMINATE`: the onward leg, which fwd connects to that tuple's own destination (from the client's address, or from the rewritten source above), and the leg to a proxy, which fwd connects only to an `upstream` the loaded ruleset declares (from the client's address for a transparent one, under the checks above). f-l7's seccomp filter refuses a socket of an IP family and a send with `MSG_FASTOPEN` (which would connect); it admits `accept4`, `setsockopt`, `getsockname`, `getpeername` and `connect` (fwd's handoff socket, which it dials again when fwd restarts). What a compromised f-l7 could still do with a handed socket, disconnect it (`connect` with `AF_UNSPEC`) and connect it elsewhere from a client's address, stops at the egress: the link guard (`fwl_l7_guard.bpf.o`), which fwd attaches at every interface wherever a bundle terminates flows, lets a TCP segment of a socket with f-l7's mark (not a raw socket's, nor a forwarded packet, which has none) leave only where conntrack holds its tuple as `TERMINATE`, forward or reversed, and refuses the rest (`not_terminated`, counted in `link_refused` and kept as the last refusal). The box's own segments on a leg keep its entry alive.

**Fail mode and restarts.** While f-l7 is gone, a SYN to a terminated port is dropped in a zone that fails closed (the client retries on its own timer), and parked as before in one that bypasses, so that the fail mode lets it through uninspected. Connections f-l7 held end with it: the kernel closes its sockets, which resets (or closes) both legs; a restart of f-l7 ends every terminated connection. A SYN taken by the listeners while f-l7 was gone waits for the next f-l7, and fwd resets every one still waiting when f-l7 disconnects.

**fwd restarting.** A restart of fwd is not one of f-l7's: the connections f-l7 relays go on throughout, and with `on_stop: keep` no new one is lost either. f-l7's hello says it holds the listeners while fwd is away (`"proxy_hold": 1`, include/f/l7/handoff.h), and fwd then hands it its sk_lookup link (`{"update": "proxy_hold"}` with `lookup_link`; a reload swaps the program inside that link, so the descriptor keeps naming the one in force). When fwd goes, f-l7's descriptor keeps the program attached, so the kernel goes on giving terminated SYNs to the listeners, which f-l7 then accepts on none of: the kernel completes the handshake and queues the connection (the listen backlog is 4,096). A connection already accepted whose far leg comes due meanwhile, or was being asked as the broker went, waits with the bytes it sent (`term_held`); nothing is decided by a broker that is not there. The next fwd's handoff decides each again by the ruleset it carries, from those bytes, and asks its broker for the leg, which it checks as it checks any (conntrack's `TERMINATE` entry, an upstream its ruleset declares); its listeners replace the old ones, which f-l7 goes on accepting on for 5 s for what they queued (`term_drained`) before closing them, and it lets the old link go, so new SYNs go to the new listeners. fwd exiting with `on_stop: keep` leaves the policy routes as a SIGKILL leaves them, so a terminated flow's packets stay the box's own and never go on around the proxy as forwarded ones (before, a clean stop took them out: a new connection to a terminated port reached its destination straight for as long as fwd was away), and, for an f-l7 that holds, resets nothing the listeners queued. f-l7 holds for at most 60 s (`f-l7 --proxy-hold-ms`), then lets the link go, resets what waited (`term_hold_expired`) and accepts again, a leg failing for want of a broker, as before. An fwd from before hands no link and an f-l7 from before says nothing of it: either goes on as it did, a SYN refused or dropped while fwd is away, a connection whose leg comes due then reset. Measured with HAProxy under steady load in both families, TLS by name and HTTP in the clear (`tests/system/test_l7_gateway.py --only proxyrestart`): fwd stopped cleanly for 3.8 s, 0 connections failed and none reached the server around HAProxy, where before 9 were reset and 221 went straight to the server; killed for 1.4 s, 0 failed, where before 218 were refused and 7 reset; the longest a connection waited was the time fwd was away; the same on Linux 6.6. With `on_stop: detach` the routes and the datapath come off and the box forwards neither family until the next fwd is armed (§ 6.3), so a new connection while fwd is away connects to nothing rather than going around the proxy. Until IPv6 forwarding was lowered with `ip_forward`, an IPv6 one connected straight to the server: 90 to 96 a round under the suite's load on 0.18.0 to 0.18.3; since the hold that load opens none while fwd is away (the connection held across the gap holds it up), and one made then by hand still connected.

**A second fwd that goes in the middle of its handoff.** The kernel runs the namespace's sk_lookup programs in the order they were attached and takes the first that picks a socket, so while f-l7 holds the link of fwd A, A's program picks A's listeners and the next fwd's, attached after it, picks nothing. That fwd, B, is handed f-l7's connection, sends its handoff, reads f-l7's hello and answers it with its own link; it may die (a crash, or a clean exit, which differs only in what B itself resets as it exits) between any two of those. f-l7 now keeps A's link attached after B's handoff until B's link comes or the old listeners' 5 s drain is over (`retiring`, include/f/l7/proxy_hold.h), and holds for a B that goes in that window by it. A hold lasts 60 s from the going of the last fwd whose handoff f-l7 took, and a connection waits for a broker at most 60 s in all, from the first time it waited, however many fwds go meanwhile. Each variant, then C starting, before or after the bound (include/f/l7/proxy_hold.h, src/l7/terminate.cc; `tests/test_l7_proxy_hold.cc`, `tests/test_l7_terminate.cc`'s `ProxyHoldTest`, `tests/test_l7_host.cc`'s `L7HoldPeerTest`, and `tests/system/test_l7_gateway.py --only proxyrestart`, whose double restart rounds kill A and stop B at each point with `fwd --testing-die-at accept|handoff|proxy_hold --testing-die-by kill|exit`, flags for the tests alone):

| B goes | Link and program f-l7 holds | Queued connections decided by | Hold's time | As the hold was first written | Now |
|---|---|---|---|---|---|
| before its hello is answered (f-l7 connected or not) | A's link, A's program, A's listeners; B's link and listeners go with B | C's ruleset, at C's handoff | runs on from A's going; past it, let go at A + 60 s | as now; nothing leaks, no bypass | the same |
| after answering the hello with no link (a bundle that terminates nothing, or whose sk_lookup did not load) | A's, as above | C's | runs on from A's going | as now (the terminators were made not holdable, which changed nothing while held) | the same |
| after its handoff, before its link | A's link (retiring), A's program; A's listeners held again, neither accepted on nor closed, B's beside them | C's: C's handoff drains A's and B's listeners for 5 s from then, and decides what waited | from B's going | B's handoff let A's link go at once and nothing was held for B's going: no program was attached, so a new terminated SYN met the box's own socket lookup (refused, or a socket of the box bound to the wildcard address on that port took it); what A's and B's listeners queued was accepted with B's broker gone and reset; B's clean exit reset what B's listeners queued. No forwarding around the proxy (the routes stay) | held, no connection fails (the double restart round at `handoff`) |
| after its link, within the 5 s drain of A's listeners | B's link, B's program, B's listeners; A's, being drained, held too | C's | from B's going | held, but A's listeners were accepted on and closed as their drain ended while held, and a connection re-asked of B's broker as B went waited a whole new 60 s (up to 120 s in all) | A's listeners held and drained anew from C's handoff; no connection waits past 60 s in all |
| after the drain | B's, as for A | C's | from B's going | as now | the same |

In every variant nothing leaks: each link is closed once, by f-l7 when the next fwd's link comes, when the drain or the bound is over, or when an fwd goes before its handoff (the link it handed is let go, A's is kept), and a listener handed over is drained once and closed. A link handed by an fwd whose handoff f-l7 never took is let go as that fwd goes, holding nothing. Past the bound it is as after any hold: the link let go, what waited reset (`term_hold_expired`), the listeners accepted on with no broker. One thing the table shows that is not the hold's: with no program attached and the routes in place (an fwd from before killed, or any fwd away past the bound with `on_stop: keep`), a terminated SYN is delivered to the box, and a box socket bound to the wildcard address on that port takes it, as it would any connection to the box; the program, which refuses such a SYN, is what keeps it from them. Also new: a connection still reading its opening bytes when a handoff (a reload's, or the next fwd's) comes was acted on by what the ruleset before it had decided from its tuple, waiting for the name; it is now decided again by the ruleset in force when its bytes are whole, so a stale ruleset never proxies what the current one drops.

**What it costs.** Two TCP sockets per terminated connection and every byte through f-l7 (the relay, decision 8; the sockmap splice is not shipped); terminated segments bypass GRO on the way in (their IP header is rewritten for the companion). The park's per-source and global caps bound the connections waiting for their first bytes; `f-l7 --max-relayed` (8,192 a worker) bounds those held.

**Flow records and counters.** In a zone with `l7_names = all`, a terminated connection f-l7 hands to a proxy or connects onward is a flow record, by its rule and name, as a parked one is (at most `--names-per-s` a second a zone). `show l7` says what became of terminated connections (`terminated`: accepted, to a proxy, onward, reset by a rule, at the deadline, by a cap, not the datapath's, far legs that failed, TIME_WAIT destroyed, closed, reset, open now), and f-metrics has `f_l7_terminated_total` and `f_l7_terminated_open`.

**What the oracles prove.** That a segment to a terminated port goes up with the entry `TERMINATE`, both sides, IPv4 and IPv6; below a `masquerade` or `snat`, that it is taken on the client's own tuple, makes no NAT anchor and notes the rewrite's source (`l7: {onward: ...}`), while a port nothing terminates is rewritten and forwarded; that other ports park or forward as before; at an endpoints zone, that only what a rule's packet part takes is terminated and that the datapath tail's pick is kept in the entry (`l7: {tail: ...}`); that a rule bounded by an ipcache read with `in` terminates no address the table covers (a pod, a node, a range) and that f-l7's reading of the same table lets the next rule decide such a connection by name (`seq_pods_proxy_by_name_bounded_by_an_identity_table`), and that `ident(...)` there is refused; the fail mode (`fwl/tests/corpus/65_l7_proxy`, three oracles); the guard's terminate pin with `BPF_PROG_TEST_RUN` (`fwl/tests/unit/test_l7_guard.py`). What f-l7 sends the upstream and what reaches the server are the system test's (`tests/system/test_l7_gateway.py --only proxy proxymasq proxies`, with HAProxy, Envoy and Squid, each reading the client, the original destination and the name from the header); never what the upstream does.

### The ruleset f-l7 is given: `l7.json`

A bundle whose policy holds flows for inspection carries `l7.json` beside `manifest.json`; a bundle that holds none has no such file, and its manifest no `l7` section. f-l7 reads it at start and at every reload. The format is `docs/reference/l7-ruleset.schema.json` (JSON Schema, draft 2020-12), version `f-l7-ruleset/1`; `fwl/fwl/l7ruleset.py` writes it, and `fwl/tests/unit/test_l7_ruleset.py` holds every file the compiler writes to the schema. A reader refuses a `schema` value it does not know and an `abi` it does not speak.

What f-l7 does with it, for a held flow:

1. The copy event's `zone_id` names the zone (`zones.<name>.zone_id`, `log_abi.zone_id` of the name).
2. f-l7 reads the flow's facts from the reassembled opening bytes: a TLS ClientHello gives `tls.present`, `tls.sni`, `tls.alpn` and `tls.ech`; an HTTP/1.x request head gives `http.present` and `http.host`; anything else gives no facts. A field that was not read is **absent**, and every comparison on an absent field is false, `ne` included. `not` is plain negation: `{"not": {"field": "tls.sni", "op": "eq", ...}}` is true for a flow without an SNI.
3. It evaluates the zone's `rules` in order, each `when` over the facts and the event's `wire` tuple (the packet as the block's rules read it, before any rewrite of the block), and stops at the first that is true. The last entry is the block's default, whose `when` is `{"all": []}`, so one always is. In a zone with a datapath tail (`tail`, § "The datapath tail"), reaching the entry it names, the entry the copy event's `tail` names decides instead.
4. It writes the verdict into the flow's conntrack entry: `l7_state` ALLOW for a rule whose `verdict` is `allow` and DENY for `deny`, and `l7_rule` the index of the deciding entry in `rules`. The datapath forwards every later segment of an allowed flow by that entry's action (an `allow` passes, a `redirect` forwards to its `to`), which is why the index, not only the verdict, is written. Indices 0xFE (the fail mode's bypass) and 0xFF (undecided) are reserved, so `rules` has at most 253 entries. Beside the index, in `l7_released`, it writes the entry's `tag` (below).

Which ruleset: the one the copy's program was compiled with, named by the copy's `stamp` (below), not whichever f-l7 was handed last.

#### Reloads: a copy is decided by its own ruleset

A reload puts the new bundle's programs on hook by hook (each zone's `@xdp`, then every endpoint's `@tc_ingress` and `@tc_egress`), and `fwd` hands f-l7 the new `l7.json` once they are on. Before the stamp below, a copy that one of the new programs made before that handoff was decided by the old ruleset, and one the old programs made (in a ring at the handoff, or a flow they parked whose deciding copy came late) by the new: an entry of the datapath tail picked for one ruleset is another entry, or none, of the other, and a rule by name may be another rule. The datapath's pick read as none is a deny, so a connection both policies allow was reset (`l7/default`, under the old ruleset's `policy_id`; Kubernetes, kind_l7's L13, after a FirewallPolicy and an FQDNPolicy were deleted). Now:

- **The stamp.** `l7.json`'s `stamp` is the ruleset as a 24-bit number, never 0: the first three bytes of a SHA-256 of the ruleset without its rules' text (`l7ruleset.stamp`; the source's digest is in it). Every park of the bundle writes it into every copy event (`stamp`, three bytes little-endian at offset 37, the former padding after `proto`; `FWL_L7_STAMP` in the object's C). The event keeps its 128 bytes and version 1, and the conntrack entry its 24 bytes; no map is added. A bundle compiled before the stamp writes 0, and its `l7.json` has none, which reads as 0.
- **f-l7 keeps the rulesets a reload is between.** When a handoff puts a ruleset of another stamp in force, f-l7 keeps the one it replaces for three hello timeouts (15 s by default, longer than any flow it parked waits for its deadline), at most four of them (`kRulesetsKept`, the oldest let go in a burst of reloads). New tables for the ruleset in force (a table update or delta, the same stamp) keep nothing.
- **`fwd` offers the new ruleset first.** Before it attaches a reload's programs, `fwd` sends a connected f-l7 `{"update": "ruleset", "bundle": <dir>, "ruleset": <l7.json>, "tables": {...}}` with no descriptors (`include/f/l7/handoff.h`, `kUpdateRuleset`), if that f-l7 said it reads one (`ruleset_offer` in its `FL7T` datagram); f-l7 keeps it beside the one in force, and the handoff after the attach puts it in force as before.
- **A copy is decided by its stamp's ruleset.** A pending flow's pick, its zone and its stamp are its latest copy's, so a flow whose copies straddle the swap is decided by the program it met last, pick and rules together. If f-l7 holds no ruleset with that stamp (an f-l7 that does not take offers, a handoff that has not come), the flow waits for it, held and never released by the stall timer, and is decided as it would have been once it comes (`ruleset_waits`); if its deadline passes first it is refused as a flow with no rules (`ruleset_unknown`, in `unknown_zone` too): closed, as before. A QUIC connection the same. `show l7`'s `reloads` counts the offers, the decisions by a ruleset not in force (`decided_by_another`), the waits and the refusals.

What this does not change: a terminated connection (`proxy to`) is decided by the ruleset in force when f-l7 accepts it, with the pick its SYN's program kept in the entry, which has no room for a stamp. A stamp is 24 bits: two rulesets kept at once with one stamp are told apart by nothing (the newer replaces the older, counted `ruleset_stamp_clashes`), about one reload in sixteen million. The oracles: `tests/test_l7_daemon.cc` (`ReloadTest`, `L7RulesetStampTest`, and QUIC's), `tests/test_l7_abi.cc`, `fwl/tests/unit/test_l7_abi.py`, `fwl/tests/unit/test_l7_ruleset.py` (`TestTheStamp`: every park's C carries the stamp `l7.json` does), `tests/test_l7_host.cc`, and the system tests' `reload` scenario (`tests/system/test_l7_gateway.py`, `tests/system/test_l7_endpoints.py`): twenty reloads between a bundle with a datapath tail and one without while clients open connections, with offers and without; at 07890ce6 the same scenario reset 4,688 of 6,515 allowed connections at the gateway and 462 of 1,005 at a pod's veth, and none since.

#### A decided flow across a reload

A flow f-l7 allowed is decided once: every later segment is forwarded by the entry its conntrack entry names, and a reload that adds or takes out a rule above that entry moves it. Until 0.18 the entry named it by its index alone: after such a reload the new program's entry of that index forwarded the flow, so an allowed connection's later packets were dropped where that entry drops, or forwarded another rule's way (another `redirect to`, another `proxy to`, the kernel's instead of a redirect). Measured on the gateway and at a pod's veth with four connections to each of two names: a rule added or taken out above theirs stalled the four whose index came to hold a drop, every time; taking a name's rule out left its connections forwarded by whatever came to stand at its index, and stalled the other name's. A denied flow stayed denied (`deny_drop` reads `l7_state` before any index). Now:

- **Each entry says how it forwards.** `l7.json` gives every entry of `rules` a flow can reach a `key` (64 bits, hex) and a `tag` (16 bits, never 0), digests of the way it forwards a flow it allows: its zone and its action with its target (`allow`, `redirect to <zone>`, `proxy to <upstream>`; `drop` and `reject` allow nothing), never its condition, its line or its index (`l7_rules.entry_identity`). Two rules that forward alike share them; an entry no flow reaches (after an unconditional rule, such as the default after a block's last `redirect to wan`) has neither. The emitter and `l7.json` compute them from the same tree, so the cases the program has are the tags f-l7 is given.
- **The entry names its rule by place and tag.** f-l7 writes the deciding entry's tag beside `l7_rule`, in `l7_released`, which a decided flow no longer needs (a pending flow's released prefix; `ApplyVerdict` cleared it); the park writes the bypass entry's tag beside 0xFE when the fail mode bypasses a flow (it is the value the park is called with for the fail mode, non-zero being bypass). The conntrack value keeps its 24 bytes, the copy event its layout, and no map is added.
- **The dispatch reads both.** Each entry has a case for its index with its tag (`FWL_L7_LABEL(k, tag)`) and one for its index alone (an entry an f-l7 from before the tags wrote, forwarded by its index as before); 0xFF goes the undecided way; any other pair was decided by an entry that forwards another way than this program's entry at that index, and its segment is dropped and counted `rule_moved` (in a zone that bypasses, while f-l7 is gone, it goes the bypass's way instead). A flow whose index holds, after the reload, an entry that forwards the same way is a case of both programs, and never notices the reload.
- **f-l7 rewrites the others.** When a handoff puts a ruleset in force, f-l7, with its workers stopped (no verdict is written meanwhile), walks `conntrack` and `conntrack6` (`BPF_MAP_GET_NEXT_KEY`, which its seccomp filter lets through for this) and, for every allowed entry of a connection not closed, finds the entry its pair is of in the rulesets it holds (the one in force, those kept from before it, and those offered ahead of the next reload, whose pairs it leaves alone) by its key, which names the zone too: one whose pair is a case of the ruleset in force is left; one whose way of forwarding an entry of the ruleset in force has is written with the first such entry's place and tag; one whose way none has, whose pair no ruleset f-l7 holds names, or whose pair names two ways that went two ways, is written DENY (fail closed: every later packet dropped, both ways, and the ends time out). It changes the entry in place, by the bundle's relabel program (`fwl/fwl/l7_relabel.py`, one for each conntrack map, which `fwd` loads on the pinned maps and hands f-l7, and f-l7 runs with BPF_PROG_TEST_RUN, which its seccomp filter lets through for this; no program is loaded by f-l7): a compare-and-swap of the entry's 64 bits from `state` on, made only while they say ALLOW by the pair the walk read, which changes the pair (failed closed: the state, the guard and the tag) and nothing else, so an entry a new connection's SYN made PENDING since the walk read it is left PENDING, and no element leaves the map ("Conntrack entries are changed in place"). Should the program's element change hands between its lookup and its swap, the swap succeeds only on an entry allowed by the same pair, whose relabel is the same (`include/f/l7/decided.h`, `SweepDecided`). Through 64bec477 it read the entry again and wrote it back whole: a new connection's SYN between the second read and the write made the entry PENDING from its own base and passed, and the write put the old connection's ALLOW back over it, its bytes unread (`TestARelabelAndANewConnection` in fwl/tests/unit/test_l7_park.py, step by step). It still does so, with that window, for a map whose program `fwd` did not hand (a bundle compiled before the relabel, or a program that did not load: `fwd` logs it) or whose program the kernel will not run. Afterwards, a flow it decides by an older ruleset (a copy the old programs made before the handoff) is written with the first entry of the ruleset in force that forwards the way the deciding one did, or refused (reset, a drop event, `decided_rule_gone`) where none does: the programs that forward it now would drop it.
- **What it means.** A connection allowed by name keeps being forwarded the way it was allowed while the policy in force forwards some connection that way, whichever rule did the allowing and wherever it now stands; the decision is not taken again (f-l7 keeps a flow's opening bytes 10 seconds at most), as it never was. Taking out the last rule that forwards a way (the only `redirect to dmz`, the only `proxy to squid`) cuts the connections allowed that way.
- **What it costs.** A flow whose index came to hold an entry that forwards another way is dropped from the moment its zone's new program is on until the walk, which runs once the reload's handoff comes: one TCP retransmission timeout or two (0.2 to 0.4 s measured on the gateway and at a pod's veth), a QUIC datagram or two. The walk read 9 entries in 0.2 to 0.6 ms on the gateway bench; a full table (65,536 entries a family) is two system calls an entry, and one more for each it relabels.
- **What it does not cover.** An entry an f-l7 from before the tags wrote (tag 0) is forwarded by its index, as before, until the connection ends: only an upgrade leaves such entries. Tags are 16 bits: an index whose entry, after a reload, forwards another way with a tag equal to the old entry's (one in 65,536 for each such index) is a case of both programs, so its old flows take the new way until the walk, which then fails them closed (a pair of two ways). f-l7 down while a reload moves entries: the moved flows are dropped until it is back, and then failed closed, since the ruleset they were decided by is not one it holds; with `l7_unavailable = bypass` they go the bypass's way meanwhile. A terminated connection (`proxy to`) has no `l7_rule` (its entry is TERMINATE) and is not concerned.
- **Counted.** `show l7`'s `reloads` adds `moved_with_their_rule` (rewritten by a walk or written so) and `closed_rule_gone` and `closed_unknown` (failed closed); f-l7's raw counters `sweeps`, `swept_moved`, `swept_gone`, `swept_unknown`, `decided_carried`, `decided_rule_gone`; the park's `rule_moved`.

The oracles: `fwl/tests/unit/test_l7_decided.py` (the BPF dispatch, pair by pair, against the interpreter's reading of it, `interpreter._l7_label_entry`: an entry's own pair forwarded by it, its index alone by it, another way's tag or an index past the ruleset dropped and counted, a denied flow dropped whatever its pair, the bypass's way with f-l7 gone, the bypass entry's tag written by the park), `fwl/tests/unit/test_l7_ruleset.py` (`TestTheEntriesAcrossCompiles`: a moved rule keeps its key and tag, a rule's condition is not in them, another action, target or zone is another key, an entry no flow reaches has none, the tags are the dispatch's), `fwl/tests/unit/test_l7_analyzer.py` (the cases), `tests/test_l7_decided.cc` (the labels, `Carry`, `Remap` and the walk against a fake map: moved, gone, unknown, closed, changed under the walk, bounded, relabelled in place, a SYN before the relabel left PENDING and one before a whole write written over; the reader of `key` and `tag`), `fwl/tests/unit/test_l7_park.py` (`TestARelabelAndANewConnection`: the relabel program on a loaded park, the pair alone changed, a SYN before it left held, its answers) and `tests/test_l7_daemon.cc` (`ReloadTest`: an old ruleset's decision after the handoff written with the entry in force, or refused where none forwards its way; one offered ahead written with its own); the three oracles' f-l7 stand-in writes the tag as f-l7 does, so every `.pkt` sequence runs the tagged cases. The system tests' `decided` scenario (`tests/system/test_l7_gateway.py`, `tests/system/test_l7_endpoints.py`) holds four connections each to two names open across a reload that adds a rule above theirs, one that takes out a rule above theirs, and one that takes out one name's rule while the other's forwards the same way, and at the gateway one that takes out the only rule forwarding one name's way (the kernel's `allow`, beside the other's `redirect to wan`), with a denied connection from raw sockets that goes on sending after its RST. At 8d80645a, at the gateway and at the pod's veth alike, the four connections whose index came to hold a drop stalled in each variant, and the gateway's connections whose way was taken out went on, redirected; now every connection whose way an entry still forwards by is forwarded to the end (the slowest ping 0.2 to 0.4 s where its index changed way, a few milliseconds where it did not), none whose way is gone is, and no segment of the denied connection reached the server, before or after.

A table a rule reads is given by id in `tables`, with its declared name, kind and `source`: f-l7 reads the file in the syntax `fwd` does (§ Tables) and `fwd` tells it of a runtime write: after every `table add`, `del`, `replace`, `reload` and `batch` (an operator's, a feeder's, f-agent's FQDN writes), `fwd` sends f-l7 the keys the write changed in the tables the ruleset reads, over the handoff's own connection, no descriptors: a table delta (`{"update": "table_delta", "v": 1, "base": G, "generation": G+1, "tables": {<source>: {"del": [<key>, ...], "add": [<line>, ...]}}}`, `include/f/l7/table_delta.h`), at once after a quiet 100 ms and otherwise merged with the writes that follow into one send at the end of the 100 ms (`include/f/l7_tables.h`). f-l7 applies a delta only to the table generation it holds, all of it or none, to a copy of the policy no connection is being decided by, which then becomes the policy in force whole (`include/f/l7/policy_store.h`), and decides the next connection by it; nothing is reloaded and no flow is touched. The tables go whole (`{"update": "tables", "generation": G, "tables": {<source>: <text>}}`, every file read again; `include/f/l7/handoff.h`) to an f-l7 that has not said it reads deltas (its `FL7T` datagram, `include/f/l7/report.h`), to one that asks (it refused a delta, or missed a generation), and for a write that changes more than a quarter of a table; a handoff carries the generation of the files it reads (`table_generation`). *Since 0.19* f-l7 says the generation it holds (its `FL7T` with `acks`) after every update it takes as well as at a handoff, and `fwd`'s status says it beside the one it sent and whether more is due (`l7.handoff.table_sends`: `generation`, `held`, `pending`; `held` null for an f-l7 that does not say), which is how f-agent knows f-l7 decides by a version's names before it says the version in force (docs/kubernetes.md, "Checked before it is in force"). *Since 0.19* as well, f-l7 says what it refused, with every `FL7T` while that stands (`refused`: `{what, generation, held, reason}`, `include/f/l7/refusal.h`): `handoff`, a ruleset and tables handed whole that do not read or are past its bound, which stands until a handoff is taken; or `tables`, a table update (whole or a delta) refused the same way, which stands until one at or past its `generation` is taken; `held` is the generation it held then, and decides by. It keeps what it held either way, and `fwd`'s status says the refusal (`l7.handoff.table_sends.refused`, null while none stands) and logs it once, so f-agent says each version that came with it refused, with the reason, rather than pending forever. `fwd` numbers its table sends from 1 in each process and says the epoch they are numbered in (`l7.handoff.table_sends.epoch`, 16 hex digits drawn when it starts), and whether f-l7 said anything since it connected (`told`); on a new connection f-l7 holds nothing of that `fwd`'s until it takes a handoff or the tables whole, says generation 0 until then, asks for the tables whole rather than apply a delta to tables another `fwd` numbered, and lets go of what it refused on the connection before. f-l7 keeps a handoff it refused for its ruleset or tables, descriptors and all (`include/f/l7/intake.h`), and tries it again with the next tables `fwd` sends whole (which the first delta after the refusal asks for, as it is from past what f-l7 holds): `fwd` hands no ruleset again before its next reload, so a policy brought back within the bound by a table write alone is taken then. f-l7's bound, `--max-table-entries N` (0, the default: none), counts every entry of every table together, the ipcache's too; a ruleset offered ahead past it is refused as one that does not read is, and `fwd`'s `show l7` says the entries f-l7 holds and its bound (`f_l7.table_entries`, `f_l7.max_table_entries`). docs/kubernetes-internals.md ("The ipcache told to f-l7") has the costs. A table only rules by name read (an `fqdn` table read by `tls.sni in`) has no map, since no BPF object reads it; `fwd` gives it one in memory, filled from its file, so it takes runtime writes through its file as any table does (`table list` says `"l7": true`). An `fqdn` table covers a name by the name itself, by `*.` and a proper suffix of it, or by `*`; `in_table` on a name is true when some entry covers it. The address and port kinds cover as they do in the datapath.

Packet conditions in `when` are only those f-l7 can answer from the wire tuple: `pkt.proto`, the ports, and the addresses (literals, prefixes and fed tables). The analyzer refuses every other packet field from a block's first L7 rule on, except in the datapath tail, whose entries f-l7 does not evaluate, so no ruleset needs more.

An example. For

```fwl
table blocked_names { kind = fqdn max = 1000 source = "/var/lib/f/tables/blocked_names.txt" }
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked_names
redirect to wan
```

the compiler writes (the hash and ids shortened):

```json
{
  "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 2735197870, "source_sha256": "a307...",
  "tables": {"0": {"name": "blocked_names", "kind": "fqdn",
                   "source": "/var/lib/f/tables/blocked_names.txt", "writable": false}},
  "zones": {"lan": {
    "zone_id": 2348902165, "fail": "closed", "names": "drops", "first_rule": 1,
    "held": [{"rule": 1, "proto": "tcp", "ports": [[443, 443]]},
             {"rule": 1, "proto": "udp", "ports": [[443, 443]]}],
    "rules": [
      {"rule": 1, "line": 7,
       "text": "drop if pkt.dst_port == 443 and tls.sni in blocked_names",
       "action": "drop", "verdict": "deny",
       "when": {"all": [{"field": "pkt.proto", "op": "in", "values": [6, 17]},
                        {"field": "pkt.dst_port", "op": "eq", "value": 443},
                        {"field": "tls.sni", "op": "in_table", "table": 0}]}},
      {"rule": 2, "line": 8, "text": "redirect to wan", "action": "redirect",
       "to": "wan", "verdict": "allow", "when": {"all": []}},
      {"rule": null, "line": 0, "text": "default allow", "action": "allow",
       "verdict": "allow", "when": {"all": []}}
    ],
    "bypass": null}}
}
```

A flow to `www.tiktok.com` (with `*.tiktok.com` in the file) is decided by entry 0: DENY, `l7_rule` 0. Any other is decided by entry 1: ALLOW, `l7_rule` 1, and the datapath redirects it to `wan` from then on. The `pkt.proto in [tcp, udp]` conjunct is the compiler's: a rule that reads a `tls.*` field and names no protocol holds TCP and, in an `@xdp` block, UDP (QUIC); one on `http.*` alone holds TCP.

## Compilation

The two constructs activate parse paths the same way v0.2 fields do:

- **TCP flags** extend the existing TCP L4 parse. Each referenced flag
  adds one byte-field read (`tcp->{flag}`) inside the bounds-checked
  TCP branch, on both the IPv4 and IPv6 paths. No flag read happens
  unless the program references that flag.
- **ICMP type/code** add a new protocol branch. `pkt.icmp.*` emits an
  ICMPv4 branch in the IPv4 L4 region (after the variable-IHL header);
  `pkt.icmp6.*` emits an ICMPv6 branch at the fixed offset in the IPv6
  path and activates the v6 parse path (EtherType dispatch on
  `0x86DD`). The type/code bytes are read through a minimal two-byte
  header struct, gated by `icmp_ok` / `icmp6_ok` so a truncated or
  wrong-protocol frame falls through.

The strict-superset guarantee holds: a v0.2-shaped program emits
exactly the v0.2 code (no ICMP branch, no extra flag reads), so its
behaviour on every packet is unchanged.

## Open question: the non-IP early-out has no `is_v4_frame` companion

**Status: needs a product decision, not a test.** Recorded here rather than left in a hunt transcript because it is a question about what the language should MEAN, and nothing in the harness can settle it.

The Ethernet prelude early-outs a frame it could not parse as IP:

```c
if (!v4_ok && !v6_ok && !is_v6_frame) return XDP_PASS;
```

`is_v6_frame` is set from the EtherType alone (`0x86DD`), so a frame that CLAIMS IPv6 and is too short to hold an IPv6 header still reaches the rules and the program's default action. That exclusion was added deliberately: an IPv6 frame is IP, and `default drop` has to deny it even in a program with no v6 parse path (verified on the wire, `tests/system/hw/l1_13_ipv6_activation.sh`).

**There is no `is_v4_frame`.** A frame whose EtherType is `0x0800` and whose payload is shorter than 20 bytes sets neither `v4_ok` (the bounds check fails) nor `is_v6_frame`, so it takes the early-out and returns `XDP_PASS`, **through a policy whose own tail rule is `drop`.** `fwl/examples/dogfood_v02.fw` has exactly that shape.

Both oracles agree the frame passes, and both are right about the program as written; the disagreement is between the program and its stated intent, which is why no differential run can ever see it. The reproducer is `f-knowlege-base/corpus/from_hunt/2026-08-15_dogfood_v02_truncated_v4/truncated_v4_ethertype_only.pkt`, declared KNOWN_RED against `finding/2026-08-15-dogfood-v02-truncated-v4-frame-bypasses-drop-default`, and it asserts the SYMMETRIC behaviour, so the day the decision below goes the other way, that declaration goes stale and the corpus reports it.

Three answers are defensible and the choice is the owner's:

1. **Symmetry.** Emit an `is_v4_frame` bit the same way, making the gate `!v4_ok && !v6_ok && !is_v6_frame && !is_v4_frame`, and mirror it in `interpreter._non_ip_early_out`. A frame claiming to be IP reaches the default action whether or not it parses. This is what the reproducer asserts.
2. **Neither.** Drop the `is_v6_frame` exclusion too, so an unparseable frame is treated as non-IP regardless of EtherType. Consistent, and it reopens the v0.2 soak's Incident #3 (IPv6 walking through `default drop`), so it needs the wire test above to be re-argued, not merely re-run.
3. **Status quo, stated.** Keep the asymmetry and write it into this spec as intended behaviour: a truncated v4 frame is not an IPv4 packet and the stack may have it. Then the reproducer is a MISS rather than a finding, and both it and the finding are deleted.

What is not defensible is leaving it undecided in the emitter and undocumented here, which is where it has been since v0.2.

## What Is Not in v0.4

- No symbolic names for ICMP types/codes (`echo_request`, `unreachable`):
  v0.4 matches on the numeric byte only. Named constants are a future
  ergonomics item.
- No ICMP `id`/`sequence` field matching; only `type` and `code`.
- ICMPv6 behind more than five extension headers, an authentication or ESP header: `pkt.icmp6.*` is unreadable there (§ Parse-through).
- No `per=` rate-limit bucket keyed on ICMP type/code.
- The inner tag's fields: a doubly tagged frame exposes the outer tag's VID and PCP (§ Parse-through).
- The DEI bit as a readable field.
- VLAN rewriting / pushing / popping (read-only matching only).
- A third tag, and the legacy `0x9100` TPID: such a frame is not IP to the rules (§ Parse-through).
- **IPv6 conntrack in a program that does not parse IPv6**: such a
  program's IPv6 packets read `new` and create no entry; one that
  parses IPv6 tracks it in `conntrack6` (§ Conntrack). There is no
  IPv6 NAT, and the egress tracker of § 6.9 tracks IPv4 only.
- **Conntrack on fragments** in an `@xdp` block: no special handling; only the first fragment carries the L4 header that the 5-tuple needs. A tc block reads a later fragment with its first fragment's ports when its rules admitted that one (§ IP fragments, "The rules").
- **Configurable UDP/TCP conntrack timeouts in the language**: timeouts
  live in the daemon (`fd.yaml`, one per kind of flow: § Conntrack,
  "Idle timeouts") and its GC, not the `.fw` surface.
- **ICMP-error translation for IPv6 / ICMPv6**: RFC 5508 covers IPv4
  only here, as all of v0.4's NAT and conntrack do.
- **Rewriting the embedded transport checksum.** An ICMP error carries
  8 bytes of the transport header, so that header's checksum covers a
  payload the error does not carry: no receiver can validate it and no
  oracle can check it, and for TCP the checksum field is not even among
  the 8 bytes. Linux's `nf_nat` skips it for the same reason.
- **Errors whose embedded header carries IP options.** The ports
  would sit behind them, and nothing reads them there; such an error
  names no flow and is neither `related` nor translated. (One whose
  outer header carries options is translated, § NAT.)
