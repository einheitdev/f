"""Lark parser + transformer: .fw source -> typed AST.

Produces ast.Program; raises FwlException on syntax errors with
source spans.
"""
from __future__ import annotations
import dataclasses
import hashlib
import importlib.resources
import ipaddress
import re

from lark import Lark, Transformer, UnexpectedInput
from lark.lexer import PatternStr
from lark.exceptions import VisitError
from lark.indenter import Indenter

from . import ast
from . import drop_abi
from . import flow_abi
from . import service_lb
from . import syntax_errors
from .errors import FwlError, FwlException, Span


def _grammar_text() -> str:
  """Read the Lark grammar from the package."""
  return (
    importlib.resources.files("fwl")
    .joinpath("grammar.lark")
    .read_text(encoding="utf-8")
  )


class FwlIndenter(Indenter):
  """Postlex that produces _INDENT/_DEDENT tokens for Tier 2 blocks.

  Indentation tracking is *gated* on having seen the `def` keyword
  — Tier 1 programs are line-oriented but allow continuation
  whitespace (e.g. a `limited by rate_limit(...)` modifier indented
  on the next line), and Lark's stock Indenter would emit spurious
  _INDENT/_DEDENT for every such continuation. Activating the
  tracker only inside the `def`'s body keeps Tier 1's whitespace
  semantics unchanged while still emitting the indent/dedent pair
  the Tier 2 grammar needs.

  Tab-len=8 matches Python's pre-PEP 8 convention. Mixing tabs and
  spaces within one indentation level is allowed by the base class
  but banned at the analyzer level (FWL_V02_SPEC.md).
  """
  NL_type = "_NL"
  OPEN_PAREN_types = ["LPAR", "LSQB"]
  CLOSE_PAREN_types = ["RPAR", "RSQB"]
  INDENT_type = "_INDENT"
  DEDENT_type = "_DEDENT"
  tab_len = 8

  def _process(self, stream):
    """Override the base process to gate indentation on `def`.

    Tier 1 programs are line-oriented but allow `limited by ...`
    continuation on a separately-indented line, where the stock
    Indenter would emit spurious INDENT tokens. To keep the LALR(1)
    grammar simple, we treat `_NL` as whitespace (drop it entirely)
    until we hit the `DEF` keyword. Once inside a `def` block,
    `_NL` is honoured by the standard tracker so INDENT/DEDENT
    emerge for the function body.
    """
    in_def = False
    token = None
    for token in stream:
      if not in_def and token.type == "DEF":
        in_def = True
      if token.type == self.NL_type:
        if in_def:
          yield from self.handle_NL(token)
          # Once the def body has fully dedented back to column 0 we are
          # at top level again — between @xdp blocks, after the final
          # statement, or before the next zone decl — where the file is
          # line-oriented and `_NL` must be dropped. Re-arm on the next
          # DEF. (v0.4 § 6.2: multiple @xdp blocks per file means a hook
          # can follow a Tier 2 def, so the gate cannot stay latched.)
          if len(self.indent_level) == 1:
            in_def = False
        # else: drop the newline silently — Tier 1 doesn't need it.
      else:
        yield token
      if token.type in self.OPEN_PAREN_types:
        self.paren_level += 1
      elif token.type in self.CLOSE_PAREN_types:
        self.paren_level -= 1
        assert self.paren_level >= 0
    while len(self.indent_level) > 1:
      self.indent_level.pop()
      from lark.lexer import Token
      yield (
        Token.new_borrow_pos(self.DEDENT_type, "", token)
        if token else Token(self.DEDENT_type, "", 0, 0, 0, 0, 0, 0)
      )
    assert self.indent_level == [0], self.indent_level


_PARSER = Lark(
  _grammar_text(),
  parser="lalr",
  lexer="basic",
  start="program",
  propagate_positions=True,
  postlex=FwlIndenter(),
)


def _span(token_or_tree) -> Span:
  """Extract a (line, column) span from a Lark token or tree."""
  line = getattr(token_or_tree, "line", None) or 1
  column = getattr(token_or_tree, "column", None) or 1
  return Span(line=line, column=column)


def _drop_events_rate(zone: str, value: str, span: Span,
                      kind: str = "endpoints") -> int:
  """`drop_events = on | off | <records per second>`, as a rate (0 off).

  `kind` is the declaration's keyword, `endpoints` or `zone`.

  `on` is `drop_abi.DEFAULT_RATE`. A rate is a whole number from 1 to
  `drop_abi.MAX_RATE`: 0 would be `off` spelt as a number, and a rate
  past the ring's capacity per second records nothing more, it only
  loses more.
  """
  if value == "off":
    return 0
  if value == "on":
    return drop_abi.DEFAULT_RATE
  if value.isdigit() and 1 <= int(value) <= drop_abi.MAX_RATE:
    return int(value)
  raise FwlException(FwlError(
    category="syntax",
    message=(
      f"{kind} '{zone}': drop_events is on, off, or records per "
      f"second from 1 to {drop_abi.MAX_RATE}, not '{value}'"
    ),
    span=span,
  ))


def _flow_records_rate(zone: str, value: str, span: Span) -> int:
  """`flow_records = on | off | <records per second>`, as a rate (0 off).

  `on` is `flow_abi.DEFAULT_RATE`; a rate is a whole number from 1 to
  `flow_abi.MAX_RATE`, as `drop_events`' is.
  """
  if value == "off":
    return 0
  if value == "on":
    return flow_abi.DEFAULT_RATE
  if value.isdigit() and 1 <= int(value) <= flow_abi.MAX_RATE:
    return int(value)
  raise FwlException(FwlError(
    category="syntax",
    message=(
      f"endpoints '{zone}': flow_records is on, off, or records per "
      f"second from 1 to {flow_abi.MAX_RATE}, not '{value}'"
    ),
    span=span,
  ))


def _flow_sample(zone: str, value: str, span: Span) -> int:
  """`flow_sample = <N>`: one flow in N, from 1 (every flow) to
  `flow_abi.MAX_SAMPLE`."""
  if value.isdigit() and 1 <= int(value) <= flow_abi.MAX_SAMPLE:
    return int(value)
  raise FwlException(FwlError(
    category="syntax",
    message=(
      f"endpoints '{zone}': flow_sample is one flow in N, N from 1 to "
      f"{flow_abi.MAX_SAMPLE}, not '{value}'"
    ),
    span=span,
  ))


def _l7_bypass(what: str, value: str, span: Span) -> bool:
  """`l7_unavailable = closed | bypass` of a zone or an endpoints zone
  (`what` names it): True for bypass."""
  if value not in ("closed", "bypass"):
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"{what}: l7_unavailable is closed (hold a flow's "
        f"data while f-l7 is gone, the default) or bypass (let it "
        f"through uninspected), not '{value}'"),
      span=span,
    ))
  return value == "bypass"


def _l7_names_all(what: str, value: str, span: Span) -> bool:
  """`l7_names = drops | all` of a zone or an endpoints zone: True for
  all."""
  if value not in ("drops", "all"):
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"{what}: l7_names is drops (record the name of a "
        f"flow f-l7 drops, the default) or all (and of every flow "
        f"it allows), not '{value}'"),
      span=span,
    ))
  return value == "all"


# The attribute set a `table` declaration must carry, exactly.
# Required rather than defaulted: a table whose capacity or key width
# was guessed would be wrong silently, and `source` has no sensible
# default at all.
_TABLE_ATTRS = frozenset(
  {"kind", "max", "source", "ttl", "writable", "value", "backends",
   "slots", "origins", "affinity", "names", "ttl_min", "l7_only",
   "box_resolver"}
)

# A table is either fed from outside (`source`) or written by rules
# (`ttl`). Both is contradictory -- an external feed would overwrite
# what the policy learned -- and neither leaves a table nothing can
# ever put an entry in.
_TABLE_REQUIRED = frozenset({"kind", "max"})
# An `upstream` declaration's attributes (LAYER7_REDESIGN.md § 12).
_UPSTREAM_ATTRS = frozenset({"address", "port", "mode"})

# `writable = true | false`. Spelled out rather than implied by the
# presence of the key so `writable = false` reads as what it says.
_WRITABLE_VALUES = {"true": True, "false": False}

# The kinds `l7_only = true` takes: what f-l7 reads from a held
# connection's tuple (FWL_V04_SPEC.md § Layer 7, rule 5).
_L7_ONLY_KINDS = ("cidr4", "cidr6", "ipv4", "ipv6", "port")


def _table_l7_only(name: str, kind: str, attrs: dict) -> bool:
  """`l7_only = true | false` of a table, validated: only a fed set of
  addresses or ports (no `ttl`, no `value`) can be read by f-l7 alone
  (FWL_V04_SPEC.md § Layer 7, "Tables f-l7 alone reads")."""
  tok = attrs.get("l7_only")
  if tok is None:
    return False
  value = _WRITABLE_VALUES.get(str(tok))
  if value is None or tok.type != "IDENTIFIER":
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' needs 'l7_only = true' or 'l7_only = false', "
        f"got '{tok}'"
      ),
      span=_span(tok),
    ))
  if value and (kind not in _L7_ONLY_KINDS or "ttl" in attrs
                or "value" in attrs):
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is l7_only, and f-l7 alone reads a fed set "
        f"of addresses or ports (kind = {' | '.join(_L7_ONLY_KINDS)}, "
        f"no 'ttl', no 'value')"
      ),
      span=_span(tok),
    ))
  return value


def _table_writable(name: str, attrs: dict) -> bool:
  """The `writable` attribute of a fed table, validated.

  A writable table is one `fd` changes at runtime through its control
  socket (`table add`, `del`, `replace`), writing every change through
  to `source` before the map, so the file stays the one source of truth
  (TABLES.md, disk-authoritative). It is opt-in and visible in the
  policy because it changes who owns the file: a feed maintained by
  configuration management must not be rewritten by the daemon, and a
  reviewer has to be able to see which tables a process other than the
  compiler may change.
  """
  tok = attrs.get("writable")
  if tok is None:
    return False
  value = _WRITABLE_VALUES.get(str(tok))
  if value is None or tok.type != "IDENTIFIER":
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' needs 'writable = true' or 'writable = false', "
        f"got '{tok}'"
      ),
      span=_span(tok),
    ))
  return value


def _table_value(name: str, kind: str, attrs: dict) -> str | None:
  """The `value` attribute of a table, validated; None for a set.

  A table that carries a value maps each key to a u32 identity, read
  with `ident(field, table)`: the ipcache that turns an address into
  the identity of the pod behind it (RELEASE_GAP_MAP.md IV-A2). Only
  an address-keyed table can carry one -- an identity keyed by an
  identity or a port is not a question any rule asks -- and the type
  is named rather than implied, so a later value type is a new word
  and not a reinterpretation of an old one.
  """
  tok = attrs.get("value")
  if tok is None:
    return None
  value = str(tok)
  if value not in ast.TABLE_VALUE_TYPES:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' declares value = {value}; the value types are "
        f"{', '.join(ast.TABLE_VALUE_TYPES)}"
      ),
      span=_span(tok),
    ))
  if value == "ipv4" and kind not in ast.TABLE_ADDR_VALUE_KINDS:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = {kind} and declares value = ipv4; "
        f"an address value (a tunnel endpoint) is carried by a table "
        f"keyed by an address (kind = "
        f"{' | '.join(sorted(ast.TABLE_ADDR_VALUE_KINDS))})"
      ),
      span=_span(tok),
    ))
  if kind not in ast.TABLE_ADDRESS_KINDS:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = {kind} and declares a value; only a "
        f"table keyed by an address (kind = "
        f"{' | '.join(sorted(ast.TABLE_ADDRESS_KINDS))}) can map it to "
        f"an identity"
      ),
      span=_span(tok),
    ))
  return value


def _positive_seconds(name: str, attrs: dict, key: str) -> int:
  """An attribute that is a whole number of seconds, at least 1."""
  tok = attrs[key]
  if tok.type != "INTEGER":
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' needs an integer '{key}' in seconds, got '{tok}'"
      ),
      span=_span(tok),
    ))
  value = _parse_int(str(tok))
  if value < 1:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' declares {key} = {value}; an entry that "
        f"expires immediately can never be read back"
      ),
      span=_span(tok),
    ))
  return value


def _dns_table(name: str, max_entries: int, attrs: dict,
               span: Span) -> ast.TableDecl:
  """A `kind = dns` table: learned by `observe dns_responses`.

  It has no file (the datapath writes it), so `source` and `writable`
  are refused as on any learned table; `names` (the `kind = fqdn` table
  that classes the names asked for) and `ttl` (the most an answer's own
  TTL is believed) are required, `ttl_min` (the least) is optional. Its
  value, the name class, is implied: `value` is refused.
  """
  for key, why in (
      ("source", "it is learned from DNS responses, and a feed would "
                 "overwrite what the endpoints were told"),
      ("writable", "the datapath writes it, and a second writer through "
                   "the control socket would hand entries a lifetime no "
                   "answer gave them"),
      ("value", "its value is the class its `names` table gives the "
                "name asked for")):
    if key in attrs:
      raise FwlException(FwlError(
        category="syntax",
        message=f"table '{name}' is kind = dns and declares '{key}'; {why}",
        span=_span(attrs[key]),
      ))
  for key, why in (
      ("names", "the kind = fqdn table that gives each name asked for "
                "its class"),
      ("ttl", "the most seconds an answer is believed, whatever TTL it "
              "carries")):
    if key not in attrs:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' is kind = dns and needs '{key}', {why}"
        ),
        span=span,
      ))
  names_tok = attrs["names"]
  if names_tok.type != "IDENTIFIER":
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' needs 'names = <table>', a kind = fqdn table, "
        f"got '{names_tok}'"
      ),
      span=_span(names_tok),
    ))
  ttl_s = _positive_seconds(name, attrs, "ttl")
  ttl_min = ast.DNS_TTL_MIN_DEFAULT
  if "ttl_min" in attrs:
    ttl_min = _positive_seconds(name, attrs, "ttl_min")
  if ttl_min > ttl_s:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' declares ttl_min = {ttl_min} above ttl = "
        f"{ttl_s}; an answer is held between the two"
      ),
      span=_span(attrs.get("ttl_min", attrs["ttl"])),
    ))
  return ast.TableDecl(
    name=name, kind=ast.TABLE_DNS_KIND, max_entries=max_entries,
    source=None, ttl_s=ttl_s, span=span, value="ident",
    names=str(names_tok), ttl_min_s=ttl_min,
    box_resolver=_table_flag(name, attrs, "box_resolver"),
  )


def _table_flag(name: str, attrs: dict, key: str) -> bool:
  """A table's `<key> = true | false`, validated; False when absent."""
  tok = attrs.get(key)
  if tok is None:
    return False
  value = _WRITABLE_VALUES.get(str(tok))
  if value is None or tok.type != "IDENTIFIER":
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' needs '{key} = true' or '{key} = false', "
        f"got '{tok}'"
      ),
      span=_span(tok),
    ))
  return value


def _fqdn_table(name: str, max_entries: int, attrs: dict,
                span: Span) -> ast.TableDecl:
  """A `kind = fqdn` table: names and wildcards, each with a class.

  Fed like any other table (`source`, optionally `writable`); its value
  is the name class, implied rather than written, so `value` and `ttl`
  are refused.
  """
  if "ttl" in attrs:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = fqdn and declares a 'ttl'; its "
        f"entries are fed, and it is a dns table that learns"
      ),
      span=_span(attrs["ttl"]),
    ))
  if "value" in attrs:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = fqdn and declares a 'value'; every "
        f"entry's value is its name class, written <name>=<class>"
      ),
      span=_span(attrs["value"]),
    ))
  source_tok = attrs.get("source")
  if source_tok is None or source_tok.type != "STRING" or not str(
      source_tok):
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = fqdn and needs a quoted path for "
        f"'source'"
      ),
      span=_span(source_tok) if source_tok is not None else span,
    ))
  return ast.TableDecl(
    name=name, kind=ast.TABLE_FQDN_KIND, max_entries=max_entries,
    source=str(source_tok), span=span,
    writable=_table_writable(name, attrs), value="ident",
  )


def _table_service_attrs(
  name: str, kind: str, attrs: dict, span: Span
) -> tuple[str | None, int | None, str | None, str | None]:
  """`backends`, `slots`, `origins` and `affinity` of a frontend table.

  A frontend table (`kind = service`) names the backend table its
  service numbers index and, optionally, the size of each service's
  selection table, the origin table that classifies the sources of a
  frontend marked `+origins`, and the affinity table that gives a
  frontend marked `+affinity` its timeout; no other kind takes any of
  them. A frontend's value is its service number, so `value` is not
  written on one.
  """
  frontend = kind in ast.TABLE_FRONTEND_KINDS
  for key in ("backends", "slots", "origins", "affinity"):
    if key in attrs and not frontend:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' is kind = {kind} and declares '{key}', which "
          f"only a Service frontend table (kind = service or "
          f"service6) takes"
        ),
        span=_span(attrs[key]),
      ))
  if not frontend:
    return None, None, None, None
  back_kind = ast.TABLE_FRONTEND_KINDS[kind]
  if "value" in attrs:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = {kind}, whose entries carry a "
        f"service number; it takes no 'value'"
      ),
      span=_span(attrs["value"]),
    ))
  if "ttl" in attrs:
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = {kind} and declares a 'ttl'; "
        f"Service frontends are fed, never remembered by a rule"
      ),
      span=_span(attrs["ttl"]),
    ))
  tok = attrs.get("backends")
  if tok is None or tok.type != "IDENTIFIER":
    raise FwlException(FwlError(
      category="syntax",
      message=(
        f"table '{name}' is kind = {kind} and needs 'backends = "
        f"<table>', the kind = {back_kind} table its service numbers "
        f"index"
      ),
      span=_span(tok) if tok is not None else span,
    ))
  slots = service_lb.DEFAULT_SLOTS
  stok = attrs.get("slots")
  if stok is not None:
    if stok.type != "INTEGER":
      raise FwlException(FwlError(
        category="syntax",
        message=f"table '{name}' needs an integer 'slots', got '{stok}'",
        span=_span(stok),
      ))
    slots = _parse_int(str(stok))
    if not 1 <= slots <= service_lb.MAX_SLOTS:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' declares slots = {slots}; a selection table "
          f"has 1..{service_lb.MAX_SLOTS} slots"
        ),
        span=_span(stok),
      ))
  named = {}
  for key in ("origins", "affinity"):
    otok = attrs.get(key)
    if otok is None:
      continue
    if otok.type != "IDENTIFIER":
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' needs a table name for '{key}', got "
          f"'{otok}'"
        ),
        span=_span(otok),
      ))
    named[key] = str(otok)
  return str(tok), slots, named.get("origins"), named.get("affinity")


_PROTO_FROM_KEYWORD = {
  "tcp": ast.Proto.TCP,
  "udp": ast.Proto.UDP,
  "icmp": ast.Proto.ICMP,
  "icmp6": ast.Proto.ICMP6,
}

_CT_STATE_FROM_KEYWORD = {
  "new": ast.CtState.NEW,
  "established": ast.CtState.ESTABLISHED,
  "related": ast.CtState.RELATED,
  "invalid": ast.CtState.INVALID,
}

# RFC 4291 §2.5.5.2: IPv4-mapped IPv6 addresses occupy ::ffff:0:0/96.
# RFC 5952 §5 mandates the dotted-quad form for that block. Other
# special blocks (the deprecated IPv4-compatible ::/96 block, link-
# local fe80::/10, etc.) follow rules 1-3 only.
_IPV4_MAPPED_BLOCK = ipaddress.IPv6Network("::ffff:0:0/96")


def _l7_held(node):
  """A rule's condition with every bare `l7` a `ast.L7Held`.

  `l7` lexes as an identifier, a Tier 2 local where a `def` body reads
  one; in a rule it is the Layer 7 hold (FWL_V04_SPEC.md § Layer 7),
  so the word stays free everywhere else.
  """
  if isinstance(node, ast.LocalRead) and node.name == "l7":
    return ast.L7Held(span=node.span)
  if isinstance(node, ast.NotOp):
    return ast.NotOp(inner=_l7_held(node.inner), span=node.span)
  if isinstance(node, ast.AndOp):
    return ast.AndOp(operands=[_l7_held(c) for c in node.operands],
                     span=node.span)
  if isinstance(node, ast.OrOp):
    return ast.OrOp(operands=[_l7_held(c) for c in node.operands],
                    span=node.span)
  return node

def _parse_int(text: str) -> int:
  """Decimal or hex int literal."""
  if text.startswith("0x") or text.startswith("0X"):
    return int(text, 16)
  return int(text)


def _parse_ipv4(text: str) -> int:
  """Dotted-quad IPv4 -> 32-bit integer (network-order packed left-to-right).

  Returns the address as a 32-bit unsigned integer with the leftmost
  octet in the high byte (e.g. 192.168.0.1 -> 0xC0A80001).
  """
  parts = text.split(".")
  value = 0
  for part in parts:
    n = int(part)
    if not (0 <= n <= 255):
      raise ValueError(f"IPv4 octet out of range: {part}")
    value = (value << 8) | n
  return value


def _parse_cidr(text: str, span: Span) -> tuple[int, int]:
  """Dotted-quad/prefix -> (masked_prefix_int, prefix_bits).

  Raises FwlException with the spec's wording for invalid prefix
  lengths instead of a Python ValueError so the analyzer/runner
  surface a clean compile error.
  """
  ip_text, _, bits_text = text.partition("/")
  bits = int(bits_text)
  if not (0 <= bits <= 32):
    raise FwlException(
      FwlError(
        category="semantic",
        message=f"CIDR prefix must be 0..32 for IPv4 (got {bits})",
        span=span,
      )
    )
  ip_value = _parse_ipv4(ip_text)
  if bits == 0:
    mask = 0
  else:
    mask = ((1 << bits) - 1) << (32 - bits)
  return ip_value & mask, bits


def _canonical_ipv6(text: str, addr: ipaddress.IPv6Address) -> str:
  """Compute the RFC 5952 canonical form per FWL_V02_SPEC.md.

  Python's IPv6Address.compressed is RFC 5952-compliant for rules 1-3
  (lowercase hex, suppressed leading zeros, single longest-`::`).
  RFC 5952 §5 (rule 4 in the spec) mandates dotted-quad for the
  IPv4-mapped block (::ffff:0:0/96); Python doesn't apply that rule
  by default, so we override.
  """
  if addr in _IPV4_MAPPED_BLOCK:
    v4_int = int(addr) & 0xFFFFFFFF
    v4 = ipaddress.IPv4Address(v4_int)
    return f"::ffff:{v4}"
  return addr.compressed


def _parse_ipv6(text: str, span: Span) -> int:
  """Parse and canonicality-check an IPv6 literal.

  Returns the address as a 128-bit integer in network byte order
  (the leftmost hextet is in the high 16 bits — same convention as
  IPv4Literal). Raises FwlException with the spec's wording when
  the source text is not in RFC 5952 canonical form (rules 1-4).
  """
  try:
    addr = ipaddress.IPv6Address(text)
  except ValueError as exc:
    raise FwlException(
      FwlError(
        category="semantic",
        message=f"invalid IPv6 literal '{text}': {exc}",
        span=span,
      )
    ) from exc
  expected = _canonical_ipv6(text, addr)
  if text != expected:
    if addr in _IPV4_MAPPED_BLOCK and "." not in text:
      msg = (
        "IPv4-mapped IPv6 literal must use dotted-quad form per "
        f"RFC 5952 §5; expected '{expected}'"
      )
    else:
      msg = (
        "IPv6 literal must be in canonical (RFC 5952) form; "
        f"expected '{expected}'"
      )
    raise FwlException(
      FwlError(category="semantic", message=msg, span=span)
    )
  return int(addr)


def _parse_ipv6_cidr(text: str, span: Span) -> tuple[int, int]:
  """IPv6 CIDR -> (masked_prefix_int, prefix_bits).

  The address half is canonicalized identically to a literal
  (FWL_V02_SPEC.md "CIDR with non-canonical address" edge case).
  Prefix length must be 0..128 inclusive.
  """
  addr_text, _, bits_text = text.rpartition("/")
  bits = int(bits_text)
  if not (0 <= bits <= 128):
    raise FwlException(
      FwlError(
        category="semantic",
        message=f"CIDR prefix must be 0..128 for IPv6 (got {bits})",
        span=span,
      )
    )
  addr_value = _parse_ipv6(addr_text, span)
  if bits == 0:
    mask = 0
  else:
    mask = ((1 << bits) - 1) << (128 - bits)
  return addr_value & mask, bits


class _ToAst(Transformer):
  """Lark Transformer: parse tree -> AST nodes."""

  # --- terminals: pass through so children-lists carry tokens. ---
  def IDENTIFIER(self, tok): return tok
  def ALLOW(self, tok): return tok
  def DROP(self, tok): return tok
  def REJECT(self, tok): return tok
  def LOG(self, tok): return tok
  def COUNT(self, tok): return tok
  def GEOIP(self, tok): return tok
  def CC_CODE(self, tok): return tok
  def NOT(self, tok): return tok
  def EQ(self, tok): return tok
  def NEQ(self, tok): return tok
  def LT(self, tok): return tok
  def GT(self, tok): return tok
  def LE(self, tok): return tok
  def GE(self, tok): return tok
  def PROTO_FIELD(self, tok): return tok
  def IP_FIELD(self, tok): return tok
  def IP6_FIELD(self, tok): return tok
  def PORT_FIELD(self, tok): return tok
  def TCP_FLAG_FIELD(self, tok): return tok
  def TO_BOX_FIELD(self, tok): return tok
  def CGROUP_FIELD(self, tok): return tok
  def ICMP_FIELD(self, tok): return tok
  def ICMP6_FIELD(self, tok): return tok
  def VLAN_FIELD(self, tok): return tok
  def CT_STATE_FIELD(self, tok): return tok
  def CT_STATE_KEYWORD(self, tok): return tok
  def ZONE_FIELD(self, tok): return tok
  def ZONE(self, tok): return tok
  def REDIRECT(self, tok): return tok
  def TO(self, tok): return tok
  def MASQUERADE(self, tok): return tok
  def SNAT(self, tok): return tok
  def DNAT(self, tok): return tok
  def PROTO_KEYWORD(self, tok): return tok
  def IPV4(self, tok): return tok
  def IPV6(self, tok): return tok
  def CIDR(self, tok): return tok
  def IPV6_CIDR(self, tok): return tok
  def INTEGER(self, tok): return tok

  # --- top-level structure ---

  def hook_decl(self, children) -> ast.Hook:
    if len(children) == 2:
      # `@tc_ingress(<zone>)` / `@tc_egress(<zone>)`: the hook token
      # names the program kind, without its `@`.
      hook_tok, iface_tok = children
      return ast.Hook(
        interface=str(iface_tok), span=_span(iface_tok),
        kind=str(hook_tok)[1:],
      )
    (iface_tok,) = children
    return ast.Hook(interface=str(iface_tok), span=_span(iface_tok))

  def TC_HOOK(self, tok): return tok

  def ENDPOINTS(self, tok): return tok

  def ENDPOINT_FIELD(self, tok): return tok

  def endpoints_attr(self, children) -> tuple[str, str, Span]:
    """One `<name> = <value>` inside an endpoints declaration."""
    key_tok, value_tok = children
    return (str(key_tok), str(value_tok), _span(key_tok))

  def endpoints_decl(self, children) -> ast.EndpointsDecl:
    """`endpoints <name> [{ source_check = on|off }]` (IV-A4).

    A zone attached at runtime. The attribute set is checked here, as a
    table's is: an unknown key or value has no meaning further down.
    """
    kw_tok, name_tok = children[0], children[1]
    name = str(name_tok)
    switches = {"source_check": None, "snat_remote": False,
                "stats": False, "l3": None}
    spans: dict[str, Span] = {}
    services = None
    services6 = None
    masquerade = None
    masquerade6 = None
    dsr = None
    accelerate = (False, None)
    tunnel = None
    tunnel6 = None
    handoff = None
    sockets = None
    drop_events = (0, None)
    flow_records = (0, None)
    flow_sample = (1, None)
    l7_unavailable = (False, None)
    l7_names = (False, None)
    seen: set[str] = set()
    for key, value, span in children[2:]:
      if key in seen:
        raise FwlException(FwlError(
          category="syntax",
          message=f"endpoints '{name}' repeats attribute '{key}'",
          span=span,
        ))
      seen.add(key)
      if key == "services":
        services = ast.TableRef(name=value, span=span)
        continue
      if key == "services6":
        services6 = ast.TableRef(name=value, span=span)
        continue
      if key == "masquerade":
        masquerade = ast.TableRef(name=value, span=span)
        continue
      if key == "masquerade6":
        masquerade6 = ast.TableRef(name=value, span=span)
        continue
      if key == "dsr":
        dsr = ast.TableRef(name=value, span=span)
        continue
      if key == "accelerate":
        # XDP NodePort acceleration: `xdp`, or `off` (the default).
        if value not in ("xdp", "off"):
          raise FwlException(FwlError(
            category="syntax",
            message=(
              f"endpoints '{name}': accelerate is xdp or off, not "
              f"'{value}'"
            ),
            span=span,
          ))
        accelerate = (value == "xdp", span)
        continue
      if key == "tunnel":
        tunnel = ast.TableRef(name=value, span=span)
        continue
      if key == "tunnel6":
        tunnel6 = ast.TableRef(name=value, span=span)
        continue
      if key == "handoff":
        # The endpoints zone this one's replies are handed to; checked
        # against the declared zones by the analyzer.
        handoff = (value, span)
        continue
      if key == "sockets":
        # Socket-level Services: which sockets this zone's frontends are
        # translated for at connect / sendmsg time. `host` is the node's
        # own network namespace; `off` (the default) is none.
        if value not in ("host", "off"):
          raise FwlException(FwlError(
            category="syntax",
            message=(
              f"endpoints '{name}': sockets is host or off, not "
              f"'{value}' (pods are translated per packet at their veth)"
            ),
            span=span,
          ))
        sockets = (value, span) if value == "host" else None
        continue
      if key == "drop_events":
        drop_events = (_drop_events_rate(name, value, span), span)
        continue
      if key == "flow_records":
        flow_records = (_flow_records_rate(name, value, span), span)
        continue
      if key == "flow_sample":
        flow_sample = (_flow_sample(name, value, span), span)
        continue
      if key == "l7_unavailable":
        l7_unavailable = (
          _l7_bypass(f"endpoints '{name}'", value, span), span)
        continue
      if key == "l7_names":
        l7_names = (_l7_names_all(f"endpoints '{name}'", value, span), span)
        continue
      if key not in switches:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"endpoints '{name}': unknown attribute '{key}' (the "
            f"attributes are accelerate, drop_events, dsr, services, "
            f"services6, "
            f"masquerade, masquerade6, snat_remote, sockets, "
            f"source_check, stats, tunnel, tunnel6, handoff, l3, "
            f"flow_records, flow_sample, l7_unavailable and l7_names)"
          ),
          span=span,
        ))
      if value not in ("on", "off"):
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"endpoints '{name}': {key} is on or off, not '{value}'"
          ),
          span=span,
        ))
      switches[key] = value == "on"
      spans[key] = span
    # A tunnel zone's source check is its decapsulation's: the inner
    # source is checked against the node the packet came from, never
    # against an address recorded for the device. `source_check = on`
    # on one asks for a check that would drop every packet.
    named_tunnel = tunnel or tunnel6
    if named_tunnel is not None and switches["source_check"]:
      which = "tunnel" if tunnel is not None else "tunnel6"
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{name}' has {which} = {named_tunnel.name} and "
          f"source_check = on; a tunnel's sources are remote pods, "
          f"checked against the node each came from, not against an "
          f"address of the device"
        ),
        span=_span(kw_tok),
      ))
    # A handoff zone's endpoint is an L3 device whose packets come from
    # other nodes: it records no address, and its program is fixed.
    if handoff is not None and switches["source_check"]:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{name}' has handoff = {handoff[0]} and "
          f"source_check = on; a handoff zone's endpoint is a device "
          f"whose packets come from other nodes, and it records no "
          f"address to check them against"
        ),
        span=_span(kw_tok),
      ))
    # A handoff zone's endpoint is an L3 device whatever it says; one
    # that says otherwise asks for Ethernet where there is none.
    if handoff is not None and switches["l3"] is False:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{name}' has handoff = {handoff[0]} and l3 = off; "
          f"a handoff zone's endpoint is an L3 device (WireGuard), whose "
          f"packets have no Ethernet header"
        ),
        span=spans.get("l3", _span(kw_tok)),
      ))
    l3 = bool(switches["l3"])
    # An L3 device's packets come from wherever its routes lead: like a
    # tunnel's, they are not one endpoint's, and it records no address.
    if l3 and switches["source_check"]:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{name}' has l3 = on and source_check = on; an L3 "
          f"device's packets come from other nodes, and it records no "
          f"address to check them against"
        ),
        span=_span(kw_tok),
      ))
    source_check = switches["source_check"]
    if source_check is None:
      source_check = (named_tunnel is None and handoff is None
                      and not l3)
    return ast.EndpointsDecl(
      name=name, span=_span(kw_tok), source_check=source_check,
      tunnel=tunnel, tunnel6=tunnel6,
      handoff=handoff[0] if handoff else None,
      handoff_span=handoff[1] if handoff else None,
      l3=l3, l3_span=spans.get("l3"),
      services=services,
      backends=(ast.TableRef(name="", span=services.span)
                if services is not None else None),
      origins=(ast.TableRef(name="", span=services.span)
               if services is not None else None),
      affinity=(ast.TableRef(name="", span=services.span)
                if services is not None else None),
      services6=services6,
      backends6=(ast.TableRef(name="", span=services6.span)
                 if services6 is not None else None),
      origins6=(ast.TableRef(name="", span=services6.span)
                if services6 is not None else None),
      affinity6=(ast.TableRef(name="", span=services6.span)
                 if services6 is not None else None),
      masquerade=masquerade, masquerade6=masquerade6,
      snat_remote=switches["snat_remote"], dsr=dsr,
      accelerate=accelerate[0], accelerate_span=accelerate[1],
      sockets=sockets[0] if sockets else None,
      sockets_span=sockets[1] if sockets else None,
      drop_events=drop_events[0], drop_events_span=drop_events[1],
      stats=switches["stats"], stats_span=spans.get("stats"),
      flow_records=flow_records[0], flow_records_span=flow_records[1],
      flow_sample=flow_sample[0], flow_sample_span=flow_sample[1],
      l7_bypass=l7_unavailable[0], l7_unavailable_span=l7_unavailable[1],
      l7_names_all=l7_names[0], l7_names_span=l7_names[1])

  # Action tuples are 7-tuples:
  #   (Action, span, counter_name, log_sample, redirect_zone,
  #    nat_addr, nat_port)
  # Only the fields keyed to the action verb are non-None.
  def terminal_action(self, children):
    (tok,) = children
    if tok.type == "ALLOW":
      return ast.Action.ALLOW, _span(tok), None, None, None, None, None
    if tok.type == "REJECT":
      return ast.Action.REJECT, _span(tok), None, None, None, None, None
    return ast.Action.DROP, _span(tok), None, None, None, None, None

  def redirect_action(self, children):
    """`redirect to <zone>` — terminal action carrying the dest zone."""
    redirect_tok, _to_tok, zone_tok = children
    return (
      ast.Action.REDIRECT, _span(redirect_tok), None, None,
      str(zone_tok), None, None
    )

  def nat_action(self, children):
    """`masquerade` / `snat to <ip>` / `dnat to <ip>:<port>`.

    Non-terminal rewrite actions. masquerade carries no operand; snat
    carries the new source IP; dnat carries the new dst IP and port.
    """
    head = children[0]
    if head.type == "MASQUERADE":
      return (ast.Action.MASQUERADE, _span(head), None, None, None,
              None, None)
    if head.type == "SNAT":
      # SNAT TO IPV4
      ip_tok = children[2]
      return (ast.Action.SNAT, _span(head), None, None, None,
              _parse_ipv4(str(ip_tok)), None)
    # DNAT TO IPV4 ":" INTEGER
    ip_tok = children[2]
    port_tok = children[3]
    return (ast.Action.DNAT, _span(head), None, None, None,
            _parse_ipv4(str(ip_tok)), _parse_int(str(port_tok)))

  def log_action(self, children):
    log_tok = children[0]
    sample = None
    if len(children) > 1:
      sample = _parse_int(str(children[1]))
    return ast.Action.LOG, _span(log_tok), None, sample, None, None, None

  def nonterminal_action(self, children):
    if isinstance(children[0], tuple):
      return children[0]
    count_tok, name_tok = children
    return (ast.Action.COUNT, _span(count_tok), str(name_tok), None,
            None, None, None)

  def action(self, children):
    (action_tuple,) = children
    return action_tuple

  def default_rule(self, children) -> ast.DefaultRule:
    (action_tuple,) = children
    action, span = action_tuple[0], action_tuple[1]
    return ast.DefaultRule(action=action, span=span)

  def rule(self, children) -> ast.Rule:
    parts = children[0]
    (action, action_span, counter_name, log_sample, redirect_zone,
     nat_addr, nat_port) = parts[:7]
    # REMEMBER carries two more fields. Read positionally rather than
    # widening every other producer's tuple, which would be a large
    # edit for one verb and would break on the next one.
    remember_key = parts[7] if len(parts) > 7 else None
    remember_table = parts[8] if len(parts) > 8 else None
    # OBSERVE carries two more again, after REMEMBER's.
    observe_what = parts[9] if len(parts) > 9 else None
    observe_table = parts[10] if len(parts) > 10 else None
    # PROXY carries the upstream after OBSERVE's.
    upstream = parts[11] if len(parts) > 11 else None
    condition: ast.Condition | None = None
    modifier: ast.RateLimit | None = None
    for child in children[1:]:
      if isinstance(child, ast.RateLimit):
        modifier = child
      else:
        condition = child
    if condition is not None:
      condition = _l7_held(condition)
    return ast.Rule(
      action=action,
      condition=condition,
      modifier=modifier,
      span=action_span,
      counter_name=counter_name,
      log_sample=log_sample,
      redirect_zone=redirect_zone,
      nat_addr=nat_addr,
      nat_port=nat_port,
      remember_key=remember_key,
      remember_table=remember_table,
      observe_what=observe_what,
      observe_table=observe_table,
      upstream=upstream,
    )

  def remember_action(self, children):
    """`remember <operand> in <table>` -> an action tuple."""
    remember_tok, key, table_tok = children
    # The target is a TableRef rather than a bare name so that the
    # analyzer's existing resolution pass binds it -- alias, id and
    # family -- and the emitter allocates its map by the same route a
    # read does. A write-only table then gets a map without anyone
    # writing a second code path that could disagree with the first.
    target = ast.TableRef(name=str(table_tok), span=_span(table_tok))
    return (ast.Action.REMEMBER, _span(remember_tok), None, None,
            None, None, None, key, target)

  def REMEMBER(self, tok):
    return tok

  def observe_action(self, children):
    """`observe <what> into <table>` -> an action tuple."""
    observe_tok, what_tok, _into, table_tok = children
    what = str(what_tok)
    if what not in ast.OBSERVE_WHAT:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"`observe {what}`: what a rule can observe is "
          f"{', '.join(ast.OBSERVE_WHAT)}"
        ),
        span=_span(what_tok),
      ))
    # A TableRef, as a remember target is, so the resolution pass binds
    # it and the emitter allocates its map by the route a read takes.
    target = ast.TableRef(name=str(table_tok), span=_span(table_tok))
    return (ast.Action.OBSERVE, _span(observe_tok), None, None, None,
            None, None, None, None, what, target)

  def modifier(self, children) -> ast.RateLimit:
    threshold_tok, field_tok = children[0], children[1]
    scope = ast.RlScope.ZONE
    precision = ast.RlPrecision.EXACT
    seen: set[str] = set()
    for option in children[2:]:
      name = ("scope" if isinstance(option, ast.RlScope)
              else "precision")
      if name in seen:
        raise FwlException(FwlError(
          category="semantic",
          message=f"rate_limit {name}= given twice",
          span=_span(threshold_tok),
        ))
      seen.add(name)
      if name == "scope":
        scope = option
      else:
        precision = option
    return ast.RateLimit(
      threshold=_parse_int(str(threshold_tok)),
      per_field=str(field_tok),
      span=_span(threshold_tok),
      scope=scope,
      scope_explicit="scope" in seen,
      precision=precision,
      precision_explicit="precision" in seen,
    )

  def rl_option(self, children):
    (option,) = children
    return option

  def rl_precision(self, children) -> "ast.RlPrecision":
    """`, precision=<exact|per_cpu>` (§ 6.7).

    Both tokens are IDENTIFIERs in the grammar, so that none of the
    three words is reserved; the option's name and its two values are
    checked here, with messages that name what is accepted.
    """
    name_tok, value_tok = children
    if str(name_tok) != "precision":
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"rate_limit takes per=, scope= and precision=, "
          f"not '{name_tok}='"
        ),
        span=_span(name_tok),
      ))
    text = str(value_tok)
    try:
      return ast.RlPrecision(text)
    except ValueError:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"rate_limit precision= must be exact or per_cpu, "
          f"not '{text}'"
        ),
        span=_span(value_tok),
      )) from None

  def rl_scope(self, children) -> "ast.RlScope":
    """`, scope=<zone|global>` (v0.4 § 6.7).

    The grammar admits any IDENTIFIER here (plus the ZONE keyword
    token) so that `global` need not become a reserved word; the
    spec's two values are enforced here, with a message that names
    them, rather than as a bare "expected one of" syntax error.
    """
    (tok,) = children
    text = str(tok)
    try:
      return ast.RlScope(text)
    except ValueError:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"rate_limit scope= must be zone or global, not '{text}'"
        ),
        span=_span(tok),
      )) from None

  def RL_FIELD(self, tok):
    return tok

  def body_item(self, children) -> ast.Rule | ast.DefaultRule | ast.FunctionDef:
    (item,) = children
    return item

  def zone_decl(self, children) -> ast.ZoneDecl:
    """`zone <name> = [<iface>, ...]` declaration (v0.4 § 6.1)."""
    zone_tok = children[0]
    name_tok = children[1]
    name = str(name_tok)
    attrs: list[tuple[str, str, Span]] = []
    iface_toks = children[2:]
    if iface_toks and isinstance(iface_toks[-1], list):
      attrs = iface_toks[-1]
      iface_toks = iface_toks[:-1]
    drop_events = (0, None)
    stats = (False, None)
    l7_unavailable = (False, None)
    l7_names = (False, None)
    seen: set[str] = set()
    for key, value, span in attrs:
      if key in seen:
        raise FwlException(FwlError(
          category="syntax",
          message=f"zone '{name}' repeats attribute '{key}'",
          span=span,
        ))
      seen.add(key)
      if key == "drop_events":
        drop_events = (_drop_events_rate(name, value, span, "zone"), span)
      elif key == "stats":
        if value not in ("on", "off"):
          raise FwlException(FwlError(
            category="syntax",
            message=f"zone '{name}': stats is on or off, not '{value}'",
            span=span,
          ))
        stats = (value == "on", span)
      elif key == "l7_unavailable":
        l7_unavailable = (_l7_bypass(f"zone '{name}'", value, span), span)
      elif key == "l7_names":
        l7_names = (_l7_names_all(f"zone '{name}'", value, span), span)
      else:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"zone '{name}': unknown attribute '{key}' (the attributes "
            f"are drop_events, stats, l7_unavailable and l7_names)"
          ),
          span=span,
        ))
    return ast.ZoneDecl(
      name=name,
      interfaces=tuple(str(t) for t in iface_toks),
      span=_span(zone_tok),
      drop_events=drop_events[0], drop_events_span=drop_events[1],
      stats=stats[0], stats_span=stats[1],
      l7_bypass=l7_unavailable[0], l7_unavailable_span=l7_unavailable[1],
      l7_names_all=l7_names[0], l7_names_span=l7_names[1],
    )

  def zone_attrs(self, children) -> list[tuple[str, str, Span]]:
    """The `{ <name> = <value> ... }` block of a zone declaration."""
    return list(children)

  def STRING(self, tok):
    """Strip the surrounding quotes off a STRING terminal."""
    return tok.update(value=str(tok)[1:-1])

  def table_attr(self, children) -> tuple[str, object, Span]:
    """One `<name> = <value>` line inside a table declaration."""
    key_tok, value_tok = children
    return (str(key_tok), value_tok, _span(key_tok))

  def table_decl(self, children) -> ast.TableDecl:
    """`table <name> { kind = ... max = ... source = "..." }`.

    Validates the attribute set here rather than in the analyzer
    because these are shape errors, not semantic ones: an unknown key
    or a missing one cannot be given a meaning further down.
    """
    table_tok, name_tok = children[0], children[1]
    span = _span(table_tok)
    name = str(name_tok)
    attrs: dict[str, object] = {}
    for key, value_tok, key_span in children[2:]:
      if key in attrs:
        raise FwlException(FwlError(
          category="syntax",
          message=f"table '{name}' repeats attribute '{key}'",
          span=key_span,
        ))
      if key not in _TABLE_ATTRS:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' has unknown attribute '{key}'; "
            f"expected one of {', '.join(sorted(_TABLE_ATTRS))}"
          ),
          span=key_span,
        ))
      attrs[key] = value_tok
    for want in sorted(_TABLE_REQUIRED):
      if want not in attrs:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' is missing required attribute '{want}'"
          ),
          span=span,
        ))
    kind = str(attrs["kind"])
    if kind not in ast.TABLE_KINDS:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' has kind '{kind}'; supported kinds are "
          f"{', '.join(ast.TABLE_KINDS)}"
        ),
        span=_span(attrs["kind"]),
      ))
    max_tok = attrs["max"]
    if max_tok.type != "INTEGER":
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' needs an integer 'max' (capacity), "
          f"got '{max_tok}'"
        ),
        span=_span(max_tok),
      ))
    max_entries = _parse_int(str(max_tok))
    if max_entries < 1:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' declares max = {max_entries}; a table with "
          f"no capacity can hold nothing and would never match"
        ),
        span=_span(max_tok),
      ))
    l7_only = _table_l7_only(name, kind, attrs)
    for key in ("names", "ttl_min", "box_resolver"):
      if key in attrs and kind != ast.TABLE_DNS_KIND:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' is kind = {kind} and declares '{key}', "
            f"which only a DNS-observed table (kind = dns) takes"
          ),
          span=_span(attrs[key]),
        ))
    if kind == ast.TABLE_DNS_KIND:
      return _dns_table(name, max_entries, attrs, span)
    if kind == ast.TABLE_FQDN_KIND:
      return _fqdn_table(name, max_entries, attrs, span)
    # Feed or learned, not both and not neither.
    if "source" in attrs and "ttl" in attrs:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' declares both 'source' and 'ttl'; a table is "
          f"either fed from a file or written by rules, and an external "
          f"feed would overwrite what the policy learned"
        ),
        span=span,
      ))
    if "source" not in attrs and "ttl" not in attrs:
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' has neither 'source' nor 'ttl'; give it a "
          f"'source' to load from a file, or a 'ttl' in seconds to have "
          f"rules write it with `remember ... in {name}`"
        ),
        span=span,
      ))
    value = _table_value(name, kind, attrs)
    backends, slots, origins, affinity = _table_service_attrs(
      name, kind, attrs, span)
    if kind in ast.TABLE_FRONTEND_KINDS:
      value = "service"
    elif kind in ast.TABLE_ORIGIN_KINDS.values():
      # An origin's value is the service number its sources reach.
      value = "number"
    elif kind in ast.TABLE_AFFINITY_KINDS.values():
      # An affinity entry's value is its frontend's timeout.
      value = "seconds"
    if "ttl" in attrs:
      if value is not None and "value" not in attrs:
        # An origin's or an affinity entry's value is implied by its
        # kind; there is no `value` attribute to point at.
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' is kind = {kind} and declares a 'ttl'; "
            f"its entries are fed, never remembered by a rule"
          ),
          span=_span(attrs["ttl"]),
        ))
      if value is not None:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' declares both 'ttl' and 'value'; a rule "
            f"that remembers an address has no identity to store with "
            f"it, so a learned table is a set"
          ),
          span=_span(attrs["value"]),
        ))
      if kind not in ast.TABLE_ADDRESS_KINDS:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' is kind = {kind} with a 'ttl'; rules can "
            f"only remember an address, so a learned table is kind = "
            f"ipv4 or kind = ipv6"
          ),
          span=_span(attrs["kind"]),
        ))
      if "writable" in attrs:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' declares both 'ttl' and 'writable'; a "
            f"table rules write is written by the datapath, and a "
            f"second writer through the control socket would hand "
            f"entries a lifetime no rule gave them"
          ),
          span=_span(attrs["writable"]),
        ))
      ttl_tok = attrs["ttl"]
      if ttl_tok.type != "INTEGER":
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' needs an integer 'ttl' in seconds, "
            f"got '{ttl_tok}'"
          ),
          span=_span(ttl_tok),
        ))
      ttl_s = _parse_int(str(ttl_tok))
      if ttl_s < 1:
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"table '{name}' declares ttl = {ttl_s}; an entry that "
            f"expires immediately can never be read back"
          ),
          span=_span(ttl_tok),
        ))
      return ast.TableDecl(
        name=name, kind=kind, max_entries=max_entries, source=None,
        ttl_s=ttl_s, span=span,
      )
    source_tok = attrs["source"]
    if source_tok.type != "STRING":
      raise FwlException(FwlError(
        category="syntax",
        message=(
          f"table '{name}' needs a quoted path for 'source', "
          f"got '{source_tok}'"
        ),
        span=_span(source_tok),
      ))
    source = str(source_tok)
    if not source:
      raise FwlException(FwlError(
        category="syntax",
        message=f"table '{name}' declares an empty source path",
        span=_span(source_tok),
      ))
    return ast.TableDecl(
      name=name, kind=kind, max_entries=max_entries, source=source,
      span=span, writable=_table_writable(name, attrs), value=value,
      backends=backends, slots=slots, origins=origins,
      affinity=affinity, l7_only=l7_only,
    )

  def upstream_attr(self, children) -> tuple[str, object, Span]:
    """One `<name> = <value>` inside an upstream declaration."""
    key_tok, value_tok = children[0], children[1]
    return (str(key_tok), value_tok, _span(key_tok))

  def upstream_decl(self, children) -> ast.UpstreamDecl:
    """`upstream <name> { address = <ip> port = <n> mode = <mode> }`
    (LAYER7_REDESIGN.md § 12). The attribute set and each value's form
    are checked here: they are shape errors. `mode` defaults to
    `proxy_v2`; the analyzer says where `transparent` may be used."""
    up_tok, name_tok = children[0], children[1]
    name = str(name_tok)
    span = _span(up_tok)

    def refuse(message: str, where: Span) -> FwlException:
      return FwlException(FwlError(category="syntax", message=message,
                                   span=where))

    attrs: dict[str, tuple[object, Span]] = {}
    for key, value_tok, key_span in children[2:]:
      if key in attrs:
        raise refuse(f"upstream '{name}' repeats attribute '{key}'",
                     key_span)
      if key not in _UPSTREAM_ATTRS:
        raise refuse(
          f"upstream '{name}' has unknown attribute '{key}'; expected "
          f"one of {', '.join(sorted(_UPSTREAM_ATTRS))}", key_span)
      attrs[key] = (value_tok, key_span)
    for want in ("address", "port"):
      if want not in attrs:
        raise refuse(
          f"upstream '{name}' is missing required attribute '{want}'",
          span)
    addr_tok, addr_span = attrs["address"]
    if getattr(addr_tok, "type", None) == "IPV4":
      try:
        _parse_ipv4(str(addr_tok))
      except ValueError as exc:
        raise refuse(f"upstream '{name}': address {addr_tok}: {exc}",
                     addr_span) from exc
      address, family = str(addr_tok), 4
    elif getattr(addr_tok, "type", None) == "IPV6":
      address = str(ipaddress.IPv6Address(
        _parse_ipv6(str(addr_tok), addr_span)))
      family = 6
    else:
      raise refuse(
        f"upstream '{name}': address is an IPv4 or IPv6 address, as "
        f"`address = 10.0.0.5` or `address = 2001:db8::5`, not "
        f"'{addr_tok}'", addr_span)
    port_tok, port_span = attrs["port"]
    port = (_parse_int(str(port_tok))
            if getattr(port_tok, "type", None) == "INTEGER" else None)
    if port is None or not 1 <= port <= 65535:
      raise refuse(
        f"upstream '{name}': port is a number from 1 to 65535, not "
        f"'{port_tok}'", port_span)
    mode = ast.UPSTREAM_PROXY_V2
    if "mode" in attrs:
      mode_tok, mode_span = attrs["mode"]
      mode = str(mode_tok)
      if mode not in ast.UPSTREAM_MODES:
        raise refuse(
          f"upstream '{name}': mode is {' or '.join(ast.UPSTREAM_MODES)}, "
          f"not '{mode}'", mode_span)
    return ast.UpstreamDecl(
      name=name, address=address, family=family, port=port, mode=mode,
      span=span,
      attr_spans=tuple((k, v[1]) for k, v in attrs.items()))

  def proxy_action(self, children):
    """`proxy to <upstream>`: terminal, carrying the upstream's name in
    the action tuple's twelfth place (after OBSERVE's)."""
    proxy_tok, _to_tok, name_tok = children
    return (ast.Action.PROXY, _span(proxy_tok), None, None, None, None,
            None, None, None, None, None, str(name_tok))

  def table_alias(self, children) -> ast.TableAlias:
    """`table <alias> = <target>` (TABLES.md)."""
    table_tok, name_tok, target_tok = children
    return ast.TableAlias(
      name=str(name_tok), target=str(target_tok), span=_span(table_tok),
    )

  def table_ref(self, children) -> ast.TableRef:
    """A bare table name as the RHS of `in`."""
    (name_tok,) = children
    return ast.TableRef(name=str(name_tok), span=_span(name_tok))

  def chain_decl(self, children) -> ast.ChainMarker:
    """`chain <name>` — a v0.4 § 6.6 manual stage boundary."""
    chain_tok, name_tok = children
    return ast.ChainMarker(name=str(name_tok), span=_span(chain_tok))

  def xdp_block(self, children) -> ast.ZoneProgram:
    """One @xdp(<zone>) block — a single zone's policy (v0.4 § 6.2)."""
    hook = children[0]
    default: ast.DefaultRule | None = None
    function: ast.FunctionDef | None = None
    rules: list[ast.Rule] = []
    # v0.4 § 6.6: record each `chain` marker's position as the rule
    # index that begins a new stage (the count of rules seen so far).
    chain_boundaries: list[int] = []
    for child in children[1:]:
      if isinstance(child, ast.ChainMarker):
        boundary = len(rules)
        if boundary not in chain_boundaries:
          chain_boundaries.append(boundary)
        continue
      if isinstance(child, ast.DefaultRule):
        if default is not None:
          raise FwlException(FwlError(
            category="syntax",
            message="program has multiple 'default' rules; only one is allowed",
            span=child.span,
          ))
        default = child
      elif isinstance(child, ast.FunctionDef):
        function = child
      elif isinstance(child, ast.Rule):
        if default is not None:
          raise FwlException(FwlError(
            category="syntax",
            message="rule placed after 'default'; default must be last",
            span=child.span,
          ))
        rules.append(child)
    return ast.ZoneProgram(
      hook=hook, rules=rules, default=default, function=function,
      chain_boundaries=tuple(chain_boundaries),
    )

  def program(self, children) -> ast.Program:
    zones: list[ast.ZoneDecl] = []
    programs: list[ast.ZoneProgram] = []
    # v0.4 § 6.5: FunctionDef children appearing at the top level (before
    # any @xdp block) are shared helper defs; those inside an xdp_block
    # arrive folded into their ZoneProgram.function by `xdp_block`.
    helpers: list[ast.FunctionDef] = []
    tables: list[ast.TableDecl] = []
    table_aliases: list[ast.TableAlias] = []
    endpoints: list[ast.EndpointsDecl] = []
    upstreams: list[ast.UpstreamDecl] = []
    for child in children:
      if isinstance(child, ast.UpstreamDecl):
        upstreams.append(child)
      elif isinstance(child, ast.ZoneDecl):
        zones.append(child)
      elif isinstance(child, ast.EndpointsDecl):
        endpoints.append(child)
      elif isinstance(child, ast.TableDecl):
        tables.append(child)
      elif isinstance(child, ast.TableAlias):
        table_aliases.append(child)
      elif isinstance(child, ast.ZoneProgram):
        programs.append(child)
      elif isinstance(child, ast.FunctionDef):
        helpers.append(child)
    return ast.Program(
      programs=programs, zones=zones, helpers=helpers, tables=tables,
      table_aliases=table_aliases, endpoints=endpoints,
      upstreams=upstreams,
    )

  # --- conditions ---

  def condition(self, children) -> ast.Condition:
    (node,) = children
    return node

  def or_expr(self, children) -> ast.Condition:
    if len(children) == 1:
      return children[0]
    return ast.OrOp(operands=list(children), span=children[0].span)

  def and_expr(self, children) -> ast.Condition:
    if len(children) == 1:
      return children[0]
    return ast.AndOp(operands=list(children), span=children[0].span)

  def not_expr(self, children) -> ast.Condition:
    if len(children) == 1:
      return children[0]
    not_tok, inner = children
    return ast.NotOp(inner=inner, span=_span(not_tok))

  def primary(self, children) -> ast.Condition:
    (node,) = children
    return node

  def bare_field(self, children) -> ast.FieldRef:
    """A bare value_field used as a primary — analyzer narrows."""
    (field,) = children
    return field

  def bool_flag(self, children) -> ast.BoolField:
    """A bool field as a bare condition primary: a TCP flag
    (`pkt.tcp.syn`) or `pkt.to_box`."""
    (tok,) = children
    return ast.BoolField(
      field=ast.FieldRef(name=str(tok), span=_span(tok)),
      span=_span(tok),
    )

  def bool_local(self, children) -> ast.LocalRead:
    """A bare identifier as a condition primary — a `bool` Tier 2 local."""
    (tok,) = children
    return ast.LocalRead(name=str(tok), span=_span(tok))

  # --- Layer 7 (FWL_V04_SPEC.md § Layer 7) ---

  def L7_FIELD(self, tok): return tok
  def ENDS_WITH(self, tok): return tok
  def CONTAINS(self, tok): return tok

  def l7_bool(self, children) -> ast.L7Compare:
    """A bare L7 field, `tls.present`: the analyzer checks it is a bool."""
    (tok,) = children
    return ast.L7Compare(field=str(tok), op="is", value=None, table=None,
                         span=_span(tok))

  def l7_value(self, children):
    (tok,) = children
    return tok

  def l7_compare(self, children) -> ast.L7Compare:
    """`<l7 field> <op> "<name>" | <word>`."""
    field_tok, op, value = children
    return ast.L7Compare(field=str(field_tok), op=op, value=str(value),
                         table=None, span=_span(field_tok))

  def l7_ends_with(self, children) -> ast.L7Compare:
    field_tok, _op, value = children
    return ast.L7Compare(field=str(field_tok), op="ends_with",
                         value=str(value), table=None,
                         span=_span(field_tok))

  def l7_contains(self, children) -> ast.L7Compare:
    field_tok, _op, value = children
    return ast.L7Compare(field=str(field_tok), op="contains",
                         value=str(value), table=None,
                         span=_span(field_tok))

  def l7_in(self, children) -> ast.L7Compare:
    field_tok, table = children
    return ast.L7Compare(field=str(field_tok), op="in", value=None,
                         table=table, span=_span(field_tok))

  def cgroup_in(self, children) -> ast.Comparison:
    """`pkt.cgroup in <table>`: a comparison of the socket's cgroup
    against a `kind = cgroup` table, which the analyzer checks."""
    field_tok, table = children
    span = _span(field_tok)
    return ast.Comparison(
      field=ast.FieldRef(name=ast.FIELD_CGROUP, span=span), op="in",
      operand=table, span=span)

  # --- comparisons + operands ---

  def comp_op(self, children) -> str:
    (tok,) = children
    return str(tok)

  def value_field(self, children) -> ast.FieldRef:
    (tok,) = children
    return ast.FieldRef(name=str(tok), span=_span(tok))

  def lvalue_field(self, children) -> ast.FieldRef:
    """value_field on the LHS of a comparison."""
    (field,) = children
    return field

  def lvalue_local(self, children) -> ast.LocalRead:
    """A Tier 2 local name on the LHS of a comparison."""
    (tok,) = children
    return ast.LocalRead(name=str(tok), span=_span(tok))

  def rvalue_operand(self, children) -> ast.Operand:
    """A scalar operand (int / ipv4 / ipv6 / proto_keyword) on the RHS."""
    (operand,) = children
    return operand

  def rvalue_field(self, children) -> ast.FieldRef:
    """A packet field read on the RHS of a comparison (Tier 2)."""
    (field,) = children
    return field

  def rvalue_local(self, children) -> ast.LocalRead:
    """A Tier 2 local on the RHS of a comparison."""
    (tok,) = children
    return ast.LocalRead(name=str(tok), span=_span(tok))

  def rvalue_flow(self, children) -> ast.FlowField:
    """`flow.<field>` on the right of a comparison.

    An rvalue alternative rather than its own `comparison` production:
    a separate production beginning `value_field comp_op` collides in
    LALR with the ordinary one, and the parser then demands a
    FLOW_FIELD after every comparison operator in the language.
    """
    (tok,) = children
    return ast.FlowField(name=str(tok), span=_span(tok))

  def FLOW_FIELD(self, tok):
    return tok

  def value_compare(self, children) -> ast.Comparison:
    """lvalue comp_op rvalue."""
    lvalue, op, rvalue = children
    span = getattr(lvalue, "span", None) or _span(lvalue)
    return ast.Comparison(
      field=lvalue, op=op, operand=rvalue, span=span
    )

  def value_in(self, children) -> ast.Comparison:
    """lvalue 'in' set_or_range."""
    lvalue, operand = children
    span = getattr(lvalue, "span", None) or _span(lvalue)
    return ast.Comparison(
      field=lvalue, op="in", operand=operand, span=span
    )

  def ident_call(self, children) -> tuple:
    """`ident(<address field>, <table>[, tunnel])` -> (field, table
    reference, span, carried)."""
    ident_tok, field_tok, table_tok = children[:3]
    field = ast.FieldRef(name=str(field_tok), span=_span(field_tok))
    table = ast.TableRef(name=str(table_tok), span=_span(table_tok))
    carried = False
    if len(children) > 3:
      word = children[3]
      if str(word) != "tunnel":
        raise FwlException(FwlError(
          category="syntax",
          message=(
            f"ident({field_tok}, {table_tok}, {word}): the third "
            f"argument is `tunnel` (the identity a tunnel carried, else "
            f"the table's), not '{word}'"
          ),
          span=_span(word),
        ))
      carried = True
    return field, table, _span(ident_tok), carried

  def ident_compare(self, children) -> ast.Comparison:
    """`ident(f, t) <op> <rvalue>`. The analyzer narrows op and rvalue."""
    (field, table, span, carried), op, rvalue = children
    return ast.Comparison(
      field=field, op=op, operand=rvalue, span=span, lookup=table,
      carried=carried,
    )

  def ident_in(self, children) -> ast.Comparison:
    """`ident(f, t) in <set>`: a list of identities, or a selector table."""
    (field, table, span, carried), operand = children
    return ast.Comparison(
      field=field, op="in", operand=operand, span=span, lookup=table,
      carried=carried,
    )

  def endpoint_compare(self, children) -> ast.Comparison:
    """`pkt.endpoint <op> <rvalue>`; the analyzer narrows op and rvalue."""
    field_tok, op, rvalue = children
    span = _span(field_tok)
    return ast.Comparison(
      field=ast.FieldRef(name=ast.FIELD_ENDPOINT, span=span), op=op,
      operand=rvalue, span=span, lookup=ast.EndpointRef(span=span),
    )

  def endpoint_in(self, children) -> ast.Comparison:
    """`pkt.endpoint in <set>`: a list of identities, or a selector."""
    field_tok, operand = children
    span = _span(field_tok)
    return ast.Comparison(
      field=ast.FieldRef(name=ast.FIELD_ENDPOINT, span=span), op="in",
      operand=operand, span=span, lookup=ast.EndpointRef(span=span),
    )

  def pair_endpoint(self, children) -> ast.Comparison:
    """`pkt.endpoint` as one read of a pair."""
    (field_tok,) = children
    span = _span(field_tok)
    return ast.Comparison(
      field=ast.FieldRef(name=ast.FIELD_ENDPOINT, span=span),
      op=ast.READ_OP, operand=None, span=span,
      lookup=ast.EndpointRef(span=span),
    )

  def pair_ident(self, children) -> ast.Comparison:
    """`ident(f, t[, tunnel])` as one read of a pair."""
    ((field, table, span, carried),) = children
    return ast.Comparison(
      field=field, op=ast.READ_OP, operand=None, span=span, lookup=table,
      carried=carried,
    )

  def pair_in(self, children) -> ast.PairIn:
    """`(<local>, <peer>) in <policy table>`."""
    local, peer, table = children
    return ast.PairIn(local=local, peer=peer, table=table, span=local.span)

  def ct_state_list(self, children) -> tuple[ast.CtState, ...]:
    """`[ <state>, ... ]` on the right of `conntrack(pkt).state in`."""
    return tuple(_CT_STATE_FROM_KEYWORD[str(tok)] for tok in children)

  def ct_compare(self, children) -> ast.ConntrackStateCompare:
    """`conntrack(pkt).state <op> <state>` for op in ==/!=/<...>.

    The analyzer rejects ordered ops (only ==/!= are valid); the
    parser accepts the shared comp_op so that rejection carries a
    semantic message rather than a bare syntax error.
    """
    ct_tok, op, kw_tok = children
    return ast.ConntrackStateCompare(
      op=op,
      states=(_CT_STATE_FROM_KEYWORD[str(kw_tok)],),
      span=_span(ct_tok),
    )

  def ct_in(self, children) -> ast.ConntrackStateCompare:
    """`conntrack(pkt).state in [ <state>, ... ]`."""
    ct_tok, states = children
    return ast.ConntrackStateCompare(
      op="in", states=states, span=_span(ct_tok)
    )

  def zone_name_list(self, children) -> tuple[str, ...]:
    """`[ <zone>, ... ]` on the right of `pkt.zone in`."""
    return tuple(str(tok) for tok in children)

  def zone_compare(self, children) -> ast.ZoneCompare:
    """`pkt.zone <op> <zone>` for op in ==/!=/<...> (analyzer narrows)."""
    zone_field_tok, op, name_tok = children
    return ast.ZoneCompare(
      op=op, zones=(str(name_tok),), span=_span(zone_field_tok)
    )

  def zone_in(self, children) -> ast.ZoneCompare:
    """`pkt.zone in [ <zone>, ... ]`."""
    zone_field_tok, names = children
    return ast.ZoneCompare(op="in", zones=names, span=_span(zone_field_tok))

  def count_call(self, children) -> ast.CountCall:
    count_tok, name_tok = children
    return ast.CountCall(
      counter_name=str(name_tok), span=_span(count_tok)
    )

  def count_compare(self, children) -> ast.CountCompare:
    call, op, rvalue = children
    return ast.CountCompare(
      call=call, op=op, operand=rvalue, span=call.span
    )

  def operand(self, children) -> ast.Operand:
    (tok,) = children
    if tok.type == "INTEGER":
      return ast.IntLiteral(value=_parse_int(str(tok)), span=_span(tok))
    if tok.type == "IPV4":
      return ast.IPv4Literal(value=_parse_ipv4(str(tok)), span=_span(tok))
    if tok.type == "IPV6":
      span = _span(tok)
      value = _parse_ipv6(str(tok), span)
      return ast.Ipv6Literal(value=value, span=span)
    if tok.type == "PROTO_KEYWORD":
      return ast.ProtoLiteral(
        proto=_PROTO_FROM_KEYWORD[str(tok)], span=_span(tok)
      )
    raise AssertionError(f"unexpected operand token {tok.type}")

  def set_or_range(self, children) -> ast.Operand:
    (node,) = children
    return node

  def list(self, children) -> ast.ListLiteral:
    items = list(children)
    return ast.ListLiteral(items=items, span=items[0].span)

  def cidr(self, children) -> ast.CidrLiteral:
    (tok,) = children
    span = _span(tok)
    prefix, bits = _parse_cidr(str(tok), span)
    return ast.CidrLiteral(prefix=prefix, bits=bits, span=span)

  def cidr_list(self, children) -> ast.CidrListLiteral:
    items = []
    for tok in children:
      span = _span(tok)
      prefix, bits = _parse_cidr(str(tok), span)
      items.append(ast.CidrLiteral(prefix=prefix, bits=bits, span=span))
    return ast.CidrListLiteral(items=items, span=items[0].span)

  def ipv6_cidr(self, children) -> ast.Ipv6CidrLiteral:
    (tok,) = children
    span = _span(tok)
    prefix, bits = _parse_ipv6_cidr(str(tok), span)
    return ast.Ipv6CidrLiteral(prefix=prefix, bits=bits, span=span)

  def ipv6_cidr_list(self, children) -> ast.Ipv6CidrListLiteral:
    items = []
    for tok in children:
      span = _span(tok)
      prefix, bits = _parse_ipv6_cidr(str(tok), span)
      items.append(
        ast.Ipv6CidrLiteral(prefix=prefix, bits=bits, span=span)
      )
    return ast.Ipv6CidrListLiteral(items=items, span=items[0].span)

  def geoip_call(self, children) -> ast.GeoIp:
    """geoip(CC_CODE [, CC_CODE]*)."""
    geoip_tok = children[0]
    code_toks = children[1:]
    codes = tuple(str(tok) for tok in code_toks)
    return ast.GeoIp(
      codes=codes, call_index=-1, family="", span=_span(geoip_tok),
    )

  def range(self, children) -> ast.RangeLiteral:
    lo_tok, hi_tok = children
    lo = _parse_int(str(lo_tok))
    hi = _parse_int(str(hi_tok))
    return ast.RangeLiteral(lo=lo, hi=hi, span=_span(lo_tok))

  def proto_list(self, children) -> ast.ListLiteral:
    """`[tcp, icmp6]` proto-keyword list (Tier 2 enum_in)."""
    items = [
      ast.ProtoLiteral(
        proto=_PROTO_FROM_KEYWORD[str(tok)], span=_span(tok),
      )
      for tok in children
    ]
    return ast.ListLiteral(items=items, span=items[0].span)

  def rate_limit_call(self, children) -> ast.RateLimitCall:
    """`rate_limit(N, per=<field>[, precision=...])`, a Tier 2 primary."""
    threshold_tok, field_tok = children[0], children[1]
    precision = ast.RlPrecision.EXACT
    if len(children) > 2:
      precision = children[2]
    return ast.RateLimitCall(
      threshold=_parse_int(str(threshold_tok)),
      per_field=str(field_tok),
      span=_span(threshold_tok),
      precision=precision,
      precision_explicit=len(children) > 2,
    )

  # --- Tier 2 statements ---

  def scalar_expr(self, children) -> ast.ScalarExpr:
    """Pass-through wrapper — the analyzer narrows the surface."""
    (node,) = children
    return node

  def assign_stmt(self, children) -> ast.AssignStmt:
    name_tok, rhs = children
    return ast.AssignStmt(
      name=str(name_tok), rhs=rhs, span=_span(name_tok)
    )

  def action_allow(self, children) -> ast.ActionStmt:
    (tok,) = children
    return ast.ActionStmt(action=ast.Action.ALLOW, span=_span(tok))

  def action_drop(self, children) -> ast.ActionStmt:
    (tok,) = children
    return ast.ActionStmt(action=ast.Action.DROP, span=_span(tok))

  def action_reject(self, children) -> ast.ActionStmt:
    (tok,) = children
    return ast.ActionStmt(action=ast.Action.REJECT, span=_span(tok))

  def action_log(self, children) -> ast.ActionStmt:
    (tok,) = children
    return ast.ActionStmt(action=ast.Action.LOG, span=_span(tok))

  def action_count(self, children) -> ast.ActionStmt:
    count_tok, name_tok = children
    return ast.ActionStmt(
      action=ast.Action.COUNT,
      counter_name=str(name_tok),
      span=_span(count_tok),
    )

  def action_redirect(self, children) -> ast.ActionStmt:
    """`redirect to <zone>` as a Tier 2 action statement (v0.4 § 6.3)."""
    redirect_tok, _to_tok, zone_tok = children
    return ast.ActionStmt(
      action=ast.Action.REDIRECT,
      redirect_zone=str(zone_tok),
      span=_span(redirect_tok),
    )

  def action_masquerade(self, children) -> ast.ActionStmt:
    """`masquerade` as a Tier 2 action statement (Phase 5 NAT)."""
    (tok,) = children
    return ast.ActionStmt(
      action=ast.Action.MASQUERADE, span=_span(tok)
    )

  def action_snat(self, children) -> ast.ActionStmt:
    """`snat to <ip>` as a Tier 2 action statement (Phase 5 NAT)."""
    snat_tok, _to_tok, ip_tok = children
    return ast.ActionStmt(
      action=ast.Action.SNAT,
      nat_addr=_parse_ipv4(str(ip_tok)),
      span=_span(snat_tok),
    )

  def action_dnat(self, children) -> ast.ActionStmt:
    """`dnat to <ip>:<port>` as a Tier 2 action statement (Phase 5)."""
    dnat_tok, _to_tok, ip_tok, port_tok = children
    return ast.ActionStmt(
      action=ast.Action.DNAT,
      nat_addr=_parse_ipv4(str(ip_tok)),
      nat_port=_parse_int(str(port_tok)),
      span=_span(dnat_tok),
    )

  def action_stmt(self, children) -> ast.ActionStmt:
    (stmt,) = children
    return stmt

  def statement(self, children) -> ast.Stmt:
    (stmt,) = children
    return stmt

  def call_stmt(self, children) -> ast.CallStmt:
    """`helper(pkt)` — a v0.4 § 6.5 multi-def call statement."""
    (name_tok,) = children
    return ast.CallStmt(name=str(name_tok), span=_span(name_tok))

  def elif_clause(self, children) -> tuple[ast.Condition, list[ast.Stmt]]:
    cond, body_block = children
    return cond, body_block

  def else_clause(self, children) -> list[ast.Stmt]:
    (body_block,) = children
    return body_block

  def if_stmt(self, children) -> ast.IfStmt:
    cond = children[0]
    body = children[1]
    elif_branches: list[tuple[ast.Condition, list[ast.Stmt]]] = []
    else_body: list[ast.Stmt] | None = None
    for child in children[2:]:
      if isinstance(child, tuple) and len(child) == 2:
        elif_branches.append(child)
      elif isinstance(child, list):
        else_body = child
    span = getattr(cond, "span", Span(line=1, column=1))
    return ast.IfStmt(
      cond=cond,
      body=body,
      elif_branches=elif_branches,
      else_body=else_body,
      span=span,
    )

  def block(self, children) -> list[ast.Stmt]:
    """A statement block — children are pre-transformed Stmt nodes."""
    return list(children)

  def function_def(self, children) -> ast.FunctionDef:
    """`def IDENTIFIER ( pkt ) : <block>` — the leading `def` keyword
    is a real Token in the children list (not filtered) since DEF was
    promoted to a named token to gate the FwlIndenter."""
    def_tok, name_tok, body_block = children
    return ast.FunctionDef(
      name=str(name_tok), body=body_block, span=_span(def_tok)
    )


def _terminal_literal(name: str) -> str | None:
  """The literal text of a grammar terminal, or None for a pattern."""
  try:
    pattern = _PARSER.get_terminal(name).pattern
  except KeyError:
    return None
  return pattern.value if isinstance(pattern, PatternStr) else None


# A policy directory's import line (fwl/policydir.py), which is never
# part of the text the parser reads.
_IMPORT = re.compile(r"^[ \t]*import[ \t]*[\"']")


def parse(source: str) -> ast.Program:
  """Parse FWL source into an AST.

  Raises FwlException on any parse error. Lark's VisitError wrapper
  is unwrapped so structural-validation failures from the
  transformer (out-of-range CIDR prefix, malformed IPv4 octet, etc.)
  surface as clean compile errors instead of crashing the runner.
  """
  try:
    tree = _PARSER.parse(source)
  except UnexpectedInput as exc:
    span = Span(line=exc.line, column=exc.column)
    message = syntax_errors.describe(
      exc, source, _terminal_literal,
      syntax_errors.known_fields(_PARSER.terminals))
    lines = source.split("\n")
    if 0 < exc.line <= len(lines) and _IMPORT.match(lines[exc.line - 1]):
      message = ("`import` is a line of a policy directory's main.fw, "
                 "which puts the file it names in its place: a policy "
                 "of one file has nothing to import")
    raise FwlException(
      FwlError(category="syntax", message=message, span=span)
    ) from exc
  try:
    program = _ToAst().transform(tree)
  except VisitError as exc:
    inner = exc.orig_exc
    if isinstance(inner, FwlException):
      raise inner from exc
    raise FwlException(
      FwlError(category="semantic", message=str(inner), span=None)
    ) from exc
  return dataclasses.replace(program, source_sha256=hashlib.sha256(
    source.encode("utf-8")).hexdigest())
