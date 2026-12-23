#!/usr/bin/env python3
"""Write the FWL vocabulary the dashboard's editor completes from.

The words come from fwl itself, read at build time: the packet fields
from `fwl.ast`'s FIELD_* constants and their field sets, the protocols
and conntrack states from its enums, the keywords from the quoted
literals of `grammar.lark`. Nothing here is a second list of the
language that could drift from the compiler.

What fwl does not carry is a sentence of documentation per field. Those
are below, and they are checked against the compiler's list in both
directions: a field fwl gained with no sentence here, or a sentence for
a field fwl no longer has, fails the build instead of shipping a
completion that is quietly incomplete or wrong.

  fwl_vocab.py <path to the fwl package directory> <output.json>
"""

import importlib
import json
import pathlib
import re
import sys
import types

# One line per field, as an operator would want it said.
FIELD_DOCS = {
    "pkt.proto": "The IP protocol: tcp, udp, icmp or icmp6.",
    "pkt.src_ip": "IPv4 source address. Compare with ==, or `in` a "
                  "prefix, a list or a table.",
    "pkt.dst_ip": "IPv4 destination address. Compare with ==, or `in` a "
                  "prefix, a list or a table.",
    "pkt.src_ip6": "IPv6 source address.",
    "pkt.dst_ip6": "IPv6 destination address.",
    "pkt.src_port": "Source port. Needs a `pkt.proto == tcp` or udp "
                    "guard first.",
    "pkt.dst_port": "Destination port. Needs a `pkt.proto == tcp` or udp "
                    "guard first.",
    "pkt.tcp.syn": "TCP SYN flag. Needs `pkt.proto == tcp`.",
    "pkt.tcp.ack": "TCP ACK flag. Needs `pkt.proto == tcp`.",
    "pkt.tcp.fin": "TCP FIN flag. Needs `pkt.proto == tcp`.",
    "pkt.tcp.rst": "TCP RST flag. Needs `pkt.proto == tcp`.",
    "pkt.tcp.psh": "TCP PSH flag. Needs `pkt.proto == tcp`.",
    "pkt.tcp.urg": "TCP URG flag. Needs `pkt.proto == tcp`.",
    "pkt.tcp.ece": "TCP ECE flag. Needs `pkt.proto == tcp`.",
    "pkt.tcp.cwr": "TCP CWR flag. Needs `pkt.proto == tcp`.",
    "pkt.icmp.type": "ICMP type. Needs `pkt.proto == icmp`.",
    "pkt.icmp.code": "ICMP code. Needs `pkt.proto == icmp`.",
    "pkt.icmp6.type": "ICMPv6 type. Needs `pkt.proto == icmp6`.",
    "pkt.icmp6.code": "ICMPv6 code. Needs `pkt.proto == icmp6`.",
    "pkt.ttl": "IPv4 time to live.",
    "flow.ttl": "The TTL the first packet of this flow carried.",
    "pkt.vlan_id": "802.1Q VLAN id.",
    "pkt.vlan_priority": "802.1Q priority.",
    "conntrack(pkt).state": "Connection state: new, established, related "
                            "or invalid. Use `in [established, related]`.",
    "pkt.zone": "The zone this block runs in.",
    "pkt.endpoint": "The identity of the endpoint the program runs for "
                    "(tc blocks).",
    "pkt.to_box": "The destination is one of the box's own addresses "
                  "(any interface, either family).",
    "pkt.cgroup": "The cgroup v2 of the socket that sent the packet, or "
                  "an ancestor: `pkt.cgroup in <cgroup table>` (@tc_egress "
                  "blocks).",
    "tls.present": "A TLS ClientHello opened the connection (decided "
                   "once per connection by f-l7).",
    "tls.sni": "The server name in the ClientHello: ==, !=, ends_with "
               "\".suffix\" or `in` an fqdn table.",
    "tls.alpn": "The ALPN protocols offered: `tls.alpn contains \"h2\"`.",
    "tls.ech": "Encrypted Client Hello offered: present or none.",
    "quic.version": "A QUIC connection's version: v1, v2, or other "
                    "(one f-l7 cannot read).",
    "http.present": "An HTTP/1.x request opened the connection.",
    "http.host": "The first request's Host: ==, !=, ends_with "
                 "\".suffix\" or `in` an fqdn table.",
}

# Calls the grammar spells as literals; what each is for.
BUILTINS = {
    "rate_limit": ("rate_limit(<n>, per=src_ip)",
                   "True once the bucket already holds n this second. As "
                   "a modifier: `drop ... limited by rate_limit(10, "
                   "per=src_ip)`."),
    "conntrack": ("conntrack(pkt).state",
                  "The tracked state of the packet's connection."),
    "ident": ("ident(<address>, <table>)",
              "The identity a table maps an address to."),
    "geoip": ("geoip(<address>)", "The country an address is in."),
}


def load_ast(fwl_dir):
  """Import fwl's ast module from its directory.

  Under a package name of its own, so that `ast.py`'s relative imports
  resolve inside that directory and fwl's `__init__` (the parser, the
  emitter and what they need installed) is not run for a list of names.
  """
  package = types.ModuleType("fwl_for_vocab")
  package.__path__ = [str(fwl_dir)]
  sys.modules[package.__name__] = package
  return importlib.import_module("fwl_for_vocab.ast")

def field_type(ast, name):
  """What kind of value a field is, from the compiler's own sets."""
  sets = [("IP_FIELDS", "IPv4 address"), ("IP6_FIELDS", "IPv6 address"),
          ("PORT_FIELDS", "port"), ("TCP_FLAG_FIELDS", "flag"),
          ("ICMP_FIELDS", "number"), ("ICMP6_FIELDS", "number"),
          ("FLOW_FIELDS", "number")]
  for attr, kind in sets:
    if name in getattr(ast, attr, ()):
      return kind
  if name in getattr(ast, "L7_BOOL_FIELDS", ()):
    return "flag"
  if name == getattr(ast, "FIELD_TO_BOX", None):
    return "flag"
  if name == getattr(ast, "FIELD_CGROUP", None):
    return "cgroup"
  if name in getattr(ast, "L7_NAME_FIELDS", ()):
    return "name"
  return {"pkt.proto": "protocol", "conntrack(pkt).state": "state",
          "pkt.zone": "zone", "pkt.endpoint": "identity",
          "tls.alpn": "list", "tls.ech": "word",
          "quic.version": "word"}.get(name, "number")

def enum_values(ast, cls):
  """The lowercase values of one of fwl's string enums."""
  enum = getattr(ast, cls, None)
  if enum is None:
    return []
  return sorted(str(m.value) for m in enum
                if isinstance(m.value, str) and m.value.islower())

def build(fwl_dir):
  """The vocabulary as a dict; raises when the docs do not match fwl."""
  ast = load_ast(fwl_dir)
  fields = sorted(v for k, v in vars(ast).items()
                  if k.startswith("FIELD_") and isinstance(v, str))
  missing = [f for f in fields if f not in FIELD_DOCS]
  stale = [f for f in FIELD_DOCS if f not in fields]
  if missing or stale:
    raise SystemExit(
        "fwl_vocab.py: FIELD_DOCS does not match fwl/ast.py: "
        f"no sentence for {missing}; a sentence for {stale}, which fwl "
        "no longer has")
  grammar = (fwl_dir / "grammar.lark").read_text()
  # Every word the grammar spells out is a word of the language: the
  # quoted literals, and the terminals written as `/word(?![a-z0-9_])/`.
  words = set(re.findall(r'"(@?[a-z][a-z_0-9]*)"', grammar))
  words |= set(re.findall(
      r"^[A-Z_]+(?:\.\d+)?\s*:\s*/([a-z_]+)\(\?!", grammar, re.M))
  hooks = sorted(w for w in words if w.startswith("@"))
  protos = enum_values(ast, "Proto")
  states = enum_values(ast, "CtState")
  per = sorted(set(re.findall(
      r'"([a-z_]+)"',
      re.search(r"^RL_FIELD[.\d]*\s*:[^\n]*", grammar, re.M).group(0))))
  not_keywords = set(hooks) | set(protos) | set(states) | set(per) | {
      "pkt", "sample"} | set(BUILTINS)
  keywords = sorted(w for w in words if w not in not_keywords)
  builtins = [{"name": n, "signature": sig, "doc": doc}
              for n, (sig, doc) in sorted(BUILTINS.items())
              if n in grammar]
  # Tables: the kinds from ast.py, the attributes a declaration may
  # carry from the parser's own set (read as text: importing the parser
  # would need its dependencies at build time).
  parser = (fwl_dir / "parser.py").read_text()
  attrs = re.search(r"^_TABLE_ATTRS = frozenset\(\s*\{([^}]*)\}", parser,
                    re.M)
  required = re.search(r"^_TABLE_REQUIRED = frozenset\(\{([^}]*)\}\)",
                       parser, re.M)
  if not attrs or not required:
    raise SystemExit("fwl_vocab.py: parser.py no longer lists the table "
                     "attributes as _TABLE_ATTRS and _TABLE_REQUIRED")
  table_attrs = sorted(re.findall(r'"([a-z_0-9]+)"', attrs.group(1)))
  table_required = sorted(re.findall(r'"([a-z_0-9]+)"', required.group(1)))
  table_kinds = [{"name": k, "holds": ast.TABLE_KIND_FAMILY.get(k, k),
                  "by_rules": k not in ast.TABLE_SERVICE_KINDS and k not in (
                      getattr(ast, "TABLE_POLICY_KIND", ""),
                      getattr(ast, "TABLE_FQDN_KIND", ""),
                      getattr(ast, "TABLE_DNS_KIND", ""))}
                 for k in ast.TABLE_KINDS]
  version_file = fwl_dir / "VERSION"
  version = version_file.read_text().strip() if version_file.exists() else ""
  return {
      "fwl_version": version,
      "fields": [{"name": f, "type": field_type(ast, f),
                  "doc": FIELD_DOCS[f]} for f in fields],
      "keywords": keywords,
      "hooks": hooks,
      "protocols": protos,
      "states": states,
      "rate_limit_per": per,
      "builtins": builtins,
      "table_kinds": table_kinds,
      "table_attrs": table_attrs,
      "table_required": table_required,
  }

def main():
  if len(sys.argv) != 3:
    raise SystemExit(__doc__)
  vocab = build(pathlib.Path(sys.argv[1]))
  out = pathlib.Path(sys.argv[2])
  out.parent.mkdir(parents=True, exist_ok=True)
  out.write_text(json.dumps(vocab, indent=1) + "\n")

if __name__ == "__main__":
  main()
