#!/usr/bin/env python3
"""Check the editor's FWL vocabulary against fwl itself.

The vocabulary is generated (adapters/ui/tools/fwl_vocab.py), not kept
by hand. This runs the generator on the fwl package of this tree and
checks that what comes out is the compiler's list: every packet field
fwl defines, with a type and a sentence; the words of the grammar; and
that a field fwl has and the generator's documentation lacks stops the
build instead of going missing from completion.

  check_fwl_vocab.py <repository root>
"""

import importlib.util
import pathlib
import sys

def load(path, name):
  spec = importlib.util.spec_from_file_location(name, path)
  module = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(module)
  return module

def main():
  root = pathlib.Path(sys.argv[1])
  gen = load(root / "adapters/ui/tools/fwl_vocab.py", "fwl_vocab")
  fwl_dir = root / "fwl" / "fwl"
  vocab = gen.build(fwl_dir)
  failed = []

  def check(ok, what):
    if not ok:
      failed.append(what)

  ast = gen.load_ast(fwl_dir)
  fields = {v for k, v in vars(ast).items()
            if k.startswith("FIELD_") and isinstance(v, str)}
  got = {f["name"]: f for f in vocab["fields"]}
  check(set(got) == fields,
        f"fields differ from fwl.ast: {sorted(set(got) ^ fields)}")
  for name, f in got.items():
    check(f["doc"].strip().endswith("."), f"{name} has no sentence")
    check(bool(f["type"]), f"{name} has no type")
  for name in ast.PORT_FIELDS:
    check(got[name]["type"] == "port", f"{name} is not typed as a port")
  for name in ast.TCP_FLAG_FIELDS:
    check(got[name]["type"] == "flag", f"{name} is not typed as a flag")
  for name in ast.IP_FIELDS:
    check(got[name]["type"] == "IPv4 address", f"{name}: wrong type")

  grammar = (fwl_dir / "grammar.lark").read_text()
  for word in ("allow", "drop", "default", "if", "in", "and", "or", "not",
               "count", "remember", "table", "zone", "limited", "by"):
    check(word in grammar, f"the grammar no longer has `{word}`")
    check(word in vocab["keywords"], f"`{word}` is not a keyword")
  for word in vocab["keywords"]:
    check(word in grammar, f"keyword `{word}` is not in the grammar")
  check(set(vocab["protocols"]) >= {"tcp", "udp", "icmp"}, "protocols")
  check(set(vocab["states"]) >= {"established", "related", "new"}, "states")
  check("@xdp" in vocab["hooks"] and "@tc_ingress" in vocab["hooks"],
        "hooks")
  check("src_ip" in vocab["rate_limit_per"], "rate limit keys")
  # Tables: every kind and attribute fwl has, and none it has not.
  kinds = [k["name"] for k in vocab["table_kinds"]]
  check(kinds == list(ast.TABLE_KINDS), f"table kinds {kinds}")
  check({"ipv4", "cidr4", "ipv6", "cidr6", "port", "ident"} <= {
      k["name"] for k in vocab["table_kinds"] if k["by_rules"]},
        "the kinds a rule reads are marked so")
  check(not any(k["by_rules"] for k in vocab["table_kinds"]
                if k["name"] in ast.TABLE_SERVICE_KINDS),
        "a service table is not one a rule reads")
  check({"kind", "max", "ttl", "source", "writable"} <= set(
      vocab["table_attrs"]), f"table attributes {vocab['table_attrs']}")
  check(vocab["table_required"] == ["kind", "max"],
        f"required table attributes {vocab['table_required']}")
  builtins = {b["name"] for b in vocab["builtins"]}
  check(builtins >= {"rate_limit", "conntrack"}, "builtins")
  # Nothing is in two classes: a protocol is not also a keyword.
  check(not set(vocab["keywords"]) & set(vocab["protocols"]),
        "a protocol is listed as a keyword")

  # A field fwl has and the documentation lacks is an error, loudly.
  removed = gen.FIELD_DOCS.pop("pkt.dst_port")
  try:
    gen.build(fwl_dir)
    failed.append("a field with no sentence did not fail the build")
  except SystemExit as e:
    check("pkt.dst_port" in str(e), "the failure does not name the field")
  gen.FIELD_DOCS["pkt.dst_port"] = removed
  # And so is a sentence for a field fwl no longer has.
  gen.FIELD_DOCS["pkt.no_such_field"] = "Gone."
  try:
    gen.build(fwl_dir)
    failed.append("a sentence for a missing field did not fail the build")
  except SystemExit as e:
    check("pkt.no_such_field" in str(e), "the failure does not name it")
  del gen.FIELD_DOCS["pkt.no_such_field"]

  for f in failed:
    print("FAIL", f)
  print(f"fwl vocabulary: {len(vocab['fields'])} fields, "
        f"{len(vocab['keywords'])} keywords, {len(failed)} failed")
  return 1 if failed else 0

if __name__ == "__main__":
  sys.exit(main())
