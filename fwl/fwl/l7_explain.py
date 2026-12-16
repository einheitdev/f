"""What a held connection's name changes: `explain --sni`.

`LAYER7_REDESIGN.md` § 7, `LAYER7_PHASE1.md` milestone 8. `fwl
interpret` answers for the first packet of a connection; for a
connection a block holds for f-l7, that packet (the SYN) is not what
decides it. f-l7 decides on the client's first bytes, by the block's
rules from its first Layer 7 rule on. Given the facts f-l7 would read
(`--sni`, `--host`, `--alpn`, `--ech`), this says which rule decides and
what it does; given none, which rules the answer depends on and what
each would do, and what decides when no name rule matches.

The decision is the interpreter's own (`interpreter.l7_decide`), so
this answers as the oracles do.
"""
from __future__ import annotations

import re

from fwl import ast
from fwl import interpreter
from fwl import l7_abi
from fwl import l7_rules
from fwl import l7_standin

# The outer names of Encrypted Client Hello providers: a ClientHello
# whose clear-text name is one of these hides the real one
# (`LAYER7_REDESIGN.md` § 5). Cloudflare's is practically every ECH
# deployment there is (December 2026).
ECH_PUBLIC_NAMES = frozenset({"cloudflare-ech.com"})


def facts(sni: str | None = None, host: str | None = None,
          alpn: tuple[str, ...] = (), ech: bool = False):
  """The facts f-l7 would read from a client that sent these: a TLS
  ClientHello when `sni`, `alpn` or `ech` is given, else an HTTP head
  when `host` is, else None (no facts: list what they would decide)."""
  if sni is not None or alpn or ech:
    return l7_standin.Facts(
      tls_present=True,
      sni=l7_rules.normal_name(sni) if sni else None,
      alpn=tuple(alpn), ech="present" if ech else "none")
  if host is not None:
    return l7_standin.Facts(http_present=True,
                            host=l7_rules.normal_name(host))
  return None


def _line_text(source: str, line: int) -> str:
  lines = source.splitlines()
  return lines[line - 1].strip() if 0 < line <= len(lines) else ""


def upstream_mode(source: str, name: str) -> str:
  """The `mode` the policy text `source` declares upstream `name`
  with: `proxy_v2` where it says none (the parser's default)."""
  m = re.search(r"(?m)^\s*upstream\s+" + re.escape(name)
                + r"\s*\{([^}]*)\}", source)
  if m is None:
    return ast.UPSTREAM_PROXY_V2
  body = re.sub(r"#[^\n]*", "", m.group(1))
  mode = re.search(r"\bmode\s*=\s*([A-Za-z0-9_]+)", body)
  return mode.group(1) if mode else ast.UPSTREAM_PROXY_V2


def _entry(program, k: int, source: str, locate=None) -> dict:
  """Entry `k` of the block's decided rules (counted from the park; the
  default is the last) as the answer names it."""
  park = program.l7_park
  rules = program.rules[park.position:]
  if k < len(rules):
    rule = rules[k]
    out = {"rule": park.position + k, "line": rule.span.line,
           "action": rule.action.value, "l7": l7_rules.is_l7_rule(rule)}
    if l7_rules.is_proxy_rule(rule):
      out["upstream"] = rule.upstream
      out["mode"] = upstream_mode(source, rule.upstream)
  else:
    default = program.default
    line = default.span.line if default is not None else 0
    out = {"rule": None, "line": line,
           "action": (default.action.value if default is not None
                      else ast.Action.ALLOW.value), "l7": False}
  out["statement"] = _line_text(source, out["line"]) or (
    f"default {out['action']}" if out["rule"] is None else "")
  if locate is not None and out["line"]:
    out["file"], out["file_line"] = locate(out["line"])
  return out


def held(program, packet: dict, result, table_data=None) -> bool:
  """Whether the block holds this packet's connection for f-l7: it has
  a park, nothing above the park decided the packet, and the packet
  part of one of its L7 rules matches."""
  park = getattr(program, "l7_park", None)
  if park is None or not park.dispatch:
    return False
  if (result.decided_by == "rule" and result.rule is not None
      and result.rule < park.position):
    return False
  ctx = interpreter._Ctx(geoip_data={}, zone_name=program.hook.interface,
                         table_data=table_data)
  return interpreter._l7_holds(program, packet, ctx)


def explain(program, packet: dict, result, source: str, given=None,
            table_data=None, locate=None) -> dict | None:
  """What f-l7 makes of the connection `packet` opens, or None when the
  block does not hold it. `given` is `facts(...)` or None; `locate`
  maps a line of `source` to (file, line) in a policy directory."""
  if not held(program, packet, result, table_data):
    return None
  park = program.l7_park
  rules = program.rules[park.position:]
  ctx = interpreter._Ctx(geoip_data={}, zone_name=program.hook.interface,
                         table_data=table_data)
  # The rules whose answer depends on the name, in order, until one
  # that decides whatever the name is.
  depends = []
  otherwise = None
  for k, rule in enumerate(rules):
    if l7_rules.is_l7_rule(rule):
      part = l7_rules.packet_part(rule.condition)
      if all(interpreter._eval(c, packet, ctx) for c in part):
        depends.append(_entry(program, k, source, locate))
      continue
    if rule.condition is None or interpreter._eval(rule.condition, packet,
                                                   ctx):
      otherwise = _entry(program, k, source, locate)
      break
  if otherwise is None:
    otherwise = _entry(program, len(rules), source, locate)
  # `proxy to`: a port some `proxy to` rule takes is terminated, its
  # connection ended at the box and decided on the bytes f-l7 reads.
  terminated = (park.terminate is not None
                and interpreter._l7_terminates(program, packet, ctx))
  out = {
    "held": True,
    "terminated": terminated,
    "zone": program.hook.interface,
    "fail": "bypass" if park.fail_open else "closed",
    "depends": depends,
    "otherwise": otherwise,
    "facts": None,
    "decision": None,
    "ech_public": False,
  }
  if given is None:
    return out
  out["facts"] = {"tls": given.tls_present, "sni": given.sni,
                  "alpn": list(given.alpn or ()), "ech": given.ech,
                  "http": given.http_present, "host": given.host}
  out["ech_public"] = given.sni is not None and given.sni in ECH_PUBLIC_NAMES
  state, k = interpreter.l7_decide(program, packet, given, table_data)
  decision = _entry(program, k, source, locate)
  decision["verdict"] = "allow" if state == l7_abi.L7_ALLOW else "deny"
  if "upstream" in decision:
    # Handed to the proxy, on a terminated port (a parked flow a
    # `proxy to` decides is denied: only a terminated one can be handed
    # on, and the analyzer terminates every port one can take).
    decision["verdict"] = "proxy" if terminated else "deny"
  out["decision"] = decision
  return out


def verdict_line(out: dict) -> str:
  """f-l7's decision as `fwl interpret`'s first line: the datapath's
  word and what decided, in the form `fwl interpret` gives for a
  packet, so a reader of one reads the other."""
  d = out["decision"]
  if d["verdict"] == "proxy":
    # One word, as every verdict's: the proxy is named after it.
    word = "proxy"
  elif d["verdict"] == "deny":
    word = interpreter.XdpAction.DROP.value
  elif d["action"] == ast.Action.REDIRECT.value:
    word = interpreter.XdpAction.REDIRECT.value
  else:
    word = interpreter.XdpAction.PASS.value

  def at(line: int) -> str:
    if "file" in d:
      return f"at line {d['file_line']} of {d['file']}"
    return f"at line {line}"

  if d["rule"] is None:
    why = f"default {d['action']} {at(d['line'])}"
  else:
    why = f"rule {d['rule']} {at(d['line'])}: {d['action']}"
  how = "decided by f-l7 by name"
  if out.get("terminated"):
    how = ("terminated: decided by f-l7 on the bytes it reads, "
           + (f"handed to the proxy {d.get('upstream')} "
              + ("from the client's own address (transparent)"
                 if d.get("mode") == ast.UPSTREAM_TRANSPARENT
                 else "with a PROXY v2 header")
              if d["verdict"] == "proxy" else
              "connected onward by fwd" if d["verdict"] == "allow" else
              "reset"))
  return f"{word} (zone {out['zone']}, {why}; {how})"
