"""`f-agent bans`: what FirewallPolicies remembered on this node, and
lifting it.

A FirewallPolicy's learned table (`table banned { kind = ipv4 ttl = 60
}`, written by its own `remember`) is in the datapath alone: no file,
no API object. fd lists one with its entries and each entry's age
(opcode 22 with the table's name), and deletes entries from it (opcode
31, `table forget`). This module finds which of the node's tables are
which policy's -- the agent writes a comment naming the policy above
every rule it embeds, and each policy's tables carry its prefix
(firewall.prefix_for) -- and asks fd:

  f-agent bans [--policy web-guard] [--table banned] [--json]
  f-agent bans --delete 10.244.1.5 [--policy web-guard]

`kubectl f bans` and `kubectl f unban` run it on every node. A deleted
entry is written again by the next packet its `remember` matches: an
unban lifts a ban, it does not exempt the address.
"""

import argparse
import ipaddress
import json
import sys

from f_agent import drops
from f_agent import fdctl
from f_agent import firewall

# The paths of the agent's own defaults (agent.build_parser).
FD_SOCKET = "/run/f/control.sock"
COMPILED_DIR = "/var/lib/f/compiled"
STATE_DIR = "/var/lib/f/agent"

def policy_tables(lines):
  """{node's table name: (policy, the policy's name for it)} of every
  learned table of every FirewallPolicy in the node's policy text."""
  out = {}
  for name in firewall.policies_in(lines):
    for node_name, short in drops.learned_tables(
        lines, firewall.prefix_for(name)).items():
      out[node_name] = (name, short)
  return out

def chosen(tables, policy=None, table=None):
  """The entries of `tables` (policy_tables) matching the filters, by
  node name."""
  return {n: pt for n, pt in sorted(tables.items())
          if (policy is None or pt[0] == policy)
          and (table is None or pt[1] == table)}

class FdError(Exception):
  """fd refused, or does not have what is asked."""

def listing(fd, tables):
  """Every live entry of `tables` ({node name: (policy, table)}), as
  rows {policy, table, map, entry, age_s, expires_in_s, ttl_s}."""
  rows = []
  for name, (policy, table) in tables.items():
    reply = fd.table_list(name)
    if reply.get("error"):
      raise FdError(f"table {name}: {reply['error']}")
    if not reply.get("loaded", True):
      continue
    if "remembered" not in reply:
      raise FdError("this node's fd does not list a learned table's "
                    "entries (f older than 0.14)")
    for e in reply["remembered"]:
      rows.append({"policy": policy, "table": table, "map": name,
                   "entry": e["entry"], "age_s": e.get("age_s", 0),
                   "expires_in_s": e.get("expires_in_s", 0),
                   "ttl_s": reply.get("ttl_s", 0)})
  return rows

def _family(text):
  try:
    return ipaddress.ip_address(text).version
  except ValueError:
    return None

def forget(fd, tables, addresses):
  """Delete `addresses` from each of `tables` of their family; rows
  {policy, table, map, removed, not_present}."""
  bad = [a for a in addresses if _family(a) is None]
  if bad:
    raise FdError(f"not an address: {', '.join(bad)}")
  out = []
  for name, (policy, table) in tables.items():
    info = fd.table_list(name)
    if info.get("error"):
      raise FdError(f"table {name}: {info['error']}")
    if not info.get("loaded", True):
      continue
    family = 6 if info.get("kind") == "ipv6" else 4
    mine = [a for a in addresses if _family(a) == family]
    if not mine:
      continue
    reply = fd.table_forget(name, mine)
    if reply.get("error"):
      if "unknown command" in str(reply["error"]):
        raise FdError("this node's fd cannot delete a learned table's "
                      "entries (f older than 0.14)")
      raise FdError(f"table {name}: {reply['error']}")
    out.append({"policy": policy, "table": table, "map": name,
                "removed": list(reply.get("removed_entries") or ()),
                "not_present": list(reply.get("not_present_entries")
                                    or ())})
  return out

def format_row(row):
  """One entry as a line."""
  return (f"{row['policy']:<24} {row['table']:<16} {row['entry']:<40} "
          f"{row['age_s']}s ago, {row['expires_in_s']}s left of "
          f"{row['ttl_s']}s")

def cli(argv=None, out=sys.stdout, err=sys.stderr, client=None,
        text=None):
  """`f-agent bans`; an exit status. `client` (an fdctl.FdClient) and
  `text` (() -> (version, policy text)) for the tests."""
  ap = argparse.ArgumentParser(
    prog="f-agent bans",
    description="What the FirewallPolicies on this node remembered in "
    "their learned tables (a ban, a seen-recently list), with each "
    "entry's age and the time its ttl has left; --delete lifts entries "
    "before then. The next packet a policy's `remember` matches writes "
    "an entry again.")
  ap.add_argument("--policy", default=None,
                  help="only this FirewallPolicy's tables")
  ap.add_argument("--table", default=None,
                  help="only tables of this name (as the policy names it)")
  ap.add_argument("--delete", nargs="+", metavar="ADDRESS", default=None,
                  help="delete these addresses from the tables chosen")
  ap.add_argument("--json", action="store_true",
                  help="one JSON object per entry (or per table, with "
                  "--delete)")
  ap.add_argument("--fd-socket", default=FD_SOCKET)
  ap.add_argument("--compiled-dir", default=COMPILED_DIR)
  ap.add_argument("--state-dir", default=STATE_DIR)
  args = ap.parse_args(argv)
  read = text or (lambda: drops.running_text(args.compiled_dir,
                                             args.state_dir))
  try:
    _version, source = read()
  except (OSError, ValueError) as exc:
    print(f"f-agent bans: no running policy to read: {exc}", file=err)
    return 2
  tables = chosen(policy_tables(source.split("\n")), args.policy,
                  args.table)
  fd = client or fdctl.FdClient(args.fd_socket)
  try:
    if args.delete:
      rows = forget(fd, tables, args.delete)
    else:
      rows = listing(fd, tables)
  except fdctl.FdUnreachable as exc:
    print(f"f-agent bans: fd did not answer on {args.fd_socket}: {exc}",
          file=err)
    return 2
  except FdError as exc:
    print(f"f-agent bans: {exc}", file=err)
    return 2
  if args.json:
    for row in rows:
      print(json.dumps(row, sort_keys=True), file=out)
    return 0
  if args.delete:
    for row in rows:
      for a in row["removed"]:
        print(f"lifted {a} from {row['policy']}'s {row['table']}", file=out)
    lifted = {ipaddress.ip_address(a) for row in rows
              for a in row["removed"]}
    for a in args.delete:
      if ipaddress.ip_address(a) not in lifted:
        print(f"{a} was not in any chosen table", file=out)
    return 0
  if not tables:
    print("no FirewallPolicy on this node has a learned table"
          + (f" (--policy {args.policy})" if args.policy else ""), file=out)
    return 0
  if not rows:
    print("nothing remembered: every learned table is empty", file=out)
    return 0
  for row in rows:
    print(format_row(row), file=out)
  return 0
