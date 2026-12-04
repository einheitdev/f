"""`f-agent bans`: a FirewallPolicy's learned tables found in the node's
text, listed and forgotten through fd, and fdctl's opcodes held to
include/f/protocol.h."""

import io
import json
import pathlib
import re

import pytest

from f_agent import agent
from f_agent import bans
from f_agent import fdctl
from f_agent import firewall

from test_firewall import cluster, fp, plan

PREFIX = firewall.prefix_for("ssh-guard")
BANNED = f"{PREFIX}_banned"

def node_text():
  return plan(cluster(fp())).text

class FakeFd:
  """fd's table verbs over a learned table `BANNED` holding `held`."""

  def __init__(self, held=(), kind="ipv4", forget_error=None, rows=True):
    self.held = dict(held)
    self.kind = kind
    self.forget_error = forget_error
    self.rows = rows
    self.forgot = []

  def table_list(self, name=None):
    if name != BANNED:
      return {"error": f"table '{name}' is not declared"}
    reply = {"name": name, "kind": self.kind, "lifetime": "learned",
             "ttl_s": 3600, "loaded": True,
             "entries": sorted(self.held)}
    if self.rows:
      reply["remembered"] = [{"entry": e, "age_s": a,
                              "expires_in_s": 3600 - a}
                             for e, a in sorted(self.held.items())]
    return reply

  def table_forget(self, name, entries):
    self.forgot.append((name, list(entries)))
    if self.forget_error:
      return {"error": self.forget_error}
    removed = [e for e in entries if self.held.pop(e, None) is not None]
    reply = {"ok": True, "removed": len(removed)}
    if removed:
      reply["removed_entries"] = removed
    absent = [e for e in entries if e not in removed]
    if absent:
      reply["not_present_entries"] = absent
    return reply

def run(argv, fd, text=None):
  out, err = io.StringIO(), io.StringIO()
  source = node_text() if text is None else text
  rc = bans.cli(argv, out=out, err=err, client=fd,
                text=lambda: ("v1", source))
  return rc, out.getvalue(), err.getvalue()

def test_the_policys_learned_tables_are_found_in_the_nodes_text():
  tables = bans.policy_tables(node_text().split("\n"))
  # banned is learned; blocklist is fed and is not a ban.
  assert tables == {BANNED: ("ssh-guard", "banned")}
  assert bans.chosen(tables, policy="other") == {}
  assert bans.chosen(tables, table="banned") == tables

def test_listing_names_policy_table_and_each_entrys_age():
  rc, out, _ = run([], FakeFd({"203.0.113.7": 12}))
  assert rc == 0
  assert out.split() == ["ssh-guard", "banned", "203.0.113.7", "12s", "ago,",
                         "3588s", "left", "of", "3600s"]
  rc, out, _ = run(["--json"], FakeFd({"203.0.113.7": 12}))
  assert json.loads(out) == {
    "policy": "ssh-guard", "table": "banned", "map": BANNED,
    "entry": "203.0.113.7", "age_s": 12, "expires_in_s": 3588,
    "ttl_s": 3600}

def test_nothing_to_list_is_said():
  assert "nothing remembered" in run([], FakeFd())[1]
  rc, out, _ = run([], FakeFd(), text="endpoints pods\n")
  assert rc == 0 and "no FirewallPolicy on this node" in out

def test_an_old_fd_is_named():
  rc, _, err = run([], FakeFd({"203.0.113.7": 1}, rows=False))
  assert rc == 2 and "older than 0.14" in err

def test_delete_forgets_in_the_tables_of_the_addresss_family():
  fd = FakeFd({"203.0.113.7": 12})
  rc, out, _ = run(["--delete", "203.0.113.7", "2001:db8::1",
                    "198.51.100.1"], fd)
  assert rc == 0
  # The IPv6 address is not sent to an IPv4 table, which would refuse
  # the lot.
  assert fd.forgot == [(BANNED, ["203.0.113.7", "198.51.100.1"])]
  assert "lifted 203.0.113.7 from ssh-guard's banned" in out
  assert "198.51.100.1 was not in any chosen table" in out
  assert "2001:db8::1 was not in any chosen table" in out

def test_delete_refuses_what_is_not_an_address():
  rc, _, err = run(["--delete", "demo/client"], FakeFd())
  assert rc == 2 and "not an address: demo/client" in err

def test_an_old_fd_cannot_forget():
  fd = FakeFd({"203.0.113.7": 1}, forget_error="unknown command")
  rc, _, err = run(["--delete", "203.0.113.7"], fd)
  assert rc == 2 and "older than 0.14" in err

def test_delete_as_json():
  rc, out, _ = run(["--delete", "203.0.113.7", "--json"],
                   FakeFd({"203.0.113.7": 1}))
  assert rc == 0
  assert json.loads(out)["removed"] == ["203.0.113.7"]

def test_fd_not_answering_is_an_error():
  class Gone(FakeFd):
    def table_list(self, name=None):
      raise fdctl.FdUnreachable("no such file")
  rc, _, err = run([], Gone())
  assert rc == 2 and "fd did not answer" in err

def test_no_running_policy_is_an_error():
  def missing():
    raise FileNotFoundError("no current bundle")
  err = io.StringIO()
  assert bans.cli([], out=io.StringIO(), err=err, client=FakeFd(),
                  text=missing) == 2
  assert "no running policy" in err.getvalue()

def test_main_hands_bans_to_the_command(monkeypatch):
  seen = []
  monkeypatch.setattr(bans, "cli", lambda argv: seen.append(argv) or 0)
  assert agent.main(["bans", "--policy", "x"]) == 0
  assert seen == [["--policy", "x"]]

def test_fdctl_speaks_the_numbers_fd_has():
  header = (pathlib.Path(__file__).resolve().parents[2] / "include" / "f"
            / "protocol.h").read_text()
  numbers = {re.sub(r"(?<!^)(?=[A-Z])", "_", m.group(1)).lower():
             int(m.group(2))
             for m in re.finditer(r"\bk(\w+) = (\d+),", header)}
  assert numbers["table_forget"] == fdctl.OPS["table_forget"] == 31
  for op, number in fdctl.OPS.items():
    assert number in numbers.values(), op

@pytest.mark.parametrize("op,body", [
  ("table_forget", {"table": BANNED, "entries": ["203.0.113.7"]})])
def test_the_client_sends_forget(op, body):
  sent = []

  def transport(path, payload, timeout):
    sent.append(payload)
    return b'{"ok": true}'
  fdctl.FdClient("/x", transport=transport).table_forget(
    body["table"], body["entries"])
  assert sent[0][0] == fdctl.OPS[op]
  assert json.loads(sent[0][1:]) == body
