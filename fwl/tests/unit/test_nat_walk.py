"""The XDP NAT's ports when a flow's own is held, and how long a finished
flow holds its mapping (FWL_V04_SPEC.md § NAT, "Port allocation" and
"Mapping lifetime").

A source NAT keeps the client's port when it is free and moves the flow
to one of the NAT's own (49152-65535) when another client holds it.
Three defects, the endpoints masquerade's (`test_masquerade.py`) in the
XDP NAT: each packet took the first free port, so a moved flow went back
to its own port once the other client's mapping was freed, and the
server reset it; every flow walked the range by one stride, 8 ports,
so held ports gathered in runs and a flow was refused with half the
range free; and in a block that reads no conntrack nothing marked the
server's FIN on the anchor, which read half closed and held its mapping
and port for `tcp_closing`. The model on its own, and each defect
planted in each oracle, which the corpus cases must then fail. The BPF
ones need CAP_BPF and skip without it: run them as root in a network
namespace of their own.
"""
import ipaddress
import random
from pathlib import Path

import pytest

from fwl import analyzer, bpf_runner, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"
_NAT = _CORPUS / "24_nat_conntrack"
_KEEPS = _NAT / "moved_flow_keeps_its_port_when_its_own_is_freed.pkt"
_NINTH = _NAT / "moved_flow_past_eight_held_ports_takes_the_ninth.pkt"
_REPLY = (_CORPUS / "56_ct_kinds"
          / "seq_a_nat_anchor_reads_closed_from_the_reply.pkt")
_SYN = _NAT / "a_new_connections_syn_takes_its_free_own_port_at_once.pkt"
_EXHAUSTED = sorted(_NAT.glob("alloc_exhausted_*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

def _ip(text: str) -> int:
  return int(ipaddress.IPv4Address(text))

def _statuses(path) -> dict[str, str]:
  result = fwl_runner.run_case(pkt.load(path))
  return {o.name: o.status for o in result.oracles}

def _plant_c(monkeypatch, old: str, new: str) -> None:
  """Every object the runner emits, with `old` replaced by `new`."""
  real = emitter.emit

  def emit(*args, **kwargs):
    text = real(*args, **kwargs)
    assert old in text, f"nothing to plant in: {old!r}"
    return text.replace(old, new)
  monkeypatch.setattr(emitter, "emit", emit)

_MASQ = _ip("203.0.113.5")
_SERVER = _ip("8.8.8.8")

def _out(client: str, sport: int = 40000) -> dict:
  """A client's segment to the server's 443."""
  return {"proto": "tcp", "src_ip": client, "dst_ip": "8.8.8.8",
          "src_port": sport, "dst_port": 443}

def _cands(client: str, sport: int = 40000) -> list[int]:
  return interpreter.nat_candidates(
    interpreter._nat_hash(_ip(client), _SERVER, sport, 443))

def _key(port: int) -> tuple:
  return ("tcp", _SERVER, _MASQ, 443, port)

class TestTheModel:
  """`NatState`'s claim, as `fwl_nat_claim` and `fwl_nat_walk` make it."""

  def test_the_two_sides_agree_on_the_walk(self):
    assert interpreter._NAT_ALLOC_TRIES == emitter.NAT_ALLOC_TRIES == 64
    assert "#define FWL_NAT_ALLOC_TRIES 64\n" in emitter._NAT_DECL
    cands = _cands("10.0.0.8")
    h = interpreter._nat_hash(_ip("10.0.0.8"), _SERVER, 40000, 443)
    # The first port is where the 8-try probe started, so a flow moved
    # once keeps the port it had; the walk is a full cycle, no repeats.
    assert cands[0] == 49152 + (h & 0x3FFF)
    assert len(set(cands)) == 64
    assert all(49152 <= c <= 65535 for c in cands)

  def test_a_flow_keeps_its_own_port_when_it_is_free(self):
    nat = interpreter.NatState(masq_ip=_MASQ)
    assert nat.install_egress_reply(_out("10.0.0.7"), _MASQ) == 40000

  def test_a_moved_flow_keeps_its_port_when_its_own_is_freed(self):
    # The client that held 40000 ended and its mapping was freed; the
    # first free port at every packet moved B back to 40000, where the
    # server, which knows no connection of B's there, reset it.
    nat = interpreter.NatState(masq_ip=_MASQ)
    assert nat.install_egress_reply(_out("10.0.0.7"), _MASQ) == 40000
    moved = nat.install_egress_reply(_out("10.0.0.8"), _MASQ)
    assert moved == _cands("10.0.0.8")[0]
    del nat._reply[_key(40000)]
    assert nat.install_egress_reply(_out("10.0.0.8"), _MASQ) == moved
    assert _key(40000) not in nat._reply
    # And the next client on 40000 is given 40000.
    assert nat.install_egress_reply(_out("10.0.0.9"), _MASQ) == 40000

  def test_a_moved_flow_keeps_a_later_port_when_an_earlier_is_freed(self):
    nat = interpreter.NatState(masq_ip=_MASQ)
    cands = _cands("10.0.0.8")
    for port in [40000] + cands[:3]:
      nat._reply[_key(port)] = ("dnat", _ip("10.0.0.99"), port)
    assert nat.install_egress_reply(_out("10.0.0.8"), _MASQ) == cands[3]
    del nat._reply[_key(cands[0])]
    del nat._reply[_key(40000)]
    assert nat.install_egress_reply(_out("10.0.0.8"), _MASQ) == cands[3]

  def test_a_new_connections_syn_takes_its_free_own_port(self):
    # No walk for a SYN without ACK whose own port is free: a new
    # connection, though an earlier one on the tuple was moved.
    nat = interpreter.NatState(masq_ip=_MASQ)
    moved = _cands("10.0.0.8")[0]
    nat._reply[_key(moved)] = ("dnat", _ip("10.0.0.8"), 40000)
    assert nat.install_egress_reply(_out("10.0.0.8"), _MASQ,
                                    syn=True) == 40000
    # Its next segment finds that mapping first.
    assert nat.install_egress_reply(_out("10.0.0.8"), _MASQ) == 40000
    # A segment without SYN is walked to the moved one.
    other = interpreter.NatState(masq_ip=_MASQ)
    other._reply[_key(moved)] = ("dnat", _ip("10.0.0.8"), 40000)
    assert other.install_egress_reply(_out("10.0.0.8"), _MASQ) == moved

  def test_a_flow_past_eight_held_ports_is_not_refused(self):
    nat = interpreter.NatState(masq_ip=_MASQ)
    cands = _cands("10.0.0.8")
    for port in [40000] + cands[:8]:
      nat._reply[_key(port)] = ("dnat", _ip("10.0.0.99"), port)
    assert nat.install_egress_reply(_out("10.0.0.8"), _MASQ) == cands[8]

  def test_every_probe_held_is_refused_and_installs_nothing(self):
    nat = interpreter.NatState(masq_ip=_MASQ)
    for port in [40000] + _cands("10.0.0.8"):
      nat._reply[_key(port)] = ("dnat", _ip("10.0.0.99"), port)
    before = dict(nat._reply)
    assert nat.install_egress_reply(_out("10.0.0.8"), _MASQ) is None
    assert nat._reply == before

  def test_a_destination_nat_is_never_moved(self):
    nat = interpreter.NatState()
    client = {"proto": "tcp", "src_ip": "198.51.100.7",
              "dst_ip": "203.0.113.5", "src_port": 40000, "dst_port": 443}
    assert nat.install_ingress_reply(client, _ip("10.0.0.5"), 8443)
    other = {**client, "dst_ip": "203.0.113.6"}
    assert not nat.install_ingress_reply(other, _ip("10.0.0.5"), 8443)

  def test_two_flows_that_start_together_walk_apart(self):
    # One stride for every flow made each flow's ports a stretch of one
    # cycle of the range. Two flows that start on one port now share
    # almost none of the rest.
    seen, pair = {}, None
    for n in range(1, 60000):
      client = str(ipaddress.IPv4Address(_ip("10.0.0.0") + n))
      h = interpreter._nat_hash(_ip(client), _SERVER, 40000, 443)
      first = seen.setdefault(h & 0x3FFF, h)
      if first != h and ((first >> 16) - (h >> 16)) % 16384:
        pair = (first, h)
        break
    assert pair is not None
    a, b = (interpreter.nat_candidates(x) for x in pair)
    assert a[0] == b[0] and len(set(a) & set(b)) < 8, (a, b)

  def test_half_the_range_held_refuses_no_flow(self):
    # 8,000 clients on one port to one server, every one but the first
    # moved: 49% of the NAT's ports held. With one stride and 8 tries,
    # 1 to 2% of the last thousand were refused.
    nat = interpreter.NatState(masq_ip=_MASQ)
    rnd = random.Random(7)
    clients = rnd.sample(range(_ip("10.0.0.0"), _ip("10.255.255.255")),
                         8000)
    refused = sum(
      nat.install_egress_reply(
        _out(str(ipaddress.IPv4Address(c))), _MASQ) is None
      for c in clients)
    assert refused == 0

class TestTheModelOfTheAnchor:
  """The reply's FIN and RST on the XDP NAT's anchor, and its reopen."""

  def test_the_reply_case_passes_in_the_model(self):
    assert _statuses(_REPLY)["interpreter"] == "pass"

  def test_a_model_that_never_marks_the_reply(self, monkeypatch):
    monkeypatch.setattr(interpreter.ConntrackTable, "anchor_reply",
                        lambda self, packet, v6=False: None)
    assert _statuses(_REPLY)["interpreter"] == "fail"

  def test_a_model_that_never_reopens(self, monkeypatch):
    real = interpreter.ConntrackTable.anchor

    def anchor(self, packet, v6=False, segment=True, reopen=False,
               tells=False):
      return real(self, packet, v6, segment, False, tells)
    monkeypatch.setattr(interpreter.ConntrackTable, "anchor", anchor)
    assert _statuses(_REPLY)["interpreter"] == "fail"

class TestAModelWithTheDefect:
  """The corpus cases go red in the interpreter with each defect."""

  def test_the_cases_pass(self):
    for path in [_KEEPS, _NINTH, _SYN] + _EXHAUSTED:
      assert _statuses(path)["interpreter"] == "pass", path

  def test_one_that_walks_a_new_connections_syn(self, monkeypatch):
    real = interpreter.NatState._claim

    def claim(self, key, value, may_realloc, came_as=None, syn=False):
      return real(self, key, value, may_realloc, came_as, False)
    monkeypatch.setattr(interpreter.NatState, "_claim", claim)
    assert _statuses(_SYN)["interpreter"] == "fail"

  def test_one_that_claims_a_free_own_port_without_looking(
      self, monkeypatch):
    real = interpreter.NatState._claim

    def claim(self, key, value, may_realloc, came_as=None, syn=False):
      if key not in self._reply:
        self._reply[key] = value
        return key[4]
      return real(self, key, value, may_realloc, came_as, syn)
    monkeypatch.setattr(interpreter.NatState, "_claim", claim)
    assert _statuses(_KEEPS)["interpreter"] == "fail"

  def test_one_with_eight_tries(self, monkeypatch):
    monkeypatch.setattr(interpreter, "_NAT_ALLOC_TRIES", 8)
    assert _statuses(_NINTH)["interpreter"] == "fail"

@_SKIP_NO_BPF
class TestADatapathWithTheDefect:
  """The emitted program planted with each defect goes red."""

  def test_the_cases_pass(self):
    for path in [_KEEPS, _NINTH, _SYN, _REPLY] + _EXHAUSTED:
      assert _statuses(path)["bpf"] == "pass", path

  def test_one_that_walks_a_new_connections_syn(self, monkeypatch):
    _plant_c(monkeypatch, "  if (may_realloc && (ex || !syn)) {",
             "  if (may_realloc) {")
    assert _statuses(_SYN)["bpf"] == "fail"

  def test_one_that_claims_a_free_own_port_without_looking(
      self, monkeypatch):
    _plant_c(monkeypatch,
             "  for (int i = 0; i < FWL_NAT_ALLOC_TRIES; i++) {",
             "  for (int i = 0; i < (have ? 0 : FWL_NAT_ALLOC_TRIES); i++) {")
    assert _statuses(_KEEPS)["bpf"] == "fail"

  def test_one_with_eight_tries(self, monkeypatch):
    _plant_c(monkeypatch, "#define FWL_NAT_ALLOC_TRIES 64\n",
             "#define FWL_NAT_ALLOC_TRIES 8\n")
    assert _statuses(_NINTH)["bpf"] == "fail"

  def test_one_that_never_marks_the_reply(self, monkeypatch):
    _plant_c(monkeypatch, "    fwl_nat_mark_reply(ctx, l3);\n", "")
    assert _statuses(_REPLY)["bpf"] == "fail"

  def test_one_that_never_reopens(self, monkeypatch):
    _plant_c(monkeypatch,
             "    v->state = 0x81;\n    return;\n  }\n  fwl_ct_mark_opener(",
             "    ;\n  }\n  fwl_ct_mark_opener(")
    assert _statuses(_REPLY)["bpf"] == "fail"

class TestTheObject:
  """The walk and the reply's marks are functions of their own."""

  def test_they_are_global_functions(self):
    src = ("@xdp(lan)\nmasquerade if pkt.src_ip in [10.0.0.0/8]\n"
           "allow\n")
    c = emitter.emit(analyzer.analyze(parser.parse(src)))
    for name in ("fwl_nat_walk(struct fwl_nat_key *rk",
                 "fwl_nat_mark_reply(struct xdp_md *ctx"):
      assert f"__attribute__((noinline)) int {name}" in c
    assert c.count("fwl_nat_walk(rk, rv, ex == 0)") == 1
