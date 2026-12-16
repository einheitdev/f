"""Services: an established connection keeps a backend that has left.

kube-proxy DNATs a connection's first packet and conntrack carries every
later one to the same backend, so a TCP connection whose backend leaves
the Service's EndpointSlice (scaled away, not ready, terminating) keeps
working for as long as it lives, and only new connections go to the
backends left; for UDP, kube-proxy deletes the conntrack entries whose
backend is no longer a serving endpoint, so a datagram's next packet is
chosen for afresh. f's translation remembers each flow's backend in
`fwl_svc_fwd` and decides whether it keeps it in `fwl_svc_keeps`
(`interpreter._svc_keeps`), docs/FWL_V04_SPEC.md § Services, "Flow
state".

These tests hold the interpreter's rule to a table of situations, then
plant each defect the new corpus cases (33_services, 38_services6,
50_dsr) exist to catch and require them to go red in the oracle the
defect is in.
"""
from pathlib import Path

import pytest

from fwl import accel, bpf_runner, emitter, interpreter, pkt, service_lb
from fwl import runner as fwl_runner

_CORPUS = Path(__file__).resolve().parent.parent / "corpus"
_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

TCP = service_lb.PROTOS["tcp"]
UDP = service_lb.PROTOS["udp"]
SYN, ACK, FIN = 0x02, 0x10, 0x01
# 10.244.0.10, 10.96.0.10, 10.96.0.11, 10.244.0.22.
CLIENT = 0x0AF4000A
FRONT = 0x0A60000A
OTHER_FRONT = 0x0A60000B
BACKEND = 0x0AF40016
FLOW = (CLIENT, FRONT, 40000, 80, TCP)


def _case(directory: str, stem: str) -> Path:
  return _CORPUS / directory / f"{stem}.pkt"


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _run(path: Path) -> dict[str, str]:
  return _statuses(fwl_runner.run_case(pkt.load(path)))


def _run_on_bpf(path: Path) -> dict[str, str]:
  """`_run`, skipped where the BPF oracle cannot seed the case: a flow
  older than this host has been up (the ended flow's 25 hours, on a
  freshly booted machine) is skipped by that oracle, which then can
  neither pass nor fail."""
  young = fwl_runner._seed_before_boot(pkt.load(path))
  if young:
    pytest.skip(young)
  return _run(path)


def _rev(state=(), age=1.0, addr=FRONT, port=80, moved_from=0,
         lifetime=True):
  bits = 0
  for name in state:
    bits |= service_lb.REV_STATES[name]
  if not lifetime:
    return service_lb.Rev(addr, port, False)
  return service_lb.Rev(addr, port, False, bits, age, False, moved_from)


def _keeps(rev, alive, flags, flow=FLOW, moved=0, at=None):
  st = interpreter.ServiceState()
  if rev is not None:
    key = at or (BACKEND, CLIENT, 8080, moved or flow[2], flow[4])
    st.rev[key] = rev
  return interpreter._svc_keeps(st, flow, BACKEND, 8080, alive, flags, moved)


class TestTheRule:
  """`_svc_keeps` over the situations the spec names."""

  def test_a_backend_still_there_is_kept(self):
    assert _keeps(_rev(["replied"]), True, ACK)
    assert _keeps(None, True, ACK)

  def test_a_syn_on_a_closed_or_ended_flow_is_chosen_afresh(self):
    assert not _keeps(_rev(["replied", "fin_out", "fin_in"]), True, SYN)
    assert not _keeps(_rev(["replied"], age=90000), True, SYN)
    assert _keeps(_rev(["replied"]), True, SYN)
    assert _keeps(_rev(lifetime=False), True, SYN)

  def test_an_established_connection_keeps_a_backend_that_left(self):
    assert _keeps(_rev(["replied"]), False, ACK)
    assert _keeps(_rev(["replied"]), False, ACK | FIN)

  def test_a_closed_connection_keeps_it_for_its_last_packets(self):
    assert _keeps(_rev(["replied", "fin_out", "fin_in"]), False, ACK)
    assert not _keeps(_rev(["replied", "fin_out", "fin_in"], age=11),
                      False, ACK)

  def test_an_entry_with_no_lifetime_lives(self):
    assert _keeps(_rev(lifetime=False), False, ACK)

  def test_a_syn_never_keeps_a_backend_that_left(self):
    assert not _keeps(_rev(["replied"]), False, SYN)
    assert not _keeps(None, False, SYN)

  def test_an_ended_flow_does_not_keep_it(self):
    assert not _keeps(_rev(["replied"], age=86401), False, ACK)
    assert not _keeps(_rev([], age=61), False, ACK)

  def test_no_entry_or_another_frontends_does_not_keep_it(self):
    assert not _keeps(None, False, ACK)
    assert not _keeps(_rev(["replied"], addr=OTHER_FRONT), False, ACK)
    assert not _keeps(_rev(["replied"], port=81), False, ACK)

  def test_udp_never_keeps_a_backend_that_left(self):
    flow = (CLIENT, FRONT, 41000, 53, UDP)
    assert not _keeps(_rev(["replied"]), False, 0, flow=flow)
    assert _keeps(_rev(["replied"]), True, 0, flow=flow)

  def test_a_moved_flow_is_read_at_the_port_it_left_with(self):
    rev = _rev(["replied"], moved_from=40000)
    assert _keeps(rev, False, ACK, moved=61215)
    # The entry at the client's own port is not this flow's.
    assert not _keeps(rev, False, ACK, moved=61215,
                      at=(BACKEND, CLIENT, 8080, 40000, TCP))


_KEEP4 = [_case("33_services", s) for s in (
  "pass_an_established_flow_keeps_a_removed_backend",
  "pass_a_closed_flow_keeps_a_removed_backend_for_its_last_packets",
  "pass_an_entry_without_a_lifetime_keeps_a_removed_backend",
  "pass_a_moved_connection_keeps_a_removed_backend",
  "seq_an_established_connection_keeps_a_removed_backend",
  "seq_the_last_backend_leaving_keeps_established_connections")]
_KEEP6 = [_case("38_services6", s) for s in (
  "pass_an_established_flow6_keeps_a_removed_backend",
  "seq_an_established_connection6_keeps_a_removed_backend")]
_AFRESH4 = [_case("33_services", s) for s in (
  "pass_an_ended_flow_of_a_removed_backend_is_chosen_afresh",
  "pass_a_removed_backends_flow_with_no_reverse_entry_is_chosen_afresh",
  "pass_a_removed_backends_entry_of_another_frontend_is_not_this_flows",
  "pass_a_syn_whose_backend_left_is_chosen_afresh",
  "pass_a_removed_backends_udp_flow_is_chosen_afresh")]
_DSR_KEEP = _case(
  "50_dsr",
  "pass_an_established_connection_to_a_backend_that_left_is_accepted")
_DSR_REFUSE = [_case("50_dsr", s) for s in (
  "pass_a_syn_to_a_backend_that_left_is_refused",
  "pass_a_udp_option_for_a_backend_that_left_is_refused",
  "pass_an_option_for_a_backend_that_left_with_no_entry_is_refused")]


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  @pytest.mark.parametrize(
    "path", _KEEP4 + _KEEP6 + _AFRESH4 + [_DSR_KEEP] + _DSR_REFUSE,
    ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _KEEP4 + _KEEP6, ids=lambda p: p.stem)
  def test_an_interpreter_that_reselects_every_flow_goes_red(
      self, monkeypatch, path):
    # What f did before: a backend that left is never kept.
    real = interpreter._svc_keeps
    monkeypatch.setattr(
      interpreter, "_svc_keeps",
      lambda st, flow, ip, port, alive, flags, moved=0:
      alive and real(st, flow, ip, port, alive, flags, moved))
    assert _run(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _AFRESH4, ids=lambda p: p.stem)
  def test_an_interpreter_that_keeps_every_flow_goes_red(
      self, monkeypatch, path):
    real = interpreter._svc_keeps
    monkeypatch.setattr(
      interpreter, "_svc_keeps",
      lambda st, flow, ip, port, alive, flags, moved=0:
      real(st, flow, ip, port, True, flags, moved))
    assert _run(path)["interpreter"] == "fail"

  def test_an_interpreter_whose_dsr_refuses_a_backend_that_left_goes_red(
      self, monkeypatch):
    # The backend node refusing what the entry node keeps there.
    real = interpreter.dsr_in

    def strict(packet, decl, table_data, *a, **kw):
      out = real(packet, decl, table_data, *a, **kw)
      if out is None or out.action == interpreter.XdpAction.DROP:
        return out
      return interpreter.DsrOutcome(packet=packet,
                                    action=interpreter.XdpAction.DROP,
                                    stats={"refused": 1})
    monkeypatch.setattr(interpreter, "dsr_in", strict)
    assert _run(_DSR_KEEP)["interpreter"] == "fail"

  # The emitted programs.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem, cut, paste", [
    # A backend that left never kept: f before this.
    ("pass_an_established_flow_keeps_a_removed_backend",
     "  return rv && rv->addr == f->daddr && rv->port == f->dport &&\n"
     "         fwl_svc_lives(f->proto, l, now);", "  return 0;"),
    # The flow's own port read where it left with another.
    ("pass_a_moved_connection_keeps_a_removed_backend",
     "  rk.dport = moved && ip != f->saddr ? moved : f->sport;\n"
     "  rk.proto = f->proto;\n"
     "  struct fwl_svc_rev_val *rv",
     "  rk.dport = f->sport;\n"
     "  rk.proto = f->proto;\n"
     "  struct fwl_svc_rev_val *rv"),
    # Another frontend's entry taken for this flow's.
    ("pass_a_removed_backends_entry_of_another_frontend_is_not_this_flows",
     "  return rv && rv->addr == f->daddr && rv->port == f->dport &&",
     "  return rv &&"),
    # An ended flow kept.
    ("pass_an_ended_flow_of_a_removed_backend_is_chosen_afresh",
     "  return rv && rv->addr == f->daddr && rv->port == f->dport &&\n"
     "         fwl_svc_lives(f->proto, l, now);",
     "  return rv && rv->addr == f->daddr && rv->port == f->dport;"),
    # A SYN keeping a backend that left.
    ("pass_a_syn_whose_backend_left_is_chosen_afresh",
     "  if (alive != fwl_svc_syn(tcp)) return alive;\n"
     "  struct fwl_svc_flow rk",
     "  if (alive && !fwl_svc_syn(tcp)) return 1;\n"
     "  struct fwl_svc_flow rk"),
    # UDP kept like TCP.
    ("pass_a_removed_backends_udp_flow_is_chosen_afresh",
     "  if (f->proto != IPPROTO_TCP) return alive;\n"
     "  if (alive != fwl_svc_syn(tcp)) return alive;\n"
     "  struct fwl_svc_flow rk",
     "  if (alive != fwl_svc_syn(tcp)) return alive;\n"
     "  struct fwl_svc_flow rk"),
  ])
  def test_a_broken_ipv4_rule_fails_on_bpf(self, monkeypatch, stem, cut,
                                           paste):
    self._plant(monkeypatch, "_SVC_XLATE_TEMPLATE", cut, paste)
    statuses = _run_on_bpf(_case("33_services", stem))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem, cut, paste", [
    ("pass_an_established_flow6_keeps_a_removed_backend",
     "  return rv && fwl_svc6_eq(rv->addr, f->daddr) && "
     "rv->port == f->dport &&\n"
     "         fwl_svc_lives(f->proto, l, now);", "  return 0;"),
    ("pass_a_removed_backend6s_udp_flow_is_chosen_afresh",
     "  if (f->proto != IPPROTO_TCP) return alive;\n"
     "  if (alive != fwl_svc_syn(tcp)) return alive;\n"
     "  int hairpin",
     "  if (alive != fwl_svc_syn(tcp)) return alive;\n"
     "  int hairpin"),
  ])
  def test_a_broken_ipv6_rule_fails_on_bpf(self, monkeypatch, stem, cut,
                                           paste):
    self._plant(monkeypatch, "_SVC6_XLATE_TEMPLATE", cut, paste)
    statuses = _run_on_bpf(_case("38_services6", stem))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem, paste", [
    # The backend node refusing what the entry node keeps there.
    ("pass_an_established_connection_to_a_backend_that_left_is_accepted",
     "1"),
    # A datagram accepted for a backend that left.
    ("pass_a_udp_option_for_a_backend_that_left_is_refused", "!live"),
  ])
  def test_a_broken_dsr_rule_fails_on_bpf(self, monkeypatch, stem, paste):
    self._plant(monkeypatch, "_DSR_IN_TEMPLATE",
                "!(live && proto == IPPROTO_TCP)", paste)
    statuses = _run_on_bpf(_case("50_dsr", stem))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_xdp_peek_that_reselects_every_flow_goes_red(self,
                                                          monkeypatch):
    # The XDP object choosing anew where the tc object keeps the
    # backend: it would send the connection's data elsewhere.
    self._plant(monkeypatch, "_PEEK_TEMPLATE",
                "fwl_svc_keeps(&f, fw->ip, fw->port, fw->pad,\n"
                "                    fwl_svc_alive(number, fw->ip, fw->port),"
                " tcp, now)",
                "fwl_svc_alive(number, fw->ip, fw->port)", module=accel)
    statuses = _run_on_bpf(_case(
      "53_xdp_nodeport",
      "seq_an_established_connection_keeps_its_remote_backend_at_xdp"))
    assert statuses["bpf"] == "pass", statuses
    assert statuses["xdp"] == "fail", statuses

  @staticmethod
  def _plant(monkeypatch, which, cut, paste, module=emitter):
    # The templates are format strings, with braces doubled.
    text = getattr(module, which)
    cut_t = cut.replace("{", "{{").replace("}", "}}")
    paste_t = paste.replace("{", "{{").replace("}", "}}")
    assert text.count(cut_t) == 1, (which, cut_t)
    monkeypatch.setattr(module, which, text.replace(cut_t, paste_t))
