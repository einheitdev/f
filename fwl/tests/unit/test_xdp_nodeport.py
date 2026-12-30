"""XDP NodePort acceleration: the zone's @tc_ingress code at the XDP hook.

`endpoints uplink { ... snat_remote = on accelerate = xdp }` gives the
zone an XDP object built from its own @tc_ingress block, which takes a
packet only where the tc objects' work on it ends in a send back out of
the uplink (FWL_V04_SPEC.md § XDP NodePort). These tests hold the
language and the emitter to that, and plant each defect the
`53_xdp_nodeport` corpus and the XDP oracle (`fwl/fwl/accel_oracle.py`)
exist to catch, requiring the oracle to go red: a look that takes what
it should leave, rules skipped, the remembered backend ignored, a
checksum, the egress code skipped, an egress block that drops ignored,
a look that writes, and the FIB's answer not asked.
"""
import re
from pathlib import Path

import pytest

from fwl import accel, analyzer, bpf_runner, emitter, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "53_xdp_nodeport"

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner.can_build_netns(), reason="needs root for the BPF oracle")

_POLICY = """\
table cluster {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}
table dsr_peers {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/dsr_peers.txt"
  writable = true
}
table services {
  kind = service
  max = 64
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}

endpoints pods { services = services }
endpoints uplink { services = services source_check = off \
masquerade = cluster snat_remote = on%(dsr)s%(accel)s }

@tc_ingress(uplink)
%(ingress)s

@tc_egress(uplink)
%(egress)s
"""


def _policy(accelerate=True, dsr=False, ingress="allow", egress="allow"):
  return _POLICY % {
    "dsr": " dsr = dsr_peers" if dsr else "",
    "accel": " accelerate = xdp" if accelerate else "",
    "ingress": ingress, "egress": egress}


def _analyze(src: str):
  return analyzer.analyze(parser.parse(src))


def _uplink(program):
  return next(e for e in program.endpoints if e.name == "uplink")


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


class TestLanguage:
  """The attribute, and what it needs."""

  def test_accelerate_xdp_is_read(self):
    assert _uplink(_analyze(_policy())).accelerate is True
    assert _uplink(_analyze(_policy(accelerate=False))).accelerate is False

  def test_accelerate_off_is_the_default_spelled_out(self):
    src = _policy(accelerate=False).replace(
      "snat_remote = on }", "snat_remote = on accelerate = off }")
    assert _uplink(_analyze(src)).accelerate is False

  def test_any_other_value_is_refused(self):
    src = _policy(accelerate=False).replace(
      "snat_remote = on }", "snat_remote = on accelerate = generic }")
    with pytest.raises(FwlException, match="accelerate is xdp or off"):
      _analyze(src)

  def test_it_needs_snat_remote(self):
    src = _policy().replace(" snat_remote = on", "")
    with pytest.raises(FwlException, match="no snat_remote = on"):
      _analyze(src)


class TestPlan:
  """Which zones get the object, and why the others do not."""

  def test_the_agents_shape_is_active(self):
    program = _analyze(_policy())
    assert accel.plans(program) == [accel.Plan("uplink", True)]

  def test_a_zone_that_does_not_ask_has_no_plan(self):
    assert accel.plans(_analyze(_policy(accelerate=False))) == []

  def test_an_egress_block_that_drops_has_no_object(self):
    p = accel.plans(_analyze(_policy(
      egress="drop if pkt.dst_ip in [10.244.1.0/24]\nallow")))[0]
    assert not p.active
    assert "tc egress hook" in p.reason

  def test_an_egress_block_that_counts_has_no_object(self):
    p = accel.plans(_analyze(_policy(egress="count egress_seen\nallow")))[0]
    assert not p.active

  def test_an_ingress_rule_set_is_active(self):
    p = accel.plans(_analyze(_policy(
      ingress="drop if pkt.src_ip in [203.0.113.0/24]\nallow")))[0]
    assert p.active, p.reason

  def test_no_egress_block_is_not_allow_alone(self):
    assert accel.allow_alone(None) is False


class TestEmitter:
  """The object, and what it leaves alone."""

  def test_the_tc_objects_are_the_same_bytes_with_and_without(self):
    with_x = emitter.emit_bundle(_analyze(_policy()))
    without = emitter.emit_bundle(_analyze(_policy(accelerate=False)))
    for name in ("uplink.tc_ingress.bpf.c", "uplink.tc_egress.bpf.c",
                 "pods.tc_ingress.bpf.c", "pods.tc_egress.bpf.c"):
      assert with_x[name] == without[name], name
    assert "uplink.xdp.bpf.c" in with_x
    assert "uplink.xdp.bpf.c" not in without

  def test_an_inactive_plan_emits_no_object(self):
    files = emitter.emit_bundle(_analyze(_policy(
      egress="drop if pkt.dst_ip in [10.244.1.0/24]\nallow")))
    assert "uplink.xdp.bpf.c" not in files

  @pytest.mark.parametrize("dsr", [False, True])
  def test_the_object_is_xdp_through_and_through(self, dsr):
    program = _analyze(_policy(dsr=dsr))
    src = accel.emit_object(program, _uplink(program))
    code = emitter._COMMENT_RE.sub("", src)
    assert "__sk_buff" not in code
    assert 'SEC("tc")' not in code
    assert f"int {accel.ENTRY}(struct xdp_md *ctx)" in code
    assert code.count('SEC("xdp")') == 1
    assert "ctx->cb[" not in code
    # The ingress code is there, the egress code beside it.
    for fn in ("fwl_svc_xlate", "fwl_masq_in", "fwl_svc_remote",
               "fwl_svc_out", "fwl_masq_out", "fwl_xa_peek"):
      assert f"int {fn}(" in code, fn

  @pytest.mark.parametrize("dsr", [False, True])
  def test_the_object_asks_no_socket_where_tc_does(self, dsr):
    # The uplink's tc ingress asks the node's sockets for a 4-tuple at a
    # backend at the node's own address (fwl_svc_sk_held, and in
    # fwl_dsr_in); the XDP object takes no flow to a local backend, so
    # it carries no lookup it would never run.
    files = emitter.emit_bundle(_analyze(_policy(dsr=dsr)))
    tc = emitter._COMMENT_RE.sub("", files["uplink.tc_ingress.bpf.c"])
    xdp = emitter._COMMENT_RE.sub("", files["uplink.xdp.bpf.c"])
    assert "bpf_skc_lookup_tcp(" in tc
    assert "fwl_svc_sk_held(ctx, &t, fresh)" in tc
    assert ("fwl_svc_sk_held(ctx, &t, 1)" in tc) == dsr
    assert "bpf_skc_lookup_tcp(" not in xdp
    assert "fwl_svc_sk_held" not in xdp
    assert "fwl_svc6_sk_held" not in xdp
    # The rest of the clash test stands: conntrack's and the live entry.
    assert "fwl_svc_ct_held(&t)" in xdp

  def test_the_bundle_pins_the_ingress_objects_own_maps(self):
    files = emitter.emit_bundle(_analyze(_policy(
      ingress="count seen\nallow")))
    xdp = files["uplink.xdp.bpf.c"]
    assert "fwl_counters_uplink_tc_ingress" in xdp
    assert "fwl_counters_uplink_tc_ingress" in files[
      "uplink.tc_ingress.bpf.c"]

  @pytest.mark.parametrize("dsr", [False, True])
  def test_every_offset_into_the_frame_is_masked_where_it_is_added(
      self, dsr):
    # Linux 6.6 refused every object whose loads and stores added the
    # checked `off` itself: clang checks one fill of it from the stack
    # and adds another, and that verifier does not carry the check's
    # bound to the stack slot ("R1 offset is outside of the packet").
    # The offset is masked, in an asm clang cannot fold, where it is
    # added (fwl_xa_bound); 6.12 accepts either form.
    program = _analyze(_policy(dsr=dsr))
    code = emitter._COMMENT_RE.sub(
      "", accel.emit_object(program, _uplink(program)))
    assert re.findall(r"data \+ off\b", code) == []
    assert code.count("data + fwl_xa_bound(off)") == 3
    assert ('asm volatile("%0 &= %1" : "+r"(o) : "i"(FWL_XA_MASK));'
            in code)
    reach = int(re.search(r"#define FWL_XA_REACH (\w+)", code)[1], 0)
    mask = int(re.search(r"#define FWL_XA_MASK (\w+)", code)[1], 0)
    # Every bit of every offset up to the reach: the mask changes none.
    assert mask & (mask + 1) == 0 and mask >= reach
    for fn in ("fwl_xa_load", "fwl_xa_store", "fwl_xa_csum"):
      body = code[code.index(f"long {fn}("):]
      body = body[:body.index("\n}\n")]
      check = body.index("if (off > FWL_XA_REACH) return -1;")
      assert check < body.index("fwl_xa_bound(off)"), fn

  @pytest.mark.parametrize("dsr", [False, True])
  def test_the_object_compiles(self, dsr):
    if not bpf_runner.shutil.which("clang"):
      pytest.skip("no clang")
    program = _analyze(_policy(dsr=dsr))
    bpf_runner.check_compiles(accel.emit_object(program, _uplink(program)))


class TestManifest:
  """What `fd` reads."""

  def test_an_active_zone(self):
    out = accel.manifest(_analyze(_policy()), {"uplink.xdp": True})
    assert out == [{
      "zone": "uplink", "active": True, "reason": "",
      "source": "uplink.xdp.bpf.c", "object": "uplink.xdp.bpf.o",
      "program": accel.ENTRY, "mode": "driver",
      "stats": accel.STATS_MAP}]

  def test_an_inactive_zone_says_why(self):
    out = accel.manifest(_analyze(_policy(
      egress="drop if pkt.dst_ip in [10.244.1.0/24]\nallow")), {})
    assert out[0]["active"] is False
    assert out[0]["object"] is None
    assert out[0]["reason"]


# --- Planted defects, under the XDP oracle --------------------------------


def _xdp_red(stem):
  result = fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt"))
  statuses = _statuses(result)
  assert statuses.get("xdp") == "fail", (statuses, [
    o.detail for o in result.oracles])


def _xdp_green(stem):
  result = fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt"))
  statuses = _statuses(result)
  assert statuses.get("xdp") == "pass", (statuses, [
    o.detail for o in result.oracles])


def _plant(monkeypatch, module, which, cut, paste):
  text = getattr(module, which)
  assert text.count(cut) == 1, (which, cut)
  monkeypatch.setattr(module, which, text.replace(cut, paste))


@_SKIP_NO_BPF
class TestPlantedDefects:
  """Each defect goes red in the XDP oracle, on the case about it."""

  @pytest.mark.parametrize("stem", [
    "pass_a_local_backend_is_left_to_tc",
    "pass_a_ttl_of_one_is_left_to_tc",
    "pass_with_no_zone_address_a_nodeport_is_left_to_tc",
  ])
  def test_the_cases_are_green_as_they_are(self, stem):
    _xdp_green(stem)

  @pytest.mark.parametrize("stem", [
    "pass_a_local_backend_is_left_to_tc",
    "pass_a_packet_to_no_frontend_is_left_to_tc",
    "pass_a_reply_to_a_local_pod_is_left_to_tc",
  ])
  def test_a_look_that_takes_everything_goes_red(self, monkeypatch, stem):
    _plant(monkeypatch, accel, "_PEEK_TEMPLATE",
           "  int take = fwl_xa_peek(ctx);\n",
           "  int take = fwl_xa_peek(ctx);\n  if (!take) take = 1;\n")
    _xdp_red(stem)

  def test_rules_skipped_go_red(self, monkeypatch):
    _plant(monkeypatch, accel, "_PEEK_TEMPLATE",
           "  int r = fwl_xa_ingress(ctx);\n",
           "  int r = fwl_svc_xlate(ctx);\n"
           "  if (r == FWL_CONTINUE) r = fwl_svc_remote(ctx);\n")
    _xdp_red("pass_the_rules_drop_a_nodeport_at_xdp")

  def test_a_look_that_ignores_the_remembered_backend_goes_red(
      self, monkeypatch):
    _plant(monkeypatch, accel, "_PEEK_TEMPLATE",
           "  if (fw && fw->number == number &&",
           "  if (0 && fw && fw->number == number &&")
    _xdp_red("seq_a_remembered_local_backend_is_left_to_tc")

  def test_a_wrong_checksum_goes_red(self, monkeypatch):
    _plant(monkeypatch, accel, "_SHIMS", "    s += t >> 16;\n", "")
    _xdp_red("pass_a_nodeports_syn_for_another_nodes_backend_is_sent_at_xdp")

  def test_a_udp_checksum_of_none_rewritten_goes_red(self, monkeypatch):
    # The builder's datagrams carry no checksum (0), which a rewrite
    # must leave at 0, as BPF_F_MARK_MANGLED_0 does at tc.
    _plant(monkeypatch, accel, "_SHIMS",
           "  if (mangled && c == 0) return 0;\n", "")
    _xdp_red("pass_a_udp_datagram_with_no_checksum_keeps_none_at_xdp")

  def test_the_egress_code_skipped_goes_red(self, monkeypatch):
    monkeypatch.setattr(accel, "_PEEK_TEMPLATE", accel._PEEK_TEMPLATE.replace(
      "static __always_inline int fwl_xa_zone_out(struct xdp_md *ctx) {{\n"
      "{zone_out}}}",
      "static __always_inline int fwl_xa_zone_out(struct xdp_md *ctx) {{\n"
      "  return XDP_PASS;\n}}"))
    _xdp_red("pass_a_remote_backends_reply_is_sent_back_at_xdp")

  def test_an_egress_block_that_drops_ignored_goes_red(self, monkeypatch):
    monkeypatch.setattr(accel, "allow_alone", lambda zp: True)
    _xdp_red("pass_an_egress_block_that_drops_leaves_no_xdp_object")

  def test_a_look_that_writes_goes_red(self, monkeypatch):
    _plant(monkeypatch, accel, "_PEEK_TEMPLATE",
           "  if (!sv) return 0;\n",
           "  if (!sv) {{ fwl_svc_stat(FWL_SVC_STAT_TRANSLATED); "
           "return 0; }}\n")
    _xdp_red("pass_a_packet_to_no_frontend_is_left_to_tc")

  def test_a_look_that_lets_any_ttl_through_goes_red(self, monkeypatch):
    _plant(monkeypatch, accel, "_PEEK_TEMPLATE",
           "  if (ip->ttl <= 1) return 0;\n", "")
    _xdp_red("pass_a_ttl_of_one_is_left_to_tc")

  def test_a_dsr_option_moved_wrongly_goes_red(self, monkeypatch):
    # The room made at the frame's start, the headers left where they
    # were: the Ethernet type lands in the option's bytes.
    _plant(monkeypatch, accel, "_SHIMS",
           "  return fwl_xa_store(ctx, 0, hdr, sizeof(hdr), 0);\n}",
           "  return 0;\n}")
    _xdp_red("pass_a_dsr_syn_gains_its_option_at_xdp")

  def test_an_xdp_expectation_is_read(self, monkeypatch):
    # The object that takes nothing agrees with tc everywhere; only the
    # cases' `xdp: tx` can tell, and must.
    _plant(monkeypatch, accel, "_PEEK_TEMPLATE",
           "  int take = fwl_xa_peek(ctx);\n",
           "  int take = 0 * fwl_xa_peek(ctx);\n")
    _xdp_red("pass_a_nodeports_syn_for_another_nodes_backend_is_sent_at_xdp")
