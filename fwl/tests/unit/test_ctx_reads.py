"""Context fields a rule reads: one load straight off `ctx` each.

A long chain of `pkt.endpoint` reads -- the NetworkPolicy lowering of
0.8.1 with a few dozen peers on one pod -- let clang keep
`&ctx->ifindex` in a register (or spill it) and load through it later.
The verifier refuses a modified ctx pointer ("dereference of modified
ctx ptr R1 off=40 disallowed"); it did, from 35 selectors on one pod
(docs/performance.md, "101 NetworkPolicies on one pod"). The reads now
go through `fwl_ctx_ifindex` / `fwl_ctx_mark`, an instruction naming
`ctx` and the field's offset. This holds the shape that provoked the
refusal to loading, and plants the plain read back to require that the
shape still provokes it -- otherwise the first test could pass because
clang stopped doing what it did.
"""

import pytest

from fwl import analyzer, bpf_runner, emitter, parser, pkt
from fwl import runner as fwl_runner

from .test_services import _SKIP_NO_BPF


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


# The shape that provoked "dereference of modified ctx ptr" before
# fwl_ctx_ifindex: one rule of `k` selectors times four ports, each term
# reading pkt.endpoint -- the NetworkPolicy lowering of 0.8.1 with `k`
# peers (docs/performance.md, "101 NetworkPolicies on one pod"). With a
# plain `ctx->ifindex` clang kept `&ctx->ifindex` in a register and
# loaded through it; the verifier refuses that pointer. Measured on
# 6.12: 24 selectors load, 28 do not.
def _long_endpoint_chain(k: int) -> str:
  def tbl(name, kind, value=False):
    v = "  value = ident\n" if value else ""
    return (f"table {name} {{\n  kind = {kind}\n{v}  max = 64\n"
            f"  source = \"/x/{name}.txt\"\n}}\n")
  out = [tbl("ipcache", "cidr4", True), tbl("iso_in", "ident"),
         tbl("local", "ident")]
  out += [tbl(f"s{i}", "ident") for i in range(k)]
  out.append("endpoints pods\n@tc_egress(pods)")
  terms = [
    f"(pkt.endpoint in local and ident(pkt.src_ip, ipcache) in s{i} "
    f"and pkt.proto == {port})"
    for i in range(k)
    for port in ("tcp and pkt.dst_port == 12865",
                 "tcp and pkt.dst_port == 12866",
                 "tcp and pkt.dst_port == 5201",
                 "udp and pkt.dst_port == 5201")]
  out.append("drop if pkt.endpoint in iso_in and not (\n  "
             + "\n  or ".join(terms) + "\n)")
  out.append("allow")
  return "\n".join(out) + "\n"


_CHAIN_K = 32


class TestTheContextReads:
  """Every context field a rule reads is one load straight off ctx."""

  def test_no_rule_helper_reads_a_ctx_field_directly(self):
    for template in (emitter._ENDPOINT_DECL_TEMPLATE,
                     emitter._TUN_MARK_DECL):
      assert "ctx->ifindex" not in template
      assert "= ctx->mark" not in template
    assert "fwl_ctx_ifindex(ctx)" in emitter._ENDPOINT_DECL_TEMPLATE
    assert "fwl_ctx_mark(ctx)" in emitter._TUN_MARK_DECL

  def test_the_reads_are_one_instruction_each(self):
    text = emitter.emit(fwl_runner._zone_program(
      _program(_long_endpoint_chain(1)), None, "tc_egress"))
    for name in ("fwl_ctx_ifindex", "fwl_ctx_mark"):
      body = text[text.index(f"__u32 {name}(struct __sk_buff *ctx)"):]
      body = body[:body.index("\n}\n")]
      assert 'asm volatile("%0 = *(u32 *)(%1 + %2)"' in body

  @_SKIP_NO_BPF
  def test_a_long_chain_of_endpoint_reads_loads(self):
    zp = fwl_runner._zone_program(
      _program(_long_endpoint_chain(_CHAIN_K)), None, "tc_egress")
    packet = pkt._build_from_spec(
      'tcp(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)', None)
    bpf_runner.run(emitter.emit(zp), packet.raw)

  @_SKIP_NO_BPF
  def test_the_plain_read_is_refused(self, monkeypatch):
    # The planted defect: the read as it was. Without this the test
    # above could pass because the shape stopped provoking clang.
    monkeypatch.setattr(
      emitter, "_ENDPOINT_DECL_TEMPLATE",
      emitter._ENDPOINT_DECL_TEMPLATE.replace("fwl_ctx_ifindex(ctx)",
                                              "ctx->ifindex"))
    zp = fwl_runner._zone_program(
      _program(_long_endpoint_chain(_CHAIN_K)), None, "tc_egress")
    packet = pkt._build_from_spec(
      'tcp(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)', None)
    with pytest.raises(OSError):
      bpf_runner.run(emitter.emit(zp), packet.raw)
