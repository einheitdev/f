"""The stack model (`fwl/stack_budget.py`) and what keeps frames small.

The model reads each function's depth and calls off `llvm-objdump -dr`
text and counts a chain as each kernel does; the first tests give it
text by hand, so they need no compiler. The last ones hold the emitter
to what it keeps off the stack: the Services translation's refusal and
IPv6 flow in per-CPU slots, and the IPv6 conntrack probe's keys in a
scope that ends at their lookups. agent/tests/test_stack_budget.py measures
the agent's policies with the model on both kernels.
"""

import re
import shutil

import pytest

from fwl import analyzer, bpf_runner, emitter, parser
from fwl import stack_budget as sb

# --- The kernels' counts ------------------------------------------------

@pytest.mark.parametrize("depth,on66,on612", [
  # A frame that touches no stack: 32 on 6.6 (max_t(.., 1)), nothing
  # with 6.9's JIT rounding.
  (0, 32, 0),
  (1, 32, 16),
  # grow_stack_state counts in 8-byte slots first.
  (4, 32, 16),
  (9, 32, 16),
  (17, 32, 32),
  (33, 64, 48),
  (40, 64, 48),
  (48, 64, 48),
  # The agent's pods' @tc_ingress before this fix: 464 is 480 on 6.6.
  (464, 480, 464),
  (472, 480, 480),
  (512, 512, 512),
])
def test_a_frame_as_each_kernel_counts_it(depth, on66, on612):
  assert sb.LINUX_6_6.frame(depth) == on66
  assert sb.LINUX_6_12.frame(depth) == on612

def test_the_kernels_are_f_s_floor_and_the_current_rounding():
  assert [k.name for k in sb.KERNELS] == ["6.6", "6.12"]
  assert sb.LIMIT == 512

# --- Reading an object --------------------------------------------------

# Two programs and three subprograms, as `llvm-objdump -dr
# --no-show-raw-insn` prints a relocatable object: a call to a static
# function carries a relocation against `.text`, the callee (imm + 1)
# instructions into the section; one to a global function a relocation
# against the callee's own symbol, the callee (imm + 1) instructions
# into it.
_OBJDUMP = """\
o.bpf.o:\tfile format elf64-bpf

Disassembly of section .text:

0000000000000000 <small>:
       0:\tr1 = r10
       1:\tr1 += -0x18
       2:\tr0 = 0x0
       3:\texit

0000000000000020 <empty>:
       4:\tr0 = 0x0
       5:\texit

0000000000000030 <global_one>:
       6:\tcall -0x1
\t\t0000000000000030:  R_BPF_64_32\t.text
       7:\texit

Disassembly of section tc:

0000000000000000 <prog>:
       0:\t*(u64 *)(r10 - 0x1c8) = r1
       1:\tr6 = r10
       2:\tr6 += -0x10
       3:\tr2 = r6
       4:\tr2 += -0x8
       5:\tcall 0x1
       6:\tr3 = r10
       7:\tr3 = 0x5
       8:\tr3 += -0x300
       9:\tr1 = r10
      10:\tcall -0x1
\t\t0000000000000050:  R_BPF_64_32\t.text
      11:\tr1 += -0x400
      12:\tcall -0x1
\t\t0000000000000060:  R_BPF_64_32\tglobal_one
      13:\texit

0000000000000070 <other>:
      14:\tr0 = *(u32 *)(r10 - 0x4)
      15:\tcall -0x1
\t\t0000000000000078:  R_BPF_64_32\tglobal_one
      16:\tcall 0x3
\t\t0000000000000080:  R_BPF_64_32\t.text
      17:\texit
"""

def _funcs():
  return {f.name: f for f in sb.functions(_OBJDUMP)}

def test_a_functions_depth_is_its_deepest_offset_below_r10():
  f = _funcs()
  # A store through r10 itself.
  assert f["prog"].depth == 0x1c8
  assert f["other"].depth == 4
  assert f["empty"].depth == 0

def test_a_pointer_made_from_r10_counts_where_it_points():
  f = _funcs()
  # `r1 = r10; r1 += -0x18`, handed on: 24.
  assert f["small"].depth == 0x18

def test_a_pointer_is_followed_through_copies_and_forgotten_when_lost():
  # In `prog`: r6 = r10 - 16, r2 = r6 - 8 is 24 (under the store's 456);
  # r3 is overwritten before its add, and r1 is clobbered by the call
  # before its add: neither 0x300 nor 0x400 is a stack offset.
  funcs = sb.functions(_OBJDUMP.replace(
      "       0:\t*(u64 *)(r10 - 0x1c8) = r1\n", "       0:\texit\n"))
  prog = next(f for f in funcs if f.name == "prog")
  assert prog.depth == 24

def test_calls_resolve_through_the_section_and_the_symbol():
  f = _funcs()
  at = {(g.section, g.start): g.name for g in f.values()}
  assert [at[c] for c in f["prog"].calls] == ["small", "global_one"]
  assert [at[c] for c in f["other"].calls] == ["global_one", "empty"]
  assert [at[c] for c in f["global_one"].calls] == ["small"]

def test_a_helper_call_has_no_callee():
  # `call 0x1` in `prog` carries no relocation.
  assert len(_funcs()["prog"].calls) == 2

def test_each_kernel_takes_its_own_deepest_chain():
  funcs = sb.functions(_OBJDUMP)
  on66 = sb.chains(funcs, sb.LINUX_6_6)
  on612 = sb.chains(funcs, sb.LINUX_6_12)
  # Only programs (functions outside .text) have chains.
  assert set(on66) == {"prog", "other"}
  # prog: 456 -> 480 on 6.6, then global_one (0: 32) and small (24: 32).
  assert on66["prog"] == sb.Chain(480 + 32 + 32,
                                  ("prog=456", "global_one=0", "small=24"))
  # On 6.12 the empty frame is free: 464 and small's 32, either way.
  assert on612["prog"].bytes == 464 + 32
  # other: global_one -> small (32 + 32) or empty (32) on 6.6; on 6.12
  # 0 + 32 or 0.
  assert on66["other"].frames == ("other=4", "global_one=0", "small=24")
  assert on66["other"].bytes == 32 + 32 + 32
  assert on612["other"].bytes == 16 + 0 + 32

def test_which_chain_is_deepest_can_differ_by_kernel():
  # A path of two empty frames against one of 24 bytes: 64 against 32
  # on 6.6, 0 against 32 on 6.12.
  text = """\
Disassembly of section .text:

0000000000000000 <a>:
       0:\tcall -0x1
\t\t0000000000000000:  R_BPF_64_32\tb
       1:\texit

0000000000000010 <b>:
       2:\texit

0000000000000018 <c>:
       3:\t*(u64 *)(r10 - 0x18) = r1
       4:\texit

Disassembly of section xdp:

0000000000000000 <p>:
       0:\tcall -0x1
\t\t0000000000000000:  R_BPF_64_32\ta
       1:\tcall -0x1
\t\t0000000000000008:  R_BPF_64_32\tc
       2:\texit
"""
  funcs = sb.functions(text)
  assert sb.chains(funcs, sb.LINUX_6_6)["p"].frames == ("p=0", "a=0",
                                                        "b=0")
  assert sb.chains(funcs, sb.LINUX_6_12)["p"].frames == ("p=0", "c=24")

def test_recursion_and_a_call_to_nowhere_are_refused():
  loop = _OBJDUMP.replace("R_BPF_64_32\t.text\n       7:",
                          "R_BPF_64_32\tglobal_one\n       7:")
  with pytest.raises(ValueError, match="recursion through global_one"):
    sb.chains(sb.functions(loop), sb.LINUX_6_6)
  lost = _OBJDUMP.replace("call 0x3\n", "call 0x30\n")
  with pytest.raises(ValueError, match="not a function"):
    sb.chains(sb.functions(lost), sb.LINUX_6_6)

def test_depths_are_what_the_kernel_lists_for_a_program():
  funcs = sb.functions(_OBJDUMP)
  # The program and every function it reaches, each to 8 bytes.
  assert sb.depths(funcs, "prog") == [0, 24, 456]
  assert sb.depths(funcs, "other") == [0, 0, 8, 24]

def test_over_names_the_kernel_and_the_chain():
  measured = {"6.6": {"p": sb.Chain(544, ("p=464", "q=48"))},
              "6.12": {"p": sb.Chain(512, ("p=464", "q=48"))}}
  assert sb.over(measured) == ["6.6 p: 544 (p=464 -> q=48)"]

# --- What the emitter keeps off the stack ------------------------------

_TABLES = """\
table services { kind = service max = 64 backends = svc_backends
  source = "/x/services.txt" writable = true }
table svc_backends { kind = backend max = 256
  source = "/x/svc_backends.txt" writable = true }
table services6 { kind = service6 max = 64 backends = svc_backends6
  source = "/x/services6.txt" writable = true }
table svc_backends6 { kind = backend6 max = 256
  source = "/x/svc_backends6.txt" writable = true }
"""

def _bundle(zone_attrs, body="allow if conntrack(pkt).state == "
            "established\nallow if pkt.src_ip6 == ::1\nallow"):
  text = (_TABLES + f"endpoints pods {{ {zone_attrs} }}\n"
          f"@tc_ingress(pods)\n{body}\n@tc_egress(pods)\n{body}\n")
  return emitter.emit_bundle(analyzer.analyze(parser.parse(text)))

def _code(src):
  return emitter._COMMENT_RE.sub("", src)

def test_the_refusals_are_built_in_the_slots():
  files = _bundle("services = services services6 = services6")
  src = _code(files["pods.tc_ingress.bpf.c"])
  for on_stack in ("__u8 buf[56]", "__u8 buf[96]"):
    assert on_stack not in src
  assert ("struct fwl_svc_scratch *s = bpf_map_lookup_elem("
          "&fwl_svc_scratch, &slot);") in src
  assert "bpf_map_lookup_elem(&fwl_svc6_scratch, &slot);" in src
  assert "return fwl_svc_reject(ctx, &f);" in src
  assert "return fwl_svc6_reject(ctx, f);" in src

def test_the_ipv6_flow_is_read_into_its_slot():
  src = _code(_bundle("services = services services6 = services6")[
      "pods.tc_ingress.bpf.c"])
  xlate = src[src.index("int fwl_svc6_xlate("):]
  xlate = xlate[:xlate.index("\n}\n")]
  assert "struct fwl_svc6_flow f = {}" not in xlate
  assert "struct fwl_svc6_flow *f = &sc->flow;" in xlate
  assert "__builtin_memset(f, 0, sizeof(*f));" in xlate
  # Nothing reads it as a local any more.
  assert not re.search(r"\bf\.", xlate)

def test_a_zone_that_drops_has_no_refusal_and_the_egress_none_at_all():
  files = _bundle("services = services services6 = services6 "
                  "source_check = off snat_remote = on")
  ingress = _code(files["pods.tc_ingress.bpf.c"])
  assert "fwl_svc_reject" not in ingress
  assert "fwl_svc6_reject" not in ingress
  assert "fwl_svc_scratch SEC" not in ingress
  # The IPv6 flow still is in its slot.
  assert "} fwl_svc6_scratch SEC" in ingress
  egress = _code(_bundle("services = services services6 = services6")[
      "pods.tc_egress.bpf.c"])
  for name in ("fwl_svc_reject", "fwl_svc6_reject", "fwl_svc_scratch",
               "fwl_svc6_scratch"):
    assert name not in egress, name

def test_the_slots_are_private_and_never_pinned():
  src = _bundle("services = services services6 = services6")[
      "pods.tc_ingress.bpf.c"]
  for name in ("fwl_svc_scratch", "fwl_svc6_scratch"):
    decl = src[:src.index(f"}} {name} SEC")]
    decl = decl[decl.rindex("struct {"):]
    assert "PERCPU_ARRAY" in decl and "pinning" not in decl
    assert emitter._map_kind(name).scope is emitter.MapScope.PRIVATE

def test_the_ipv6_conntrack_probes_keys_end_with_their_lookups():
  src = _code(_bundle("services = services services6 = services6")[
      "pods.tc_ingress.bpf.c"])
  probe = src[src.index("struct fwl_conn_value *_ct6_v;"):]
  probe = probe[:probe.index("if (_ct6_v) {")]
  # Declared after the value, in a block of their own that is closed
  # before the value is read.
  assert re.search(r"\{\s*struct fwl_conn_key6 _ct6_f", probe)
  assert "_ct6_v = bpf_map_lookup_elem(&conntrack6, &_ct6_f);" in probe
  assert probe.rstrip().endswith("}\n        }"), probe[-80:]
  # IPv4's 16-byte keys are as they were: scoped, they saved nothing and
  # cost the verifier instructions.
  assert ("struct fwl_conn_value *_ct_v =\n"
          "          bpf_map_lookup_elem(&conntrack, &_ct_f);") in src

def test_the_probe_scope_takes_the_icmp_keys_frame_back(tmp_path):
  # A dual-stack conntrack hook alone: the IPv6 probe's two keys and the
  # ICMPv6 error's two no longer each take a slot of the frame.
  if shutil.which("llvm-objdump") is None:
    pytest.skip("llvm-objdump not found")
  text = ("endpoints pods\n@tc_ingress(pods)\n"
          "allow if conntrack(pkt).state in [established, related]\n"
          "drop if pkt.src_ip6 == ::2\ndrop if pkt.src_ip == 10.0.0.2\n"
          "allow\n")
  src = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))
  try:
    with bpf_runner.compile_c(src["pods.tc_ingress.bpf.c"],
                              work_dir=tmp_path) as c:
      funcs = sb.functions(sb.disassemble(c.obj_path))
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))
  prog = next(f for f in funcs if f.name == "fwl_tc_ingress")
  # 304 with the probe's keys alive across the ICMPv6 error's, 256
  # without (clang 19, 2026-12-13, the prelude reading through tags and
  # extension headers; 280 and 232 before it did): a 40-byte slot fewer
  # at least.
  assert prog.depth <= 304 - 40, prog.depth

# A masquerading gateway that observes its clients' DNS and has a rule
# by name on its LAN (tests/system/test_l7_gateway.py's `dnsobs`): the
# XDP NAT's rewrites and the park's server-facing check inline into
# one frame with the DNS observation's and the masquerade's.
_GATEWAY_DNS = """\
table blocked_names { kind = fqdn max = 100 source = "/x/blocked.txt" \
writable = true }
table resolved { kind = dns names = blocked_names max = 1024 ttl = 300 \
ttl_min = 1 }
table dns_servers { kind = cidr4 max = 16 source = "/x/dns4.txt" \
writable = true }
table dns_servers6 { kind = cidr6 max = 16 source = "/x/dns6.txt" \
writable = true }
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
drop if ident(pkt.dst_ip, resolved) == 1
drop if ident(pkt.dst_ip6, resolved) == 1
allow if pkt.proto == udp and pkt.dst_port == 53 and \
pkt.dst_ip6 in dns_servers6 and conntrack(pkt).state in [new, established]
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port == 443 and tls.sni in blocked_names
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
observe dns_responses into resolved if conntrack(pkt).state == \
established and (pkt.src_ip in dns_servers or pkt.src_ip6 in dns_servers6)
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""

def test_the_parks_guard_end_and_the_nats_anchor_are_functions():
  src = _code(emitter.emit_bundle(analyzer.analyze(parser.parse(
      _GATEWAY_DNS)))["lan.bpf.c"])
  assert "static __noinline void fwl_l7_guard_end(" in src
  assert "static __noinline void fwl_l7_anchored(" in src
  assert "static __always_inline void fwl_l7_anchored(" not in src

def test_a_gateway_that_observes_dns_fits_on_both_kernels(tmp_path):
  # 544 on 6.6 (448 rounded, 64 and 32) when the NAT's anchor (641b3161)
  # and the guard's compare-and-swap (bfd295d2) were inlined into the
  # LAN's program, which 6.6.164 refused ("combined stack size of 3
  # calls is 544. Too large"); 512 / 480 with them functions of their
  # own, as through 64bec477 (clang 19, 2026-12-26).
  if shutil.which("llvm-objdump") is None:
    pytest.skip("llvm-objdump not found")
  src = emitter.emit_bundle(analyzer.analyze(parser.parse(_GATEWAY_DNS)))
  try:
    with bpf_runner.compile_c(src["lan.bpf.c"], work_dir=tmp_path) as c:
      measured = sb.measure(c.obj_path)
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))
  assert sb.over(measured) == []
  assert measured["6.6"]["fwl_prog"].bytes <= 512
