# 10. Testing your policy

A policy is code, and the way to know what it does is to run packets through it before the box does. `fwl test` takes test cases you write, one packet each with the verdict you expect, and runs them against your policy file. Nothing is loaded and no interface is touched, so it runs on a laptop or in CI as well as on the box.

## A policy and two cases

The policy, in `rules.fw`:

```fwl
@xdp(eth0)
allow if pkt.proto == tcp and pkt.dst_port == 22
allow if pkt.proto == icmp
default drop
```

A test case is a small YAML file ending in `.pkt`: a name, the packet, and the verdict. One that should be admitted, `tests/ssh.pkt`:

```yaml
name: SSH reaches the box
test_packet:
  builder: tcp(src_ip="192.0.2.10", dst_ip="192.0.2.1", src_port=40000, dst_port=22, syn=true)
expected:
  bpf_action: allow
```

And one that should not, `tests/telnet.pkt`:

```yaml
name: telnet does not
test_packet:
  builder: tcp(src_ip="192.0.2.10", dst_ip="192.0.2.1", src_port=40000, dst_port=23, syn=true)
expected:
  bpf_action: drop
```

`builder` describes the packet: `tcp(...)`, `udp(...)`, `icmp(...)`, and `tcp6(...)` and friends for IPv6, with any field you leave out given a default. [PKT_V01_SPEC.md](../PKT_V01_SPEC.md) and [PKT_V02_SPEC.md](../PKT_V02_SPEC.md) list every builder and field.

## Running them

```text
$ fwl test --source rules.fw tests/
PASS  ssh.pkt  (SSH reaches the box)
      spec         pass  [case well formed; the verdict is judged by the others]
      interpreter  pass
      bpf          skip  [skip: BPF_PROG_RUN unavailable (kernel BPF load unavailable: not root and unprivileged_bpf_disabled is set); clang compile passed]
PASS  telnet.pkt  (telnet does not)
      spec         pass  [case well formed; the verdict is judged by the others]
      interpreter  pass
      bpf          skip  [skip: BPF_PROG_RUN unavailable (kernel BPF load unavailable: not root and unprivileged_bpf_disabled is set); clang compile passed]

2/2 cases passed
```

Each case runs through up to three [oracles](../glossary.md#the-three-oracles). `spec` checks that the case is complete. `interpreter` runs the packet through fwl's own model of the policy. `bpf` compiles the policy with clang and runs the packet through the compiled program in the kernel, with `BPF_PROG_TEST_RUN`: it is the one that catches a program the kernel's verifier refuses, and it needs root. Without root it is skipped and says why. As root:

```text
$ sudo fwl test --source rules.fw tests/
PASS  ssh.pkt  (SSH reaches the box)
      spec         pass  [case well formed; the verdict is judged by the others]
      interpreter  pass
      bpf          pass
PASS  telnet.pkt  (telnet does not)
      spec         pass  [case well formed; the verdict is judged by the others]
      interpreter  pass
      bpf          pass

2/2 cases passed
```

`BPF_PROG_TEST_RUN` loads the program and runs one packet through it. It attaches nothing to any interface.

A case whose expectation is wrong fails, with what each oracle saw, and `fwl test` exits 1. With `bpf_action: allow` in `telnet.pkt`:

```text
FAIL  telnet.pkt  (telnet does not)
      spec         pass  [case well formed; the verdict is judged by the others]
      interpreter  fail  -- expected allow, got drop
      bpf          fail  -- expected allow, got drop

1/2 cases passed
```

`fwl test --source rules.fw tests/ssh.pkt` runs one case. A case may also carry its own policy in a `source_fw:` key, which is how f's own test corpus is written; such a case ignores `--source`.

## Which rule decided

`fwl interpret` runs one case through the interpreter and names the rule:

```text
$ fwl interpret rules.fw tests/ssh.pkt
XDP_PASS (zone eth0, rule 0 at line 2: allow)
$ fwl interpret rules.fw tests/telnet.pkt
XDP_DROP (zone eth0, default drop at line 4)
```

## Zones and state

A policy with zones needs to know where the packet arrives: add `ingress_zone: lan` to the case. Testing the policy firstboot writes in `/etc/f/rules.fw` looks like this, with the box's zone `mgmt`:

```yaml
name: SSH from anywhere is admitted
ingress_zone: mgmt
test_packet:
  builder: tcp(src_ip="198.51.100.7", dst_ip="192.0.2.1", src_port=40000, dst_port=22, syn=true)
expected:
  bpf_action: allow
```

A rule that reads `conntrack(pkt).state` answers differently for the first packet of a connection and for a reply. One packet cannot test that; a `sequence:` of packets, sharing one conntrack table, can. [FWL_V04_SPEC.md § Conntrack](../FWL_V04_SPEC.md#pkt-format-additions) describes sequences, and [step 4](04-stateful.md) the rules they test.

## Where to keep them

Next to the policy, in version control, and run in CI on every change: `fwl test --source rules.fw tests/` exits 0 only when every case passes. On a laptop or a CI runner, `pip install` the release's `fwl` wheel ([Before you start](README.md#before-you-start)). On Kubernetes, a [FirewallPolicy](../kubernetes.md#firewallpolicy-policy-written-in-fwl) carries the same kind of cases in its `tests:` field, and every node runs them before it enforces the policy.
