# Which policy would decide: `f-agent simulate`

`f-agent simulate` answers "what would happen to this packet, and which policy would decide it" -- with the cluster's policies as they are, or with FirewallPolicies you have not applied yet. It is [`f-agent explain`](explain.md) with a proposal: the same walk of fwl's interpreter over every hook the packet would meet, on every node's policy and tables, with no packet sent; and before the walk, every proposed [FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl) is checked as each node's agent will check it, so the answer is what the nodes would enforce, refusals included.

## Running it

From your machine, on the node the packet leaves, with the proposal in a local file:

```
$ kubectl f simulate --from 198.51.100.1 --to pod shop/sshd:22/tcp --policy ssh-guard.yaml
$ kubectl f simulate --from pod web/web-1 --to 192.0.2.25:25/tcp --policy a.yaml --policy b.yaml --json
$ kubectl f simulate --from pod web/web-1 --to svc db/db:5432/tcp --without old-guard
$ kubectl f simulate --from pod web/web-1 --to svc db/db:5432/tcp          # the policies as they are
```

`kubectl f simulate` finds the node the packet leaves, as `kubectl f explain` does, and runs `f-agent simulate` in that node's agent container; the `--policy` files are read on your machine and sent to it on its standard input. Inside the agent's container it is the same command with the same arguments (`--policy -` reads standard input):

```
$ kubectl -n kube-system exec -i f-7xk2p -c agent -- f-agent simulate --from 198.51.100.1 --to pod shop/sshd:22/tcp --policy - < ssh-guard.yaml
```

- `--from`, `--to`, `--sport`, `--family`, `--no-reply`, `--json`, `--model-only`: as [explain](explain.md#running-it).
- `--policy FILE` (repeatable): YAML or JSON with FirewallPolicy objects (a `List`'s items too); each is added, or replaces the one of its name.
- `--without NAME` (repeatable): leave that FirewallPolicy out.

The exit code is 0 when the connection is allowed both ways, 1 when it is not, 2 when the question cannot be answered (a file with no FirewallPolicy in it, a name that does not exist).

## Reading the answer

```
$ kubectl f simulate --from 198.51.100.1 --to pod shop/sshd:22/tcp --policy ssh-guard.yaml --no-reply
# f-agent simulate on node n1 (kube-system/f-7xk2p)
FirewallPolicy ssh-guard: in force (2 of 2 of its tests pass)
forward: decided by FirewallPolicy ssh-guard, its rule 1 (line 16: drop if pkt.src_ip in blocklist) at n1 pods tc_egress

198.51.100.1 (198.51.100.1) -> pod shop/sshd (10.244.1.10:22/tcp)
verdict: DROPPED

forward: DROPPED -- dropped at n1 pods tc_egress, rule 0 (line 128: drop if pkt.endpoint in fwp_ssh_guard_2fcb and not (conntrack(pkt).state in [established, related]) and pkt.src_ip in fwp_ssh_guard_2fcb_blocklist)
  1. n1 uplink tc_ingress (uplink) [modelled]
       198.51.100.1:40000 -> 10.244.1.10:22/tcp
       allow: rule 0, line 103: allow
         = no check above refused it
  2. n1 pods tc_egress (veth of shop/sshd) [modelled]
       198.51.100.1:40000 -> 10.244.1.10:22/tcp
       drop: rule 0, line 128: drop if pkt.endpoint in fwp_ssh_guard_2fcb and not (conntrack(pkt).state in [established, related]) and pkt.src_ip in fwp_ssh_guard_2fcb_blocklist
         = FirewallPolicy ssh-guard, its rule 1 (line 16 of its program: drop if pkt.src_ip in blocklist)
       - FirewallPolicy ssh-guard, its rule 1 (line 16 of its program: drop if pkt.src_ip in blocklist): matched
...
```

First, one line per proposed FirewallPolicy: `in force` with how many of its own tests pass, or `REFUSED` with the reason -- and then what the nodes would enforce instead: `the version in force stays` when a version of it already passed, `not in force` when none did. The answer below is with that, not with the refused proposal, because that is what the agents would do.

Then one `decided by` line per direction that did not get through:

- `decided by FirewallPolicy <name>, its rule <i> (line <l>: <rule>)` -- the rule as written in the policy's own program, and where it ran. A FirewallPolicy's drop is final ([the precedence](kubernetes.md#how-it-composes-the-precedence)).
- `decided by NetworkPolicy (<check> check)`: the pod is isolated by the policies named and none of their rules admits the packet. NetworkPolicy has no deny rule, so this names the isolating policies; explain's block below names the key no policy-table entry covers.
- `decided by <stage>`: something before every rule -- the source check, the Services translation (`no_backend`), the masquerade, the tunnel.

For a connection that gets through, `allowed: no FirewallPolicy dropped it; admitted by ...` names the NetworkPolicy rules that admitted it, or says no NetworkPolicy isolates either end.

Then explain's report, hook by hook: a FirewallPolicy's rule in the node's text is named by the policy and the rule it came from, and every FirewallPolicy rule the packet matched on its way is listed. `--json` gives `{"report": <explain's document>, "decided": [...], "firewall": {name: {"state", "reason", "tests"}}, "proposed": [...], "without": [...]}`; each `decided` entry has `leg`, `outcome`, `by` (`FirewallPolicy`, `NetworkPolicy`, `admitted`, or the stage), `node` and `hook`, and for a FirewallPolicy `policy`, `rule`, `line`, `text`; for a NetworkPolicy `check`, `isolated_by`, `missing`.

## What is exact, and what is modelled

Everything [explain says of itself](explain.md#what-is-exact-and-what-is-modelled) holds, and:

- **With a proposal (`--policy`, `--without`), every node is modelled**, this one included: its running policy is not the proposal's. The model is what f-agent would write there from the same cluster snapshot with the proposal in it, numbered by the model.
- **Without one**, this node is read exactly, as by explain, and the others are modelled.
- **A refused version** -- proposed, or the cluster's own -- leaves in force the last version of that policy that passed, as each agent does: the model starts from the record of the node simulate runs on (`/var/lib/f/agent/firewall.json`), so a policy whose current version fails its tests is answered with the version the nodes still enforce, `REFUSED, the version in force stays`, not as if nothing of it were in force. A policy that has never passed on that node (it was refused all along) has nothing of it in force, on that node and in the model of every other. The model reads that one node's record for all of them: a node that joined after the failing version was applied has no earlier version to keep, and enforces nothing of it, which the model does not see.
- **A FirewallPolicy's state starts empty**: what its rules remembered (a learned ban), its rate limits' buckets and its counters are not read from the node. A source banned on the node now reads as not banned here, and the first packet never exceeds a limit. To ask "what does a banned source get", propose the policy with that source in a fed table, or write it as one of the policy's own tests, which can run a sequence.

## Why it is the datapath's answer

The interpreter is one of fwl's three oracles, held to the BPF objects for every corpus case, including which rule decided ([explain.md § Why the answer is the datapath's](explain.md#why-the-answer-is-the-datapaths)). For FirewallPolicies, `agent/tests/test_firewall.py` runs the agent's own text with a policy embedded -- a learned ban on the selected pod and not on its neighbour, a policy's `allow` that does not open what a NetworkPolicy closes, a pod's egress block at its sending hook -- through the specification, the interpreter and, as root, the verifier and `BPF_PROG_TEST_RUN`, and asks simulate the questions whose answers it knows: the FirewallPolicy rule that drops, a refused proposal that leaves the version in force, a policy left out.
