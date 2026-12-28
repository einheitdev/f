# What happens to this packet: `kubectl f explain`

`kubectl f explain` (the agent's `f-agent explain`, run on the node the packet leaves) answers "what would f do with this packet, and why" without sending it. It runs fwl's interpreter over every hook the packet would meet (the sender's veth, the uplinks or the tunnel between nodes, the receiver's veth, and the reply's way back) against each node's compiled policy and table contents, and prints the decision path: each hook, the rule that decided there (index, line, text), the translations (a Service to its backend, the masquerade, the reply translated back), the final verdict, and for every NetworkPolicy check why it went that way: which NetworkPolicies isolate the pod it protects, and which policy-table entry, made by which NetworkPolicy rule, admitted the packet, or the key no entry covers. [observability.md](observability.md) is what happened to packets that were sent; this page is what would happen. A rule a [FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl) put in the node's policy is named by the policy and its rule as written there; to ask the same with FirewallPolicies you have not applied yet, and to have the deciding policy named in one line, use [`f-agent simulate`](simulate.md).

## Running it

From your machine, with `kubectl f` (it finds the node the packet leaves (the source pod's, or the node holding the source address) and asks that node's agent, so that node's policy and tables are read rather than modelled):

```
$ kubectl f explain --from pod web/web-1 --to svc db/db:5432/tcp
$ kubectl f explain --from pod web/batch --to pod db/db-0:5432/tcp -v
$ kubectl f explain --from pod web/web-1 --to 203.0.113.9:443/tcp --json
$ kubectl f explain --node n2 --from 198.51.100.1 --to pod db/db-0:5432/tcp
$ kubectl f explain --from deploy/web/batch --to sts/db/db:5432/tcp
```

*Since 0.15*, with `kubectl f`, either end may name a workload instead of a pod: `deploy/NS/NAME` or `deploy NS/NAME`, and the same with `sts`, `ds`, `rs` and `job` (or their long names). `kubectl f` picks one running pod of it, a ready one first, asks about that pod, and says which on standard error (`# --from deployment web/batch: pod web/batch-7d9f6-x2k4q`). The pods of a workload share their template's labels, so the same NetworkPolicies usually apply to each (a policy that selects by a per-pod label, such as a StatefulSet's pod name, does not: name the pod then); the node, and so which hooks are read rather than modelled, is that pod's. `pod/NS/NAME` works as `pod NS/NAME`.

Without `kubectl f`, the same command runs in the agent's container on the node you want answered from:

```
$ kubectl -n kube-system get pods -l app.kubernetes.io/name=f -o wide    # which f pod is on which node
$ kubectl -n kube-system exec f-7xk2p -c agent -- f-agent explain --from pod web/web-1 --to svc db/db:5432/tcp
```

- `--from`: `pod NS/NAME`, `node NAME`, or an address (a pod's or a node's address is that pod or node; any other is outside the cluster).
- From an address outside the cluster to a LoadBalancer address or an externalIP (`--from 198.51.100.1 --to 192.168.1.240:443/tcp`), the packet is taken to arrive at the node asked: `--node NAME` with `kubectl f`, else the node that answers. Which node the network really hands it to (the one announcing the address, a cloud load balancer's choice) is not in the model; ask the announcing node (`kubectl f status` names it) to read that node's tables. *Since 0.16*: through 0.15 this was refused with "there is no node to arrive at".
- `--to`: `pod NS/NAME:PORT/PROTO`, `svc NS/NAME:PORT/PROTO` (the Service port by number or name), `node NAME:PORT/PROTO`, `ADDRESS:PORT/PROTO` (`[ADDRESS]:PORT/PROTO` for IPv6), or, *since 0.13*, `HOSTNAME:PORT/PROTO`: a DNS name that is not a node's is resolved by the resolver of the node the agent runs on, and the answer says so (`(example.org resolved to 93.184.215.14 by node kind-worker's resolver; the DNS answer a pod gets may differ)`). A name that does not resolve is refused, and so is a DNS name as `--from`. `tcp` or `udp`.
- `-v` / `--verbose`: every hook's packet and the rule that decided there, the nodes, and what the answer rests on.
- `--from pod NS/NAME` of a hostNetwork pod: the pod sends as its node, from the node's address. *Since 0.19* its packets carry the cgroup its sockets are in (as the node's root cgroup has it on the node asked, a number of the model's own on a modelled node), which a FirewallPolicy that selects the pod decides its connections by at the node's uplink ([kubernetes.md](kubernetes.md#hostnetwork-pods-by-name)); the answer's `hostNetwork:` line says which cgroup, or that the node has none of the pod yet, in which case the pod's connections are the node's and so is the answer. Its rules by name and, *since 0.19* as well, where the policy says `spec.hostNetwork: true`, its rules that decide every packet (without the field the answer leaves the pod's packets to the node, as the datapath does): `DROPPED by FirewallPolicy agents-out, rule 1 (line 10: drop if pkt.proto == tcp and pkt.dst_port == 25), leaving by node-3's uplink at node-3`. `--to pod NS/NAME` of a hostNetwork pod: its answer carries its cgroup too, so a policy that drops what is not `established` is read on it as the datapath reads it, the connection tracked as it arrived at the node's uplink. A packet the node carries to another node's pod through the tunnel is decided at the tunnel's device, *since 0.19*, as the datapath decides it (`into the tunnel on node-3`); through WireGuard, likewise at the WireGuard device (`into WireGuard on node-3`), where the datapath decides it before it is encrypted, and the device of the node it reaches tracks it there as it arrives (`out of WireGuard on node-4`) where the policy's rules read conntrack state; at the uplinks it is inside the node's envelope, which those rules leave alone.
- `--sni NAME` / `--host NAME`: the name the connection's TLS ClientHello carries, or the `Host` of its first HTTP request. *Since 0.19*, at each hook that holds the connection for f-l7 (a FirewallPolicy's rules by name at a pod's veth, and at the node's uplink for the node's own connections and a selected hostNetwork pod's), the answer is what f-l7 decides by that name: the hook reads `held for f-l7, which reads tls.sni www.tiktok.com: reset by FirewallPolicy no-tiktok, rule 3 (line 13: ...)` and the headline `DROPPED by FirewallPolicy no-tiktok, rule 3 ...` where a rule resets it, and the `name:` line names each such hook. Without a name, a hook that holds the connection says so and which rules read the name there. A path no hook holds is decided by the first packet, and the `name:` line says the name changes nothing on it. Through 0.18 the name was only noted: the answer was the connection's first packet, before f-l7 reads it.
- `--sport` (default 40000), `--family 4|6` (which of a dual-stack pod's addresses), `--no-reply`, `--json`, `--model-only` (model this node too); with `kubectl f`, `--node NAME` asks that node's agent instead. `kubectl f explain --help` lists them all, as the cluster's agents have them.

The exit code is 0 when the connection is allowed both ways, 1 when it is not (or depends on DNS, below), 2 when the question cannot be answered (a name that does not exist, a Service from a node, an agent older than the command).

## Reading the answer

The first line is the answer; the rest is how it came about. From a kind cluster with a NetworkPolicy `demo/web-from-client` letting only `app: client` pods reach `demo/web` on port 80:

```
$ kubectl f explain --from pod demo/other --to pod demo/web:80/tcp
DROPPED by NetworkPolicy demo/web-from-client (ingress of demo/web): demo/other on tcp/80 is in none of its from: rules
pod demo/other (10.244.1.3) -> pod demo/web (10.244.1.1:80/tcp)

forward: DROPPED at polish-cli-worker, sent by demo/other
  1. polish-cli-worker, sent by demo/other [exact]: drop
       - the sender's egress NetworkPolicy: demo/other is not isolated for egress (no NetworkPolicy selects it)
       - the destination's ingress NetworkPolicy, checked at the sender before the flow is admitted: demo/web is isolated for ingress by demo/web-from-client; no NetworkPolicy rule admits demo/other on tcp/80: dropped

-v: each hook's packet and rule, and what this answer rests on
```

Through 0.12 these lines also carried each pod's identity number (`demo/other [258]`) and the policy table's name (`no pol_in entry admits ...`); *since 0.13* those are `-v`'s.

The headline is one of:

- `ALLOWED both ways: <from> -> <to>, delivered to <pod>; admitted by <policy> ingress[0], ...`, or `; no NetworkPolicy isolates either end`. `ALLOWED:` alone with `--no-reply`.
- `ALLOWED both ways unless <source> is banned by FirewallPolicy <name> (learned state, not visible to explain): ...` (*since 0.13*): a FirewallPolicy that the packet meets decides with what the datapath has learned: a table its `remember` writes (a ban), or a rate limit's count (`rate-limited`). explain reads that state as empty, so the answer holds only for a source the policy has not banned or limited. Such a hook is marked `[not exact: learned state]`, never `[exact]`, and carries `learned` in `--json`. Through 0.12 the headline was a plain `ALLOWED` and only `-v`'s caveats said so. explain does not read the node's learned tables, so it cannot say whether the source is banned now: `kubectl f bans` lists what each policy remembered on every node (*since 0.14*; [kubernetes.md § Seeing and lifting a ban](kubernetes.md#seeing-and-lifting-a-ban)), `kubectl f unban` lifts it, and `kubectl f flows` and `kubectl f drops` show what the datapath did.
- `DROPPED by NetworkPolicy <ns/name> (ingress of <pod>): <peer> on <proto/port> is in none of its from: rules`: every policy that isolates the pod in that direction is named (`to:` rules for egress).
- `DROPPED by FirewallPolicy <name>, rule <i> (line <l>: <rule>), sent by <pod> at <node>`: the rule as written in the policy's own program.
- `DEPENDS on DNS: <pod> may send to <address> on <proto/port> only if a DNS answer it holds gives <address> for <names> (FQDNPolicy <ns/name>); explain cannot see the pod's DNS answers and reads it as dropped`: an [FQDNPolicy](kubernetes.md#egress-to-dns-names-fqdnpolicy) allows a name on that port, and whether the pod was told this address for it is something explain cannot see. Only for an address outside the cluster: to a pod, a node or a Service an FQDNPolicy admits nothing, and the headline is the plain `DROPPED by FQDNPolicy ...`. With the destination given by name (`--to example.org:80/tcp`), only the rules allowing that name count: a name none of them allows is the plain `DROPPED`, which lists the names they do allow. `--json` lists the rules in `depends_on_dns`. The exit code is 1, as for a drop. (Through 0.12: `... only while it holds a DNS answer giving that address for <names> ...; with none, as here, it is dropped`.)
- `DROPPED at <node>, <where>: <why>` for what decides before every rule (the source check, a Service with no backend), and `REPLY DROPPED ...` / `REPLY MISADDRESSED: ...` when the forward packet arrives and its answer does not.

Then one line per hook, in the order the packet meets them: the node, where on the packet's way the hook sits (`sent by <pod>` (the pod's veth as it sends; the hook is `tc_ingress`, named from the node's side), `delivered to <pod>` (`tc_egress`), `leaving by <node>'s uplink`, `arriving on <node>'s uplink`, `into the tunnel` / `out of the tunnel`), whether that node was read (`exact`), modelled, or read but decided with learned state explain cannot see (`not exact: learned state`), and what the hook did; under it what the hook rewrote and one line per NetworkPolicy check the packet reached. With `-v`, numbers in brackets are identities: `[256]` is the identity of the pods named, `[0]` world, `[1]` this node, `[2]` another node; and a check names the policy table entry (`pol_in`, `pol_eg`) that admitted the packet or that is missing.

With WireGuard (`encryption: wireguard`) a pod's packet to another node's pod goes through the nodes' WireGuard devices, and the uplinks carry it only encrypted: *since 0.19* explain decides it at the sender's veth and the receiver's and at no uplink (the WireGuard devices' hooks, where a FirewallPolicy writes them, decide only the node's own and its hostNetwork pods' packets: a pod's is forwarded, with no socket). Through 0.18 it walked the uplinks' hooks with the packet as the pod sent it, where a WireGuard node's check that no pod's address arrives from the wire unencrypted could answer it `DROPPED`, and the explaining agent took its settings without the encryption.

With `-v` each hook also gives its zone and hook name, the packet as the hook met it, and the rule that decided with its line in the compiled policy (`/var/lib/f/agent/policy/<version>.fw`) and what that rule is for; then the nodes and what the answer rests on:

```
$ kubectl f explain --from pod demo/other --to pod demo/web:80/tcp -v
# f-agent explain on node polish-cli-worker (kube-system/f-rn5kj)
DROPPED by NetworkPolicy demo/web-from-client (ingress of demo/web): demo/other on tcp/80 is in none of its from: rules
pod demo/other (10.244.1.3) -> pod demo/web (10.244.1.1:80/tcp)
verdict: DROPPED

forward: DROPPED -- dropped at polish-cli-worker pods tc_ingress, rule 3 (line 131: drop if ident(pkt.dst_ip, ipcache) in iso_in and not ((ident(pkt.dst_ip, ipcache), pkt.endpoint) in pol_in))
  1. polish-cli-worker pods tc_ingress (sent by demo/other) [exact]
       10.244.1.3:40000 -> 10.244.1.1:80/tcp
       drop: rule 3, line 131: drop if ident(pkt.dst_ip, ipcache) in iso_in and not ((ident(pkt.dst_ip, ipcache), pkt.endpoint) in pol_in)
         = the destination's ingress NetworkPolicy, checked at the sender before the flow is admitted
       - the sender's egress NetworkPolicy: demo/other [258] is not isolated for egress (no NetworkPolicy selects it)
       - the destination's ingress NetworkPolicy, checked at the sender before the flow is admitted: demo/web [259] is isolated for ingress by demo/web-from-client; no pol_in entry admits demo/other [258] on tcp/80: dropped

nodes:
  polish-cli-control-plane: modelled, policy 0x... -- modelled: what f-agent would write for this node from the same cluster snapshot
  polish-cli-worker: exact, policy 0x... -- exact: bundle agent-..., tables read from fd's files now

what this rests on:
  * ...
```

The examples below are `-v`'s blocks, shortened.

NetworkPolicy has no deny rule, so a drop names no single policy: the pod is isolated by every policy that selects it, and none of their rules admits the packet. explain says which policies isolate it and what was missing, here the pair (demo/web, demo/other) on tcp/80 is in no policy's rules, and for an admitted packet, the entry that admitted it and the rule it came from:

```
$ kubectl f explain --from pod web/web-1 --to svc db/db:5432/tcp -v
ALLOWED both ways: pod web/web-1 -> svc db/db:5432/tcp, delivered to pod db/db-0; admitted by db/allow-web ingress[0], web/egress egress[0]
pod web/web-1 (10.244.1.10) -> svc db/db (10.96.0.20:5432/tcp)
verdict: ALLOWED

forward: DELIVERED -- delivered to pod db/db-0 as 10.244.1.10:40000 -> 10.244.2.20:5432/tcp
  1. n1 pods tc_ingress (sent by web/web-1) [exact]
       10.244.1.10:40000 -> 10.96.0.20:5432/tcp
       translated: dst 10.96.0.20:5432 -> 10.244.2.20:5432 (pod db/db-0)
       allow: rule 3, line 108: allow
         = no check above refused it
       - the sender's egress NetworkPolicy: web/web-1 [258] is isolated for egress by web/egress; admitted by pol_eg entry 258/256/tcp/5432 from web/egress egress[0]
       - the destination's ingress NetworkPolicy, checked at the sender before the flow is admitted: db/db-0 [256] is isolated for ingress by db/allow-web; admitted by pol_in entry 256/258/tcp/5432 from db/allow-web ingress[0]
  2. n1 uplink tc_egress (leaving by n1's uplink) [exact]
       ...
  4. n2 pods tc_egress (delivered to db/db-0) [modelled]
       10.244.1.10:40000 -> 10.244.2.20:5432/tcp
       allow: rule 3, line 120: allow
       - the receiver's ingress NetworkPolicy: db/db-0 [256] is isolated for ingress by db/allow-web; admitted by pol_in entry 256/258/tcp/5432 from db/allow-web ingress[0]

reply: DELIVERED -- delivered to pod web/web-1 as 10.96.0.20:5432 -> 10.244.1.10:40000/tcp
  ...
  4. n1 pods tc_egress (delivered to web/web-1) [exact]
       10.244.2.20:5432 -> 10.244.1.10:40000/tcp
       translated: src 10.244.2.20:5432 -> 10.96.0.20:5432
       allow: rule 0, line 115: allow if conntrack(pkt).state in [established, related]
```

A connection to a Service is judged on the backend the sender's own hook chose, never on the ClusterIP; the reply comes back from the ClusterIP, which is what the client's socket is connected to (explain says `reply misaddressed` when it would not). Traffic to outside the cluster shows the masquerade and its way back:

```
$ kubectl f explain --from pod web/web-1 --to 203.0.113.9:443/tcp -v
forward: LEAVES -- leaves node n1 for 203.0.113.9 as 172.18.0.2:65491 -> 203.0.113.9:443/tcp
  1. n1 pods tc_ingress (sent by web/web-1) [exact]
       - the sender's egress NetworkPolicy: web/web-1 [258] is isolated for egress by web/egress; admitted by pol_eg entry 258/16777216/tcp/443 from web/egress egress[1]
  2. n1 uplink tc_egress (leaving by n1's uplink) [exact]
       translated: src 10.244.1.10:40000 -> 172.18.0.2:65491 (node n1)
reply: DELIVERED -- delivered to pod web/web-1 as 203.0.113.9:443 -> 10.244.1.10:40000/tcp
  1. n1 uplink tc_ingress (arriving on n1's uplink) [exact]
       translated: dst 172.18.0.2:65491 -> 10.244.1.10:40000 (pod web/web-1)
```

`--json` gives all of it as data: `headline`, `depends_on_dns`, and every hop with `node`, `exact`, `zone`, `hook`, `where`, `verdict`, `decided_by` (`rule`, `default`, or the stage before the rules that decided: `source_check`, `services`, `masquerade`, `tunnel`), `rule` (`index`, `line`, `text`, `meaning`, `policy_id`), `translated`, `checks` (every rule evaluated, and for each NetworkPolicy check `policy`: `subject`, `isolated_by`, `entry`, `admitted_by`, or `missing`), and `record`: the drop event the hook would write, as `f-agent drops` would show it, when drop events are on. Then `nodes` (each node exact or modelled, and its policy id) and `caveats`.

## Why the answer is the datapath's

The interpreter is one of fwl's three oracles. Every corpus case runs through the specification, the interpreter and the compiled BPF object (`BPF_PROG_TEST_RUN`), and passes only when all three agree: on the verdict, the translations, and since this command on which rule decided: `fwl/tests/unit/test_verdict_provenance.py` turns every single-packet tc case into one where the rule the interpreter says decided is made to drop with drop events on, and requires the object's record to name that rule ([FWL_V04_SPEC.md § Drop events](FWL_V04_SPEC.md#drop-events-why-a-pods-packet-was-dropped)). An interpreter or an object that names the next rule goes red.

For the agent's own policy, `agent/tests/test_explain.py` asks explain every question of the NetworkPolicy truth tables (`agent/tests/corpus/netpol_truth.yaml`: every pair of pods, the outside, the nodes, the Services, four probes, 23 cases) and requires:

- the verdict to be the reference's (oracle.py's NetworkPolicy semantics, written from the API objects with no code shared with the translation), and the reply to be delivered, from the address the client connected to;
- the provenance to be the reference's: the policies named as isolating the pod are exactly those that select it, and the NetworkPolicy rule named as admitting a packet is one that does;
- as root, every hook explain ran to give the same verdict, the same translation and, for a drop, the same rule in the BPF object compiled from that node's policy, with the same tables, replayed hook by hook in one sequence per node through fwl's three-oracle runner.

Each has planted defects that turn it red: a provenance naming the wrong rule or one policy too few, a path that skips the receiver's hook, a drop credited to the next rule, a drop called an allow.

## What is exact, and what is modelled

- **This node, exact.** The policy text the running bundle was compiled from, the tables as `fd` holds them (their source files, which `fd` writes before its maps) and the pods' identities as `fd` attached them, all read when you ask. A table write after that read is not in the answer.
- **Every other node, modelled.** What this agent would write there from the same cluster snapshot: the same translation the other node's agent runs, over the same objects, but not that node's files. A node whose agent is behind, or refused a write (`f_agent_policy_stale`), can differ. With `routing: native` each node numbers identities itself, so a modelled node's numbers are the model's; with a tunnel they are cluster-wide and taken from this node's numbering. Ask from the other node's agent to have it read rather than modelled.
- **State, not modelled.** Conntrack, the Services flow maps and NAT start empty: the packet is the first of a new flow. A live connection's later packets are admitted as established wherever its first was, which explain does not see; a ClientIP-affine client may be held to another backend than the one shown; a masquerade port shown is the one an empty table would give.
- **Learned state, not read.** What a FirewallPolicy's rules learned on the node (a table a `remember` writes, a rate limit's count) is read as empty: explain does not read them. `kubectl f bans` lists a learned table's entries (*since 0.14*). A hook it could change is marked `not exact: learned state`, and an `ALLOWED` headline says `unless <source> is banned` (*since 0.13*).
- **Not modelled at all.** A node's own sockets connecting to a Service (fd's cgroup programs translate them as they connect; ask for the backend pod instead), and a NodePort whose backend is on a third node (shown as sent on, not followed).

Each node's policy id (`nodes` in the output) is the first 32 bits of the SHA-256 of its policy text: the same id a drop event of that compilation carries ([observability.md § Seeing drops](observability.md#seeing-drops-why-was-this-dropped)).
