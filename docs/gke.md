# f on Google Kubernetes Engine

f as the only CNI of a GKE Standard cluster: pods' addresses and routes, NetworkPolicy, Services, LoadBalancers through Google Cloud's load balancer, and pods' traffic out of the cluster. This page is the install, step by step, what is different from [kubernetes.md](kubernetes.md)'s kind cluster and why, and what was verified on a real cluster.

**Status:** verified on GKE Standard 1.36 (Container-Optimized OS, kernel 6.12) with two and three nodes, with kube-proxy as GKE installs it and with kube-proxy removed: the upstream NetworkPolicy and Services suites pass in full, and so do the LoadBalancer specs but the two that fail on GKE's own networking as well -- see [Verified](#verified). GKE Autopilot cannot run f: it does not let a cluster replace its CNI.

## What GKE gives you, and what f needs of it

| | GKE | what f does about it |
|---|---|---|
| the CNI | a fresh node comes up with GKE's own CNI configuration (`/etc/cni/net.d/10-containerd-net.conflist`) and is Ready at once | f's `05-f.conflist` sorts first and wins. A node-pool taint keeps pods off a node until f has written it ([below](#why-the-taint)) |
| the CNI plugins | containerd runs them from `/home/kubernetes/bin`, not `/opt/cni/bin` (on Container-Optimized OS `/opt` is read-only) | the manifest's `cni-bin` volume points there |
| pod addresses | VPC-native: every node's `podCIDR` is an alias IP range of its VM, which the VPC routes to it | `routes: "0"`: f adds no route of its own. A node's address is a `/32` (`10.132.0.5/32` on `eth0`), so another node could not be a next hop anyway |
| the network's MTU | 1460 | pods get the uplink's MTU, 1460, by default |
| kube-proxy | a static pod on every node, which GKE manages and offers no switch to remove (only Dataplane V2, which is Cilium, replaces it) | stays. f translates Services before kube-proxy's rules see the packet, so it carries no traffic ([below](#kube-proxy)) |
| pods' traffic out | GKE masquerades it in iptables (`IP-MASQ`) to anything outside RFC 1918 | f masquerades too, at the uplink after iptables; GKE's rule wins where both apply ([below](#leaving-the-cluster)) |
| NetworkPolicy | Calico (`--enable-network-policy`) or Dataplane V2 | neither: f enforces it |

## Installing

What you need: `gcloud` with the `gke-gcloud-auth-plugin`, `kubectl`, a project with the Kubernetes Engine API enabled, and either `kubectl f` (`pipx install "git+https://github.com/einheitdev/f@v0.15.0#subdirectory=kubectl-f"`, as [kubernetes.md § In one command](kubernetes.md#in-one-command) says, which carries the manifest of its release) or the release manifest (`deploy/k8s/f-cni.yaml` of a release, or the repository's) for the steps by hand.

**In one command**, once the cluster exists ([step 1](#1-the-cluster)):

```
$ kubectl f install --platform gke
$ kubectl f status
$ kubectl f connectivity test
```

`kubectl f install` ([kubernetes.md § In one command](kubernetes.md#in-one-command)) does step 2 -- the plugin directory, `routes: "0"`, `nodeports: "1"`, `cluster-cidrs` -- and waits until every node runs f and has lost the taint. It refuses a cluster running Dataplane V2 or Calico, and for a node pool whose nodes lack the taint it prints the `gcloud container node-pools update ... --node-taints` command; it changes nothing in Google Cloud. `status` and `connectivity test` are step 3. The steps below are what it does, and the reference.

### 1. The cluster

```
$ gcloud container clusters create f-demo \
    --zone europe-west1-b --num-nodes 2 --machine-type e2-standard-4 \
    --release-channel regular --image-type COS_CONTAINERD \
    --enable-ip-alias \
    --node-taints f.einheit.dev/agent-not-ready=true:NoExecute
```

- **GKE Standard**, VPC-native (`--enable-ip-alias`, the default), on the legacy datapath: do **not** pass `--enable-dataplane-v2`, and do not pass `--enable-network-policy`. Both put another dataplane (Cilium, Calico) on the nodes.
- **`--node-taints f.einheit.dev/agent-not-ready=true:NoExecute`** on every node pool, including ones you add later (`gcloud container node-pools create ... --node-taints ...`). f-agent removes it from each node once f is that node's network ([why](#why-the-taint)).
- **Node image:** Container-Optimized OS (`COS_CONTAINERD`, the default) is what was verified. Ubuntu (`UBUNTU_CONTAINERD`) has the same containerd paths and should work unchanged; it has not been run.
- Machine type, node count and zone are yours; nothing of f's depends on them.

Until f is installed, only GKE's host-network DaemonSets run; `kube-dns`, `konnectivity-agent` and the rest stay Pending. That includes `kubectl logs` and `kubectl exec`, which GKE carries through `konnectivity-agent`: they answer `No agent available` until step 2 is done.

```
$ gcloud container clusters get-credentials f-demo --zone europe-west1-b
```

### 2. f

The manifest as released, with two changes for GKE: the plugin directory, and the ConfigMap.

```
$ sed 's#path: /opt/cni/bin#path: /home/kubernetes/bin#' deploy/k8s/f-cni.yaml > f-cni-gke.yaml
```

Then in `f-cni-gke.yaml`, the `f-cni-config` ConfigMap's `data` (the commented keys are documented there):

```yaml
data:
  # The VPC routes every node's pod range to it: no routes of f's.
  routes: "0"
  # LoadBalancer Services and NodePorts translated by f at each node.
  nodeports: "1"
  # Optional: what GKE itself leaves unmasqueraded, so pods keep their
  # addresses toward the rest of the VPC (below).
  cluster-cidrs: "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
```

```
$ kubectl apply -f f-cni-gke.yaml
$ kubectl -n kube-system rollout status ds/f
$ kubectl get nodes -o custom-columns='NODE:.metadata.name,TAINTS:.spec.taints[*].key'
```

Within a minute of each `f` pod starting, its agent has compiled the cluster's policy, written `/etc/cni/net.d/05-f.conflist` and removed the taint (`kubectl -n kube-system logs ds/f -c agent | grep taint`), and GKE's own pods start on f's addresses:

```
$ kubectl -n kube-system get pods -o wide | grep -E 'kube-dns|konnectivity'
```

Nothing else changes for workloads: they get addresses from their node's pod range, at MTU 1460.

A change to `f-cni-config` later reaches the agents when they restart: `kubectl -n kube-system rollout restart ds/f` (pods keep their network through it, [kubernetes.md § Operating](kubernetes.md#operating)).

### 3. Checking it

```
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show endpoints
$ kubectl -n kube-system exec ds/f -c fd -- fctl health
$ kubectl -n kube-system exec ds/f -c agent -- python3 -c \
    "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9890/metrics').read().decode()[:400])"
```

[kubernetes.md § Operating](kubernetes.md#operating) and [observability.md](observability.md) have the rest.

## Why the taint

A GKE node boots with GKE's CNI configuration already in `/etc/cni/net.d` and reports Ready before any DaemonSet of yours has run on it. Without the taint the scheduler places pods there at once, and they get GKE's veths and addresses -- from the same pod range f-cni then allocates from, which does not know they are taken -- and none of f's NetworkPolicy. Recreating them afterwards fixes it on an existing node, but every node the cluster adds later (autoscaling, upgrades, repairs) opens the same window again.

With `f.einheit.dev/agent-not-ready=true:NoExecute` on the node pool, every new node starts with the taint; f's DaemonSet tolerates every taint, GKE's host-network DaemonSets tolerate it too, and nothing else does. f-agent removes it (`agent/f_agent/taint.py`) once `fd` runs the cluster's policy and the CNI configuration is written -- exactly when an ADD can succeed -- with a JSON Patch that tests the node's taints as read, so a taint another controller adds in between is not lost. This is the arrangement Cilium uses on GKE (`node.cilium.io/agent-not-ready`).

It costs one RBAC rule: f-agent may `patch` nodes. `ready-taint` is not a ConfigMap key; `F_READY_TAINT=""` on the agent turns the removal off, and a cluster with no such taint (kind, kubeadm) is not touched.

## Routing between nodes

On a VPC-native cluster each node's `podCIDR` is an alias IP range of its VM: the VPC delivers a packet for a pod address to the node that owns it, and accepts pod addresses as sources from that node. So a pod's packet to another node's pod simply follows the node's default route, and `routes: "0"` tells f-agent not to add one per node. It could not anyway: a GCE VM's address is a `/32` with only its gateway on-link, so `ip route replace <podCIDR> via <other node>` is refused (`Nexthop has invalid gateway`). An agent that is not told logs exactly that once, with the way out, and pods still reach each other through the VPC.

`routing: tunnel` (VXLAN between the nodes' addresses, [kubernetes.md § Routing between nodes](kubernetes.md#routing-between-nodes)) should work as well -- the firewall rule GKE makes for its nodes (`gke-<cluster>-<id>-vms`) admits UDP between them -- at 50 bytes of MTU (pods at 1410), for the identity it carries between nodes. It has not been run on GKE; native routing with `routes: "0"` is what was verified.

`encryption: wireguard` ([kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes)) routes every other node's podCIDR into the node's WireGuard device whatever `routes` says, so the VPC then carries only UDP 51871 between the nodes' addresses (which the same firewall rule admits), and pods get 1400 bytes (1460 less 60). Not run on GKE either.

## kube-proxy

GKE Standard runs kube-proxy as a static pod (`/etc/kubernetes/manifests/kube-proxy.manifest` on each node), outside the Kubernetes API: there is no flag to leave it out short of Dataplane V2, and a node that is recreated -- an upgrade, a repair, the autoscaler -- gets it back. So with f on GKE kube-proxy stays, as kind's "with kube-proxy still installed" runs have it ([kubernetes.md § Verified](kubernetes.md#verified)).

It is inert for everything f translates. A pod's packet to a ClusterIP is translated at its own veth before it reaches the node's iptables; the node's own sockets (the kubelet, hostNetwork pods) are translated at `connect()`; and with `nodeports: "1"` a packet arriving for a NodePort or a LoadBalancer address is translated at the uplink's `@tc_ingress`, before netfilter. kube-proxy's rules are still written and match nothing of f's traffic. Two things show it is there:

- **Health-check node ports.** kube-proxy and f-agent both serve a `Local` LoadBalancer's `healthCheckNodePort`, with the same answer; whichever binds first serves it, and kube-proxy logs `Failed to start healthcheck ... address already in use` for the other at each of its syncs. Harmless.
- **Its node health port, 10256.** Google Cloud's load balancer for an `externalTrafficPolicy: Cluster` Service asks every node's kube-proxy (`/healthz` on 10256, the health check `k8s-<id>-node`). kube-proxy answers it.

**Removing it anyway** works -- f was verified on this cluster with kube-proxy removed from every node, the upstream suites unchanged ([Verified](#verified)) -- but it is not something GKE supports or keeps: every node GKE creates or recreates (an upgrade, an auto-repair, the autoscaler, a resize) comes up with kube-proxy again, and the steps have to be repeated on it. Where you still want it, per node and in this order:

1. In `f-cni-config`: `proxy-healthz: "10256"`, so f-agent answers the load balancer's node health check once kube-proxy stops (`agent/f_agent/proxyhealth.py`; kube-proxy's answers, 200 while the agent reaches `fd`), and `api-host` / `api-port` set to the control plane's private endpoint, so an agent that restarts reaches the API before `fd` has the `kubernetes` Service (`gcloud container clusters describe f-demo --zone europe-west1-b --format='value(privateClusterConfig.privateEndpoint)'`, port `443`). Then `kubectl -n kube-system rollout restart ds/f`: a ConfigMap change reaches the agents only when they restart.
2. On the node (a privileged pod with the host's mount namespace, or `gcloud compute ssh`): move `/etc/kubernetes/manifests/kube-proxy.manifest` out of that directory. The kubelet stops kube-proxy within seconds, and f-agent takes port 10256 within 30.
3. Remove kube-proxy's rules: run `kube-proxy --cleanup` on the node, in the node's network namespace, from the same image the manifest names (a pod with `hostNetwork: true`, `privileged: true`, `nodeName` set, `restartPolicy: Never`, and a toleration for every taint).

Moving the manifest back brings kube-proxy back; set `proxy-healthz` off first, or kube-proxy's health server cannot bind (it keeps trying, and the load balancer is answered by f-agent meanwhile).

## LoadBalancer Services

`type: LoadBalancer` works as on any GKE cluster: GKE's controller creates a passthrough Network Load Balancer (a forwarding rule, a target pool, health checks and firewall rules) and writes its address into the Service's status. The load balancer delivers the packets to a node unchanged, addressed to the LoadBalancer's IP, and f translates them on the node's uplink ([loadbalancer.md](loadbalancer.md)):

- `externalTrafficPolicy: Cluster`: every backend. One on the node the load balancer chose sees the client's address; one on another node is reached from the first node's address (its port from 61440-65535), so its reply comes back through the node that translated it.
- `externalTrafficPolicy: Local`: the load balancer asks every node's `healthCheckNodePort` and sends only to nodes with a ready backend, which f-agent answers (or kube-proxy, above); every backend sees the client's address.

Delete LoadBalancer Services before deleting the cluster: the load balancer, its address and its firewall rules belong to the Service, and GKE removes them only when the Service goes.

## Leaving the cluster

A pod's packet to the internet leaves its node with the node's address and goes out through the VM's external address (or Cloud NAT). Two masquerades are on the way:

1. GKE's own, in iptables (`IP-MASQ` in the nat table's POSTROUTING): to anything outside RFC 1918 and a few reserved ranges, MASQUERADE to the node's address. It runs first.
2. f's, at the uplink's `@tc_egress` (after netfilter): to anything outside the `cluster` table -- every node's pod range and address, and `cluster-cidrs`. It finds the packet already from the node's address for anything GKE's rule took.

So by default the internet sees the node's address either way, and f's masquerade does the part GKE's leaves: pods' traffic to the rest of the VPC (other VMs, the control plane's private endpoint, Cloud SQL) is masqueraded by f where GKE would have kept the pod's address. `cluster-cidrs: "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"` gives GKE's behaviour back -- pods keep their addresses toward the VPC, which routes the alias ranges back to their nodes -- and that is the recommended setting unless VPC firewall rules should see nodes rather than pods.

Changing `cluster-cidrs` on a running cluster cuts the connections that were masqueraded under the old setting and are not under the new one: `konnectivity-agent`'s tunnels to the control plane reconnect, and `kubectl logs` and `kubectl exec` fail for a few seconds meanwhile.

A cluster created with `--disable-default-snat` (GKE requires private nodes for it, and then Cloud NAT for the internet) has no `IP-MASQ` rule, and f's masquerade is the only one. That is also what the verification below exercised, by deleting the rule's `MASQUERADE` line on each node.

## Removing f

As in [kubernetes.md § Switching CNIs](kubernetes.md#switching-cnis): `kubectl delete -f f-cni-gke.yaml` removes `05-f.conflist` and `/home/kubernetes/bin/f-cni` from every node, and GKE's own configuration (`10-containerd-net.conflist`, still on every node) takes over for new pods. Then recreate every pod that ran on f, at once, `konnectivity-agent` first:

```
$ kubectl -n kube-system delete pod -l k8s-app=konnectivity-agent
$ kubectl get pods -A -o wide     # then everything not on the host network
```

Until they are recreated, the pods f addressed have no network: `fd`'s stop lowered `net.ipv4.ip_forward`, which GKE's own plugin raises again only at its next pod ADD. That includes `konnectivity-agent`, so `kubectl exec` and `kubectl logs` answer `No agent available` until it is recreated. And GKE's plugin allocates from the same pod range without knowing f's addresses: a new pod can be given an address an old one still holds (seen: a new `konnectivity-agent` got the address of a `kube-dns` replica f had placed).

## Verified

On 2026-12-01, one GKE Standard cluster in `europe-west1-b`: version 1.36.4-gke.2377000, Container-Optimized OS (kernel 6.12.110, containerd 2.2.7), `e2-standard-4` nodes, VPC-native (pods `10.8.0.0/14`, Services `34.118.224.0/20`), NodeLocal DNSCache on (GKE's default), created as in [step 1](#1-the-cluster) with two nodes and resized to three. `fd` was `ghcr.io/einheitdev/f:0.8.0` as released; the agent was branch `gke`'s (`f-compiler:0.8.0` with `agent/f_agent` replaced), the manifest the branch's with the ConfigMap of [step 2](#2-f).

By hand, with kube-proxy as GKE installs it:

- **Install.** Both nodes came up with the taint and GKE's host-network DaemonSets only; each agent compiled, wrote `05-f.conflist` at MTU 1460 (`mtu: pods get 1460, the MTU of eth0`) and removed the taint, and `kube-dns`, `konnectivity-agent` and the rest started on f's addresses. A third node added later (`gcloud container clusters resize ... --num-nodes 3`) held every pod off for the 45 s until its agent removed the taint.
- **Pods and Services.** Pod to pod on a node and across, by address; a ClusterIP and the Service's DNS name from pods on both nodes, answered by replicas on both, each seeing the client pod's address.
- **Routing.** Without `routes: "0"` the agent's route to the other node was refused (`Nexthop has invalid gateway`) and pods reached each other through the VPC anyway; with it, no route and nothing logged.
- **NetworkPolicy.** A policy admitting only `role: allowed` pods to the web pods: every client refused, on its node and across, by address and through the ClusterIP; one client labelled, and only it admitted, both ways.
- **LoadBalancers through Google Cloud.** A `Cluster` and a `Local` LoadBalancer, each answered from outside through its Network Load Balancer address. `Cluster`: a backend on the node the load balancer chose saw the client's own address, one on the other node saw the first node's address from a port in 61440-65535 (f's SNAT range). `Local`: every answer showed the client's own address; f-agent served the health-check node port (`503` on a node with no backend).
- **Egress.** With GKE's `IP-MASQ` MASQUERADE rule deleted on both nodes, pods reached the internet (TCP to an HTTP echo, DNS to `8.8.8.8`, ping) from their node's external address, f's mappings listed by `einheit-f show nat` on ports 61440-65535. With `cluster-cidrs` set to RFC 1918, a pod's connection to the control plane's private endpoint kept its own address and was answered.
- **Metrics.** `:9890/metrics` of both nodes from a pod: 77 `f_` series, endpoints, NAT and compile counters.
- **Removal.** `kubectl delete -f` left no `05-f.conflist` and no `f-cni` on any of the three nodes, and GKE's own configuration took new pods ([Removing f](#removing-f) for what the old ones need).

Without kube-proxy (moved off both nodes and `kube-proxy --cleanup` run, [above](#kube-proxy)): no `KUBE-SVC` rule left; f-agent answering 10256 on both nodes and the target pools `HEALTHY`; ClusterIP, DNS, NodePorts across nodes, both LoadBalancers from outside and egress as above; the API reached through the `kubernetes` ClusterIP, translated by `fd`'s socket programs.

The upstream suites, with `tests/e2e/kind_conformance.py --kubeconfig` ([conformance.md](conformance.md#google-kubernetes-engine)), Kubernetes v1.36.4's `e2e.test`:

| run | NetworkPolicy | Services |
|---|---|---|
| two nodes, kube-proxy installed | 45 passed, 0 failed | 46 passed, 0 failed |
| two nodes, kube-proxy removed | 45 passed, 0 failed | 46 passed, 0 failed |
| three nodes, kube-proxy installed, the final agent | 45 passed, 0 failed | 47 passed, 0 failed |
| three nodes, kube-proxy installed, 0.11.0 as released with `kubectl f install` (2026-12-04, [conformance.md](conformance.md#0110-as-released)) | 45 passed, 0 failed | 47 passed, 0 failed |
| three nodes, kube-proxy installed, 0.15.0 as released with `kubectl f install` (2026-12-05, [conformance.md](conformance.md#0150-as-released)) | 45 passed, 0 failed | 47 passed, 0 failed |

Skipped in every run: 5 NetworkPolicy and 1 Services spec for SCTP, 2 Services specs `[Disruptive]` (the list, [conformance.md](conformance.md)), and "should be possible to connect to a service via ExternalIP when the external IP is not assigned to a node", which skips itself because GKE runs the `DenyServiceExternalIPs` admission plugin (a Service with `externalIPs` is refused at the API). On two nodes "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" skips itself too (three schedulable nodes); on three it ran, failed with the agent before the fix and found a Services bug kind's two nodes never exercised -- a `Local` NodePort refused the node's own traffic, which kube-proxy short-circuits to every endpoint -- and passes with the fix.

`[sig-network] LoadBalancers` (`[Feature:LoadBalancer]`, outside the two suites, run with ginkgo directly against the same cluster, three nodes, kube-proxy installed): 15 of 17 passed with the final agent (and 15 of 18 with the three-node Services spec added, on the agent before the fix): `Cluster` and `Local` LoadBalancers reached from outside and from pods, TCP and UDP, changing type and ports, one created without a NodePort, source ranges, session affinity and switching it, UDP kept while the server pod cycles on the same and on another node, the cleanup finalizer, and `Local` targeting only the nodes with endpoints. The two failures are "should not have connectivity disruption during rolling update" with `externalTrafficPolicy` `Cluster` and `Local`: between 34% and 79% of the requests the test runner sent to the load balancer during a DaemonSet rolling update succeeded (lowest with six specs running at once), against a 95% threshold. They are not f's: run alone with f's NodePort translation turned off (kube-proxy serving the load balancer) the `Cluster` spec reached 72%, and with f removed altogether -- GKE's own CNI and kube-proxy -- 78%, failing the same way. Not investigated further. With 0.15.0 as released (2026-12-05, [conformance.md](conformance.md#0150-as-released)): the same 15 of 17, the same two failing.
