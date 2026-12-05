# f on Amazon EKS

f as the only CNI of an Amazon EKS cluster with managed node groups: pods' addresses and routes, NetworkPolicy, Services, LoadBalancers through AWS's Classic and Network Load Balancers, and pods' traffic out of the cluster. This page is the install, step by step, what is different from [kubernetes.md](kubernetes.md)'s kind cluster and from [gke.md](gke.md)'s GKE, and what was verified on a real cluster.

**Status:** verified on EKS 1.37 (Amazon Linux 2023, kernel 6.18) with two and three nodes in two availability zones, `routing: tunnel`, with the kube-proxy add-on removed and with it installed -- see [Verified](#verified); and again with 0.11.0 and with 0.15.0 as released, installed with `kubectl f install --platform eks`, with the tunnel and with WireGuard ([conformance.md § Amazon EKS](conformance.md#amazon-eks)). EKS Auto Mode and Fargate cannot run f: neither lets a cluster replace its CNI.

## What EKS gives you, and what f needs of it

| | EKS | what f does about it |
|---|---|---|
| the CNI | the `vpc-cni` add-on (the `aws-node` DaemonSet): every pod gets an address of the VPC, a secondary address of one of the node's ENIs | removed. f's pods get addresses from a range of their own, which the VPC knows nothing of |
| pod ranges | the controller manager allocates none: no node has a `podCIDR` | `pod-cidr-pool: "10.244.0.0/16"`: each node's agent claims a `/24` of it and writes it into its node ([below](#pod-ranges)) |
| between nodes | the VPC routes only its own addresses, and the nodes are in several subnets (one per availability zone) | `routing: tunnel`: VXLAN (UDP 8472) between the nodes' VPC addresses. The cluster security group EKS makes admits all traffic between nodes |
| source/destination check | on for every instance: the VPC drops a packet from an instance whose source is not one of its own addresses | turned off on the nodes ([why](#why-the-sourcedestination-check-goes)), or left on with `encryption: wireguard` ([With WireGuard](#with-wireguard)) |
| the network's MTU | 9001 inside the VPC | pods get 8951 (9001 less VXLAN's 50) |
| the CNI plugins | `/opt/cni/bin` is empty on a fresh node; the VPC CNI's init container fills it, `loopback` (which the container runtime runs for every pod's `lo`) among them | f's install-cni puts `loopback` there when it is missing, from f's image ([below](#the-loopback-plugin)) |
| a new node | Ready at once, with the VPC CNI's configuration (`/etc/cni/net.d/10-aws.conflist`) while that add-on is installed | the node-group taint `f.einheit.dev/agent-not-ready` keeps pods off it until f has written its own, as on GKE ([gke.md § Why the taint](gke.md#why-the-taint)) |
| kube-proxy | an add-on, which can be removed | best removed: f translates every Service ([below](#kube-proxy)) |
| pods' traffic out | the VPC CNI masquerades in iptables (`AWS-SNAT-CHAIN-0`), and leaves those rules behind when it goes | flush them; f masquerades at the uplink ([below](#leaving-the-cluster)) |
| LoadBalancer Services | the AWS cloud provider in the control plane makes a Classic Load Balancer, or a Network Load Balancer with an annotation, that sends to every node's NodePort, and writes the load balancer's DNS name into the Service, with no address | f serves the NodePort ([below](#loadbalancer-services)) |
| the control plane | in AWS's own VPC, reaching the nodes through ENIs in yours | it reaches the nodes' addresses but not the pods' ([below](#what-the-control-plane-cannot-reach)) |

## Installing

What you need: `eksctl` (0.232 and 0.233 were used), the `aws` CLI with credentials for the account, `kubectl`, and the release manifest (`deploy/k8s/f-cni.yaml` of a release, or the repository's).

**In one command**, once the cluster exists ([step 1](#1-the-cluster)):

```
$ kubectl f install --platform eks
$ kubectl f status
$ kubectl f connectivity test
```

`kubectl f install` ([kubernetes.md § In one command](kubernetes.md#in-one-command)) does step 4 -- `routing: tunnel`, `pod-cidr-pool` (`--pod-cidr-pool` to choose another; refused when it overlaps the nodes' or the Services' addresses), `nodeports: "1"`, and `api-host` / `api-port` from the kubeconfig's endpoint -- and waits until every node runs f. It changes nothing in AWS: it refuses a cluster still running the VPC CNI or kube-proxy and prints the commands of steps 3 and 5, and it prints step 2's command with the nodes' instance IDs filled in, which you run. `status` and `connectivity test` are step 6. The steps below are what it does, and the reference.

### 1. The cluster

`cluster.yaml`:

```yaml
apiVersion: eksctl.io/v1alpha5
kind: ClusterConfig
metadata:
  name: f-demo
  region: eu-central-1
  version: "1.37"
availabilityZones: ["eu-central-1a", "eu-central-1b"]
vpc:
  # Nodes in the public subnets reach the internet themselves.
  nat:
    gateway: Disable
addonsConfig:
  disableDefaultAddons: true
addons:
  - name: coredns
managedNodeGroups:
  - name: ng1
    instanceType: t3.large
    amiFamily: AmazonLinux2023
    desiredCapacity: 2
    minSize: 0
    maxSize: 3
    # The ENI limit no longer applies: pods' addresses are f's.
    maxPodsPerNode: 110
    privateNetworking: false
    taints:
      - key: f.einheit.dev/agent-not-ready
        value: "true"
        effect: NoExecute
```

```
$ eksctl create cluster -f cluster.yaml
```

eksctl 0.233 refuses that: `fields nodeGroups, managedNodeGroups, ... are not supported during cluster creation in a cluster without VPC CNI`. Make the cluster from a copy of `cluster.yaml` without the `managedNodeGroups` block, then the node group from the whole file:

```
$ eksctl create cluster -f cluster-only.yaml
$ eksctl create nodegroup -f cluster.yaml
```

- **`disableDefaultAddons`** with only `coredns` named leaves the VPC CNI and kube-proxy out: no node ever runs `aws-node` or kube-proxy, and f translates every Service ([below](#kube-proxy)). Steps 3 and 5 are for a cluster that has them.
- **The taint**, on every node group, including ones you add later. f-agent removes it from each node once f is that node's network ([gke.md § Why the taint](gke.md#why-the-taint)).
- **`maxPodsPerNode`**: EKS otherwise computes a node's pod limit from how many addresses its ENIs can hold (35 on a `t3.large`), which means nothing once pods' addresses are f's.
- **Not `metrics-server`** (eksctl adds it to the default add-ons, which `disableDefaultAddons` leaves out): it is an aggregated API in a pod, which the control plane cannot reach ([below](#what-the-control-plane-cannot-reach)), and while it does not answer, deleting a namespace hangs. Give it `hostNetwork: true` if you need it.
- **Amazon Linux 2023** is what was verified. Bottlerocket has not been run.
- Region, zones, instance type and count are yours.

Until f is installed the nodes are `NotReady` (no CNI configuration) and only host-network pods run.

### 2. The source/destination check

On every node's instance:

```
$ aws ec2 describe-instances --output text \
    --filters Name=tag:eks:cluster-name,Values=f-demo \
              Name=instance-state-name,Values=running \
    --query 'Reservations[].Instances[].InstanceId' \
  | xargs -n1 aws ec2 modify-instance-attribute --no-source-dest-check \
      --instance-id
```

A node the group adds later (scaling, an upgrade, a replacement) comes up with the check on again: run the same for it, or let the node do it itself ([below](#nodes-that-turn-it-off-themselves)). [Why](#why-the-sourcedestination-check-goes). With `encryption: wireguard` (`kubectl f install --platform eks --encryption wireguard`) skip this step: the check can stay on ([With WireGuard](#with-wireguard)).

### 3. An existing cluster: the VPC CNI

Skip this on a cluster made as in step 1. On one that runs the VPC CNI:

```
$ aws eks delete-addon --cluster-name f-demo --addon-name vpc-cni
```

(or `kubectl -n kube-system delete ds aws-node` where it is not an add-on). On every node that ran it, flush the rules it leaves in the nat table, as Cilium's documentation says too -- from a privileged pod with the host's mount namespace and network, or over SSM:

```
iptables -t nat -F AWS-SNAT-CHAIN-0
iptables -t nat -F AWS-CONNMARK-CHAIN-0
```

`AWS-SNAT-CHAIN-0` translates the source of every packet to an address outside the VPC -- a pod address of f's included -- to the node's, so pods on one node would see each other as the node, and pods on other nodes not at all. `10-aws.conflist` may stay in `/etc/cni/net.d`: f's `05-f.conflist` sorts first. Then add the taint and `maxPodsPerNode` to the node groups (a new launch template version), or replace the node groups with ones that have them, and recreate every pod that has a VPC address once f runs.

### 4. f

The manifest of a release whose `f` image carries the `loopback` plugin -- later than 0.8.1, [below](#the-loopback-plugin) -- with the ConfigMap's `data` set (the commented keys are documented in the manifest), saved as `f-cni-eks.yaml`:

```yaml
data:
  # The VPC does not route the pods' range: VXLAN between the nodes.
  routing: tunnel
  # EKS gives nodes no podCIDR: f's agents give each one a /24 of this.
  pod-cidr-pool: "10.244.0.0/16"
  # LoadBalancer Services and NodePorts translated by f at each node.
  nodeports: "1"
  # How a new node's agent first reaches the API without kube-proxy:
  # the cluster's endpoint (aws eks describe-cluster --name f-demo
  # --query cluster.endpoint), without https://.
  api-host: "ABCDEF0123456789.gr7.eu-central-1.eks.amazonaws.com"
  api-port: "443"
```

```
$ kubectl apply -f f-cni-eks.yaml
$ kubectl -n kube-system rollout status ds/f
$ kubectl get nodes -o custom-columns=\
'NODE:.metadata.name,PODCIDR:.spec.podCIDR,TAINTS:.spec.taints[*].key'
```

The pool must overlap nothing else the pods talk to: not the VPC (`192.168.0.0/16` as eksctl makes it), not the Service range (`10.100.0.0/16` with a `192.168.x` VPC, `172.20.0.0/16` with a `10.x` one), not a peered network. Within a minute of each `f` pod starting, its agent has claimed a range (`podcidr: claimed 10.244.1.0/24 ... in f-pod-cidrs`), made `f_vxlan`, written `/etc/cni/net.d/05-f.conflist` and removed the taint, the node is Ready, and CoreDNS starts on f's addresses.

A change to `f-cni-config` later reaches the agents when they restart: `kubectl -n kube-system rollout restart ds/f`.

### 5. An existing cluster: kube-proxy

Skip this on a cluster made as in step 1. f translates every Service itself, and with `routing: tunnel` kube-proxy is in the way ([below](#kube-proxy)). Remove it:

```
$ aws eks delete-addon --cluster-name f-demo --addon-name kube-proxy
```

and on every node that ran it, remove its rules with `kube-proxy --cleanup`, in the node's network namespace, from the image the add-on ran (`kubectl -n kube-system get ds kube-proxy -o jsonpath='{..image}'` before deleting it): a pod with `hostNetwork: true`, `privileged: true`, `nodeName` set, `restartPolicy: Never`, `/lib/modules` mounted and a toleration for every taint. Nodes created after the add-on is gone never run it.

### 6. Checking it

```
$ kubectl -n kube-system exec ds/f -c fd -- einheit-f show endpoints
$ kubectl -n kube-system exec ds/f -c fd -- fctl health
$ kubectl -n kube-system get configmap f-pod-cidrs -o yaml
```

[kubernetes.md § Operating](kubernetes.md#operating) and [observability.md](observability.md) have the rest; every node serves metrics on port 9890.

## The loopback plugin

Before it runs f-cni for a pod's `eth0`, containerd runs the reference `loopback` plugin for its `lo`. An EKS node gets the plugins from the VPC CNI, whose init container copies them into `/opt/cni/bin` at boot; a node that never runs the VPC CNI has none, and no pod starts on it (`failed to find plugin "loopback" in path [/opt/cni/bin]`). Worse, containerd's teardown of each failed sandbox stops at the same missing plugin before f-cni's DEL, so every retry leaks a pod address of the node's range: 40 were gone on the node where this was seen.

f's image carries Debian's `loopback` (`/usr/lib/f/cni/loopback`), and the DaemonSet's `install-cni` puts it in `/opt/cni/bin` when the node has none, and leaves one that is there alone (`kubectl -n kube-system logs <f pod> -c install-cni` says `installed loopback`). The images of 0.8.1 and earlier do not have it: with those, give each node the plugin yourself, or keep containerd from needing it -- `use_internal_loopback = true` in containerd's `[plugins.'io.containerd.cri.v1.runtime'.cni]` (containerd 2), which was not tried here.

## Pod ranges

f-cni takes a node's pod addresses from `Node.spec.podCIDR`, which kind's, kubeadm's and GKE's controller managers fill in and EKS's does not: there, pods are given VPC addresses by the VPC CNI instead. With `pod-cidr-pool` set, the agent of a node without a podCIDR gives it one (`agent/f_agent/podcidr.py`):

1. it lists the nodes and reads `kube-system/f-pod-cidrs`, a ConfigMap of claims (node name: range);
2. it takes the first `/24` (`pod-cidr-size` to change) of the pool that overlaps no node's podCIDR and no claim of a node that still exists, and claims it by compare-and-swap on the ConfigMap's resourceVersion, dropping the claims of nodes that are gone -- so two agents never claim one range, and a deleted node's range is free again;
3. it writes the range into its node's `spec.podCIDR` and `spec.podCIDRs`, which the API allows once, from empty.

A node that has a podCIDR is never touched, so the setting is harmless on a cluster whose controller manager allocates them, but it must not race one that does. It costs a name in the agent's Role (`f-pod-cidrs`, beside `f-identities`) and nothing else: the agent already patches nodes for the taint. A `/16` pool of `/24`s is 256 nodes.

## Routing between nodes

The VPC routes its own addresses and nothing else, and EKS puts the nodes in a subnet per availability zone, so no node is a next hop for another. `routing: tunnel` carries the pods' traffic in VXLAN between the nodes' VPC addresses, UDP 8472, which the cluster security group (`eks-cluster-sg-<cluster>-<id>`, on every managed node) admits between its members. The VPC's MTU is 9001; the tunnel device and the pods get 8951. Traffic leaving the VPC -- to the internet, through a load balancer -- is limited to 1500 by AWS, and TCP's MSS takes care of it.

### Why the source/destination check goes

Through the tunnel, a pod's packet to another node's pod travels inside a packet between the two nodes' own addresses. Not everything does: a pod's packet to another node's own address -- to a host-network server there (another node's metrics on 9890, a `hostNetwork` DNS), or the reply to a connection that node opened to the pod (a host-network pod's, or the node's own sockets reaching a Service whose backend is the pod) -- leaves its node with the pod's address as its source, for the VPC to deliver by its destination. And a NodePort or LoadBalancer with `externalTrafficPolicy: Cluster` sends a packet on to a backend on another node with the first node's address as its source; the backend's reply is addressed to that node and leaves its own node with the pod's address as its source, to be translated back at the first node's uplink. With the check on, the VPC drops all of these.

So the nodes' check goes, as Calico requires on AWS too. It lets an instance send what is not addressed from it; the VPC still delivers by destination. What it costs: a compromised node can send packets with forged sources inside the VPC. The security groups still apply.

The alternative that keeps the check -- every pod's packet to another node through the tunnel, its replies translated back on the far side's tunnel device -- needs the tunnel zone to translate NodePort replies, which it does not today ([kubernetes.md § Not done yet](kubernetes.md#not-done-yet)). WireGuard does it: [with it](#with-wireguard) the check stays on.

### With WireGuard

**With `encryption: wireguard` the source/destination check can stay on.** Verified on 2026-12-04 with 0.11.0 as released, and its Services suite again on 2026-12-05 with 0.15.0 ([conformance.md § Amazon EKS](conformance.md#amazon-eks)): three nodes with the check on, `kubectl f install --platform eks --encryption wireguard`, the upstream Services suite as with the tunnel and the check off (47 passed, the one failure the control plane's), and by hand a Classic and a Network Load Balancer with `externalTrafficPolicy: Cluster` answering every connection, the ones a node sent on to a backend on another node included, pods reaching other nodes' own addresses at 9890 and 62000, and a host-network pod reaching pods on other nodes.

With it, nothing in the list above leaves a node with a pod's address: a pod's packet to another node's pod, a node's own traffic to a pod on another node and its reply, and a pod's packet to another node's own address and its reply all travel inside WireGuard's UDP between the two nodes' VPC addresses, which the check lets through. The reply of a NodePort or LoadBalancer flow with `externalTrafficPolicy: Cluster` that a node sent on to a backend on another node goes back to the first node through WireGuard too, and is handed to that node's uplink to be translated back (the handoff of 0.10.0, `f.einheit.dev/wireguard-handoff: on` on every node: [kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes)). A node that does not publish the handoff -- one still running f older than 0.10.0 during an upgrade -- still sends those replies in the clear, with a pod's address, so keep the check off until every node runs 0.10.0 or later.

The cluster security group must admit UDP 51871 (`wireguard-port`) between the nodes; the group EKS makes (`eks-cluster-sg-<cluster>-<id>`) admits all traffic between its members, which covers it. The Amazon Linux 2023 nodes (kernel 6.18) have the wireguard module.

The VPC's MTU of 9001 gives the device and the pods 8941. Amazon Linux's own filtering of sources by route is left as it is on every interface but `f_wg`, where the DaemonSet's `wireguard` init container turns it off ([kubernetes.md § Encryption between nodes](kubernetes.md#encryption-between-nodes)). `pod-cidr-pool` is unchanged: WireGuard routes the pod ranges, the VPC never sees them. And kube-proxy's drop of conntrack-`INVALID` packets ([below](#kube-proxy)) should not bite: a packet out of WireGuard is routed by the node's stack and seen by netfilter both ways, unlike one the tunnel hands to the pod.

`kubectl f install --encryption wireguard` over an f already installed without it applies the setting and, since 0.12.0, rolls the agents, as `helm upgrade` does; with 0.11.0's `kubectl f` and chart, nothing restarts and nothing is encrypted until `kubectl -n kube-system rollout restart ds/f` ([conformance.md § Amazon EKS](conformance.md#amazon-eks)).

### Nodes that turn it off themselves

A node group's nodes can turn the check off as they boot, with a policy on the node role that allows it and a command before the node joins:

```yaml
managedNodeGroups:
  - name: ng1
    # ... as above
    iam:
      attachPolicy:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: ["ec2:ModifyInstanceAttribute"]
            Resource: "*"
    preBootstrapCommands:
      - |
        m=http://169.254.169.254/latest
        t=$(curl -sX PUT $m/api/token \
          -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
        h="X-aws-ec2-metadata-token: $t"
        i=$(curl -s -H "$h" $m/meta-data/instance-id)
        r=$(curl -s -H "$h" $m/meta-data/placement/region)
        aws ec2 modify-instance-attribute --region "$r" --instance-id "$i" \
          --no-source-dest-check
```

## kube-proxy

With the add-on removed, f is the only thing translating Services: a pod's packet at its veth, the node's own sockets at `connect()`, NodePorts and LoadBalancers at the uplink. `api-host` is then how a new node's agent first reaches the API server: the agent seeds the `kubernetes` Service with the name's address until the API names its own, and falls back to the name. A name is what EKS gives, and the agent resolves it with the node's resolver (the DaemonSet's `dnsPolicy: Default`): the control plane's addresses are AWS's to change.

With kube-proxy kept and `routing: tunnel`, pods on different nodes cannot open TCP connections to each other. kube-proxy drops packets that conntrack finds `INVALID` (`KUBE-FORWARD`), and a pod's reply to a pod on another node is one: the connection's first packet came out of the tunnel and was handed to the pod by f's program, past netfilter, so conntrack saw only the reply. kube-proxy leaves the rule out when `net.netfilter.nf_conntrack_tcp_be_liberal` is 1 at its start; with that set on every node before kube-proxy starts (a `preBootstrapCommands` line, `sysctl -w net.netfilter.nf_conntrack_tcp_be_liberal=1`), the two run side by side, f translating first. Removing kube-proxy is simpler.

## LoadBalancer Services

`type: LoadBalancer` works as on any EKS cluster without the AWS Load Balancer Controller: the AWS cloud provider in the control plane makes the load balancer, registers every node as a target of the Service's NodePort, and writes the load balancer's DNS name into `status.loadBalancer.ingress[].hostname`. f serves the NodePort on each node's uplink:

- **Classic Load Balancer** (the default): it proxies, so the backend sees the load balancer's address. `externalTrafficPolicy: Cluster` is health-checked on the NodePort itself; `Local` on the `healthCheckNodePort`, which f-agent answers (`503` on a node without a backend).
- **Network Load Balancer** (`service.beta.kubernetes.io/aws-load-balancer-type: nlb`): it keeps the client's address. With `Local` every backend sees it; with `Cluster` a backend on the node the load balancer chose sees it, one on another node sees that node's address from a port in 61440-65535, as on GKE.

The ingress has a name and no address, so f has no LoadBalancer address to translate ([loadbalancer.md § Limits](loadbalancer.md#limits)): a pod that connects to the load balancer's name goes out to it, masqueraded, and comes back through it to a NodePort, as under kube-proxy.

The AWS Load Balancer Controller's IP targets (`alb.ingress.kubernetes.io/target-type: ip`, `service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip`) need pods with VPC addresses and do not work with f; its instance targets are NodePorts and should. Its admission webhook is a pod the control plane must reach ([below](#what-the-control-plane-cannot-reach)).

Delete LoadBalancer Services before deleting the cluster: the load balancers and the security group rules for them belong to the Services.

## Leaving the cluster

A pod's packet to anything outside the cluster -- the internet, the rest of the VPC -- leaves its node with the node's address, translated at the uplink's `@tc_egress` by f (`einheit-f show nat` lists the mappings, ports 61440-65535), and then through the node's public address. That is required here, not a choice: nothing outside the cluster can route back to `10.244.0.0/16`. Leave `masquerade` on and `cluster-cidrs` empty. Nodes in private subnets would reach it through a NAT gateway, as with the VPC CNI; that was not run.

## What the control plane cannot reach

EKS's control plane reaches the nodes' addresses, not the pods' in f's range, which no route of the VPC's leads to. So anything the API server itself calls in a pod fails unless the pod is on the host network: admission webhooks, aggregated APIs (`metrics-server`, so `kubectl top`), conversion webhooks, and the API's proxy to a pod or Service (`kubectl get --raw /api/v1/namespaces/<ns>/pods/<pod>:<port>/proxy/`, which EKS answers with `Address is not allowed`). `kubectl exec`, `logs` and `port-forward` go through the kubelet and work. This is the same as with any overlay on EKS, Cilium's included.

## Removing f

`kubectl delete -f f-cni-eks.yaml` removes `05-f.conflist` and `/opt/cni/bin/f-cni` from every node ([kubernetes.md § Switching CNIs](kubernetes.md#switching-cnis)); `f_vxlan` and the routes into it go with it; a `loopback` plugin install-cni put there stays, for whatever CNI comes next. The nodes keep their podCIDRs (the API allows no change) and `kube-system/f-pod-cidrs` stays until deleted. To go back to the VPC CNI, add the `vpc-cni` add-on again, then replace the nodes -- or at least recreate every pod, which keeps f's address until it is.

## Verified

On 2026-12-02, one EKS cluster in `eu-central-1`: version 1.37 (`v1.37.1-eks-9adbfea` kubelets, API server `v1.37.1-eks-91f89a9`), Amazon Linux 2023 (2023.12.20261118, kernel 6.18.62, containerd 2.3.7), `t3.large` nodes, VPC `192.168.0.0/16` in public subnets of two availability zones, Services `10.100.0.0/16`. It was made as in [step 1](#1-the-cluster) but with the VPC CNI installed, as an existing cluster has it, and two nodes in one node group (one per zone); the VPC CNI was then removed as in [step 3](#3-an-existing-cluster-the-vpc-cni). A second node group of one node was added later, as step 1 makes them: taint, source/destination check turned off by the node itself ([above](#nodes-that-turn-it-off-themselves)), never a VPC CNI. `fd` was `ghcr.io/einheitdev/f:0.8.1` with `loopback` added as branch `eks`'s Dockerfile adds it; the agent was `f-compiler:0.8.1` with branch `eks`'s `agent/f_agent` and branch `ipv6-tunnel`'s change translating other nodes' NodePorts at the pod (`f9c0004`), which a tunnel needs ([kubernetes.md § Routing between nodes](kubernetes.md#routing-between-nodes)); the manifest the branch's, with the ConfigMap of [step 4](#4-f).

By hand:

- **Install.** Each agent claimed a `/24` (`10.244.0.0/24`, `.1.0/24`, later `.2.0/24`), made `f_vxlan` at MTU 8951 under `ens5`'s 9001, wrote `05-f.conflist` and removed the taint; CoreDNS, pending until then, started on f's addresses. The node added later was held off for 28 s from its creation, until its agent -- which reached the API through the endpoint's name, resolved and seeded before fd had any Service -- removed the taint. Its source/destination check was off when it joined.
- **What was in the way**, each found here and fixed or documented above: the VPC CNI's `AWS-SNAT-CHAIN-0`, which made pods on one node see each other as the node and pods on different nodes not at all, until flushed; kube-proxy's `INVALID` drop, which stopped every TCP connection between pods on different nodes, until `nf_conntrack_tcp_be_liberal` was set and kube-proxy restarted; the source/destination check: with it on (on all three nodes, briefly, at the end), pods still reached each other, Services, NodePorts and the internet, but no pod reached another node's metrics port, a host-network pod reached only its own node's pods, and the load balancers answered only when the backend was on the node they had chosen; the missing `loopback` plugin on the node that never ran the VPC CNI, where no pod started and 40 addresses leaked until install-cni put the plugin there.
- **Pods and Services.** Pod to pod on a node and across nodes in different zones, by address, each seeing the client pod's address; a ClusterIP and the Service's name, answered by replicas on every node; NodePorts on every node's address from pods on every node; the nodes' own processes (a host-network pod) reaching the ClusterIP and every pod by address.
- **NetworkPolicy.** A policy admitting only `role: allowed` pods to the web pods: every client refused, on its node and across, by address and through the ClusterIP; one client labelled, and only it admitted; the policy deleted, everyone admitted again.
- **LoadBalancers through AWS.** A Classic and a Network Load Balancer, each `Cluster` and `Local`, answered from the internet by name. Classic: the backend saw the load balancer's address, as it proxies. Network, `Local`: every backend saw the client's own address, the target group healthy only on nodes with a backend, f-agent answering the health-check port (`200` with `localEndpoints: 1`, `503` with 0). Network, `Cluster`: a backend on the node the load balancer chose saw the client, one on another node that node's address from a port in 61440-65535. Pods reached each load balancer by its name, out to it and back to a NodePort.
- **Egress.** Pods on every node reached the internet (HTTPS, ICMP) from their node's public address, with the VPC CNI's rules flushed, so by f's masquerade alone; `einheit-f show nat` listed a pod's HTTPS connection to the internet and CoreDNS's queries to the VPC's resolver from the node's address on ports 61440-65535.
- **Metrics.** `:9890/metrics` of every node from a pod on another node: 37 `f_` families, 84 samples, NAT, endpoints and compile counters among them.
- **The control plane** could not reach a pod through the API's proxy (`Address is not allowed`), as [above](#what-the-control-plane-cannot-reach).
- **Removal.** `kubectl delete -f` left no `05-f.conflist`, no `f-cni` and no `f_vxlan` on any of the three nodes, and only the running pods' own routes.

With kube-proxy installed, `nf_conntrack_tcp_be_liberal` at 1 before it started, at first; then without it (the add-on deleted, `kube-proxy --cleanup` run on each node, no `KUBE-SVC` rule left), `nf_conntrack_tcp_be_liberal` back at 0: pods, Services and NodePorts across every node, the four load balancers and egress again, the API reached through the `kubernetes` ClusterIP translated by `fd`'s socket programs.

The upstream suites, with `tests/e2e/kind_conformance.py --kubeconfig` ([conformance.md](conformance.md#amazon-eks)), Kubernetes v1.37.1's `e2e.test`, in this order: without kube-proxy on two nodes, then on three, then with the add-on installed again on three (`nf_conntrack_tcp_be_liberal` set to 1 on every node first):

| run | NetworkPolicy | Services |
|---|---|---|
| two nodes, kube-proxy removed | 46 passed, 0 failed | 46 passed, 1 failed |
| three nodes, kube-proxy removed | 46 passed, 0 failed | 47 passed, 1 failed |
| three nodes, kube-proxy installed, `nf_conntrack_tcp_be_liberal=1` | 46 passed, 0 failed | 47 passed, 1 failed |

Skipped in every run: 5 NetworkPolicy and 1 Services spec for SCTP, and 2 Services specs `[Disruptive]` ([conformance.md](conformance.md)); on two nodes also "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" (three schedulable nodes), which passed on three. The one failure is "Services should create endpoints for unready pods": it dials each pod through the API server's proxy, which EKS refuses for an address outside the VPC ([above](#what-the-control-plane-cannot-reach)). It is the overlay's, as for any CNI whose pod addresses are not the VPC's.
