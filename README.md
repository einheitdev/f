# f

f is one eBPF datapath and one policy language, FWL, behind two doors:

- **A Kubernetes CNI.** Your cluster's pod network, NetworkPolicy and Services, kube-proxy optional, with policy written as tested code, egress to DNS names and bans learned in the kernel. [Try it on kind in 5 minutes](docs/quickstart-kind.md), or read [why f on Kubernetes](#why-f-on-kubernetes).
- **A firewall you program, not configure.** On a small board or a Debian server in front of a network: you write the policy in FWL, f compiles it to BPF and swaps it into the kernel without dropping a packet or a connection. On a server: [host firewall in ten minutes](docs/host-firewall.md). On a two-port box that routes: [first hour (appliance)](docs/first-hour.md). Or read [the firewall](#the-firewall).

## Why f on Kubernetes

- **Policy as tested code.** A [FirewallPolicy](docs/kubernetes.md#firewallpolicy-policy-written-in-fwl) is an FWL program with its own `.pkt` tests. Every node runs the tests before it enforces the policy, and a version that fails never reaches the datapath. `kubectl f policy test` runs the same check in CI. A standalone firewall's policy is tested the same way: `fwl test --source rules.fw tests/` ([FWL guide, step 10](docs/fwl/10-testing.md)).
- **"Why" before the packet exists.** `kubectl f explain` and `kubectl f simulate` say what would happen to a packet and which policy decides, including with policies you have not applied yet. They run the same interpreter that f's tests hold to the datapath. See [explain.md](docs/explain.md).
- **Egress to DNS names, with no proxy.** An [FQDNPolicy](docs/kubernetes.md#egress-to-dns-names-fqdnpolicy) allows `api.example.com`; each node's datapath learns the addresses from the DNS answers its pods receive.
- **Bans and rate limits learned in the datapath.** A source that crosses a rate is remembered in a kernel table and refused from then on, with nothing in userspace on the packet path.
- **Measured against Cilium.** Against upstream Cilium 1.20.5 on GKE, f 0.15.0 as released was faster on one node on every cluster, with Cilium's Hubble on or off. Across nodes it had the lower median latency and a 4.7-16.9% higher connection rate than Cilium without Hubble, but a higher p99 latency in three of four runs on one of the two pairs of clusters. It programmed Services in about half the time, and its pods used 34.5-37.3% of Cilium's memory with the same history (61.6% with WireGuard). [The comparison](docs/performance.md#f-0150-against-upstream-cilium), with where f loses.

It replaces the CNI and kube-proxy: pod networking, NetworkPolicy, Services of every type, LoadBalancer addresses given out and announced on layer 2 without MetalLB, masquerade, IPv4 and IPv6, and WireGuard between nodes. It is no HTTP proxy: for Ingress and the Gateway API it runs under ingress-nginx or Envoy Gateway, with their addresses, their NetworkPolicies and a learned ban in front of them from f ([ingress.md](docs/ingress.md)). What it does not do that Cilium does: L7 (HTTP-aware) policy, an Ingress controller or Gateway API implementation of its own, BGP (a LoadBalancer address is announced by one node, by ARP), cluster mesh, and a flow UI like Hubble's ([what is not done yet](docs/kubernetes.md#not-done-yet)). Upstream conformance, passed / failed: kind with 0.17.0, GKE and EKS with 0.15.0, the same code ([conformance.md](docs/conformance.md)):

| suite | kind | GKE | EKS |
|---|---|---|---|
| NetworkPolicy | 46 / 0 | 45 / 0 | 46 / 0 |
| Services | 47 / 0 | 47 / 0 | 47 / 1 |
| DualStack | 22 / 0 | not run | not run |

One agent has kept up with 8,000 simulated nodes; at 5,000, a new Service answers in 0.6 s and a NetworkPolicy is in force in 0.13 s ([cluster size](docs/performance.md#cluster-size-one-agent-against-8000-nodes-kwok)).

## Try it in 5 minutes

On a machine with Docker, [kind](https://kind.sigs.k8s.io/), kubectl and [pipx](https://pipx.pypa.io/):

```
$ curl -fsSLO \
    https://raw.githubusercontent.com/einheitdev/f/v0.17.0/deploy/kind/kind.yaml
$ kind create cluster --config kind.yaml        # no CNI, no kube-proxy
$ pipx install \
    "git+https://github.com/einheitdev/f@v0.17.0#subdirectory=kubectl-f"
$ kubectl f install --platform kind
$ kubectl f connectivity test
```

The [quickstart](docs/quickstart-kind.md) walks through it with the output you should see, a fix for kind's "too many open files", and then a NetworkPolicy, an FQDNPolicy and a FirewallPolicy.

## The firewall

![f against pfSense appliances: bidirectional L3 forwarding at IMIX, and through a 10,000-entry blocklist](docs/img/throughput-vs-appliances.png#gh-light-mode-only)
![f against pfSense appliances: bidirectional L3 forwarding at IMIX, and through a 10,000-entry blocklist](docs/img/throughput-vs-appliances-dark.png#gh-dark-mode-only)

A 200 EUR board running f forwards 10 GbE in both directions, in the range of appliances that cost three to eight times as much, and twice as fast as them through a 10,000-entry blocklist. [Performance](docs/performance.md).

**Ban anyone who knocks on the telnet port, everywhere, for an hour.** Learned in the kernel at line rate: no log parser, no fail2ban.

```fwl
table intruders {
  kind = ipv4
  max = 1000000
  ttl = 3600
}

@xdp(eth0)
remember pkt.src_ip in intruders if pkt.proto == tcp and pkt.dst_port == 23
drop if pkt.src_ip in intruders
default allow
```

**Ban a SYN flood's sources, not just its packets.** More than 100 new connections a second and a source is out for an hour.

```fwl
table banned {
  kind = ipv4
  max = 1000000
  ttl = 3600
}

@xdp(eth0)
remember pkt.src_ip in banned if pkt.proto == tcp and pkt.tcp.syn
    and not pkt.tcp.ack limited by rate_limit(100, per=src_ip)
drop if pkt.src_ip in banned
default allow
```

**A threat feed is one lookup, however long.** 50,000 prefixes cost the same as 1,000.

```fwl
table blocklist {
  kind = cidr4
  max = 1000000
  source = "/var/lib/f/feeds/blocklist.txt"
}

@xdp(eth0)
drop if pkt.src_ip in blocklist
default allow
```

More in [`fwl/examples/`](fwl/examples), and a learning path in the [FWL guide](docs/fwl/README.md). The same language runs in a [FirewallPolicy](docs/kubernetes.md#firewallpolicy-policy-written-in-fwl) on Kubernetes.

## Install

The latest release is [0.17.0](https://github.com/einheitdev/f/releases/latest). `master` is ahead of it and is not a release: install from a release, as below.

- **Kubernetes:** `kubectl f`, the kubectl plugin, pinned to the release. Use pipx (or a virtual environment): plain `pip install` fails on Debian, Ubuntu and other distributions with `externally-managed-environment`. `kubectl-f` must be on your `PATH` (`pipx ensurepath`), and `kubectl f --version` should print the release you installed, since `kubectl f install` deploys the images of its own version.

  ```
  $ pipx install \
      "git+https://github.com/einheitdev/f@v0.17.0#subdirectory=kubectl-f"
  $ kubectl f --version
  kubectl-f 0.17.0
  $ kubectl f install --platform kind      # or gke, eks
  ```

  Or with Helm: `helm install f oci://ghcr.io/einheitdev/charts/f --version 0.17.0 --namespace kube-system`. A cluster without kube-proxy, as the kind cluster above, also needs the API server's address, which `kubectl f install` finds for you:

  ```
  $ API=$(kubectl get endpointslices -n default \
      -l kubernetes.io/service-name=kubernetes \
      -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
  $ helm install f oci://ghcr.io/einheitdev/charts/f --version 0.17.0 \
      --namespace kube-system --set-string config.api-host=$API \
      --set-string config.api-port=6443 --set-string config.nodeports=1
  ```

  The [Kubernetes guide](docs/kubernetes.md) has every option, and [gke.md](docs/gke.md) and [eks.md](docs/eks.md) the cloud steps.
- **Debian 13:** `sudo apt install ./f-*_0.17.0-1_amd64.deb` with the six `.deb`s of the [release](https://github.com/einheitdev/f/releases/latest) (`f-firewall-core` alone is the firewall without the CLI and the console: [which packages](docs/install.md#which-packages)), then [host firewall in ten minutes](docs/host-firewall.md) or [docs/install.md](docs/install.md).
- **Containers:** `ghcr.io/einheitdev/f:0.17.0` and `ghcr.io/einheitdev/f-compiler:0.17.0`, for amd64 and arm64. ghcr.io/einheitdev is the canonical registry; Docker Hub's `kruskowski/f:0.17.0` and `kruskowski/f:0.17.0-compiler` mirror it. See [docs/container.md](docs/container.md).
- **From source:** [docs/building.md](docs/building.md).

## Documentation

[Docs index](docs/README.md) · Kubernetes: [Quickstart on kind](docs/quickstart-kind.md) · [Kubernetes guide](docs/kubernetes.md) · [GKE](docs/gke.md) · [EKS](docs/eks.md) · [Observability](docs/observability.md) · Firewall: [Host firewall in ten minutes](docs/host-firewall.md) · [First hour (appliance)](docs/first-hour.md) · [Concepts](docs/concepts.md) · [Recovery](docs/recovery.md) · Both: [FWL guide](docs/fwl/README.md) · [FWL reference](docs/FWL_V04_SPEC.md) · [Performance](docs/performance.md) · [Glossary](docs/glossary.md) · [Building and testing](docs/building.md) · [Changelog](CHANGELOG.md)

## Contributing

Issues and pull requests are welcome; the maintainer reviews and merges them. How to build, test and submit a change, and how to report a bug: [CONTRIBUTING.md](CONTRIBUTING.md). How decisions and releases are made: [GOVERNANCE.md](GOVERNANCE.md). Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

MIT, see [LICENSE](LICENSE). The BPF programs f compiles declare a GPL-compatible license to the kernel, as the kernel requires to load them; the MIT license permits that. Security problems: [SECURITY.md](SECURITY.md).
