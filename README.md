# einheit f

**One engine, two doors.** f is one eBPF/XDP datapath and one policy language, FWL, behind two products: a **firewall and router** you run from a browser, on a small board, a Debian server or any Linux host, and a **Kubernetes CNI** that replaces your cluster's CNI and kube-proxy. MIT licensed.

[einheit.dev](https://einheit.dev) · [The firewall](https://einheit.dev/firewall/) · [The Kubernetes CNI](https://einheit.dev/kubernetes/) · [Documentation](docs/README.md) · [Release 0.18.0](https://github.com/einheitdev/f/releases/latest)

## The firewall and router

![The einheit f console on an office gateway: the datapath, the policy, traffic and drops by rule](docs/img/console/overview.png#gh-light-mode-only)
![The einheit f console on an office gateway: the datapath, the policy, traffic and drops by rule](docs/img/console/overview-dark.png#gh-dark-mode-only)

A gateway for an office or a home lab, run from a browser: zones, NAT, port forwards, DHCP and DNS, with the policy built in the console's forms or written in FWL. On a server that keeps its own network, f filters its ports and leaves its addresses alone.

- **10 GbE on a 200 EUR board.** An ARM board with a 10 GbE card forwards 10 GbE in both directions, in the range of pfSense appliances that cost three to eight times as much, and twice as fast as them through a 10,000-entry blocklist ([performance](docs/performance.md#firewall), with its caveats). Whether your network card's driver runs XDP natively, and since which kernel: the [XDP driver finder](https://einheit.dev/xdp-drivers/).
- **Every change can be taken back.** In the console or the CLI, `einheit-f`, a change is checked and tested before it is applied, and the box puts it back by itself unless someone confirms it in time ([changing something safely](docs/howto/change-something-safely.md)).
- **It updates itself, with the way back.** An update backs the box up, installs, checks the box and waits to be confirmed; a failed check or an expired window brings back the old version and its configuration ([updating](docs/install.md#updating)).
- **Backups and history.** Backups daily, weekly or after every applied change, and the configuration's history in git, one commit per confirmed change with its author ([backups](docs/install.md#backups), [history in git](docs/howto/keep-the-configuration-in-git.md)).
- **A policy that can learn.** One FWL rule bans a source in the kernel at line rate, a threat feed of any length is one table lookup, and a policy carries packet tests the box runs before it applies a change ([FWL guide](docs/fwl/README.md), [examples](fwl/examples)).

Install on Debian 13 (amd64) from einheit's APT repository:

```
$ sudo curl -fsSLo /usr/share/keyrings/einheit-archive-keyring.asc \
    https://einheit.dev/repo/key.gpg
$ sudo tee /etc/apt/sources.list.d/einheit-f.sources <<'EOF'
Types: deb
URIs: https://einheit.dev/repo
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/einheit-archive-keyring.asc
EOF
$ sudo apt update && sudo apt install f-firewall
```

Or the release's packages: `sudo apt install ./f-*_0.18.0-1_amd64.deb` ([which packages](docs/install.md#which-packages)). Then [host firewall in ten minutes](docs/host-firewall.md) for a server, or [the first hour](docs/first-hour.md) for a box that routes. The console is on the box's LAN address over HTTPS, and its first account is made with a one-time code the box shows on its own screen ([reaching the console](docs/install.md#5-reaching-the-console)).

## The Kubernetes CNI

```
$ curl -fsSLO \
    https://raw.githubusercontent.com/einheitdev/f/v0.18.0/deploy/kind/kind.yaml
$ kind create cluster --config kind.yaml        # no CNI, no kube-proxy
$ pipx install \
    "git+https://github.com/einheitdev/f@v0.18.0#subdirectory=kubectl-f"
$ kubectl f install --platform kind
$ kubectl f connectivity test
...
8 passed, 0 failed, 2 skipped
```

Pod networking, NetworkPolicy and Services of every type in place of your CNI and kube-proxy, with IPv4 and IPv6, WireGuard between nodes, and LoadBalancer addresses on bare metal without MetalLB. Where NetworkPolicy stops, a FirewallPolicy written in FWL rate-limits and bans.

- **Upstream conformance.** On kind with 0.18.0, as the only CNI and with no kube-proxy, every NetworkPolicy (46), Services (47) and DualStack (22) spec passed; on GKE and EKS with 0.15.0, the last release run there, 45/0 and 46/0 for NetworkPolicy, 47/0 and 47/1 for Services ([conformance](docs/conformance.md)).
- **Measured against Cilium.** f 0.15.0 against Cilium 1.20.5 on GKE: faster on one node on every cluster, a 4.7-16.9% higher connection rate across nodes than Cilium without Hubble, Services programmed in about half the time, and 34.5-37.3% of Cilium's memory. Its p99 latency across nodes was higher in three of four runs on one of the two pairs of clusters ([the comparison, with where f loses](docs/performance.md#f-0150-against-upstream-cilium)).
- **Policy as tested code.** A [FirewallPolicy](docs/kubernetes.md#firewallpolicy-policy-written-in-fwl) carries its own packet tests, and every node runs them before it enforces the policy. `kubectl f explain` says which policy decides a packet before the packet exists ([explain](docs/explain.md)).
- **Egress to DNS names, with no proxy.** An [FQDNPolicy](docs/kubernetes.md#egress-to-dns-names-fqdnpolicy) allows `api.example.com`; each node learns the addresses from the DNS answers its pods receive.
- **Thousands of nodes.** One agent kept up with 8,000 simulated nodes; at 5,000, a new Service answers in 0.6 s ([cluster size](docs/performance.md#cluster-size-one-agent-against-8000-nodes-kwok)).

What it does not do that Cilium does: L7 (HTTP-aware) policy, an Ingress controller or Gateway API implementation of its own (it runs under ingress-nginx or Envoy Gateway, [ingress.md](docs/ingress.md)), BGP, cluster mesh, and a flow UI like Hubble's ([not done yet](docs/kubernetes.md#not-done-yet)).

The [quickstart](docs/quickstart-kind.md) walks through the lines above with the output you should see, then a NetworkPolicy, an FQDNPolicy and a FirewallPolicy. On your own cluster, `kubectl f install --platform gke` or `eks` ([GKE](docs/gke.md), [EKS](docs/eks.md)), or with Helm, on a cluster that keeps kube-proxy:

```
$ helm install f oci://ghcr.io/einheitdev/charts/f --version 0.18.0 \
    --namespace kube-system
```

Without kube-proxy, and every other option: the [Kubernetes guide](docs/kubernetes.md). Coming from Cilium: [switching CNIs](docs/kubernetes.md#from-cilium).

## Documentation

The [docs index](docs/README.md) has every page. The firewall: [host firewall in ten minutes](docs/host-firewall.md) · [first hour (appliance)](docs/first-hour.md) · [installing](docs/install.md) · [the console](docs/dashboard.md) · [concepts](docs/concepts.md) · [recovery](docs/recovery.md). Kubernetes: [quickstart on kind](docs/quickstart-kind.md) · [Kubernetes guide](docs/kubernetes.md) · [observability](docs/observability.md). Both: [FWL guide](docs/fwl/README.md) · [FWL reference](docs/FWL_V04_SPEC.md) · [performance](docs/performance.md) · [conformance](docs/conformance.md) · [containers](docs/container.md) · [building and testing](docs/building.md) · [changelog](CHANGELOG.md).

The latest release is [0.18.0](https://github.com/einheitdev/f/releases/latest). `master` is ahead of it and is not a release: install from a release, as above.

## Contributing

Issues and pull requests are welcome; the maintainer reviews and merges them. How to build, test and submit a change, and how to report a bug: [CONTRIBUTING.md](CONTRIBUTING.md). How decisions and releases are made: [GOVERNANCE.md](GOVERNANCE.md). Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

MIT, see [LICENSE](LICENSE). The BPF programs f compiles declare a GPL-compatible license to the kernel, as the kernel requires to load them; the MIT license permits that. Security problems: [SECURITY.md](SECURITY.md).
