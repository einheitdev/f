# f

**A firewall you program, not configure.** f is an eBPF/XDP firewall and a Kubernetes CNI. You write policy in FWL, a small language that reads like what you mean; f compiles it to BPF and swaps it into the kernel without dropping a packet or a connection.

![f against pfSense appliances: bidirectional L3 forwarding at IMIX, and through a 10,000-entry blocklist](docs/img/throughput-vs-appliances.png)

A 200 EUR board running f forwards 10 GbE in both directions, in the range of appliances that cost three to eight times as much, and twice as fast as them through a 10,000-entry blocklist. [Performance](docs/performance.md).

## Policy in a few lines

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

More in [`fwl/examples/`](fwl/examples), and a learning path in the [FWL guide](docs/fwl/README.md).

## Kubernetes

f replaces the CNI and kube-proxy: pod networking, NetworkPolicy, Services of every type, masquerade, IPv4 and IPv6, WireGuard between nodes, egress to DNS names learned in the datapath with no proxy (`FQDNPolicy`), and cluster policy written in FWL that must pass its own tests before it is enforced (`FirewallPolicy`). Upstream conformance on kind with 0.11.0's images, on GKE with 0.8.x and on EKS with 0.11.0 as released, passed / failed:

| suite | kind | GKE | EKS |
|---|---|---|---|
| NetworkPolicy | 46 / 0 | 45 / 0 | 46 / 0 |
| Services | 47 / 0 | 47 / 0 | 47 / 1 |
| DualStack | 22 / 0 | not run | not run |

On three identical GKE clusters f 0.8.1 had lower pod-to-pod latency and a higher connection rate than Dataplane V2 and Calico, and did not enforce 101 NetworkPolicies on one pod. Measured again before 0.8.2, f enforces 101 and 1,001 of them at no measurable cost, and makes a new Service answer in 0.3 s with 4,000 others: [measured, with what it does worse](docs/performance.md#kubernetes-cni).

Against upstream Cilium 1.20.5 on GKE (f 0.9.0, two clusters measured at the same time), f had a lower p99 latency across nodes, a third of the memory and faster Service programming on every cluster. Its higher connection rate was mostly Cilium's Hubble, on by default; with Hubble off the two clusters disagreed by more than the CNIs did, so which datapath is faster is not settled: [the comparison](docs/performance.md#f-090-against-upstream-cilium). One agent kept up with 8,000 simulated nodes (240,000 pods), and since 0.11 translates only what changed: at 5,000 nodes a new Service answers in 0.6 s and a NetworkPolicy is in force in 0.13 s ([cluster size](docs/performance.md#cluster-size-one-agent-against-8000-nodes-kwok)).

![TCP_RR p50 latency and TCP_CRR rate per path, f 0.9.0 against Cilium 1.20.5](docs/img/cni-vs-cilium.png)

[Kubernetes guide](docs/kubernetes.md) · [GKE](docs/gke.md) · [EKS](docs/eks.md) · [conformance](docs/conformance.md) · [metrics](docs/observability.md)

## Install

- **Debian 13:** `sudo apt install ./f-firewall_<version>-1_amd64.deb` from the [latest release](https://github.com/einheitdev/f/releases/latest), then [docs/install.md](docs/install.md).
- **Kubernetes:** on a cluster with no CNI (kind, GKE Standard or EKS),

  ```
  pip install "git+https://github.com/einheitdev/f#subdirectory=kubectl-f"
  kubectl f install --platform kind      # or gke, eks; --encryption wireguard
  kubectl f status
  kubectl f connectivity test
  ```

  or `helm install f oci://ghcr.io/einheitdev/charts/f --namespace kube-system`, or `kubectl apply -f deploy/k8s/f-cni.yaml`. See [docs/kubernetes.md](docs/kubernetes.md).
- **Containers:** `docker pull kruskowski/f:0.11.0` and `kruskowski/f:0.11.0-compiler`, or `ghcr.io/einheitdev/f` and `ghcr.io/einheitdev/f-compiler`; amd64 and arm64, see [docs/container.md](docs/container.md).
- **From source:** [docs/building.md](docs/building.md).

## Documentation

[Docs index](docs/README.md) · [First hour](docs/first-hour.md) · [Concepts](docs/concepts.md) · [FWL guide](docs/fwl/README.md) · [FWL reference](docs/FWL_V04_SPEC.md) · [CLI reference](docs/reference/cli.md) · [Recovery](docs/recovery.md) · [Performance](docs/performance.md) · [Building and testing](docs/building.md)
