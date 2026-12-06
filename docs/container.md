# f in a container

`f` ships two OCI images, built from the `Dockerfile` at the repository root:

| image | target | runs | privilege |
|---|---|---|---|
| `f` | `runtime` (the default) | `fd`, `fctl`, `f-confd`, `f-sysconf`, `einheit-f`, `einheit-f-ui`, under `tini`; and `f-cni`, which an init container copies onto a Kubernetes node | `fd` needs a privileged container; the rest do not |
| `f-compiler` | `compiler` | `fwl`, `clang`, the BPF headers; and `f-agent`, the Kubernetes node agent, which compiles | none for the compiler; the agent needs `NET_ADMIN` for its routes |

They are separate because the compiler is several hundred MB of toolchain that has no business inside the one container that runs privileged. The compiler writes a bundle into `/var/lib/f/compiled`; `fd` loads `current` from there.

Every release publishes both, for amd64 and arm64, in two registries. Pulling needs no login. **ghcr.io/einheitdev is the canonical registry**: it is the project's own, and the manifest, the Helm chart and `kubectl f install` use it. Docker Hub's `kruskowski/f` is a mirror of the same images, under a personal namespace.

| | ghcr.io | Docker Hub |
|---|---|---|
| `f` | `ghcr.io/einheitdev/f:<version>` | `kruskowski/f:<version>` |
| `f-compiler` | `ghcr.io/einheitdev/f-compiler:<version>` | `kruskowski/f:<version>-compiler` |

Docker Hub holds both images in one repository, the compiler under a `-compiler` tag, because a second repository there needs a paid organisation. The images are the same in both registries.

**As a Kubernetes CNI** both images run on every node: `fd` in the privileged container, `f-agent` in the compiler image ([kubernetes.md](kubernetes.md)). **As a standalone firewall in a container** it is a preview: read [what does not work yet](#what-does-not-work-yet) before relying on it.

## Building

```
$ docker build -t f:dev .
$ docker build -t f-compiler:dev --target compiler .
```

With no other context, the builder fetches the `einheit-cli` and `einheit-ui` commits pinned in `cmake/frameworks.cmake`, exactly as `cmake --preset release` does anywhere else. To build against local checkouts instead, name them as build contexts:

```
$ docker build -t f:dev \
    --build-context cli-src=../cli --build-context ui-src=../ui .
```

`ci/build.py image` does both targets, passes the commits in (the build context has no `.git`, so the binaries would otherwise report `unknown`), and then runs each binary inside the image:

```
$ ci/build.py image --cli-dir ../cli --ui-dir ../ui
```

## Volumes

Exactly three directories hold what `f` writes, and one more is the host's:

| path | holds | lifetime |
|---|---|---|
| `/etc/f` | `fd.yaml`, `system.yaml`, the policy source `rules.fw` | the operator's; a ConfigMap is fine, read-only |
| `/var/lib/f` | compiled bundles under `compiled/`, configuration revisions, the confirm deadline, leases | must survive a restart: `fd` cold-boots from `compiled/current` |
| `/run/f` | the control socket `control.sock`, `confd.sock`, the instance lock | per boot; shared by every container that talks to `fd` |
| `/sys/fs/bpf` | the pinned maps, under `f/` | **the host's bpffs**, mounted shared |

The image declares the first three as `VOLUME`s. It does not declare `/sys/fs/bpf`, on purpose: a `VOLUME` there would be an anonymous, container-private directory, and that is the one mount `fd` must not get.

**The bpffs must be the host's, with shared propagation** (`rshared` for `docker run`, `mountPropagation: Bidirectional` in Kubernetes). `fd` pins conntrack, NAT and the zone programs' maps there and reuses them across restarts, which is how established connections survive a policy reload or a pod restart. A bpffs private to the container loses all of that on every restart, and a second `fd` on the same host would not see the first one's pins.

Until 2026-11-29 bundles lived under `/usr/share/f/compiled`, inside the image's read-only layer. They are under `/var/lib/f/compiled` now; see `include/f/paths.h`.

## Privileges

`fd` needs a **privileged** container today, for three separate reasons:

1. **Capabilities.** Loading and attaching XDP programs, pinning maps and reading the kernel's tables need `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON` and `CAP_SYS_RESOURCE`, the same four `fd.service` grants (`deploy/systemd/fd.service`).
2. **`/proc/sys`.** `fd` sets `net.ipv4.ip_forward` when it arms and lowers it on the way out, and a container's `/proc/sys` is read-only unless the container is privileged. On a shared node that is also a problem in itself: it is a host-wide switch.
3. **Mount propagation.** Kubernetes allows `Bidirectional` only for privileged containers, and the bpffs needs it.

Memlock: `fd.service` sets `LimitMEMLOCK=infinity`, and a container runtime cannot always. On kernels from 5.11 BPF memory is charged to the cgroup instead, and the documented floor is 6.6, so this does not bite on a supported kernel.

`fd` needs the **host network namespace**: it attaches to the node's interfaces, and those are the ones named in the policy's `zone` lines.

Nothing else needs privilege:

- the compiler needs none at all, and runs with every capability dropped and a read-only root;
- `einheit-f-ui` needs only to open `/run/f/control.sock`. In the image that socket is mode `0600` root, so the dashboard's container runs as root with every capability dropped: the image has no `f-control` group, which is what a packaged box grants the socket to ([security.md](security.md#the-control-socket)), and `fd.yaml` may name a `control_group` of your own;
- `einheit-f` and `fctl` are clients of the same socket (`docker exec` / `kubectl exec` into the `fd` container).

## Running it with docker

The examples use the release's images. The `:dev` tags under [Building](#building) are for an image built from a checkout.

Checking a policy needs nothing but the compiler image:

```
$ docker run --rm -v "$PWD":/w:ro ghcr.io/einheitdev/f-compiler:0.15.1 check /w/policy.fw
ok
```

On a test host with bpffs mounted at `/sys/fs/bpf` and a policy that names that host's interfaces:

```
$ sudo mkdir -p /srv/f/etc /srv/f/state
$ sudo cp deploy/fd.yaml /srv/f/etc/fd.yaml        # then set watch.enabled: false
$ sudo cp my-policy.fw   /srv/f/etc/rules.fw
$ docker run --rm -v /srv/f/etc:/etc/f:ro -v /srv/f/state:/var/lib/f \
    ghcr.io/einheitdev/f-compiler:0.15.1 \
    compile /etc/f/rules.fw --bundle /var/lib/f/compiled/v-1
$ sudo ln -sfn v-1 /srv/f/state/compiled/current
$ docker run -d --name f --privileged --network host \
    -v /srv/f/etc:/etc/f:ro -v /srv/f/state:/var/lib/f \
    --mount type=bind,src=/sys/fs/bpf,dst=/sys/fs/bpf,bind-propagation=rshared \
    ghcr.io/einheitdev/f:0.15.1
$ docker exec f fctl health
$ docker exec -it f einheit-f
```

**The last three commands have not been run.** The compile has (`ci/build.py image` compiles `fwl/examples/storm_shield.fw` in the compiler image on every run). Starting `fd` privileged on the host network has not, because it sets `net.ipv4.ip_forward` on the host and lowers it again when it stops, and the build machine's own networking depends on that switch. Run it on a host that is only a firewall.

The image's `HEALTHCHECK` is `fctl health`: exit 0 means armed, 1 means `fd` answers and is not filtering, 2 means `fd` does not answer. The control socket is served from `fd`'s main loop, so an answer proves the loop is alive rather than only the process.

## Kubernetes

As the cluster's CNI (pod networking and NetworkPolicy on every node), f is `deploy/k8s/f-cni.yaml`, described in [kubernetes.md](kubernetes.md). That one has been run, on kind. What follows is the other shape, f as a firewall on a dedicated node.

`deploy/k8s/f.yaml` is an example DaemonSet for a dedicated node: the compiler as an init container, `fd` privileged on the host network with the host bpffs mounted `Bidirectional`, `einheit-f-ui` beside it bound to the node's loopback, and `fctl health` as the startup, readiness and liveness probe.

The probes do not all mean the same thing. Readiness fails on 1 or 2, because a node whose `fd` is not filtering is not ready. Liveness fails only on 2, because restarting an `fd` that answers and is not armed would not arm it; it would only lose the log of why.

```
$ kubectl label node <node> f.einheit.dev/firewall=true
$ kubectl taint node <node> f.einheit.dev/firewall=true:NoSchedule
$ kubectl apply -f deploy/k8s/f.yaml
$ kubectl -n f-system exec ds/f -c fd -- einheit-f show zones
$ kubectl -n f-system port-forward ds/f 8443:8443      # the dashboard
```

**None of the Kubernetes commands on this page have been run**: there was no cluster to run them against. The manifest parses, and its policy passes `fwl check`; that is all that has been checked.

## What does not work yet

- **`fd` cannot run load-only.** `reload firewall`, `commit` and the file watcher all compile by spawning `fwl`, and the `fd` image has no `fwl`. Until `fd` gains a load-only reload, the interim is the one the example uses: compile in the `compiler` image into `/var/lib/f/compiled`, point `current` at it, and **restart `fd`** to load it. Pinned conntrack and NAT survive the restart. Set `watch.enabled: false` in `fd.yaml`; `reload firewall` in the CLI will fail with a spawn error.
- **`apply system` does not work.** `f-confd` writes systemd-networkd units and calls `networkctl`, `systemctl`, `hostnamectl` and `timedatectl`. None of those exist in a container. The interface model has to come from the host.
- **`show log`, `show services` and `show install`** run `journalctl`, `systemctl` and `f-install` (I-C4). In a container they report that the tool is missing.
- **The dashboard in `deploy/k8s/f.yaml` has no accounts.** Every page needs a login (*since 0.5*), and the accounts are a file, `/etc/f/ui-users`, that `einheit-f set ui user` writes; the example mounts none into the `ui` container, so it serves only the page that says how to create one. It speaks plain HTTP and is bound to loopback, and should stay there unless it is given a certificate (`--tls-cert`, `--tls-key`).
- **Forwarding is host-wide.** `fd` owns `net.ipv4.ip_forward` (I-A5). Run it on a dedicated node, not beside other workloads.
- **The revert timer of `reload firewall confirmed` is in memory** (I-A6), and a pod restart inside the window makes the unconfirmed policy permanent. Do not use `confirmed` reloads in a pod.
- **arm64** images are built by the release workflow through buildx and QEMU; only amd64 has been built and run here.
- `fd` refusing to start on a bpffs private to the container (I-C3) is not implemented; it is documented above instead.
