# Upstream conformance: NetworkPolicy and Services

f is run against the upstream Kubernetes sig-network e2e suites for NetworkPolicy and Services, as a kind cluster's only CNI and with no kube-proxy. The harness is `tests/e2e/kind_conformance.py`; its own unit tests are `tests/e2e/test_kind_conformance.py`.

## Running it

```
python3 tests/e2e/kind_conformance.py \
  --kind /path/to/kind --kubectl /path/to/kubectl \
  --compiler-image docker.io/library/f-compiler:dev \
  --node-storage /tmp/f-conformance/nodes --delete
```

- It creates a two-node kind cluster (`disableDefaultCNI: true`, `kubeProxyMode: none`), deploys `deploy/k8s/f-cni.yaml` with `api-host`, `nodeports: "1"` and `routing: native` (or `--routing tunnel`), and removes the control-plane taint so both nodes take workloads. `--reuse` runs against a cluster that already has f deployed.
- `--image` and `--compiler-image` default to the released `ghcr.io/einheitdev/f:0.7.0` and `f-compiler:0.7.0`, which the nodes pull. A local build (`docker.io/library/<name>:<tag>`) is loaded with `kind load docker-image` instead.
- It downloads `kubernetes-test-linux-amd64.tar.gz` for the API server's own version from dl.k8s.io and caches `e2e.test` and `ginkgo` in `--cache` (default `<work>/cache`; `--work` defaults to `/tmp/f-conformance`).
- It runs ginkgo with `--procs` parallel processes (default 6), passing `--kubectl-path` (the specs exec into pods with kubectl) and `--num-nodes` (specs that need two nodes read it, not the API).
- It prints, per suite, how many specs passed, failed, were skipped by the list and skipped themselves at run time, and names every failure. `results.json` in `--work` holds the same with each failure's message; `e2e.log` holds ginkgo's transcript.
- `--focus REGEX` narrows the run (the skip list still applies), for re-running one failure.
- `--node-storage DIR` keeps each node's containerd, and so the few GB of images the suites pull, in `DIR/<role>` instead of docker's storage. It is written as root; remove it with `sudo rm -rf` afterwards. Without it a nearly full `/var` fails a run with `ImagePullBackOff` ("no space left on device"), which then reads as every spec failing.
- kind needs more than the default 128 inotify instances (`sysctl fs.inotify.max_user_instances=1024`), or kubelet fails with `inotify_init: too many open files` and kubeadm times out.

## What runs

In scope: every spec whose name matches `\[sig-network\] (Netpol|NetworkPolicy)` (suite "NetworkPolicy") or `\[sig-network\] Services ` (suite "Services"). Against Kubernetes v1.37.0 that is 51 NetworkPolicy specs and 51 Services specs.

Skipped, by `SKIPS` in `tests/e2e/kind_conformance.py` (the first match names the reason):

| pattern | reason |
|---|---|
| `IPv6`, `Dual-Stack`, `[Feature:IPv6DualStack]` | f is IPv4 only (docs/IPV6_STANCE.md) |
| `SCTP` | fwl has no SCTP match; SCTP policy ports allow nothing and SCTP Services are not translated |
| `LoadBalancer`, `ESIPP` | no LoadBalancer Services |
| `ExternalIP`, `externalIP` | no externalIPs |
| `[Serial]` | needs the whole cluster to itself |
| `[Disruptive]` | restarts the API server or kube-proxy, or breaks nodes |
| `[Flaky]` | marked unreliable upstream |
| `[Feature:X]` for X not starting with N | optional features. Every Netpol spec is tagged `[Feature:NetworkPolicy]` and runs: NetworkPolicy is what f is for. The pattern is RE2 (ginkgo's), so it cannot say "except NetworkPolicy" with a lookahead; in scope the only feature it skips is `SCTPConnectivity`, already skipped by `SCTP`. |

Everything else in scope runs, including the specs for limits f documents (session affinity timeout), so those count as failures rather than disappearing.

## Results

Last run: 2026-11-30, branch `conformance`, Kubernetes v1.37.0 (kind v0.33.0 default node image), `routing: native`, f 0.7.0's `fd` with this branch's `f-agent` and compiler.

| suite | passed | failed | skipped by the list | skipped at run time |
|---|---|---|---|---|
| NetworkPolicy | 46 | 0 | 5 (SCTP) | 0 |
| Services | 42 | 3 | 5 (1 LoadBalancer, 1 SCTP, 2 `[Disruptive]`, 1 externalIPs) | 1 |

The remaining failures:

| spec | class | why |
|---|---|---|
| Services should have session affinity timeout work for service with type clusterIP [LinuxOnly] | documented limit | ClientIP affinity is a stateless hash of the client: it keeps a client on one backend for as long as that backend lives, and `sessionAffinityConfig.clientIP.timeoutSeconds` is not read (docs/kubernetes.md § Services). |
| Services should have session affinity timeout work for NodePort service [LinuxOnly] | documented limit | the same, through a NodePort. |
| Services should fail health check node port if there are only terminating endpoints | documented limit | it probes the Service's `healthCheckNodePort`, which exists only for a LoadBalancer Service with `externalTrafficPolicy: Local` and which kube-proxy serves. f has no LoadBalancer Services and serves no health-check port. |

Skipped at run time: "should implement NodePort and HealthCheckNodePort correctly when ExternalTrafficPolicy changes" needs three schedulable nodes. It is a health-check-port spec too.

### Dual stack

`--dual-stack` creates the cluster with `ipFamily: dual` (pod subnets `10.244.0.0/16,fd00:10:244::/56`, IPv4 first, so the pods' primary address -- the one the suites probe -- is IPv4, and every pod has an IPv6 address too, policed by the same policy). The suites' own IPv6 and dual-stack specs stay skipped: IPv6 Services are not f's yet (docs/kubernetes.md § IPv6).

Run 2026-11-30, branch `ipv6-pods`, Kubernetes v1.37.0, no kube-proxy, `routing: native`, `--focus` on the NetworkPolicy suite: **46 passed, 0 failed**, 5 skipped by the list (SCTP), 0 skipped at run time -- the single-stack result, unchanged.

### What the suites found

The first run, against f 0.7.0 as released (with `--num-nodes` not yet passed, so one more Services spec skipped itself), gave NetworkPolicy 46 passed and 0 failed, and Services 33 passed and 11 failed. Eight of the failures were f bugs, fixed on this branch:

- **internalTrafficPolicy: Local was ignored** (4 specs: Pod to Pod, Pod (hostNetwork) to Pod, Pod and Node to Pod, and the local-terminating fallback). A ClusterIP reached every endpoint in the cluster. It now reaches only the endpoints on the client's node, local terminating ones standing in when none is ready, and refuses with none (`agent/f_agent/services.py`).
- **A Service or EndpointSlice labelled for another proxy was translated** (2 specs: `service.kubernetes.io/service-proxy-name`, `service.kubernetes.io/headless`). kube-proxy lists both through a label filter that excludes them; the agent now reads them the same way (`agent/f_agent/model.py`).
- **A Service with no endpoint timed out instead of refusing** (2 specs: "rejected when no endpoints exist", "rejected for evicted pods"). The datapath dropped the packet. It now answers a pod with ICMP port unreachable from the ClusterIP, as kube-proxy's REJECT does, so `connect()` fails at once with `ECONNREFUSED` (`fwl_svc_reject` in `fwl/fwl/emitter.py`; docs/FWL_V04_SPEC.md § Services). A NodePort with no backend still drops.

The other three were the documented limits above.
