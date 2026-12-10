# Quickstart: f on kind

From nothing to a two-node Kubernetes cluster whose only network is f, then a NetworkPolicy, egress to a DNS name, and a ban written in FWL. About five minutes of machine time, most of it downloading images.

Every command here was run as written against f 0.17.0, with kind 0.33.0 (Kubernetes 1.37) on Debian 13. Your addresses, pod names and which node a pod lands on will differ from the output shown. Long output lines are shortened with `...`, and kubectl's own `created`, `labeled` and `condition met` lines are left out.

## What you need

- **Docker**, and permission to use it.
- **[kind](https://kind.sigs.k8s.io/docs/user/quick-start/#installation)** 0.29 or later.
- **[kubectl](https://kubernetes.io/docs/tasks/tools/)**.
- **[pipx](https://pipx.pypa.io/)** and Python 3.11 or later. On Debian and Ubuntu: `sudo apt install pipx`, then `pipx ensurepath` and open a new shell. pipx is what installs `kubectl f` here; plain `pip install` fails on most current distributions with `externally-managed-environment`.

## Before you start: raise the inotify limit

kind's nodes are containers that each run systemd and a kubelet, and every one of them needs inotify instances. The default limit, 128 per user, is often too low. When it is, kind fails with an error that does not say so (one line, wrapped here):

```text
ERROR: failed to create cluster: could not find a log line that matches
"Reached target .*Multi-User System.*|detected cgroup v1"
```

The node's own log names the cause (`kind create cluster --retain` keeps the node, so you can look):

```text
$ docker logs kind-control-plane 2>&1 | grep -i "too many"
Failed to create control group inotify object: Too many open files
Failed to allocate manager object: Too many open files
```

Check the limit, and raise it if it is 128:

```sh
cat /proc/sys/fs/inotify/max_user_instances
sudo sysctl fs.inotify.max_user_instances=512
```

That lasts until the next reboot. To keep it, put the setting in a file:

```sh
echo fs.inotify.max_user_instances=512 \
  | sudo tee /etc/sysctl.d/99-kind.conf
```

This is [kind's known issue](https://kind.sigs.k8s.io/docs/user/known-issues/#pod-errors-due-to-too-many-open-files), not f's.

## 1. Make the cluster

A kind cluster with no CNI and no kube-proxy: f will be both. The same file is [`deploy/kind/kind.yaml`](../deploy/kind/kind.yaml) in the repo.

```sh
cat > kind.yaml <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  kubeProxyMode: "none"
nodes:
  - role: control-plane
  - role: worker
EOF
kind create cluster --config kind.yaml
```

The nodes stay `NotReady` until there is a CNI. That is expected.

kind also makes the new cluster your current kubectl context (`kind-kind`), so every `kubectl` below talks to it. `kubectl config get-contexts` lists your contexts, and `kubectl config use-context <name>` goes back to the one you had; `kind delete cluster` at the end removes the context too.

**Why no kube-proxy.** f translates every Service itself, at each pod's veth and for the node's own processes, so kube-proxy has nothing left to do. This is also how f's conformance runs on kind. To keep kube-proxy anyway, delete the `kubeProxyMode` line: `kubectl f install` works either way, and f still translates every Service before kube-proxy sees it.

## 2. Install f

Install `kubectl f`, pinned to the release:

```sh
pipx install \
  "git+https://github.com/einheitdev/f@v0.17.0#subdirectory=kubectl-f"
kubectl f --version
```

```text
kubectl-f 0.17.0
```

If `kubectl f` says `unknown command "f"`, `~/.local/bin` is not on your `PATH`: run `pipx ensurepath` and open a new shell. Pin the tag: `kubectl f install` installs the images of its own version, and master is not a release.

Then install f into the cluster:

```sh
kubectl f install --platform kind
```

```text
f install on kind
  f-cni-config:
    api-host=172.20.0.2 (the API server's address, for a new node's ...
    api-port=6443 (the API server's port, as api-host)
    nodeports=1 (f translates NodePorts; kube-proxy is absent)
  note: no kube-proxy: f translates every Service; a new node's agent ...

Applying f 0.17.0 with these settings: the DaemonSet f in kube-system, ...
customresourcedefinition.apiextensions.k8s.io/fqdnpolicies.f.einheit.dev ...
customresourcedefinition.apiextensions.k8s.io/firewallpolicies.f.einheit ...
serviceaccount/f-agent created
...
daemonset.apps/f created
  waiting: f ready on 0 of 2 nodes (2 updated); node kind-control-plane ...
  ...
  waiting: done

f is the cluster's network. Next: kubectl f status, then kubectl f ...
```

It says why it chose each setting: `api-host` and `api-port` tell a new node's agent where the API server is, which it needs because there is no kube-proxy to find it through. `nodeports=1` turns on NodePorts. Every setting is in [kubernetes.md § Settings](kubernetes.md#settings-f-cni-config).

To install with Helm instead, give the chart the same settings: on this cluster it does not find the API server by itself ([kubernetes.md § With Helm](kubernetes.md#with-helm)).

```
API=$(kubectl get endpointslices -n default \
  -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
helm install f oci://ghcr.io/einheitdev/charts/f --version 0.17.0 \
  --namespace kube-system --set-string config.api-host=$API \
  --set-string config.api-port=6443 --set-string config.nodeports=1
```

## 3. Check it

```sh
kubectl f status
```

```text
NODE                NODE READY  F      VERSION  POLICY        FIREWALL  ...
kind-control-plane  yes         ready  0.17.0   in force (0)  -         ...
kind-worker         yes         ready  0.17.0   in force (0)  -         ...
settings: routing native, encryption none, NodePorts on (snat), drop events off, flow records off

f is healthy on all 2 nodes
```

The line under the table is the settings f runs with, from `f-cni-config` (*since 0.15*).

```sh
kubectl f connectivity test
```

```text
Test set in namespace f-connectivity-0ea7c7: nodes kind-control-plane and ...
[PASS] pod to pod, same node: http://10.244.0.4:8080/hostname answered ...
[PASS] pod to pod, across nodes: http://10.244.1.1:8080/hostname answered ...
[PASS] Service ClusterIP: http://10.96.40.110:80/hostname answered by ...
[PASS] DNS: server.f-connectivity-0ea7c7.svc.cluster.local is 10.96.40.110; ...
[PASS] NodePort: http://172.20.0.3:30204/hostname answered by server-a
[SKIP] IPv6: the pods have no IPv6 address
[SKIP] encryption: encryption is off on this cluster (f-cni-config has no ...
[PASS] NetworkPolicy deny, across nodes: `other` refused within 4 s of ...
[PASS] NetworkPolicy deny, same node: `other` -> http://10.244.0.4:8080/...
[PASS] NetworkPolicy allow: http://10.244.1.1:8080/hostname answered by ...
Removed namespace f-connectivity-0ea7c7

8 passed, 0 failed, 2 skipped
Next: apply a NetworkPolicy, then ask f what it does to a packet: kubectl ...
```

The two skips are expected: this cluster has no IPv6 and no encryption. It takes about 20 seconds. If a check fails, `kubectl f status` and `kubectl -n kube-system logs ds/f -c agent` are the first places to look.

f is now the cluster's network. The rest of this page tries what it adds.

## 4. A NetworkPolicy, and why a packet was dropped

A web server and a client, in a namespace of their own:

```sh
kubectl create namespace demo
kubectl -n demo run web --image=nginx:1.27-alpine --labels=app=web \
  --port=80 --expose
kubectl -n demo run client --image=busybox:1.36 --labels=app=client \
  --command -- sleep infinity
kubectl -n demo wait --for=condition=Ready pod --all --timeout=180s
kubectl -n demo exec client -- wget -qO- -T 3 http://web | grep title
```

```text
<title>Welcome to nginx!</title>
```

Now let only pods labelled `role=frontend` reach the web server:

```sh
kubectl apply -f - <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-from-frontend
  namespace: demo
spec:
  podSelector:
    matchLabels: {app: web}
  ingress:
    - from:
        - podSelector:
            matchLabels: {role: frontend}
      ports:
        - {protocol: TCP, port: 80}
EOF
kubectl f status --wait
```

```text
NODE                NODE READY  F      VERSION  POLICY        FIREWALL  ...
kind-control-plane  yes         ready  0.17.0   in force (1)  -         ...
kind-worker         yes         ready  0.17.0   in force (1)  -         ...
settings: routing native, encryption none, NodePorts on (snat), drop events off, flow records off

f is healthy on all 2 nodes
```

`kubectl f status --wait` returns once every node's agent has put the cluster's policies in force, usually within a second; a request sent before that can still get through. Now try the client:

```sh
kubectl -n demo exec client -- wget -qO- -T 3 http://web
```

```text
wget: download timed out
command terminated with exit code 1
```

The client has no `role=frontend` label, so it is refused. Ask f why, without sending a packet:

```sh
kubectl f explain --from pod demo/client --to svc demo/web:80/tcp
```

```text
DROPPED by NetworkPolicy demo/web-from-frontend (ingress of demo/web): ...
pod demo/client (10.244.1.3) -> svc demo/web (10.96.237.55:80/tcp)

forward: DROPPED at kind-worker, sent by demo/client
  1. kind-worker, sent by demo/client [exact]: drop
       - the sender's egress NetworkPolicy: demo/client is not isolated ...
       - the destination's ingress NetworkPolicy, checked at the sender ...

-v: each hook's packet and rule, and what this answer rests on
```

The first line is the answer: `DROPPED by NetworkPolicy demo/web-from-frontend (ingress of demo/web): demo/client on tcp/80 is in none of its from: rules`. Below it is each place the packet was judged, here the client's own veth, where f checks the destination's ingress policy before the packet leaves. `explain` exits 1 when the answer is a drop. `-v` adds each hook's packet and rule; [explain.md](explain.md) reads the rest.

Give the client the label, and it gets through:

```sh
kubectl -n demo label pod client role=frontend
kubectl -n demo exec client -- wget -qO- -T 3 http://web | grep title
```

```text
<title>Welcome to nginx!</title>
```

The policy and the label were both table writes: in force within a second, with nothing compiled.

## 5. Egress to a DNS name: FQDNPolicy

NetworkPolicy cannot name a DNS name. f's [FQDNPolicy](kubernetes.md#egress-to-dns-names-fqdnpolicy) can. Let the client reach `example.com` on port 80, and no other name:

```sh
kubectl apply -f - <<'EOF'
apiVersion: f.einheit.dev/v1alpha1
kind: FQDNPolicy
metadata:
  name: client-to-example-com
  namespace: demo
spec:
  podSelector:
    matchLabels: {app: client}
  egress:
    - names: ["example.com"]
      ports:
        - {protocol: TCP, port: 80}
EOF
kubectl f status --wait
kubectl -n demo exec client -- wget -qO- -T 5 http://example.com \
  | grep -o '<title>.*</title>'
kubectl -n demo exec client -- wget -qO- -T 5 http://example.org
```

```text
NODE                NODE READY  F      VERSION  POLICY        FIREWALL  FQDN        ...
kind-control-plane  yes         ready  0.17.0   in force (1)  -         1 in force  ...
kind-worker         yes         ready  0.17.0   in force (1)  -         1 in force  ...
settings: routing native, encryption none, NodePorts on (snat), drop events off, flow records off

f is healthy on all 2 nodes
<title>Example Domain</title>
wget: download timed out
command terminated with exit code 1
```

The first FQDNPolicy in a cluster is a compile on every node, which takes a few seconds and is what `kubectl f status --wait` waits for here; later changes are table writes. There is no proxy: each node's datapath reads the DNS answers its pods receive and allows the addresses they were told.

**This also cut the client off from the cluster.** An FQDNPolicy isolates the pods it selects for egress, as an egress NetworkPolicy does. Only DNS stays open. The client can no longer reach the web server:

```sh
kubectl -n demo exec client -- wget -qO- -T 3 http://web
```

```text
wget: download timed out
command terminated with exit code 1
```

To keep in-cluster traffic, add a NetworkPolicy that allows it. What a pod may send is everything any of its policies allows, so the two combine:

```sh
kubectl apply -f - <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: client-to-cluster
  namespace: demo
spec:
  podSelector:
    matchLabels: {app: client}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector: {}
EOF
kubectl -n demo exec client -- wget -qO- -T 3 http://web | grep title
kubectl -n demo exec client -- wget -qO- -T 5 http://example.com \
  | grep -o '<title>.*</title>'
```

```text
<title>Welcome to nginx!</title>
<title>Example Domain</title>
```

`namespaceSelector: {}` is every pod in the cluster. In a real policy, name the namespaces or pods the client needs.

## 6. A ban written in FWL: FirewallPolicy

NetworkPolicy says who may talk to whom. It cannot ban a source for what it does. A [FirewallPolicy](kubernetes.md#firewallpolicy-policy-written-in-fwl) can: its body is an FWL program, and it carries its own tests. This one bans, for a minute, any source that opens more than four connections a second to the web server:

```sh
cat > web-guard.yaml <<'EOF'
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: web-guard
spec:
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: demo}
  podSelector:
    matchLabels: {app: web}
  policy: |
    table banned {
      kind = ipv4
      max = 65536
      ttl = 60
    }
    endpoints pods

    # What is delivered to the web pods.
    @tc_egress(pods)
    drop if pkt.src_ip in banned
    remember pkt.src_ip in banned if pkt.proto == tcp
      and pkt.dst_port == 80 and pkt.tcp.syn and not pkt.tcp.ack
      limited by rate_limit(3, per=src_ip)
    allow
  tests:
    - name: four connections in a second ban the source
      hook: tc_egress
      sequence:
        - name: connection 1
          builder: tcp(src_ip="10.0.0.9", src_port=1, dst_port=80, syn=true)
          expected: {bpf_action: allow}
        - name: connection 2
          builder: tcp(src_ip="10.0.0.9", src_port=2, dst_port=80, syn=true)
          expected: {bpf_action: allow}
        - name: connection 3
          builder: tcp(src_ip="10.0.0.9", src_port=3, dst_port=80, syn=true)
          expected: {bpf_action: allow}
        - name: connection 4
          builder: tcp(src_ip="10.0.0.9", src_port=4, dst_port=80, syn=true)
          expected: {bpf_action: allow}
        - name: the fifth is dropped, the source is banned
          builder: tcp(src_ip="10.0.0.9", src_port=5, dst_port=80, syn=true)
          expected: {bpf_action: drop}
        - name: another source is not
          builder: tcp(src_ip="10.0.0.8", src_port=6, dst_port=80, syn=true)
          expected: {bpf_action: allow}
EOF
```

`limited by rate_limit(3, per=src_ip)` lets the `remember` act only once the source has already opened three connections in the current second: its first three new connections pass and are not remembered, and its fourth puts it in the table `banned`. That fourth SYN itself still reaches the web server, since `drop if pkt.src_ip in banned` was checked before it was remembered; from its next packet on, the rest of that handshake included, everything from the source is dropped until the entry expires a minute later. The tests below say exactly that: connections one to four are allowed, the fifth is dropped. Run them before you apply the policy, as CI would:

```sh
kubectl f policy test web-guard.yaml
```

```text
kubectl f policy test: checking in ghcr.io/einheitdev/f-compiler:0.17.0 ...
...
PASS  FirewallPolicy web-guard
  pass  four connections in a second ban the source
  @tc_egress(pods): 2 rules in the node's policy
```

The first run pulls the compiler image (`ghcr.io/einheitdev/f-compiler:0.17.0`, about 850 MB) with docker, whose progress lines come before the result, and runs the check in it with no network and no cluster. A policy whose logic does not match its tests is refused. Try a limit of 5 instead of 3:

```sh
sed 's/rate_limit(3/rate_limit(5/' web-guard.yaml | kubectl f policy test -
```

```text
kubectl f policy test: checking in ghcr.io/einheitdev/f-compiler:0.17.0 ...
FAIL  FirewallPolicy web-guard
  FAIL  four connections in a second ban the source -- interpreter: step 5 ...
  refused: FirewallPolicy web-guard: 1 of 1 of its tests fail; the first, ...
```

Every node's agent runs the same check before it enforces a FirewallPolicy, so a version that fails never reaches the datapath. Apply the one that passes, wait until every node has compiled it and put it in force, and open six connections in a row from the client:

```sh
kubectl apply -f web-guard.yaml
kubectl f status --wait
kubectl -n demo exec client -- sh -c 'for i in 1 2 3 4 5 6; do
  wget -qO /dev/null -T 2 http://web 2>/dev/null && echo "$i ok" ||
    echo "$i refused"
done'
```

```text
NODE                NODE READY  F      VERSION  POLICY        FIREWALL    FQDN        ...
kind-control-plane  yes         ready  0.17.0   in force (2)  1 in force  1 in force  ...
kind-worker         yes         ready  0.17.0   in force (2)  1 in force  1 in force  ...
settings: routing native, encryption none, NodePorts on (snat), drop events off, flow records off

f is healthy on all 2 nodes
1 ok
2 ok
3 ok
4 refused
5 refused
6 refused
```

The fourth connection's SYN got the client banned. The SYN itself passed, but the rest of its handshake did not, so that connection times out (wget's own message, `download timed out`, is left out with `2>/dev/null`, since it can arrive before or after the line around it), and everything after it is refused: the same as the tests' fifth step, seen from the client. In a minute the ban expires. The exact count can vary by one with timing (a second boundary can fall inside the loop). Run the loop again after a minute to see it reset.

`ssh-guard` in [kubernetes.md](kubernetes.md#firewallpolicy-policy-written-in-fwl) is a fuller example, with a blocklist kept as data.

## 7. Clean up

```sh
kubectl delete firewallpolicy web-guard
kubectl delete namespace demo
kind delete cluster
```

FirewallPolicies are cluster-scoped, so deleting the namespace does not remove one. Deleting the cluster removes f with it. To remove f from a cluster you keep, see [kubernetes.md § Switching CNIs](kubernetes.md#switching-cnis): `kubectl f uninstall`, or `kubectl delete -f` of the release's manifest. If you raised the inotify limit only for this, `sudo sysctl fs.inotify.max_user_instances=128` puts it back.

## Next

- [kubernetes.md](kubernetes.md): installing on other platforms, every setting, operating, upgrading, removing, and what is not done yet.
- [explain.md](explain.md) and [simulate.md](simulate.md): asking f what would happen to a packet, including with policies you have not applied yet.
- [observability.md](observability.md): metrics, drops with the pods named, and flow records (`kubectl f flows`, *since 0.12*).
- [The FWL guide](fwl/README.md): the language FirewallPolicy is written in.
- [gke.md](gke.md) and [eks.md](eks.md): f on Google Kubernetes Engine and Amazon EKS.
- [glossary.md](glossary.md): the words these pages use.
