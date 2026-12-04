"""platforms: docs/gke.md and docs/eks.md, the parts about the cluster's
own objects, decided from what the cluster is."""

import pytest

from kubectl_f import platforms

from fakes import FakeKube, daemonset, node

def facts(nodes=None, daemonsets=(), **kw):
  return platforms.Facts(
    nodes=[platforms.node_of(n) for n in (nodes or [node("a"), node("b")])],
    daemonsets=frozenset(daemonsets), **kw)

def gke_node(name, tainted=True):
  return node(name, provider=f"gce://p/europe-west1-b/{name}",
              cidrs=("10.8.0.0/24",), ips=("10.132.0.5",),
              taints=(platforms.TAINT,) if tainted else (),
              labels={"cloud.google.com/gke-nodepool": "default-pool"})

def eks_node(name, iid, tainted=True, zone="eu-central-1a"):
  return node(name, provider=f"aws:///{zone}/{iid}", cidrs=(),
              ips=("192.168.10.5",),
              taints=(platforms.TAINT,) if tainted else (),
              labels={"alpha.eksctl.io/cluster-name": "f-demo"})

def test_kind_with_kube_proxy_needs_no_seed():
  p = platforms.plan("kind", facts(daemonsets={"kube-proxy"}))
  assert p.errors == [] and p.cloud == []
  assert p.settings.config == {"nodeports": "1"}

def test_kind_without_kube_proxy_seeds_the_api_server():
  p = platforms.plan("kind", facts(api_endpoints=(("172.18.0.3", 6443),)))
  assert p.settings.config["api-host"] == "172.18.0.3"
  assert p.settings.config["api-port"] == "6443"
  assert any("no kube-proxy" in n for n in p.notes)

def test_kind_with_its_own_cni_is_refused():
  p = platforms.plan("kind", facts(daemonsets={"kindnet", "kube-proxy"}))
  assert any("disableDefaultCNI" in e for e in p.errors)

def test_encryption_is_a_setting_and_a_warning_on_kind():
  p = platforms.plan("kind", facts(daemonsets={"kube-proxy"}),
                     encryption="wireguard")
  assert p.settings.config["encryption"] == "wireguard"
  assert any("modprobe wireguard" in w for w in p.warnings)

def test_gke_settings_and_the_taint():
  f = facts([gke_node("g1"), gke_node("g2", tainted=False)],
            daemonsets={"kube-proxy"})
  p = platforms.plan("gke", f)
  assert p.errors == []
  assert p.settings.cni_bin_dir == "/home/kubernetes/bin"
  assert p.settings.config == {"routes": "0", "nodeports": "1",
                               "cluster-cidrs": platforms.RFC1918}
  (step,) = p.cloud
  assert "node-pools update default-pool" in step
  assert f"{platforms.TAINT}=true:NoExecute" in step

def test_gke_dataplane_v2_is_refused():
  p = platforms.plan("gke", facts([gke_node("g1")], daemonsets={"anetd"}))
  assert any("Dataplane V2" in e for e in p.errors)

def test_a_setting_given_wins_over_the_platform():
  p = platforms.plan("gke", facts([gke_node("g1")]),
                     config={"cluster-cidrs": "10.0.0.0/8"})
  assert p.settings.config["cluster-cidrs"] == "10.0.0.0/8"

def test_eks_settings_from_the_kubeconfig():
  f = facts([eks_node("e1", "i-0abc"), eks_node("e2", "i-0def")],
            server="https://ABC.gr7.eu-central-1.eks.amazonaws.com",
            service_ips=("10.100.0.1",))
  p = platforms.plan("eks", f)
  assert p.errors == []
  assert p.settings.config == {
    "routing": "tunnel", "pod-cidr-pool": "10.244.0.0/16",
    "nodeports": "1",
    "api-host": "ABC.gr7.eu-central-1.eks.amazonaws.com",
    "api-port": "443"}
  (check,) = [c for c in p.cloud if "source/destination" in c]
  assert "i-0abc i-0def" in check and "--region eu-central-1 " in check

def test_eks_with_the_vpc_cni_and_kube_proxy():
  f = facts([eks_node("e1", "i-0abc")],
            daemonsets={"aws-node", "kube-proxy"})
  p = platforms.plan("eks", f)
  assert any("VPC CNI" in e for e in p.errors)
  assert any("kube-proxy" in e for e in p.errors)
  assert any("delete-addon --cluster-name f-demo --addon-name vpc-cni" in c
             for c in p.cloud)

def test_eks_pool_overlapping_the_vpc_is_refused():
  f = facts([eks_node("e1", "i-0abc")], service_ips=("10.100.0.1",))
  p = platforms.plan("eks", f, pod_cidr_pool="192.168.0.0/16")
  assert any("overlaps" in e and "192.168.10.5" in e for e in p.errors)
  p = platforms.plan("eks", f, pod_cidr_pool="not-a-cidr")
  assert any("not-a-cidr" in e for e in p.errors)

def test_eks_untainted_nodes_say_how():
  f = facts([eks_node("e1", "i-0abc", tainted=False)])
  p = platforms.plan("eks", f)
  assert any("maxPodsPerNode" in c for c in p.cloud)

def test_an_upgrade_does_not_ask_for_the_taint():
  # f's agents removed it: the nodes of a tainted group look untainted.
  for platform, n in (("eks", eks_node("e1", "i-0abc", tainted=False)),
                      ("gke", gke_node("g1", tainted=False))):
    p = platforms.plan(platform, facts([n], daemonsets={"f"},
                                       f_installed=True))
    assert not any("taint every" in c for c in p.cloud), platform

def test_eks_with_wireguard_keeps_the_source_destination_check():
  f = facts([eks_node("e1", "i-0abc")])
  p = platforms.plan("eks", f, encryption="wireguard")
  assert p.errors == [] and p.warnings == []
  assert not any("source/destination" in c for c in p.cloud)
  assert any("source/destination check can stay on" in n for n in p.notes)
  assert any("UDP 51871" in c for c in p.cloud)

def test_the_wrong_platform_is_a_warning():
  p = platforms.plan("gke", facts([node("k1")]))
  assert any("look like kind's" in w for w in p.warnings)

def test_ipv6_only_cannot_tunnel():
  f = facts([node("a", cidrs=("fd00:10:244::/64",), ips=("fc00::2",))])
  p = platforms.plan("kind", f, config={"routing": "tunnel"})
  assert any("IPv6-only" in e for e in p.errors)

def test_dual_stack_is_noted():
  f = facts([node("a", cidrs=("10.244.0.0/24", "fd00:10:244::/64"))],
            daemonsets={"kube-proxy"})
  assert any("dual-stack" in n for n in platforms.plan("kind", f).notes)

def test_pods_on_another_network_are_said():
  f = facts(daemonsets={"kube-proxy"},
            pod_network_pods=tuple(f"ns/p{i}" for i in range(10)))
  (w,) = platforms.plan("kind", f).warnings
  assert "10 pods" in w and "and 2 more" in w

def test_an_old_kernel_is_a_warning():
  f = facts([node("a", kernel="5.15.0-1")], daemonsets={"kube-proxy"})
  assert any("6.6" in w for w in platforms.plan("kind", f).warnings)

def test_an_upgrade_is_noted():
  f = facts(daemonsets={"kube-proxy", "f"}, f_installed=True)
  assert any("upgrade" in n for n in platforms.plan("kind", f).notes)

def test_a_helm_install_is_refused_and_not_called_an_upgrade():
  f = facts(daemonsets={"kube-proxy", "f"}, f_installed=True,
            helm_release="cni", helm_namespace="kube-system",
            f_version="0.13.0")
  p = platforms.plan("kind", f, config={"drop-events": "on"})
  assert not any("upgrade" in n for n in p.notes)
  (err,) = [e for e in p.errors if "Helm" in e]
  assert ("helm upgrade cni oci://ghcr.io/einheitdev/charts/f --version "
          "0.13.0 --namespace kube-system --reuse-values --set-string "
          "config.drop-events=on") in err

def test_an_unknown_platform():
  with pytest.raises(ValueError):
    platforms.plan("aks", facts())

def test_gather_reads_the_cluster():
  k = FakeKube([
    node("a"), node("b"), daemonset("kube-proxy"),
    daemonset("f"),
    {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
     "metadata": {"name": "kubernetes", "namespace": "default",
                  "labels": {"kubernetes.io/service-name": "kubernetes"}},
     "ports": [{"name": "https", "port": 6443}],
     "endpoints": [{"addresses": ["172.18.0.3"]}]},
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "kubernetes", "namespace": "default"},
     "spec": {"clusterIP": "10.96.0.1", "clusterIPs": ["10.96.0.1"]}},
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "web", "namespace": "app"},
     "spec": {}, "status": {"phase": "Running", "podIP": "10.244.0.5",
                            "hostIP": "172.18.0.2"}},
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "hostnet", "namespace": "kube-system"},
     "spec": {"hostNetwork": True},
     "status": {"phase": "Running", "podIP": "172.18.0.2",
                "hostIP": "172.18.0.2"}},
  ])
  f = platforms.gather(k)
  assert [n.name for n in f.nodes] == ["a", "b"]
  assert f.daemonsets == {"kube-proxy", "f"} and f.f_installed
  assert f.api_endpoints == (("172.18.0.3", 6443),)
  assert f.service_ips == ("10.96.0.1",)
  assert f.pod_network_pods == ("app/web",)
  assert f.server == "https://1.2.3.4:6443"
  assert f.helm_release == ""
  ds = daemonset("f")
  ds["metadata"]["annotations"] = {"meta.helm.sh/release-name": "f",
                                   "meta.helm.sh/release-namespace":
                                   "kube-system"}
  ds["spec"] = {"template": {"spec": {"containers": [
    {"name": "agent", "image": "ghcr.io/einheitdev/f-compiler:0.13.0"}]}}}
  k.put(ds)
  f = platforms.gather(k)
  assert (f.helm_release, f.helm_namespace) == ("f", "kube-system")
  assert f.f_version == "0.13.0"

def test_api_of_server():
  assert platforms.api_of_server("https://h.example:8443") == (
    "h.example", "8443")
  assert platforms.api_of_server("https://h.example") == ("h.example", "443")
  assert platforms.api_of_server("https://[fc00::1]:6443") == (
    "fc00::1", "6443")

def test_a_helm_managed_daemonset_is_found():
  ds = {"metadata": {"name": "f", "namespace": "kube-system",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"},
                     "annotations": {"meta.helm.sh/release-name": "cni",
                                     "meta.helm.sh/release-namespace":
                                     "kube-system"}}}
  assert platforms.helm_owner(ds) == ("cni", "kube-system")
  assert platforms.helm_owner({"metadata": {"name": "f"}}) == ("", "")
  only_label = {"metadata": {"name": "f", "namespace": "kube-system",
                             "labels": {"app.kubernetes.io/managed-by":
                                        "Helm"}}}
  assert platforms.helm_owner(only_label) == ("f", "kube-system")

def test_reasons_are_given_for_what_the_platform_chose():
  f = platforms.Facts(nodes=[platforms.Node("n", pod_cidrs=("10.0.0.0/24",
                                                            ))],
                      server="https://ABC.eks.amazonaws.com")
  p = platforms.plan("eks", f, config={"routing": "native"})
  assert "routing" not in p.reasons
  assert set(p.reasons) == {"pod-cidr-pool", "nodeports", "api-host",
                            "api-port"}
  p = platforms.plan("gke", f)
  assert set(p.reasons) == {"routes", "nodeports", "cluster-cidrs"}
