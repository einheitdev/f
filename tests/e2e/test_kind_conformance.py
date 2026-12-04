"""Unit tests for kind_conformance's selection and report parsing."""

import io
import pathlib
import re
import sys
import tarfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_conformance as kc  # noqa: E402

NETPOL = ("[sig-network] Netpol NetworkPolicy between server and client "
          "should support a 'default-deny-ingress' policy "
          "[Feature:NetworkPolicy]")
SCTP = ("[sig-network] Netpol [Feature:SCTPConnectivity] [LinuxOnly] "
        "NetworkPolicy between server and client using SCTP should "
        "support a 'default-deny-ingress' policy [Feature:NetworkPolicy]")
API = ("[sig-network] NetworkPolicy API should support creating "
       "NetworkPolicy API operations")
SVC = ("[sig-network] Services should serve a basic endpoint from pods "
       "[Conformance]")
EXTIP = ("[sig-network] Services should be possible to connect to a "
         "service via ExternalIP when the external IP is not assigned to "
         "a node")
ETP = ("[sig-network] Services should support externalTrafficPolicy=Local "
       "for type=NodePort")
LB = ("[sig-network] Services should serve endpoints on same port and "
      "different protocol for internal traffic on Type LoadBalancer")
DISRUPT = ("[sig-network] Services should work after restarting apiserver "
           "[Disruptive]")
OTHER = "[sig-network] Networking should provide Internet connection"


def test_suite_of():
  """Both suites are recognised; other sig-network specs are not."""
  assert kc.suite_of(NETPOL) == "NetworkPolicy"
  assert kc.suite_of(API) == "NetworkPolicy"
  assert kc.suite_of(SVC) == "Services"
  assert kc.suite_of(OTHER) is None


def test_skip_reason():
  """Each listed category is skipped, NetworkPolicy itself is not."""
  assert kc.skip_reason(NETPOL) is None
  assert kc.skip_reason(SVC) is None
  assert kc.skip_reason(ETP) is None
  assert kc.skip_reason(SCTP).startswith("SCTP")
  # LoadBalancer Services and externalIPs are f's: their specs run.
  assert kc.skip_reason(EXTIP) is None
  assert kc.skip_reason(LB) is None
  assert kc.skip_reason(
    "[sig-network] LoadBalancers [Feature:LoadBalancer] should work "
    "[Slow]").startswith("[Feature:")
  assert kc.skip_reason(DISRUPT).startswith("[Disruptive]")
  assert kc.skip_reason("[sig-network] Services x [Feature:Foo]")
  assert kc.skip_reason("[sig-network] Services x [Serial]")
  assert kc.skip_reason("[sig-network] Services x [Flaky]")
  assert kc.skip_reason("[sig-network] Services x IPv6")


def test_regexes_select_like_python():
  """The ginkgo regexes agree with suite_of and skip_reason.

  They are also plain enough for RE2: no lookaround.
  """
  focus, skip = kc.ginkgo_focus(), kc.ginkgo_skip()
  assert "(?=" not in skip and "(?!" not in skip
  for name in (NETPOL, SCTP, API, SVC, EXTIP, ETP, LB, DISRUPT, OTHER):
    runs = bool(re.search(focus, name)) and not re.search(skip, name)
    want = kc.suite_of(name) is not None and kc.skip_reason(name) is None
    assert runs == want, name


JUNIT = f"""<?xml version="1.0" encoding="UTF-8"?>
<testsuites><testsuite name="Kubernetes e2e suite">
<testcase name="[SynchronizedBeforeSuite]" status="passed"></testcase>
<testcase name="[It] {NETPOL}" status="passed"></testcase>
<testcase name="[It] {API}" status="failed">
  <failure message="timed out" type="failed">trace</failure></testcase>
<testcase name="[It] {SCTP}" status="skipped">
  <skipped message="skipped"></skipped></testcase>
<testcase name="[It] {SVC}" status="skipped">
  <skipped message="skipped - Requires at least 2 nodes"></skipped>
</testcase>
<testcase name="[It] {ETP}" status="skipped">
  <skipped message="skipped"></skipped></testcase>
<testcase name="[It] {OTHER}" status="skipped">
  <skipped message="skipped"></skipped></testcase>
</testsuite></testsuites>
"""


def test_parse_junit():
  """Names lose ginkgo's prefix; suite nodes that passed are dropped."""
  cases = kc.parse_junit(JUNIT)
  assert (NETPOL, "passed", "") in cases
  assert (API, "failed", "timed out") in cases
  assert not any(n.startswith("[Synchronized") for n, _, _ in cases)


def test_summarize_and_report():
  """Counts per suite, each kind of skip told apart."""
  s = kc.summarize(kc.parse_junit(JUNIT))
  assert set(s) == {"NetworkPolicy", "Services"}
  np, sv = s["NetworkPolicy"], s["Services"]
  assert (np["passed"], np["failed"], np["skipped_listed"]) == (1, 1, 1)
  assert np["failures"] == [(API, "timed out")]
  assert np["listed"] == {kc.skip_reason(SCTP): 1}
  assert (sv["skipped_runtime"], sv["not_selected"]) == (1, 1)
  out = io.StringIO()
  kc.report(s, out)
  text = out.getvalue()
  assert "NetworkPolicy: 1 passed, 1 failed, 1 skipped by the list" in text
  assert f"FAIL  {API}" in text
  assert "Requires at least 2 nodes" in text


def test_summarize_suite_failure():
  """A failed suite-level node is reported, under "suite"."""
  junit = ('<testsuites><testsuite><testcase name="[SynchronizedBeforeSuite]">'
           '<failure message="no nodes"/></testcase></testsuite></testsuites>')
  s = kc.summarize(kc.parse_junit(junit))
  assert s["suite"]["failed"] == 1


def test_fetch_tests(tmp_path):
  """The two binaries come out of the tarball once, then from the cache."""
  payload = io.BytesIO()
  with tarfile.open(fileobj=payload, mode="w:gz") as tar:
    for name in ("e2e.test", "ginkgo", "other"):
      data = name.encode()
      info = tarfile.TarInfo(f"kubernetes/test/bin/{name}")
      info.size = len(data)
      tar.addfile(info, io.BytesIO(data))
  urls = []

  def opener(url):
    """A fake urlopen serving the tarball."""
    urls.append(url)
    return io.BytesIO(payload.getvalue())

  e2e, ginkgo = kc.fetch_tests("v1.37.0", tmp_path, opener)
  assert urls == [kc.DL.format(version="v1.37.0")]
  assert e2e.read_bytes() == b"e2e.test"
  assert ginkgo.read_bytes() == b"ginkgo"
  assert not (tmp_path / "v1.37.0" / "other").exists()
  kc.fetch_tests("v1.37.0", tmp_path, opener)
  assert len(urls) == 1


def test_e2e_argv(tmp_path):
  """ginkgo runs e2e.test with kubectl, the node count and both regexes."""
  class Args:
    """The options e2e_argv reads."""
    procs, timeout, focus, kubectl = 4, "1h", "", "/opt/k/kubectl"
  argv = [str(a) for a in kc.e2e_argv("e2e.test", "ginkgo", Args, tmp_path,
                                      tmp_path / "r", 2)]
  assert argv[:2] == ["ginkgo", "--procs=4"]
  assert argv[argv.index("--") - 1] == "e2e.test"
  assert "--kubectl-path=/opt/k/kubectl" in argv
  assert "--num-nodes=2" in argv
  assert f"--ginkgo.focus={kc.ginkgo_focus()}" in argv
  assert f"--ginkgo.skip={kc.ginkgo_skip()}" in argv


def test_e2e_argv_existing_kubeconfig(tmp_path):
  """An existing cluster's kubeconfig is passed as given."""
  class Args:
    """The options e2e_argv reads."""
    procs, timeout, focus, kubectl = 4, "1h", "", "/opt/k/kubectl"
  argv = [str(a) for a in kc.e2e_argv("e2e.test", "ginkgo", Args, tmp_path,
                                      tmp_path / "r", 2,
                                      pathlib.Path("/k/gke.yaml"))]
  assert "--kubeconfig=/k/gke.yaml" in argv
  assert f"--kubeconfig={tmp_path / 'kubeconfig'}" not in argv


def test_upstream_version():
  """A managed cluster's version names the upstream release's tests."""
  assert kc.upstream_version("v1.36.4-gke.2377000") == "v1.36.4"
  assert kc.upstream_version("v1.30.2-eks-1552ad0") == "v1.30.2"
  assert kc.upstream_version("v1.37.0") == "v1.37.0"
  assert kc.upstream_version("v1.38.0-rc.1") == "v1.38.0-rc.1"
  try:
    kc.upstream_version("1.36")
  except ValueError:
    pass
  else:
    raise AssertionError("not a version")


def test_existing_cluster_keeps_the_callers_environment(monkeypatch):
  """The credential plugin needs the caller's PATH and HOME."""
  monkeypatch.setenv("PATH", "/plugin/bin:/usr/bin")
  monkeypatch.setenv("HOME", "/home/someone")
  run = kc.Existing(None, "kubectl", pathlib.Path("/k/gke.yaml"), None)
  env = run.env()
  assert env["PATH"] == "/plugin/bin:/usr/bin"
  assert env["HOME"] == "/home/someone"
  assert env["KUBECONFIG"] == "/k/gke.yaml"


def test_kind_config():
  """Each node's containerd moves to a directory of its own, or stays."""
  assert kc.kind_config() == kc.KIND_CONFIG
  text = kc.kind_config("/data/n")
  assert "hostPath: /data/n/control-plane\n" in text
  assert "hostPath: /data/n/worker\n" in text
  assert text.count("containerPath: /var/lib/containerd") == 2
  assert 'kubeProxyMode: "none"' in text


def test_kind_config_dual_stack():
  """A subnet of each family, IPv4 first, with or without node storage."""
  text = kc.kind_config(dual_stack=True)
  assert "  ipFamily: dual\n" in text
  assert "podSubnet: 10.244.0.0/16,fd00:10:244::/56\n" in text
  assert "serviceSubnet: 10.96.0.0/16,fd00:10:96::/112\n" in text
  both = kc.kind_config("/data/n", dual_stack=True)
  assert "ipFamily: dual" in both
  assert both.count("containerPath: /var/lib/containerd") == 2


DUAL = ("[sig-network] [Feature:IPv6DualStack] should function for "
        "pod-Service: http")
DUAL_SCTP = ("[sig-network] [Feature:IPv6DualStack] should function for "
             "pod-Service: sctp [Feature:SCTPConnectivity]")
DUAL_LB = ("[sig-network] [Feature:IPv6DualStack] should create a "
           "LoadBalancer of both families")
SVC6 = ("[sig-network] Services should be able to reach the IPv6 "
        "ClusterIP")


def test_dual_stack_selection():
  """On a dual-stack cluster the dual-stack and IPv6 specs run, and
  everything else listed stays skipped; single-stack is unchanged."""
  suites, skips = kc.selection(dual_stack=True)
  assert kc.suite_of(DUAL, suites) == "DualStack"
  assert kc.suite_of(DUAL) is None
  assert kc.skip_reason(DUAL, skips) is None
  assert kc.skip_reason(SVC6, skips) is None
  assert kc.skip_reason(SVC6) is not None
  assert kc.skip_reason(DUAL_SCTP, skips).startswith("SCTP")
  assert kc.skip_reason(DUAL_LB, skips) is None
  assert kc.skip_reason(NETPOL, skips) is None
  assert kc.skip_reason("[sig-network] Services x [Feature:Foo]", skips)
  assert kc.skip_reason("[sig-network] Services x [Feature:IPMasq]", skips)
  assert kc.selection() == (kc.SUITES, kc.SKIPS)
  focus, skip = kc.ginkgo_focus(suites), kc.ginkgo_skip(skips)
  assert "(?=" not in skip and "(?!" not in skip
  for name in (NETPOL, SCTP, SVC, DUAL, DUAL_SCTP, DUAL_LB, SVC6, OTHER,
               EXTIP, LB, DISRUPT):
    runs = bool(re.search(focus, name)) and not re.search(skip, name)
    want = (kc.suite_of(name, suites) is not None
            and kc.skip_reason(name, skips) is None)
    assert runs == want, name


def test_e2e_argv_dual_stack(tmp_path):
  """--dual-stack selects the dual-stack suite and list."""
  class Args:
    """The options e2e_argv reads."""
    procs, timeout, focus, kubectl = 4, "1h", "", "/opt/k/kubectl"
    dual_stack = True
  suites, skips = kc.selection(True)
  argv = [str(a) for a in kc.e2e_argv("e2e.test", "ginkgo", Args, tmp_path,
                                      tmp_path / "r", 2)]
  assert f"--ginkgo.focus={kc.ginkgo_focus(suites)}" in argv
  assert f"--ginkgo.skip={kc.ginkgo_skip(skips)}" in argv


def test_kind_config_ipv6_only():
  """IPv6 subnets alone, with or without node storage; never both
  families' options at once."""
  text = kc.kind_config(ipv6_only=True)
  assert "  ipFamily: ipv6\n" in text
  assert "podSubnet: fd00:10:244::/56\n" in text
  assert "serviceSubnet: fd00:10:96::/112\n" in text
  assert "10.244." not in text and "10.96." not in text
  both = kc.kind_config("/data/n", ipv6_only=True)
  assert "ipFamily: ipv6" in both
  assert both.count("containerPath: /var/lib/containerd") == 2
  try:
    kc.kind_config(dual_stack=True, ipv6_only=True)
  except ValueError:
    pass
  else:
    raise AssertionError("dual-stack and IPv6-only at once was accepted")


def test_ipv6_only_selection():
  """On an IPv6-only cluster the two suites' IPv6 specs run, the
  dual-stack ones are skipped (with the reason that says why), and
  everything else listed stays skipped."""
  suites, skips = kc.selection(ipv6_only=True)
  assert suites == kc.SUITES
  assert kc.skip_reason(SVC6, skips) is None
  assert kc.skip_reason(DUAL, skips).startswith("dual stack")
  assert kc.skip_reason(DUAL_LB, skips).startswith("dual stack")
  assert kc.skip_reason(SCTP, skips).startswith("SCTP")
  assert kc.skip_reason(NETPOL, skips) is None
  assert kc.skip_reason(DISRUPT, skips) is not None
  assert kc.skip_reason("[sig-network] Services x [Feature:Foo]", skips)
  focus, skip = kc.ginkgo_focus(suites), kc.ginkgo_skip(skips)
  assert "(?=" not in skip and "(?!" not in skip
  for name in (NETPOL, SCTP, SVC, DUAL, SVC6, OTHER, EXTIP, LB, DISRUPT):
    runs = bool(re.search(focus, name)) and not re.search(skip, name)
    want = (kc.suite_of(name, suites) is not None
            and kc.skip_reason(name, skips) is None)
    assert runs == want, name


def test_e2e_argv_ipv6_only(tmp_path):
  """--ipv6-only selects the IPv6-only list."""
  class Args:
    """The options e2e_argv reads."""
    procs, timeout, focus, kubectl = 4, "1h", "", "/opt/k/kubectl"
    dual_stack, ipv6_only = False, True
  suites, skips = kc.selection(ipv6_only=True)
  argv = [str(a) for a in kc.e2e_argv("e2e.test", "ginkgo", Args, tmp_path,
                                      tmp_path / "r", 2)]
  assert f"--ginkgo.focus={kc.ginkgo_focus(suites)}" in argv
  assert f"--ginkgo.skip={kc.ginkgo_skip(skips)}" in argv


def test_check_args():
  """IPv6-only is natively routed and single-family; the rest runs."""
  class Args:
    """The options check_args reads."""
    dual_stack, ipv6_only, routing = False, False, "tunnel"
  assert kc.check_args(Args) is None
  Args.ipv6_only = True
  assert "--routing native" in kc.check_args(Args)
  Args.routing = "native"
  assert kc.check_args(Args) is None
  Args.dual_stack = True
  assert "one or the other" in kc.check_args(Args)


DOCKER_RESOLV = """# Generated by Docker Engine.
nameserver 172.20.0.1
search fritz.box corp.example.
options ndots:0
"""

COREFILE = """.:53 {
    errors
    kubernetes cluster.local in-addr.arpa ip6.arpa {
       pods insecure
    }
    forward . /etc/resolv.conf {
       max_concurrent 1000
    }
    cache 30
}
"""


def test_search_domains():
  assert kc.search_domains(DOCKER_RESOLV) == ["fritz.box", "corp.example"]
  assert kc.search_domains("nameserver 1.1.1.1\n") == []
  assert kc.search_domains("domain a.b\nsearch a.b c.d\n") == ["a.b", "c.d"]


def test_corefile_answering_the_host_search_domains():
  out = kc.corefile_answering(COREFILE, ["fritz.box", "corp.example"])
  # NXDOMAIN under the search domains, before the forward that would
  # SERVFAIL; cluster.local is still the kubernetes plugin's.
  assert ("    template ANY ANY fritz.box corp.example {\n"
          "       rcode NXDOMAIN\n    }\n    forward . ") in out
  assert out.count("template") == 1
  # Again: nothing changes.
  assert kc.corefile_answering(out, ["fritz.box", "corp.example"]) == out


def test_corefile_without_search_domains_is_unchanged():
  assert kc.corefile_answering(COREFILE, []) == COREFILE
  assert kc.corefile_answering("no forward here", ["a.b"]) == (
    "no forward here")


def test_config_sets():
  class A:
    set = ["flow-records=on", "flow-sample=4"]
  assert kc.config_sets(A()) == [("flow-records", "on"),
                                 ("flow-sample", "4")]

  class B:
    set = ["flow-records"]
  try:
    kc.config_sets(B())
  except ValueError as exc:
    assert "KEY=VALUE" in str(exc)
  else:
    raise AssertionError("accepted a bare key")
