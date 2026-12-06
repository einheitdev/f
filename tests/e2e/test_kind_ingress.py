"""kind_ingress.py's pure parts: the pinned manifests, the examples it
applies, what it reads from curl and fortio, and the objects it makes."""

import hashlib
import io
import json
import pathlib
import sys

import pytest
import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_ingress as ki  # noqa: E402

def test_the_cluster_has_no_kube_proxy_unless_asked():
  assert 'kubeProxyMode: "none"' in ki.kind_config()
  assert "kubeProxyMode" not in ki.kind_config(kube_proxy=True)
  assert yaml.safe_load(ki.kind_config(True))["networking"][
    "disableDefaultCNI"] is True

def test_settings_name_the_api_server_only_without_kube_proxy():
  s = ki.settings("172.18.0.3")
  assert 'api-host: "172.18.0.3"' in s and 'nodeports: "1"' in s
  assert 'drop-events: "on"' in s and "encryption" not in s
  kp = ki.settings("172.18.0.3", kube_proxy=True, encryption="wireguard")
  assert "api-host" not in kp and 'encryption: "wireguard"' in kp

class _Response(io.BytesIO):
  def __enter__(self):
    return self

  def __exit__(self, *exc):
    return False

def test_a_manifest_is_fetched_once_and_checked(tmp_path, monkeypatch):
  data = b"kind: List\n"
  monkeypatch.setitem(ki.MANIFESTS, "m.yaml", (
    "https://example.test/m.yaml", hashlib.sha256(data).hexdigest()))
  asked = []

  def opener(url, timeout):
    asked.append(url)
    return _Response(data)
  assert ki.fetch("m.yaml", tmp_path, opener) == "kind: List\n"
  assert ki.fetch("m.yaml", tmp_path, opener) == "kind: List\n"
  assert asked == ["https://example.test/m.yaml"]

def test_a_manifest_that_changed_is_refused(tmp_path, monkeypatch):
  monkeypatch.setitem(ki.MANIFESTS, "m.yaml", (
    "https://example.test/m.yaml", hashlib.sha256(b"a").hexdigest()))
  with pytest.raises(ValueError, match="sha256"):
    ki.fetch("m.yaml", tmp_path, lambda url, timeout: _Response(b"b"))
  assert not (tmp_path / "m.yaml").exists()
  (tmp_path / "m.yaml").write_bytes(b"b")
  with pytest.raises(ValueError, match="pinned"):
    ki.fetch("m.yaml", tmp_path, None)

def test_the_pins_name_the_versions():
  nginx, envoy = (ki.MANIFESTS[n][0] for n in (
    "ingress-nginx.yaml", "envoy-gateway.yaml"))
  assert f"controller-v{ki.INGRESS_NGINX}/" in nginx
  assert f"/v{ki.ENVOY_GATEWAY}/" in envoy

def test_images_leaves_out_those_pinned_by_digest():
  text = ("    image: a/b:1\n        image: c/d:2@sha256:ff\n"
          "  image: a/b:1\n# image: no\n")
  assert ki.images(text) == ["a/b:1"]

@pytest.mark.parametrize("name", [
  "ingress-nginx-networkpolicy.yaml", "envoy-gateway-networkpolicy.yaml"])
def test_the_example_policies_take_the_api_servers_address(name):
  text = ki.example(name, "172.18.0.3/32")
  assert ki.API_PLACEHOLDER not in text
  docs = [d for d in yaml.safe_load_all(text) if d]
  assert {d["kind"] for d in docs} == {"NetworkPolicy"}
  blocks = [peer["ipBlock"]["cidr"] for d in docs
            for rule in (d["spec"].get("ingress") or []) + (
              d["spec"].get("egress") or [])
            for peer in rule.get("from", []) + rule.get("to", [])
            if "ipBlock" in peer]
  assert blocks and set(blocks) == {"172.18.0.3/32"}

def test_an_example_without_the_placeholder_is_not_silently_unchanged():
  with pytest.raises(ValueError, match="does not name"):
    ki.example("app-networkpolicy.yaml", "172.18.0.3/32")
  assert "default-deny" in ki.example("app-networkpolicy.yaml")

def test_every_example_is_yaml_of_the_kinds_the_page_names():
  kinds = {}
  for path in sorted(ki.EXAMPLES.glob("*.yaml")):
    kinds[path.name] = sorted({d["kind"] for d in yaml.safe_load_all(
      path.read_text()) if d})
  assert kinds == {
    "app-networkpolicy.yaml": ["NetworkPolicy"],
    "controller-egress-fqdn.yaml": ["FQDNPolicy"],
    "envoy-gateway-networkpolicy.yaml": ["NetworkPolicy"],
    "gateway-guard.yaml": ["FirewallPolicy"],
    "ingress-guard.yaml": ["FirewallPolicy"],
    "ingress-nginx-networkpolicy.yaml": ["NetworkPolicy"],
    "pool.yaml": ["LoadBalancerPool"],
  }

def test_the_guards_select_the_pods_the_script_bans_at():
  nginx = yaml.safe_load(ki.example("ingress-guard.yaml"))["spec"]
  envoy = yaml.safe_load(ki.example("gateway-guard.yaml"))["spec"]
  assert nginx["namespaceSelector"]["matchLabels"] == {
    "kubernetes.io/metadata.name": ki.NGINX_NS}
  key, value = ki.NGINX_PODS.split("=")
  assert nginx["podSelector"]["matchLabels"] == {key: value}
  assert envoy["namespaceSelector"]["matchLabels"] == {
    "kubernetes.io/metadata.name": ki.EG_NS}
  key, value = ki.EG_PODS.split("=")
  assert envoy["podSelector"]["matchLabels"][key] == value
  # Envoy listens on the Gateway's port plus 10000.
  assert "[10080, 10443]" in envoy["policy"]
  assert "[80, 443]" in nginx["policy"]

def test_bracket_and_same_address():
  assert ki.bracket("172.18.0.2") == "172.18.0.2"
  assert ki.bracket("fc00::2") == "[fc00::2]"
  assert ki.same_address("fc00:0::2", "fc00::2")
  assert not ki.same_address("", "fc00::2")
  assert not ki.same_address("172.18.0.2", "172.18.0.3")

def test_codes_are_counted():
  assert ki.parse_codes("200\n200\n000\n") == {"200": 2, "000": 1}
  assert ki.parse_codes("") == {}
  text = "noise\n" + json.dumps({"RetCodes": {"200": 990, "-1": 10}})
  codes = ki.fortio_codes(text)
  assert codes == {"200": 990, "-1": 10}
  assert ki.failed(codes) == (10, 1000)
  assert ki.within(codes, 0.01) and not ki.within(codes, 0.001)
  assert not ki.within({}, 1.0)

def test_the_workloads_run_on_every_node_and_one_serves_tls():
  docs = ki.workloads()
  assert docs[0]["kind"] == "Namespace"
  by = {(d["kind"], d["metadata"]["name"]): d for d in docs}
  for name in ("blue", "green"):
    spec = by["Deployment", name]["spec"]
    assert spec["replicas"] == 2
    assert spec["template"]["spec"]["topologySpreadConstraints"][0][
      "whenUnsatisfiable"] == "DoNotSchedule"
  args = by["Deployment", "secure"]["spec"]["template"]["spec"][
    "containers"][0]["args"]
  assert "--http-port=8443" in args and "--tls-cert-file=/tls/tls.crt" in args
  assert by["Service", "green-udp"]["spec"]["ports"][0]["protocol"] == "UDP"
  assert by["Pod", "bystander"]["metadata"]["namespace"] == "default"

def test_an_ingress_routes_each_host_to_its_service():
  doc = ki.ingress("colours", {"a.example.test": "a", "b.example.test": "b"})
  assert [r["host"] for r in doc["spec"]["rules"]] == [
    "a.example.test", "b.example.test"]
  assert doc["spec"]["tls"][0]["hosts"] == [
    "a.example.test", "b.example.test"]
  plain = ki.ingress("legacy", {"l.example.test": "legacy"}, tls=False,
                     port=8080)
  assert "tls" not in plain["spec"]
  assert plain["spec"]["rules"][0]["http"]["paths"][0]["backend"][
    "service"] == {"name": "legacy", "port": {"number": 8080}}

def test_the_gateway_has_a_route_for_every_listener():
  docs = ki.gateway_docs()
  gateway = next(d for d in docs if d["kind"] == "Gateway")
  listeners = {ln["name"]: ln for ln in gateway["spec"]["listeners"]}
  assert {ln["protocol"] for ln in listeners.values()} == {
    "HTTP", "HTTPS", "TCP", "TLS", "UDP"}
  routed = {d["spec"]["parentRefs"][0]["sectionName"] for d in docs
            if d["kind"].endswith("Route")}
  assert routed == set(listeners)
  assert {d["kind"] for d in docs} >= {"TCPRoute", "TLSRoute", "UDPRoute"}

def test_the_listener_policies_cover_what_the_examples_do_not():
  proxies, backends = ki.listener_policies()
  ports = {(p["protocol"], p["port"])
           for p in proxies["spec"]["ingress"][0]["ports"]}
  gateway = next(d for d in ki.gateway_docs() if d["kind"] == "Gateway")
  extra = {("UDP" if ln["protocol"] == "UDP" else "TCP", ln["port"])
           for ln in gateway["spec"]["listeners"] if ln["port"] > 1024}
  assert ports == extra and proxies["metadata"]["namespace"] == ki.EG_NS
  assert backends["metadata"]["namespace"] == "app"
  assert "from" in backends["spec"]["ingress"][0]

def test_checks_counts_the_envoy_ones():
  assert ki.checks(skip_envoy=True) == 11
  assert ki.checks(skip_envoy=False) == 17
