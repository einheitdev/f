"""configspec: every f-cni-config value checked, and refused by name."""

import logging

import pytest

from f_agent import agent
from f_agent import configspec
from f_agent import taint

@pytest.mark.parametrize("key, value, words", [
  ("routing", "tunel", 'routing: "tunel" is not native or tunnel'),
  ("encryption", "wg", 'encryption: "wg" is not none or wireguard'),
  ("mtu", "1500b", 'mtu: "1500b" is not a number from 576 to 65535'),
  ("mtu", "100", 'mtu: "100" is not a number from 576 to 65535'),
  ("nodeports", "on", 'nodeports: "on" is not "0" or "1"'),
  ("api-port", "0", 'api-port: "0" is not a port from 1 to 65535'),
  ("drop-events", "2000000", 'drop-events: "2000000" is not on, off'),
  ("metrics-address", "1.2.3", 'metrics-address: "1.2.3" is not node'),
  ("cluster-cidrs", "10.96.0.0/40", "cluster-cidrs: "),
  ("pod-cidr-pool", "fd00::/64", "pod-cidr-pool: "),
  ("flow-otlp-endpoint", "otel:4318", "flow-otlp-endpoint: "),
  ("dns-service", "kube-dns", "dns-service: "),
  ("log-level", "verbose", 'log-level: "verbose" is not trace, debug, '
   'info, warn or error'),
])
def test_a_bad_value_is_named_by_its_key(key, value, words):
  assert words in configspec.problem(key, value)

@pytest.mark.parametrize("key, value", [
  ("routing", "tunnel"), ("routing", ""), ("mtu", "1450"),
  ("nodeports", "1"), ("drop-events", "ON"), ("drop-events", "500"),
  ("flow-records", "off"), ("metrics-address", "node"),
  ("metrics-address", "fd00::1"), ("api-host", "abc.eks.amazonaws.com"),
  ("api-host", "172.18.0.2"), ("cluster-cidrs", "10.96.0.0/12, fd00::/108"),
  ("pod-cidr-pool", "10.244.0.0/16"), ("dns-service", "kube-system/kube-dns"),
  ("flow-otlp-endpoint", "http://otel.monitoring:4318"),
  ("metrics-port", "0"), ("log-level", "debug")])
def test_a_good_value_passes(key, value):
  assert configspec.problem(key, value) is None

def test_every_key_takes_empty_as_its_default():
  assert configspec.problems(dict.fromkeys(configspec.KEYS, "")) == []

def test_two_keys_that_disagree():
  assert configspec.problems({"fqdn-ttl-min": "100", "fqdn-ttl-max": "5"}) \
    == ["fqdn-ttl-min 100 is more than fqdn-ttl-max 5"]

def test_fd_yaml_is_not_a_setting_to_check():
  assert configspec.problems({"fd.yaml": "socket: x"}) == []

def test_an_unknown_key_is_a_problem():
  assert "rotes is not an f-cni-config key" in configspec.problem("rotes", "0")

def test_the_environment_is_read_by_the_manifests_names():
  env = {"F_ROUTING": "tunel", "F_MTU": "1450", "F_LOG_LEVEL": "debug",
         "PATH": "/bin"}
  assert configspec.from_env(env) == {"routing": "tunel", "mtu": "1450",
                                      "log-level": "debug"}
  assert configspec.check_env(env) == [
    'routing: "tunel" is not native or tunnel']

def test_the_agent_reads_every_key():
  assert agent.CONFIG_KEYS == configspec.KEYS
  assert configspec.env_name("flow-otlp-endpoint") == "F_FLOW_OTLP_ENDPOINT"

def test_the_agent_refuses_to_start_and_names_the_key(monkeypatch, caplog):
  # newcomer pass 4: `routing: tunel` ran natively routed, healthy;
  # `mtu: 1500b` died with a traceback naming F_MTU.
  monkeypatch.setenv("F_ROUTING", "tunel")
  monkeypatch.setenv("F_MTU", "1500b")
  monkeypatch.setenv("F_READY_TAINT", "")
  with caplog.at_level(logging.ERROR):
    assert agent.main(["--node-name", "n1"]) == 2
  text = "\n".join(r.getMessage() for r in caplog.records)
  assert 'f-cni-config mtu: "1500b" is not a number from 576' in text
  assert 'f-cni-config routing: "tunel" is not native or tunnel' in text
  assert "config.routing" in text and "F_MTU" not in text

def test_the_hooks_run_on_the_rest(monkeypatch):
  env = {"F_ROUTING": "tunel", "F_MTU": "1450", "NODE_NAME": "n1"}
  left = agent.without_refused(configspec.check_env(env), env)
  assert left == {"F_MTU": "1450", "NODE_NAME": "n1"}
  args = agent.build_parser(left).parse_args([])
  assert args.routing == "native" and args.mtu == 1450

def test_a_refused_start_holds_the_node(monkeypatch):
  monkeypatch.setenv("F_ROUTING", "tunel")
  held = []

  class Client:
    def get(self, path):
      return {"spec": {}}

    def send(self, method, path, body, content_type=None):
      held.append((path, body))

  args = agent.build_parser({"NODE_NAME": "n1"}).parse_args([])
  args.api_host = "10.0.0.1"
  args.socket_lb = False
  assert agent.hold_node(args, "bad", client_for=lambda *a, **k: Client())
  assert held == [("/api/v1/nodes/n1", [
    {"op": "add", "path": "/spec/taints",
     "value": [{"key": taint.DEFAULT_KEY, "value": "true",
                "effect": "NoSchedule"}]}])]

@pytest.mark.parametrize("env, argv, level", [
  ({}, [], logging.INFO),
  ({"F_LOG_LEVEL": "debug"}, [], logging.DEBUG),
  ({"F_LOG_LEVEL": "trace"}, [], logging.DEBUG),
  ({"F_LOG_LEVEL": "warn"}, [], logging.WARNING),
  ({"F_LOG_LEVEL": "error"}, [], logging.ERROR),
  ({"F_LOG_LEVEL": "error"}, ["-v"], logging.DEBUG),
  ({}, ["--log-level", "debug"], logging.DEBUG)])
def test_the_log_level(env, argv, level):
  assert agent.log_level(agent.build_parser(env).parse_args(argv)) == level
