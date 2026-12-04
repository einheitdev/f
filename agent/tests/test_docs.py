"""Tests for f_agent.docs."""

from f_agent import docs

def test_a_release_links_its_tag():
  assert docs.url("kubernetes.md", "settings-f-cni-config",
                  version="0.13.0") == (
    "https://github.com/einheitdev/f/blob/v0.13.0/docs/kubernetes.md"
    "#settings-f-cni-config")

def test_a_development_build_links_master():
  assert docs.ref("0.13.0-dev") == "master"
  assert docs.ref("unknown") == "master"

def test_default_is_the_agent_version(monkeypatch):
  from f_agent import status
  monkeypatch.setattr(status, "agent_version", lambda: "0.12.0")
  assert docs.url("eks.md") == (
    "https://github.com/einheitdev/f/blob/v0.12.0/docs/eks.md")
