"""Tests for kubectl_f.docs."""

from kubectl_f import docs

def test_a_release_links_its_tag():
  assert docs.url("kubernetes.md", version="0.13.0") == (
    "https://github.com/einheitdev/f/blob/v0.13.0/docs/kubernetes.md")

def test_a_development_build_links_master():
  assert docs.url("docs/eks.md", "1-the-cluster", version="0.13.0-dev") == (
    "https://github.com/einheitdev/f/blob/master/docs/eks.md#1-the-cluster")

def test_an_unknown_version_links_master():
  assert docs.ref("unknown") == "master"
  assert docs.ref("") == "master"
