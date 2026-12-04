"""versions: the agents' release against this kubectl-f's."""

import pytest

from kubectl_f import versions

@pytest.mark.parametrize("text,want", [
  ("0.11.0", (0, 11, 0, "")),
  ("v0.12.0-dev", (0, 12, 0, "dev")),
  ("dev", None),
  ("", None),
  ("sha256:abc", None),
])
def test_parse(text, want):
  assert versions.parse(text) == want

def test_a_dev_version_has_what_its_release_will():
  assert versions.at_least("0.12.0-dev", "0.12.0") is True
  assert versions.at_least("0.11.0", "0.12.0") is False
  assert versions.at_least("dev", "0.12.0") is None

def test_the_agents_version_is_their_images_tag():
  pod = {"spec": {"containers": [
    {"name": "fd", "image": "ghcr.io/einheitdev/f:0.9.0"},
    {"name": "agent", "image": "ghcr.io/einheitdev/f-compiler:0.11.0"}]}}
  assert versions.pod_version(pod) == "0.11.0"
  assert versions.image_version("docker.io/library/f-compiler:dev") is None
  assert versions.image_version("localhost:5000/f-compiler") is None

def test_too_old_names_both_versions():
  assert versions.too_old("flows", "0.12.0") is None
  assert versions.too_old("flows", None) is None
  assert versions.too_old("nothing-needed", "0.1.0") is None
  why = versions.too_old("flows", "0.11.0")
  assert why.startswith("kubectl f flows needs f >= 0.12.0; your agents "
                        "run 0.11.0.")
  assert "f@v0.11.0#subdirectory=kubectl-f" in why

@pytest.mark.parametrize("agent,cli,needle", [
  ("0.11.0", "0.12.0-dev", "development build; the one for your agents is "
   "pipx install 'git+https://github.com/einheitdev/f@v0.11.0"),
  ("0.12.0", "0.11.0", "upgrade kubectl-f: pipx install"),
  ("0.11.0", "0.12.0", "upgrade f (kubectl f install, or helm upgrade)"),
])
def test_skew_says_what_to_do(agent, cli, needle):
  text = versions.skew(agent, cli)
  assert text.startswith(f"kubectl-f is {cli} and the agents run {agent}")
  assert needle in text

def test_no_skew_no_warning():
  assert versions.skew("0.11.0", "0.11.0") is None
  assert versions.skew(None, "0.11.0") is None
  assert versions.skew("0.12.0-dev", "0.12.0-dev") is None
