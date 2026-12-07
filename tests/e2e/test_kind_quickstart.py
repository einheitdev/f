"""kind_quickstart.py's pure parts: the page's blocks, how each runs, and
the comparison with the page's output."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_quickstart as qs  # noqa: E402

PAGE = """\
# A page

```text
an error, shown before any command
```

```sh
sudo sysctl fs.inotify.max_user_instances=512
```

```sh
kind create cluster --config kind.yaml
```

```sh
pipx install \\
  "git+https://github.com/einheitdev/f@v0.12.0#subdirectory=kubectl-f"
kubectl f --version
```

```text
kubectl-f 0.12.0
```

```yaml
kind: Thing
```

```sh
kind delete cluster
```
"""

def test_blocks_pair_each_sh_block_with_the_text_after_it():
  bs = qs.blocks(PAGE, "c1")
  assert [b.number for b in bs] == [1, 2, 3, 4]
  assert [b.expected for b in bs] == [None, None, "kubectl-f 0.12.0\n",
                                      None]

def test_sudo_blocks_are_skipped():
  b = qs.blocks(PAGE, "c1")[0]
  assert b.run is None and "sudo" in b.skip

def test_the_cluster_is_named():
  bs = qs.blocks(PAGE, "c1")
  assert bs[1].run == "kind create cluster --name c1 --config kind.yaml\n"
  assert bs[3].run == "kind delete cluster --name c1\n"

def test_pipx_install_is_dropped_with_its_continuation():
  assert qs.blocks(PAGE, "c1")[2].run == "kubectl f --version\n"

def test_the_real_page_parses():
  bs = qs.blocks((qs.REPO / qs.PAGE).read_text(), "f-quickstart")
  skipped = [b for b in bs if b.skip]
  assert len(skipped) == 2
  assert all("max_user_instances" in b.body for b in skipped)
  assert any("kind create cluster --name f-quickstart" in (b.run or "")
             for b in bs)
  assert not any("pipx" in (b.run or "") for b in bs)
  assert sum(b.expected is not None for b in bs) >= 10

def test_numbers_suffixes_and_nodes_match_their_kind():
  assert qs.compare(
    "[PASS] NodePort: http://172.20.0.3:30204/hostname answered\n",
    "[PASS] NodePort: http://172.18.0.4:31999/hostname answered\n")[0]
  assert qs.compare("# on node kind-worker (kube-system/f-cl6h2)\n",
                    "# on node kind-control-plane (kube-system/f-9xk2p)\n")[0]
  assert qs.compare("answered by server-a\n", "answered by server-b\n")[0]
  assert not qs.compare("answered by server-a\n",
                        "answered by server-c\n")[0]
  assert qs.compare("Removed namespace f-connectivity-0ea7c7\n",
                    "Removed namespace f-connectivity-a1b2c3\n")[0]

def test_a_version_must_match_as_written():
  assert qs.compare("kubectl-f 0.12.0\n", "kubectl-f 0.12.0\n")[0]
  assert not qs.compare("kubectl-f 0.12.0\n", "kubectl-f 0.13.0\n")[0]

def test_words_must_match():
  ok, why = qs.compare("8 passed, 0 failed\n", "7 passed, 1 broken\n")
  assert not ok and "8 passed, 0 failed" in why

def test_table_padding_and_the_cluster_name_do_not_matter():
  want = ("NODE                NODE READY  VERSION\n"
          "kind-control-plane  yes         0.12.0\n")
  got = ("NODE                    NODE READY  VERSION\n"
         "c1-control-plane        yes         0.12.0\n")
  assert qs.compare(want, got, name="c1")[0]

def test_a_line_ending_in_dots_matches_what_it_begins():
  want = "f-cni-config: api-host=172.20.0.2 (the API server's ...\n"
  got = ("f-cni-config: api-host=172.18.0.2 (the API server's address, "
         "for a new node's agent)\n")
  assert qs.compare(want, got)[0]

def test_dots_alone_allow_any_lines():
  want = "serviceaccount/f-agent created\n...\ndaemonset.apps/f created\n"
  got = ("serviceaccount/f-agent created\nclusterrole.rbac/f created\n"
         "something else\ndaemonset.apps/f created\n")
  assert qs.compare(want, got)[0]
  assert not qs.compare(want.replace("...\n", ""), got)[0]

def test_kubectl_noise_and_install_progress_may_appear_anywhere():
  want = "<title>Welcome to nginx!</title>\n"
  got = ("pod/web created\nservice/web created\n"
         "pod/web condition met\n<title>Welcome to nginx!</title>\n")
  assert qs.compare(want, got)[0]
  want = "  waiting: f ready on 0 of 2 nodes\n  waiting: done\n"
  got = ("  waiting: the DaemonSet's change is not observed yet\n"
         "  waiting: f ready on 0 of 2 nodes\n  waiting: f ready on 1 of 2"
         " nodes\n  waiting: done\n")
  assert qs.compare(want, got)[0]

def test_missing_and_extra_lines_fail():
  ok, why = qs.compare("a\nb\n", "a\n")
  assert not ok and "not printed" in why
  ok, why = qs.compare("a\n", "a\nunexpected error\n")
  assert not ok and "more than the page shows" in why

def test_blank_lines_are_ignored():
  assert qs.compare("a\n\nb\n", "a\nb\n\n")[0]

def test_a_ref_carries_what_kubectl_f_links_to(tmp_path):
  src = qs.source("HEAD", tmp_path)
  assert qs.version_at(src) == (qs.REPO / "VERSION").read_text().strip()
  assert (src / "kubectl-f" / "kubectl_f" / "f-cni.yaml").read_text()
  assert (src / qs.PAGE).read_text().startswith("# Quickstart")
  # Every link in the package, not the ones this test knew of: with
  # configspec.py's target left out, `--ref` ran a kubectl-f that
  # could not be imported.
  package = src / "kubectl-f" / "kubectl_f"
  links = [p for p in package.iterdir() if p.is_symlink()]
  assert links
  assert [p.name for p in links if not p.exists()] == []

def test_a_page_given_is_read_instead_of_the_trees(tmp_path):
  page = tmp_path / "page.md"
  page.write_text("# Mine\n")
  assert qs.page_text(qs.REPO, str(page)) == "# Mine\n"
  assert qs.page_text(qs.REPO).startswith("# Quickstart")
