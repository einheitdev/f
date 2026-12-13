# Contributing to f

Thank you for wanting to help. Issues and pull requests are welcome: bug reports, documentation that did not match what you saw, test cases, fixes and features. f has one maintainer today, who reviews every change and merges it ([GOVERNANCE.md](GOVERNANCE.md)). Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).

For anything larger than a fix, open an issue first and say what you want to change and why. A change to the FWL language, to what the datapath does with a packet, or to a default in `f-cni-config` is easier to agree on before the code exists than after.

## Building

f builds on Debian 13 (CI builds in `debian:trixie`, the distribution the `.deb` targets). The build dependencies, one Debian package per line, are in [`ci/build-deps.txt`](ci/build-deps.txt), and what the tests need beyond them in [`ci/ci-deps.txt`](ci/ci-deps.txt):

```bash
sudo apt install $(grep -hv '^#' ci/build-deps.txt ci/ci-deps.txt)
```

A clean checkout builds on its own: the `einheit-cli` and `einheit-ui` frameworks are fetched at the commits pinned in [`cmake/frameworks.cmake`](cmake/frameworks.cmake). Then:

```bash
cmake --preset default && cmake --build --preset default
```

The presets (`default`, `debug`, `ci`, `release`), running the daemon from a checkout and the packages are in [docs/building.md](docs/building.md).

## Testing

### What CI runs

[`ci/build.py`](ci/build.py) is what CI runs, and it runs the same way on your machine. Give it a Python environment with fwl's development dependencies, as CI does:

```bash
python3 -m venv ~/.venvs/f
~/.venvs/f/bin/pip install -e "fwl[dev]"
python3 ci/build.py test --python ~/.venvs/f/bin/python
```

`test` builds the `ci` preset and runs the C++ suite (ctest), the deployment tests, `ci/tests`, the `tests/e2e` unit tests, the CNI agent's and `kubectl f`'s tests, fwl's pytest (which includes the `.pkt` corpus) and flake8. None of it needs root: the three PTY suites, which drive `einheit-f` as root, are left out, and so is one test that reads the real disk ([docs/building.md § Testing](docs/building.md#testing)). `chart` checks the Helm chart against the manifests and `kubectl f` with a pinned helm, and `package`, `deb-smoke` and `image` build what a release ships (`deb-smoke` and `image` need docker). A pull request should pass `ci/build.py test`; CI runs `test chart package` and then `deb-smoke image` on every pull request.

While you work, the narrower commands are quicker:

```bash
ctest --preset default
./build/tests/test_types --gtest_filter='TypesTest.RuleKey*'
cd fwl && ~/.venvs/f/bin/python -m pytest -q tests/unit/test_parser.py
```

### The `.pkt` corpus and the three oracles

FWL's behaviour is pinned by the `.pkt` test cases in [`fwl/tests/corpus/`](fwl/tests/corpus) (the format: [PKT_V02_SPEC.md](docs/PKT_V02_SPEC.md)). Each case runs through [the three oracles](docs/glossary.md#the-three-oracles), the specification, fwl's interpreter and the compiled BPF program run in the kernel with `BPF_PROG_TEST_RUN`, and the three must agree. [`fwl/tests/unit/test_corpus.py`](fwl/tests/unit/test_corpus.py) makes each case a pytest case.

A change to the language, the compiler or the interpreter comes with corpus cases that exercise it: cases that should pass, cases that should not, and the edges. Every case is reviewed by a person before it joins the corpus, generated or not ([F_DEVELOPMENT_METHODOLOGY.md](docs/F_DEVELOPMENT_METHODOLOGY.md)).

### Tests that need root

Without the privilege, the BPF oracle and the tests that build network namespaces are **skipped, not failed**, which is what happens in CI's unprivileged container. A pull request that touches the compiler, the emitter or the datapath has to run them with it. Run fwl's suite as root, in network, mount and pid namespaces of its own with a private bpffs:

```bash
cd fwl && sudo unshare -n -m -p --fork --kill-child --mount-proc \
  sh -c 'mount --make-rprivate / && mount -t bpf bpf /sys/fs/bpf &&
         ip link set lo up && exec ~/.venvs/f/bin/python -m pytest -q'
```

Each part is there for a reason. `-n` gives the tests a network namespace with nothing in it but `lo`, so no oracle can reach your machine's interfaces, routes or sysctls. `-m` with `--make-rprivate` and a bpffs mounted over `/sys/fs/bpf` keeps every pin the tests make (the park's rings, `conntrack`, the shared maps) out of the host's bpffs, where a running `fwd` would adopt them. `-p --fork --kill-child` ends every process a test starts when the run ends, however it ends. **`--mount-proc` is not optional with `-p`:** without it `/proc` is still the host's, so `/proc/<pid>` names the host's process with that number, and `setns(2)` on its `ns/net` enters the host's network namespace. The benches enter the namespaces they hold by pidfd (`os.pidfd_open`, then `setns` on it, Linux 5.8), never by a `/proc/<pid>` path, and `fwl/tests/unit/test_netns_by_pidfd.py` fails if that pattern comes back; `nsenter -t <pid>` opens the same path, so a script that uses it checks that `/proc/self` is its own pid first.

The BPF oracle loads each program and runs it with `BPF_PROG_TEST_RUN`, which attaches nothing; the oracles that need an interface create a private network namespace and their veths inside it, so nothing is attached to your machine's own interfaces.

The system tests in [`tests/system/`](tests/system) and [`fwl/tests/system/`](fwl/tests/system) run the real `fd` (and `f-cni`, `f-sysconf`, the agent) as root, one script per behaviour. Each script's docstring says what it needs, what it touches and how to run it, and `--help` lists its options:

```bash
python3 tests/system/test_cni.py --help
```

Read the docstring before running one. Some, such as `test_cni.py`, build their own network namespaces and veths and attach nothing outside them. Many are written to run on a target machine ("Run on the target, as root") and change its interfaces, its `systemd-networkd` units or other system configuration, and the scripts under `hw/` need a rig and a traffic generator. Run system tests on a VM you can throw away, never on a workstation whose network you depend on.

### Kubernetes end to end, on kind

[`tests/e2e/`](tests/e2e) holds one script per feature (`kind_cni.py`, `kind_services.py`, `kind_fqdn.py`, ...). Each creates its own kind cluster, keeps its kubeconfig in its work directory (`~/.kube/config` is never touched), never changes the machine's own network, and deletes the cluster with `--delete`. They need docker, kind and kubectl, and images built from your tree:

```bash
python3 ci/build.py image --tag dev
tests/e2e/kind_cni.py --kind kind --kubectl kubectl \
  --image docker.io/library/f:dev \
  --compiler-image docker.io/library/f-compiler:dev --delete
```

`--help` on each script says what it checks. [`tests/e2e/release_check.py`](tests/e2e/release_check.py) runs all of them, as a release does ([docs/releasing.md](docs/releasing.md)); a change to the agent, the CNI plugin or the datapath should pass the scripts for what it touches. The scripts' own parsing and analysis is unit tested in `tests/e2e/test_*.py`, which `ci/build.py test` runs.

### New code needs tests

New code comes with unit tests, and a bug fix with a test that fails without it. Code is structured to be testable: small functions, dependencies passed in rather than reached for (`ci/build.py`'s `Runner` is an example). A change that only a root, rig or cluster test can show says which one you ran and what it printed.

## Code style

C++ follows the [Google C++ Style Guide](https://google.github.io/styleguide/cppguide.html) and Python the [Google Python Style Guide](https://google.github.io/styleguide/pyguide.html), with these specifics:

- **Line limit:** 80 characters for code.
- **Indentation:** 2 spaces, no tabs, in C++ and Python alike.
- **Docstrings:** on every public class, function and method (headers for C++), and on every Python module.
- **Comments:** on the line above the code, never at the end of it; in C++ `//`, not `/* */` blocks (an argument's `/*name=*/` excepted).
- **Python:** one blank line between top-level definitions, not PEP 8's two.

The configuration is in the tree: [`.flake8`](.flake8) and [`fwl/.flake8`](fwl/.flake8), [`CPPLINT.cfg`](CPPLINT.cfg), [`.clang-tidy`](.clang-tidy) and [`.clang-format`](.clang-format).

## Linting

flake8 runs in `ci/build.py test` and must pass. cpplint and clang-tidy do not run in CI yet; run them on the files you change and fix what they report there:

```bash
cpplint src/engine.cc include/f/engine.h
clang-tidy -p build src/engine.cc
```

`clang-tidy -p build` reads the `compile_commands.json` that the `default` preset writes into `build/`. Markdown is not linted, but its links are: `python3 ci/check_links.py` checks every relative link and anchor, and runs in `ci/tests`.

## Documentation

A change that changes what a user sees changes the page that describes it, in the same pull request. The pages are written to be true on a real box or cluster ([docs/README.md § The rule these pages are written under](docs/README.md#the-rule-these-pages-are-written-under)): walk what you wrote. Markdown prose is not hard-wrapped: one paragraph per line.

## CHANGELOG

Add a line for your change under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md), in the `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed` or `Security` group ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/)). Say what changed for someone running f, not how the code changed. A change no user can notice (a refactor, a test) needs no line.

## Submitting changes

1. Fork the repository and branch from `master`.
2. Keep each commit to one change, with a message that says what and why.
3. Build, test and lint (above).
4. Open a pull request against `master`. Say what it changes, why, how you verified it (which tests, and for root, rig or kind tests what they printed), and link the issue.
5. The maintainer reviews it. Answer review with new commits rather than a force-push, so the review can see what changed.
6. The maintainer merges it, or says why not.

Commits do not need a `Signed-off-by` line, and there is no CLA. Signing commits (`git commit -S`) is welcome but not required.

## Reporting bugs

Open an [issue](https://github.com/einheitdev/f/issues/new/choose) with:

- The version: `kubectl f --version` and the image tag on Kubernetes, or `einheit-f show version` on a firewall.
- How f is installed: the CNI (kind, GKE, EKS, other; `kubectl f install` or Helm) or the firewall (`.deb`, image, from source).
- What you did, what you expected, and what happened instead.
- On Kubernetes: the output of `kubectl f status`, and the file `kubectl f sysdump` writes ([troubleshooting-kubernetes.md § Asking for help](docs/troubleshooting-kubernetes.md#asking-for-help-kubectl-f-sysdump)). It reads no Secret, but holds your cluster's names, addresses and policies: look through it before you attach it.
- On a firewall: the policy (or the smallest one that shows it), and `journalctl -u fd` around the time.

A `.pkt` case that shows the wrong verdict is the most useful bug report there is for the language.

## Reporting security problems

Not in a public issue. Report them privately through GitHub's [private vulnerability reporting](https://github.com/einheitdev/f/security/advisories/new); [SECURITY.md](SECURITY.md) says what to include and what happens next.

## License

f is licensed under the [MIT License](LICENSE). By submitting a pull request you agree that your contribution is licensed under the same terms.
