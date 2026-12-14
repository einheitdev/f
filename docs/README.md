# f: documentation

## Start here

- **Kubernetes**, f as a cluster's CNI: [try it on kind in 5 minutes](quickstart-kind.md), then the [Kubernetes guide](kubernetes.md).
- **Firewall on a server**, f filtering a Debian server's own ports: [host firewall in ten minutes](host-firewall.md), then [install.md](install.md).
- **Appliance**, f on a board or a box that routes between zones: [first hour (appliance)](first-hour.md), then [install.md](install.md).

Words you do not know are in the [glossary](glossary.md).

Two audiences, and they want opposite things. Somebody commissioning a box wants one path with no choices on it. Somebody writing policy at two in the morning wants the exact meaning of one construct and nothing else. Mixing those in one file means the first reader drowns and the second cannot find anything, so they are separate here.

## Kubernetes

| If you are… | Read |
|---|---|
| trying f for the first time | [quickstart-kind.md](quickstart-kind.md): a kind cluster, f installed and tested, then a NetworkPolicy, an FQDNPolicy and a FirewallPolicy |
| installing, configuring or operating it | [kubernetes.md](kubernetes.md): install options, every `f-cni-config` setting, upgrade, removal, limits |
| on Google Kubernetes Engine | [gke.md](gke.md): the install, step by step, and what was verified there |
| on Amazon EKS | [eks.md](eks.md): the install, step by step, and what was verified there |
| asking what a packet would meet, and which policy decides | [explain.md](explain.md) and [simulate.md](simulate.md) |
| watching it | [observability.md](observability.md): metrics, drops with the pods named, flow records |
| finding out what is wrong | [troubleshooting-kubernetes.md](troubleshooting-kubernetes.md): symptom to command, `kubectl f sysdump` |
| giving LoadBalancers their addresses, without MetalLB | [loadbalancer.md](loadbalancer.md) |
| running an Ingress controller or a Gateway | [ingress.md](ingress.md): ingress-nginx and Envoy Gateway on f, the client's address, NetworkPolicy around the controller, a rate limit and a ban in front of it |
| asking whether it passes the upstream suites | [conformance.md](conformance.md) |
| asking how it works inside | [kubernetes-internals.md](kubernetes-internals.md): the design, and the evidence |

## The appliance

| If you are… | Read |
|---|---|
| filtering a server that keeps its own network | [host-firewall.md](host-firewall.md): the release package to your own policy loaded, in ten minutes |
| putting a box on a bench for the first time | [first-hour.md](first-hour.md): one path, box to a testnet that browses |
| putting the software on a board | [install.md](install.md): image or bare Debian, to a box passing traffic |
| wondering *why* it is shaped like this | [concepts.md](concepts.md): ports, interfaces, zones, services, and what the datapath does |
| asking what may depend on what (why a broken service never stops the firewall or another change) | [architecture.md](architecture.md): the datapath and the services around it |
| trying to do one specific thing | [howto/](howto/): recipes, in the words you would use to ask for them |
| blocking a website, or a list of them, for everyone on a network | [howto/filter-by-name.md](howto/filter-by-name.md) |
| keeping such a block when the browser hides the name (Encrypted Client Hello) | [howto/filter-by-name-with-ech.md](howto/filter-by-name-with-ech.md) |
| holding an error code | [reference/error-codes.md](reference/error-codes.md) |
| looking for a command | [reference/cli.md](reference/cli.md), and [reference/fctl.md](reference/fctl.md) for the control-socket tool, [reference/kubectl-f.md](reference/kubectl-f.md) for the kubectl plugin |
| looking for a config key | [reference/system-yaml.md](reference/system-yaml.md) |
| deciding what a change must have gone through before the box applies it (a review, passing tests, a comment, a confirm window) | [reference/change-rules.md](reference/change-rules.md) |
| deciding what a box does at all (no DHCP, no interface configuration, no policy editing) | [reference/features.md](reference/features.md), and the recipe in [howto/turn-off-what-this-box-should-not-do.md](howto/turn-off-what-this-box-should-not-do.md) |
| in trouble | [recovery.md](recovery.md): the ways this has actually gone wrong, and what to do |
| running it in a container | [container.md](container.md) |

## Both

| If you are… | Read |
|---|---|
| learning to write policy | [fwl/](fwl/README.md): a progression from `allow`/`drop` to NAT and helpers |
| asking how fast it is | [performance.md](performance.md): the firewall on a bench rig, and the CNI against GKE's own and Cilium |
| building it, running it from a checkout, or running the tests | [building.md](building.md) |

## The FWL language

[fwl/](fwl/README.md) is the learning path: ten steps, each one a policy you can paste and run, each building on the last, ending with testing a policy before the box runs it.

The specifications are the reference, and stay the authority on meaning: [FWL_V01_SPEC.md](FWL_V01_SPEC.md), [FWL_V02_SPEC.md](FWL_V02_SPEC.md), [FWL_V04_SPEC.md](FWL_V04_SPEC.md). The learning path links into them rather than restating them; where the two disagree the spec wins and the guide is a bug.

## Other documents

- [IPV6_STANCE.md](IPV6_STANCE.md): what `off`, `ra` and `full` mean per zone, and why `full` is refused today.
- [PKT_V01_SPEC.md](PKT_V01_SPEC.md), [PKT_V02_SPEC.md](PKT_V02_SPEC.md): the `.pkt` test-case format the [three oracles](glossary.md#the-three-oracles) run.
- `RELEASE_v<version>.md`: each release's notes; [CHANGELOG.md](../CHANGELOG.md) has the short list across releases.

## Working on f

Not user documentation: how the project itself is developed.

- [CONTRIBUTING.md](../CONTRIBUTING.md): building, the tests (and which need root or kind), style, and submitting a change or a bug report.
- [GOVERNANCE.md](../GOVERNANCE.md): who decides, how, and how releases are made; and the [code of conduct](../CODE_OF_CONDUCT.md).
- [F_DEVELOPMENT_METHODOLOGY.md](F_DEVELOPMENT_METHODOLOGY.md): how this codebase is worked on.
- [design/](design/README.md): historical design notes, kept for their reasoning.
- [releasing.md](releasing.md): how a release is made and checked, step by step: the images, the checks on kind (`tests/e2e/release_check.py`), what to write down, the tag.

## The rule these pages are written under

**Every page is walked on a real box before it ships.** Writing the first handbook found five CLI defects; a deployment rehearsal then found thirteen places where it still contradicted reality. A document that lies costs you the trust you needed at the moment something was actually broken, which is worse than having no document at all.

So a page is filled in when the thing it describes works, and not before. Two consequences you will notice:

- [install.md](install.md) was deliberately unwritten until there was an install. Writing it found five more defects, each named on the page where it still shapes a step: a compiler that could not parse after being installed, a daemon that died at exec on a library from somebody's build tree, a dashboard that flapped sixty-seven times while reporting `activating`, an upgrade that stopped in the middle on `ETXTBSY`, and a provisioning run that severed the SSH session making it. Its one remaining unwalked section says so in place.
- Where a how-to says "there is no command for this yet", that is not an omission. It is the finding.

## Known gaps

Recorded here so they are not rediscovered. None of these is a documentation problem; each is a thing that has to be built before its page can honestly exist.

- **The image build is unwalked.** `deploy/image/build_image.py` reads the same manifest as everything else and pre-flights and verifies around the debootstrap, but there is no aarch64 board on this bench, so its chroot steps have never been run. [install.md](install.md#building-an-image) says so in place.
- **`set rule` is a conjunction and nothing more.** It composes `allow`/`drop` guarded by a protocol, a port, a source and a destination, all `and`-ed. An `or`, a rate limit, a helper, a chain, `log`, `count` or a conntrack state needs the language. That is a boundary rather than an unfinished feature: a CLI that could express all of FWL would be FWL with worse syntax.
- **`log` has no sampling and no message.** `log` writes a fixed record to a ring buffer. `log(msg, sampled=N)` is named in the v0.1 spec as deferred and is still deferred.
- **Helpers and the pipeline splitter have no specification section.** Multi-def helpers and the splitter are implemented and tested, and [step 8 of the FWL guide](fwl/08-advanced.md) describes them, but [FWL_V04_SPEC.md](FWL_V04_SPEC.md) has no section of its own for either yet.
