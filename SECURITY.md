# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: on [einheitdev/f](https://github.com/einheitdev/f), open the **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/einheitdev/f/security/advisories/new)). Do not open a public issue for a vulnerability.

A useful report says which version you run (`kubectl f --version`, or the image tag), how f is installed (Kubernetes CNI or appliance), what you observed, and how to reproduce it. A policy, a manifest or a packet capture that shows it is ideal.

You will get an acknowledgement within a few days. Fixes are released as a new version, and the release notes say plainly what was wrong, who was affected and what to do, as [0.12.0's](docs/RELEASE_v0.12.0.md) did.

## Supported versions

Security fixes go into the next release. Only the latest release is supported; upgrade to it to get a fix. Support is best effort: f is pre-1.0, and fixes are not backported to older minor releases ([docs/kubernetes.md § Compatibility and support](docs/kubernetes.md#compatibility-and-support)).

## Security posture

What f runs privileged on each node and why, its capabilities, host paths and RBAC, the network port it opens, and what is and is not signed: [docs/security.md](docs/security.md).
