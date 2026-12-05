---
name: Bug report
about: f did something it should not, or did not do what its documentation says
labels: bug
---

<!-- A security problem? Do not open a public issue: report it privately, https://github.com/einheitdev/f/security/advisories/new -->

**What happened**

What you did, what you expected, and what happened instead. The exact commands and their output help most.

**Version**

<!-- Kubernetes: `kubectl f --version` and the image tag. Firewall: `einheit-f show version`. -->

**How f is installed**

<!-- The CNI: kind, GKE, EKS or other; `kubectl f install` or Helm. Or the firewall: the .deb, an image, or from source. Kernel: `uname -r`. -->

**On Kubernetes: `kubectl f status`**

```
paste the output here
```

Please attach the file `kubectl f sysdump` writes. It reads no Secret, but it holds your cluster's names, addresses and policies: look through it before you attach it (https://github.com/einheitdev/f/blob/master/docs/troubleshooting-kubernetes.md#asking-for-help-kubectl-f-sysdump).

**On a firewall: the policy and the log**

The policy, or the smallest one that shows the problem, and `journalctl -u fd` from around the time. A `.pkt` case with the wrong verdict is the most useful report of all.
