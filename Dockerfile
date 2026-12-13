# syntax=docker/dockerfile:1
#
# f as OCI images. Two targets from one build:
#
#   runtime   (the default) fwd, fctl, f-confd, f-sysconf, einheit-f,
#             einheit-f-ui and f-l7 under tini. No compiler: this is the
#             image
#             that runs privileged, and several hundred MB of clang
#             have no business in it (RELEASE_GAP_MAP I-B3).
#   compiler  fwl, clang and the BPF headers, unprivileged. It writes
#             bundles into /var/lib/f/compiled, which fd loads. It also
#             carries f-agent, the Kubernetes node agent, because the
#             agent compiles: it is the compiler sidecar of I-B3.
#             f-cni, the CNI plugin, is in the runtime image, from which
#             an init container copies it onto the node.
#
#   docker build -t f:dev .
#   docker build -t f-compiler:dev --target compiler .
#
# docs/container.md covers privileges, volumes, and what does not work
# in a container yet. ci/build.py image builds both.
#
# The frameworks: with no build context for them, the builder fetches
# the commits pinned in cmake/frameworks.cmake, as the release preset
# does anywhere else. To build against local checkouts instead (or
# against a pin not yet pushed), name them as build contexts:
#
#   docker build --build-context cli-src=../cli \
#                --build-context ui-src=../ui .
#
# The base is pinned by digest (Debian 13.8, 2026-11-23); bump it with
# the date.
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# Empty unless overridden with --build-context. A stage, not an image
# name, so that leaving it out is not a pull of an image called
# "cli-src".
FROM scratch AS cli-src
FROM scratch AS ui-src

# ---------------------------------------------------------------------
FROM ${BASE} AS builder
# The same list docs/install.md and the CI workflows install from.
COPY ci/build-deps.txt /tmp/build-deps.txt
RUN apt-get update \
 && grep -v '^#' /tmp/build-deps.txt | xargs \
      apt-get install -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

COPY --from=cli-src . /src/cli
COPY --from=ui-src . /src/ui
COPY . /src/f

# A build context has no .git (.dockerignore), so the commits are
# passed in. Empty means "unknown", which is what the binary then says.
ARG F_GIT_SHA=""
ARG F_CLI_GIT_SHA=""
ARG F_UI_GIT_SHA=""

RUN set -e; \
    fw=""; \
    if [ -f /src/cli/CMakeLists.txt ]; then fw="$fw -DF_CLI_DIR=/src/cli"; fi; \
    if [ -f /src/ui/CMakeLists.txt ]; then fw="$fw -DF_UI_DIR=/src/ui"; fi; \
    cmake --preset release -S /src/f -B /build $fw \
      -DF_GIT_SHA="${F_GIT_SHA}" \
      -DF_CLI_GIT_SHA="${F_CLI_GIT_SHA}" \
      -DF_UI_GIT_SHA="${F_UI_GIT_SHA}"; \
    cmake --build /build; \
    for c in core cli console appliance kubernetes; do \
      DESTDIR=/out cmake --install /build --component $c; \
    done

# ---------------------------------------------------------------------
# The reference `loopback` CNI plugin, which the container runtime runs
# for every pod's `lo`. Nodes normally have it from their distribution
# or their first CNI; a node whose only CNI was f's has none -- an EKS
# node without the VPC CNI, whose /opt/cni/bin that CNI fills -- and no
# pod starts there. The runtime image carries it for install-cni to put
# in place where it is missing (deploy/k8s/f-cni.yaml), and nothing
# else of the package.
FROM ${BASE} AS cni-plugins
RUN apt-get update \
 && apt-get install -y --no-install-recommends containernetworking-plugins \
 && rm -rf /var/lib/apt/lists/* \
 && CNI_COMMAND=VERSION /usr/lib/cni/loopback </dev/null

# ---------------------------------------------------------------------
FROM ${BASE} AS compiler
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 python3-lark python3-click python3-yaml \
      clang llvm libbpf-dev tini iproute2 wireguard-tools \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/usr/bin/fwl /out/usr/bin/f-agent \
     /out/usr/bin/kubectl-f /usr/bin/
COPY --from=builder /out/usr/lib/f/python /usr/lib/f/python
VOLUME ["/etc/f", "/var/lib/f"]
# `fwl version` imports the grammar, lark and click: an image whose
# compiler cannot start fails here rather than in a pod. The agent's
# --help imports every module of it. `wg` configures the WireGuard
# device of `encryption: wireguard` (f_agent/wireguard.py); the kernel
# module is the node's. kubectl-f, the cluster CLI, ships here too
# (it needs a kubectl beside it to reach a cluster).
RUN fwl version && f-agent --help >/dev/null && wg --version >/dev/null \
 && kubectl-f --version
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/bin/fwl"]
CMD ["--help"]

# ---------------------------------------------------------------------
FROM ${BASE} AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libbpf1 libzmq5 libyaml-cpp0.8 libsodium23 libssl3t64 tini \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/usr/bin/fwd /out/usr/bin/fctl \
     /out/usr/bin/f-confd /out/usr/bin/f-sysconf \
     /out/usr/bin/einheit-f /out/usr/bin/einheit-f-ui \
     /out/usr/bin/f-cni /out/usr/bin/f-l7 /usr/bin/
COPY --from=cni-plugins /usr/lib/cni/loopback /usr/lib/f/cni/loopback
COPY --from=builder /out/usr/share/f /usr/share/f
COPY --from=builder /out/usr/share/einheit-ui /usr/share/einheit-ui
# f-l7's group: fwd gives /run/f/l7.sock to fd.yaml's `l7.group`, by
# name, and the f-l7 container runs as this group's number with no
# capability (deploy/k8s/f-cni.yaml's `l7` container, the chart's
# l7.enabled). The number is fixed so the two containers agree on it.
RUN groupadd --system --gid 65532 f-l7 \
 && mkdir -p /etc/f /var/lib/f/compiled /run/f \
 && fctl --help >/dev/null && einheit-f --help >/dev/null \
 && f-l7 --help >/dev/null \
 && CNI_COMMAND=VERSION f-cni </dev/null >/dev/null

# The three directories f writes (include/f/paths.h). The host's bpffs
# is the fourth mount, at /sys/fs/bpf, and it is not declared here:
# a VOLUME there would be an anonymous volume, which is exactly the
# container-private bpffs fd must not pin into.
VOLUME ["/etc/f", "/var/lib/f", "/run/f"]

# fctl health: 0 armed, 1 up and not filtering, 2 unreachable. The
# control socket is served from fd's main loop, so an answer proves the
# loop is alive, not just the process.
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=3 \
  CMD ["/usr/bin/fctl", "health"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/bin/fwd", "run"]
