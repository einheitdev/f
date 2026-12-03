# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`f` is an eBPF/XDP firewall with a userspace daemon, REST API, web dashboard, and a custom firewall language compiler (FWL).

## Build Commands

```bash
# Configure + build (development; ../cli and ../ui if present, else the pins)
cmake --preset default && cmake --build --preset default

# What ships: pinned frameworks, no tests, prefix /usr; then the .deb
cmake --preset release && cmake --build --preset release
cpack --config build-release/CPackConfig.cmake -B build-release/pkg

# What CI runs (test, package, deb-smoke, image), locally
ci/build.py all

# Configure + build (debug)
cmake --preset debug && cmake --build --preset debug

# Run all tests
ctest --preset default

# Run a single C++ test binary
./build/tests/test_types

# Run a single GoogleTest case
./build/tests/test_types --gtest_filter='TypesTest.ConnKey*'

# FWL compiler (Python)
cd fwl && pip install -e ".[dev]"
fwl compile <source.fw> -o <output.bpf.c>
pytest tests/              # FWL unit tests
flake8 fwl/                # FWL lint
```

Build dependencies: `ci/build-deps.txt` (Debian packages, one per line; the Dockerfile and CI read it). Fetched by CMake: spdlog, Crow, nlohmann_json, CLI11 (`cmake/deps.cmake`), GoogleTest only when `F_BUILD_TESTS` is on, and einheit-cli / einheit-ui at the commits pinned in `cmake/frameworks.cmake:27-28` unless `F_CLI_DIR`/`F_UI_DIR` or the `../cli`/`../ui` siblings are used. Bump a pin in the same commit as the f change that needs it. The release version is `VERSION`; CMake and fwl (`fwl/fwl/VERSION` is a link) both read it.

## Lint

C++ uses `.clang-format` (Google style, 80-col) and `.clang-tidy` for static analysis. Python (FWL) uses flake8.

## Architecture

**There is one datapath: the compiled bundle.** `fwl compile --bundle` emits one `<zone>.bpf.o` per `@xdp` block plus a `manifest.json`; `fd` loads `<bundle-dir>/current` and attaches each program to its zone's interfaces. A second, v0.1 single-program datapath (`bpf/fw.bpf.c`, `libf-api`, `f-api`, the `rules_a`/`counters`/`config` maps, the ring-buffer slow path, opcodes 1/2/6/7/8) sat beside it until `f-appliance` removed it — see `include/f/bpf_loader.h` for what its fallback did on a real box. **Nothing is loaded when no bundle is staged: `fd` refuses to start.**

- **libf-engine** — bundle lifecycle, ZMQ control socket, map operations. The only library the daemons share.

Executables:

- **fd** — the daemon: loads and attaches the bundle, serves the ZMQ control socket, runs conntrack/NAT GC and the source watcher
- **fctl** — minimal control client (status, stop); what you have left when the CLI is what is broken
- **einheit-f** — the operator CLI; **einheit-f-ui** — the dashboard, which reads everything from `fd` over the control socket
- **f-confd** — commit-confirmed revert timer; **f-sysconf** — `system.yaml` to networkd/dnsmasq/chrony

### Key design patterns

**Control protocol**: ZMQ REQ/REP at `ipc:///run/f/control.sock`. A request is `[1B Cmd][payload]`, the reply is JSON — see `include/f/protocol.h`, which also records which opcode numbers are retired and why they must not be reused.

**Runtime tables**: `fd` is the one writer of a `writable = true` table (opcodes from `include/f/protocol.h:103`, the write path from `src/tables.cc:1084`, the batch at `src/tables.cc:1193`). Every write goes to the table's `source` file before the map (`src/tables.cc:443`), so the file stays authoritative and reload/restart/reboot need no journal; `src/bpf_loader.cc:1208` keeps a pin from being adopted by a different table when ids shift. `tests/system/test_runtime_tables.py` is the end-to-end check (root, netns).

**Identities and exact keys**: one entry codec per kind in C++ (`src/tables.cc:721`) and one in Python for every oracle (`fwl/fwl/table_entries.py`); keep them saying the same thing. `ident(f, t)` is a `Comparison` with `lookup` set (`fwl/fwl/ast.py`), type-checked at `fwl/fwl/analyzer.py:2635`, emitted at `fwl/fwl/emitter.py:3328` over the maps from `fwl/fwl/emitter.py:4400`, and interpreted at `fwl/fwl/interpreter.py:2192`. A miss is `ast.IDENT_MISS` (0, world) in both oracles, and no entry may map to it. A changed identity is an in-place update everywhere (`src/bpf_loader.cc:602` for the load-time sync). `fwl/tests/corpus/29_identities` and `tests/system/test_identity_tables.py` are the checks.

**Endpoints and the tc target (IV-A4)**: `endpoints <zone>` names no interfaces; its `@tc_ingress` / `@tc_egress` blocks compile to ONE `sched_cls` program per hook, which `fd` attaches at runtime to as many interfaces as it is told to (`docs/FWL_V04_SPEC.md` § Endpoints). Hook checks at `fwl/fwl/analyzer.py:475` and `fwl/fwl/analyzer.py:748`. The emitter writes XDP C and retargets it for tc at `fwl/fwl/emitter.py:1013` (`Target` at `fwl/fwl/emitter.py:945`); keep everything a tc object needs out of XDP output -- the XDP C of the corpus was byte-identical when this landed. `pkt.endpoint` is a `Comparison` whose `lookup` is an `ast.EndpointRef`, read from `fwl_endpoints` (`fwl/fwl/emitter.py:1088`) and interpreted at `fwl/fwl/interpreter.py:2205`. The BPF oracle runs tc objects as `sched_cls` and keys the identity at loopback's ifindex (`fwl/fwl/bpf_runner.py:578`, `fwl/fwl/bpf_runner.py:828`). Daemon side: opcodes at `include/f/protocol.h:142`, the loader at `src/bpf_loader.cc:2153`, attach / rebind at `src/endpoints.cc:416` and `src/endpoints.cc:600`, the incumbent rule at `src/endpoints.cc:199`, stop at `src/endpoints.cc:659`. Checks: `fwl/tests/corpus/30_tc`, `fwl/tests/unit/test_tc_target.py` (vacuity), `tests/test_endpoints.cc`, and `tests/system/test_endpoints.py` (root, netns, both tcx and clsact).

**Forwarding to endpoints (IV-A3)**: `redirect to <endpoints zone>` in `@tc_ingress` admits like `allow` and delivers to the local pod owning the destination address, else the stack (`docs/FWL_V04_SPEC.md` § Forwarding to endpoints). Where it may be written: `fwl/fwl/analyzer.py:588`; the destination's hooks are stamped on `EndpointsDecl` at `fwl/fwl/analyzer.py:839`, and decide `bpf_redirect_peer` (no `@tc_egress`) against `bpf_redirect` to the veth's egress (so the destination's policy runs) at `fwl/fwl/emitter.py:1311`; the helper is `fwl/fwl/emitter.py:1215`, maps from `fwl/fwl/emitter.py:1159`, and a tc object's redirects become deliveries at `fwl/fwl/emitter.py:5291`. Uplink → pod (XDP) is refused on purpose: it skips the egress hook and black-holes without NAPI on the pod side. Interpreter model at `fwl/fwl/interpreter.py:2506`; the BPF oracle for an `endpoints:` case is `fwl/fwl/endpoint_oracle.py:85`, which attaches the program in netns and reports which pod received the frame. The map value is `include/f/types.h:200` and `fwl/fwl/endpoint_addrs.py` -- keep them the same 24 bytes. Daemon: addresses go in after the programs (`src/endpoints.cc:795`) and out first on detach (`src/endpoints.cc:832`); rebind at `src/endpoints.cc:906`; loader at `src/bpf_loader.cc:1532`. Checks: `fwl/tests/corpus/31_endpoint_forward`, `fwl/tests/unit/test_endpoint_forward.py` (vacuity), `tests/test_endpoints.cc`, `tests/system/test_endpoint_forward.py` (root, netns, /32 routes deleted).

**f as a Kubernetes CNI (IV-A2)**: `docs/kubernetes.md` is the long form. Three pieces. `f-cni` (`cmd/f_cni.cc`, `src/cni/`): the CNI 1.1 verbs at `src/cni/plugin.cc:170` (ADD), `:244` (DEL), `:266` (CHECK), host-local IPAM in process at `src/cni/ipam.cc:120`, the veth and the pod's `/32` + `169.254.1.1` permanent-neighbour gateway at `src/cni/dataplane.cc:243` and `:295`; static, and it speaks ZMTP to fd itself (`src/cni/zmtp.cc:164`, held against libzmq by `tests/test_cni_zmtp.cc`). `f-agent` (`agent/f_agent/`, Python, stdlib only, runs in the compiler image): informers at `agent/f_agent/kube.py:139`; NetworkPolicy into entries of the policy tables `pol_in` / `pol_eg` (`policy_entries`, `agent/f_agent/translate.py:593`; port ranges as aligned blocks, `:565`), read by the same few rules whatever the policies say, the three check sites (sender egress, destination ingress at the sender, receiver ingress; a Service is translated before all three) in `_SITES` at `agent/f_agent/translate.py:511`; writes and the compile/no-compile split in `sync` at `agent/f_agent/reconcile.py:649`. A compile happens only when the generated text changes (the node's configuration, the address families, Service features, the first/last ipBlock of a family) -- never for a NetworkPolicy; pod churn and policy changes are `table batch` + endpoint relabel. When the NetworkPolicies cannot be put in force (a table batch refused, or a refused text that adds a table) the node keeps what it has and says so: `f_agent_policy_stale`, Events, one ERROR line (`agent/f_agent/stale.py:60`; isolation only shrinks meanwhile, `agent/f_agent/reconcile.py:456`). fd loads the agent's bundle with opcode 28 (`src/reload.cc:509`, `src/engine.cc:403`, `fctl load`). IV-A6's oracle: `agent/f_agent/oracle.py:73` (reference) against `:177` (fwl's interpreter over each node's plan), corpus `agent/tests/corpus/netpol_truth.yaml`. Checks: `tests/test_cni_*.cc`, `agent/tests` (run from `agent/`), `tests/system/test_cni.py` (root, netns, real fd), `tests/e2e/kind_cni.py` (kind, two nodes). Manifest: `deploy/k8s/f-cni.yaml`.

**Policy tables (`kind = policy`)**: NetworkPolicy admission as data, `docs/FWL_V04_SPEC.md` § Policy over identities at scale. Entry `<local>/<peer|*>/<proto>[/<port block>]`, codec `fwl/fwl/table_entries.py:212` and fd's `src/tables.cc:872` (same key bytes, pinned by `fwl/tests/unit/test_policy_tables.py` and `tests/test_tables.cc` `PolicyKind`). Read only as `(<identity read>, <identity read>) in <table>` (`ast.PairIn`; grammar `fwl/fwl/grammar.lark:236`, type check `fwl/fwl/analyzer.py:3281`, emitted at `fwl/fwl/emitter.py:8634` with the trie and lookup at `:9869` -- the key is built in the per-CPU `fwl_pair_key`, `:9831`, because a dual-stack pod hook has no stack to spare; an IPv6 table's key likewise in `fwl_v6_key`, `fwl/fwl/emitter.py:9746`, pinned by `fwl/tests/unit/test_v6_key.py`, and the widest dual-stack shapes the agent writes held to the verifier's 512 bytes by `agent/tests/test_stack_budget.py` -- interpreted at `fwl/fwl/interpreter.py:2669`, covered by `fwl/fwl/table_entries.py:292`). Every walker over conditions must descend into `PairIn.reads`: they are identity reads like `ident()`'s left side. Every `ctx->ifindex` / `ctx->mark` a rule reads goes through `fwl_ctx_ifindex` / `fwl_ctx_mark` (`fwl/fwl/emitter.py:1473`): a plain read in a long chain lets clang derive a ctx pointer the verifier refuses. Checks: `fwl/tests/corpus/45_policy_tables`, `fwl/tests/unit/test_policy_tables.py` (vacuity, the ctx regression), `agent/tests/test_policy_scale.py`, `agent/tests/test_stale.py`.

**Verdict provenance and `f-agent explain`**: `docs/explain.md`. The interpreter reports the rule that decided every verdict (`EvalResult.rule` / `decided_by`) and, given `trace=[]`, what the rules read (`fwl/fwl/interpreter.py:678`); `fwl/tests/unit/test_verdict_provenance.py` holds that rule to the BPF object for every single-packet tc corpus case by flipping it to `drop` with drop events on. A drop record carries `policy_id` (first 32 bits of the source's SHA-256, `drop_abi.policy_id`) in v1's pad bytes; `fd` names a rule only when it matches the running bundle (`src/drop_events.cc` `NameDropRecord`, `policy_match`). `agent/f_agent/explain.py`: `Provenance` (`:107`, entries and isolation back to NetworkPolicy rules through `translate.Term.origin`), the walk over every hook (`_route`, `:711`), the local node read exactly from the running bundle and fd's table files (`read_local_view`, `:1036`), other nodes modelled. A `.pkt` sequence step may carry `endpoint_addrs` (`fwl/fwl/runner.py:520`), which is how `agent/tests/test_explain.py` replays every truth-table question through the BPF objects, one sequence per node.

**DNS-observed tables and FQDNPolicy**: `docs/FWL_V04_SPEC.md` § DNS-observed tables and `docs/kubernetes.md` § Egress to DNS names. `observe dns_responses into <t> if <trust>` (grammar `fwl/fwl/grammar.lark:184`, parser `fwl/fwl/parser.py:916`; tables `_dns_table` `:261`, `_fqdn_table` `:328`) is a non-terminal action allowed only in an endpoints zone's `@tc_egress` and only with a condition (`fwl/fwl/analyzer.py:763`, `:3211`); `ident(<addr>, <dns table>)` reads it in either tc hook (`:3417`, `dns_reads` `:752`). `kind = fqdn` is a fed LPM trie keyed by the name written backwards (`fwl/fwl/table_entries.py:343`, `fd`'s `src/tables.cc:957` -- the same bytes); `kind = dns` is learned, an LRU hash `fwl_dnl_<digest>` (`MapNames.learned_map`, `fwl/fwl/emitter.py:1220`) keyed (ifindex, family, address). The emitted parse is `_DNS_OBSERVE_TEMPLATE` (`fwl/fwl/emitter.py:9943`): every loop-carried value in the per-CPU `fwl_dns_scratch` and read back through `FWL_DNS_FRESH` after the loop, so the verifier walks the rest once -- keep it that way, and keep keys off the stack (the pods' `@tc_ingress` is at 512). The interpreter's reference parse is `fwl/fwl/dns_model.py`, its state `DnsLearned` (`fwl/fwl/interpreter.py:2616`) kept in `table_data` with its own clock moved by a step's `advance`. A sequence seeds and writes the tables of every block it runs (`runner._merged_table_map_ops`). Agent: `agent/f_agent/fqdn.py` (`covers` `:104` -- a pod allowed a pattern is admitted for every class the pattern covers), `_fqdn_tables` `agent/f_agent/translate.py:1047`; the text changes only with the first / last FQDNPolicy. Checks: `fwl/tests/corpus/47_dns_observe`, `fwl/tests/unit/test_dns_observe.py` (vacuity), `tests/test_tables.cc` (`FqdnKind`), `agent/tests/test_fqdn.py` (the agent's text through all three oracles), `agent/tests/test_stack_budget.py`, `tests/system/test_fqdn_observe.py` (root, netns, a real DNS server), `tests/e2e/kind_fqdn.py` (kind, dual-stack).

**CNI robustness**: per-endpoint anti-spoofing is the `@tc_ingress` source check, on by default per endpoints zone (`endpoints pods { source_check = off }`, parsed at `fwl/fwl/parser.py:410`), an implied ingress block for a zone without one (`fwl/fwl/analyzer.py` `_imply_source_checks`), the C in `fwl/fwl/emitter.py` `_EP_GUARD_HELPERS`, the model in `fwl/fwl/interpreter.py` `check_endpoint_source`; `.pkt` keys `endpoint_addrs` / `sender` / `spoof_stats`; corpus `fwl/tests/corpus/32_endpoint_source`, vacuity `fwl/tests/unit/test_endpoint_source.py`. "Armed" counts endpoint programs as well as XDP interfaces (`include/f/engine.h` `JudgeArming`), so an endpoints-only bundle loads (`src/bpf_loader.cc` `endpoints_only`). `fd.yaml` `on_stop: keep` leaves the datapath for the next start (`src/engine.cc` `EngineStop`), overridden by f-agent's uninstall marker (`agent/f_agent/uninstall.py`). RTNETLINK link deletions drop vanished endpoints (`include/f/link_watch.h`, `src/engine.cc` `ServiceLinkEvents`). Check: `tests/system/test_endpoint_robust.py` (root, netns).

**Services (ClusterIP, NodePort to local backends)**: `docs/FWL_V04_SPEC.md` § Services and `docs/kubernetes.md` § Services. `endpoints pods { services = <table> }` names a `kind = service` frontend table whose `backends =` is a `kind = backend` table (parser `_table_service_attrs`, analyzer `_bind_services`). The @tc_ingress object calls `fwl_svc_xlate` before the prelude (`fwl/fwl/emitter.py:1965` `SVC_XLATE_CALL`, templates from `_emit_services` at `fwl/fwl/emitter.py:1982`); every pass of the @tc_egress object returns through `fwl_svc_out` (`fwl/fwl/emitter.py:2011`). Selection is one definition, `fwl/fwl/service_lb.py:100` (rendezvous-filled slots: removing backend N moves only N's flows), mirrored in C++ at `src/services.cc` and held to the same golden vectors; fd derives `fwl_svclb_<id>` at load (`src/bpf_loader.cc:1505`) and from the backend table's `on_change` hook (`src/tables.cc:1266`). Interpreter model at `fwl/fwl/interpreter.py:2770` and `:2832`. Agent: `agent/f_agent/services.py:113`, backends-before-frontends order at `agent/f_agent/reconcile.py:131`. Checks: `fwl/tests/corpus/33_services`, `fwl/tests/unit/test_services.py` (property + vacuity), `tests/test_services.cc`, `agent/tests/test_services.py`, `tests/system/test_services.py` (root, netns), `tests/e2e/kind_services.py` (kind, `kubeProxyMode: none`). ClientIP affinity's `timeoutSeconds`: a frontend table's `affinity = <table>` (`kind = affinity`, number -> seconds), the per-client state `fwl_svc_aff` / `fwl_svc6_aff` (FLOW) chosen through `fwl_svc_choose` (`_SVC_AFF_HELPERS` in `fwl/fwl/emitter.py`, shared by the tc and socket objects), modelled once in `fwl/fwl/service_lb.py` `affine_select`; the oracles have no clock, so a sequence step's `advance` ages the entries (`bpf_runner.age_map`). Checks: `fwl/tests/corpus/41_affinity` (`.pkt` and `.sock`), `fwl/tests/unit/test_affinity.py`, `agent/tests/test_affinity.py`, checks 27-28 of `tests/system/test_services.py`, check 9 of `tests/e2e/kind_services.py`. Reverse-entry lifetimes and a tuple changing hands (a direct flow on a Service flow's 4-tuple): `fwl_svc_life` / `fwl_svc6_life` (FLOW) beside the reverse maps, `fwl_svc_direct` at `fwl/fwl/emitter.py:2602`, the helpers in `_SVC_HELPERS_TEMPLATE` (`fwl/fwl/emitter.py:2356`), modelled in `fwl/fwl/service_lb.py` `Rev` / `rev_lifetime` and `fwl/fwl/interpreter.py:3427`; a `.pkt` sequence step's `hook:` runs the zone's other object on the shared maps (`fwl/fwl/runner.py` `_shared_maps`). Checks: `fwl/tests/corpus/45_tuple_reuse`, `fwl/tests/unit/test_tuple_reuse.py`, `tests/system/test_service_tuple_reuse.py` (root, netns).

**Socket-level Services (the node's own sockets)**: `docs/FWL_V04_SPEC.md` § The node's own sockets and `docs/kubernetes.md` § Services. `endpoints pods { services = services sockets = host }` (parser `fwl/fwl/parser.py:524`, analyzer `_bind_sockets` at `fwl/fwl/analyzer.py:969`, `socket_zone` at `:1006`) adds one object per bundle, `fwl_sock.bpf.c` (`SOCK_SOURCE`, `fwl/fwl/emitter.py:2160`; templates to `:2235`; `emit_socket_object` at `:2394`, put in the bundle at `:7709`; manifest `sockets` from `fwl/fwl/cli.py:467`): cgroup connect4/sendmsg4 rewrite a frontend to a backend, recvmsg4/getpeername4 give it back, only in the namespace whose cookie fd wrote into `fwl_sock_cfg`. The selection is ONE template both objects include (`_SVC_SELECT_TEMPLATE`, `fwl/fwl/emitter.py:1816`): keep it shared. fd: loader `src/bpf_loader.cc:1812`, attach/replace/rollback at `src/sockets.cc:191` (no link, BPF_F_ALLOW_MULTI, BPF_F_REPLACE; a foreign program refuses), detach `:272`, status `:294`; called at cold boot `src/engine.cc:1231` (fatal), reload `src/reload.cc:344` (logged), stop `src/engine.cc:1740`; fd.yaml `sockets.cgroup`. Agent: `sockets = host` at `agent/f_agent/translate.py:495`; the API through its ClusterIP with `api-host` as seed and fallback (`agent/f_agent/agent.py:368`, `:385`, `agent/f_agent/services.py:143`). Oracle: BPF_PROG_TEST_RUN cannot run sock_addr, so `fwl/fwl/sock_oracle.py` makes real system calls from a worker in a cgroup it creates and removes, against the model `fwl/fwl/socklb.py:165` (`run_case` at `:406`). Checks: `fwl/tests/corpus/36_socklb` (`.sock` cases), `fwl/tests/unit/test_socklb.py` (vacuity, both paths), `tests/test_sockets.cc`, `agent/tests/test_socklb.py`, `tests/system/test_socklb.py` (root, a cgroup of its own), `tests/e2e/kind_socklb.py` (kind, `kubeProxyMode: none`, `--routing native|tunnel`).

**Masquerade and SNAT to a remote backend (the uplink zone)**: `docs/FWL_V04_SPEC.md` § Masquerade and `docs/kubernetes.md` § Leaving the cluster. `endpoints uplink { ... masquerade = <cidr4 set> snat_remote = on }` (analyzer `_bind_masquerade` at `fwl/fwl/analyzer.py:934`, `nat_zone` at `:988`). Emitter: the decls and helpers from `fwl/fwl/emitter.py:2079` (`_MASQ_DECL`), `:2102` (claim on 61440-65535 with the XDP NAT's hash, the conntrack anchor, the FIB send), the ingress reverse `:2367` (called before the Services translation), the egress masquerade `:2419` (every egress pass goes through `fwl_zone_out`: Services reverse, then masquerade), the remote send `:2444` (every ingress pass of a `snat_remote` zone; the Services translation marks a remote backend in `ctx->cb[0]`), wired at `:6484`. Shares `fwl_nat`, its tally and fd's collector with the XDP NAT; the zone's address is slot 0 of `fwl_nat_cfg_<object>`, named in the manifest (`endpoints.nat`), written by fd from the endpoint attached to the zone (`src/endpoints.cc:586`, loader `src/bpf_loader.cc:1623`). Interpreter `fwl/fwl/interpreter.py:541` and `:2989`-`:3101` (the oracles' FIB has no route: every send is `no_route`); the BPF oracle runs a tc object that asks the FIB in a private netns (`fwl/fwl/bpf_runner.py:349`). Agent: the `cluster` table `agent/f_agent/translate.py:529`, the uplink with its address `agent/f_agent/agent.py:156`, `externalTrafficPolicy` in `agent/f_agent/services.py`. Checks: `fwl/tests/corpus/34_masquerade`, `fwl/tests/unit/test_masquerade.py` (vacuity, BPF round trip, a real FIB in a netns), `tests/test_endpoints.cc` (`ZoneAddressTest`), `agent/tests/test_masquerade.py`, `tests/system/test_masquerade.py` (root, two nodes and an internet), `tests/e2e/kind_masq.py` (kind).

**IP fragments through the translations**: `docs/FWL_V04_SPEC.md` § IP fragments. Every parse of the Services translation, its reverse and the masquerade reads the transport header through `fwl_frag4` / `fwl_frag6` (`_FRAG_HELPERS`, `fwl/fwl/emitter.py:1917`), which remember a first fragment's four transport bytes in `fwl_frag` (SHARED, POLICY: `fwl/fwl/emitter.py:796`) under (addresses, identification, protocol) and give them to the later fragments; the rewrite helpers take the transport header's offset, 0 for a later fragment (addresses only). Declared in an object only with Services or a masquerade (`fwl/fwl/emitter.py:9778`), so every other object is byte-identical. Model: `frag_view` / `frag_result` at `fwl/fwl/interpreter.py:3090` and `:3143`, threaded through `_evaluate_ingress` / `_evaluate_egress`. Builders take `frag_id`, `frag_offset`, `more_fragments` (`fwl/fwl/pkt.py:1199`, decoded at `:1235`); the BPF oracle checks a first fragment's checksum and a later one's untouched payload (`fwl/fwl/runner.py:1807`). Checks: `fwl/tests/corpus/43_fragments`, `fwl/tests/unit/test_fragments.py` (vacuity).

**Encapsulation and cluster-wide identities**: `docs/FWL_V04_SPEC.md` § Encapsulation and `docs/kubernetes.md` § Routing between nodes. `endpoints overlay { tunnel = nodes }` on a collect_md VXLAN device, the node map a `cidr4` table with `value = ipv4` (parser `_table_value`, analyzer `_bind_tunnel` at `fwl/fwl/analyzer.py:968`, `tunnel_zone` at `:1027`). Emitter: the stamp (skb mark) at `fwl/fwl/emitter.py:2575`, the key behind every egress pass at `:2635`, decapsulation before the ingress rules at `:2682`, wired at `:6726`; `ident(pkt.src_ip, t, tunnel)` is `Comparison.carried` (`fwl/fwl/emitter.py:5012`, `carried_reads` at `fwl/fwl/analyzer.py:767`). Interpreter `fwl/fwl/interpreter.py:3215` (decapsulate), `:3238` (encapsulate). BPF_PROG_TEST_RUN has no tunnel key, so a tunnel zone's case runs on a real VXLAN device in netns (`fwl/fwl/tunnel_oracle.py`); a stamp read runs with the mark in `ctx_in` (`bpf_runner.bpf_prog_test_run_mark`). fd: `TableSpec.addr_value` (`src/tables.cc:708`). Agent: pod identities in the ConfigMap `kube-system/f-identities` by compare-and-swap (`agent/f_agent/identity.py:171`, store `:127`); the node map `agent/f_agent/translate.py:600`; the receiver's carried read `agent/f_agent/translate.py:417`; the device and its routes `agent/f_agent/node.py:147`, `:92`, made by `agent/f_agent/agent.py:197`. Checks: `fwl/tests/corpus/35_encap`, `fwl/tests/unit/test_encap.py` (vacuity), `tests/test_identity_tables.cc`, `agent/tests/test_encap.py`, `agent/tests/test_oracle.py` (truth tables through the tunnel), `tests/system/test_encap.py` (root, two nodes with no shared L2), `tests/e2e/kind_encap.py` (kind, `routing: tunnel`). IPv6 inside the IPv4 tunnel: `tunnel6 = nodes6` (a `cidr6` node map, `value = ipv4`; analyzer `fwl/fwl/analyzer.py:1138`, emitter `fwl/fwl/emitter.py:5379`, interpreter `fwl/fwl/interpreter.py:4059`), the agent's `nodes6` at `agent/f_agent/translate.py` `node_map6`; checks `fwl/tests/corpus/44_encap6`, `fwl/tests/unit/test_encap6.py`, `agent/tests/test_tunnel6.py`.

**IPv6-only clusters**: `translate.ipv6_only` / `dual_stack` in `agent/f_agent/translate.py` (the two-family policy, IPv4 tables empty; pods keyed by `model.Pod.address`); f-cni's IPv6-only range set in `src/cni/spec.cc` `ParseRanges` and the optional IPv4 in `src/cni/plugin.cc` ADD; the IPv6 `kubernetes` seed in `agent/f_agent/services.py` `seed_api`. Checks: `agent/tests/test_ipv6only.py`, `tests/test_cni_spec.cc`, `tests/test_cni_plugin.cc`, check 8 of `tests/system/test_cni.py`, `tests/e2e/kind_conformance.py --ipv6-only`.

**Amazon EKS** (`docs/eks.md`): a node without a podCIDR gets one from `pod-cidr-pool`, claimed in the ConfigMap `kube-system/f-pod-cidrs` by compare-and-swap and patched onto the node (`agent/f_agent/podcidr.py:74`, `ensure` at `:88`, asked each pass at `agent/f_agent/agent.py:172`); `api-host` may be a name, resolved by the node's resolver (`agent/f_agent/agent.py:636`, the seed at `:657`; the DaemonSet's `dnsPolicy: Default`); install-cni puts the runtime image's `loopback` plugin (`Dockerfile`, stage `cni-plugins`) in place where the node has none. Checks: `agent/tests/test_podcidr.py`, `agent/tests/test_socklb.py`.

**Component pattern**: Stateful subsystems (IfaceMgr, ConntrackMgr, NatMgr, RouteMgr, EgressMgr) inherit `Component` with uniform `GetState()`/`SetState()` JSON interface. Each reports what it read from the kernel, never what the model implies.

**Shared types**: `include/f/types.h` holds the structs the daemon reads the emitter's maps through. A layout change there is a compiler/daemon disagreement; `tests/test_types.cc` pins the offsets.

**Error handling**: `std::expected<T, Error<E>>` throughout — no exceptions on control paths.

### FWL Compiler (fwl/)

Python 3.11+ compiler: Lark grammar parser -> typed AST -> BPF C emitter, with an AST interpreter as an independent oracle. `fwl/README.md` covers the internals.

**Two tiers, not three.** Tier 1 is a declarative rule sequence; Tier 2 is a `def` body with locals and control flow. A zone is one or the other, never both. **Tier 3 raw-C `inline_c` does not exist and is excluded by design** — `doc/fwl.md` (April, superseded) still describes it, and `f.planning/DATA_SOURCES.md` records why it is not coming.

Four things that are easy to break:

- **Map scope and lifetime are orthogonal.** Scope: may two zones share this map? Lifetime: may a previous compilation's contents be inherited? The emitter refuses to emit a map nobody classified, because silence used to mean "share it" — that is how a per-zone map got pinned under a bundle-global name three separate times. Extend `_MAP_KINDS`; do not infer from a name.
- **The pipeline splitter** may cut a program into a tail-call chain to fit the verifier budget. The interpreter models the un-split program, so behaviour must not depend on where the cut lands.
- **Call-index assignment has one implementation**, in `analyzer.py` (`rate_limit_calls_tier2`, and the geoip equivalent). The emitter, `.pkt` loader and BPF runner all key off that numbering. A second traversal puts seeded state in the wrong bucket, which fails by *passing*.
- **The interpreter writes state, it does not only read it.** Buckets and conntrack entries are updated per packet, mirroring the emitted program. An oracle that only reads cannot notice that a counter never climbed — which is exactly how Tier 2 `rate_limit` stayed a constant false in both oracles until a hardware soak found it.

### Web UI

`adapters/ui/` is the firewall adapter for the sibling `einheit-ui` framework, built as `einheit-f-ui`. Templates in `adapters/ui/templates/fw/`; every page reads `fd` over the control socket and **the UI opens no BPF map** — the pages that did opened v0.1 names no bundle pins and were blank on every box ever deployed. Seven pages: dashboard, interfaces, policy, counters, zones, NAT, conntrack.

The judgement each page makes about fd's answer lives in `adapters/ui/src/views.cc` (`CountersView`, `PolicyView`, `PolicyFeatures`, `CountersSummary`), not inside the Crow handlers, because a decision inside a handler is not reachable from a test — `tests/test_ui_views.cc` covers the view models and `tests/test_ui_pages.cc` renders the real templates, since a view model that keeps the four counter-availability states apart and a template that draws all four as one blank row is still a blank screen.

## Testing philosophy

`docs/F_DEVELOPMENT_METHODOLOGY.md` is the long form. The short version, plus what it learned the hard way:

Every FWL construct is verified against three oracles — spec, AST interpreter, live BPF via `BPF_PROG_TEST_RUN`. A case passes only when all three agree.

**Agreement is weaker evidence than it looks.** Until 2026-08-19 a Tier 2 `rate_limit(...)` emitted a constant false and the interpreter modelled it identically. Both wrong in the same direction, so every differential test agreed with itself and passed; no corpus case combined `def` with `rate_limit` at all. A 96 h hardware soak found it. When adding a construct, ask what case would exist only if the feature were genuinely absent, and write that one.

**Sequences beat single packets for anything stateful.** One packet cannot tell a limiter from a lookup — it only proves the seeded value was read. The `*_lifecycle` corpus groups exist for this.

**The BPF oracle skips silently without root** and is the only one that catches a verifier rejection or a map-layout mismatch. A green corpus run unprivileged is materially weaker than one with `sudo`.

**Hardware tests are not in this repo yet.** The bench suite lives on the rig at `/opt/fwl/tests/system/hw` — levels 1 through 11, the gateway soak, and the vacuity sweep that plants each test's defect and requires it to go red. It is unversioned there, which is a known problem.

## Key Files

- `include/f/types.h` — the structs the daemon reads the emitter's maps through
- `include/f/engine.h` — core daemon interface (EngineInit, EngineRun, GetFullState)
- `include/f/bpf_loader.h` — bundle loading, pin reconciliation, attach plan
- `include/f/protocol.h` — control opcodes, live and retired
- `src/engine.cc` — control loop and command dispatch
- `doc/design.md` — full architecture documentation
- `adapters/cli/src/adapter.cc` `GetCommitSurface()` — which verbs the history explorer may use here. `einheit-f` registers the framework's config globals with `config_verbs = false`, so `show commit <id>` and `rollback to <id>` do not exist on this box; the surface names `show commits` / `rollback system` instead and declares no diff verb rather than sending one the daemon would reject.
- `tests/pty/suite_shell.py` — `einheit-f` on a real pseudo-terminal (`ctest -R PtyShell`). Covers the surface the office-deployment rehearsal walked — `--help`, `?`, TAB, `--width`, Ctrl-C — plus persistent history, Ctrl-R and the explorer. Brings up its own `f-confd` in a scratch tree with `--no-activate`, so it reloads nothing on the machine running it. The driver is the framework's `cli/tests/pty/ptycli.py`.

## Deployment

`deploy/manifest.yaml` is the single enumeration of what an appliance
needs — every file, where it goes, and one sentence on what breaks
without it. Add a binary to `CMakeLists.txt:528` and
`deploy/tests/test_manifest_covers_build.py:40` fails until it is in the
manifest or in `not_deployed`.

The `.deb` (`cmake/package.cmake`) is built from the CMake install rules, and `ci/build.py package` checks the unpacked package against the manifest, so the two cannot drift.

Paths: prefix `/usr`; configuration `/etc/f`; state `/var/lib/f`, with bundles in `/var/lib/f/compiled` (`include/f/paths.h`; the pre-0.2 `/usr/share/f/compiled` is still read for one release); runtime `/run/f`. Containers: `Dockerfile`, `deploy/k8s/f.yaml`, `docs/container.md`.

- `deploy/f_install.py` — the manifest's only consumer:
  `list` / `stage` / `install` / `verify`. Exit code is the verdict
  (`deploy/f_install.py:20`).
- `deploy/firstboot/firstboot.py` — runs once per device and decides what a new box is. Zones, who owns addressing (`decide_addressing`: `f` only on the appliance image, `external` elsewhere), path-pinned interface names, a `default drop` starting policy, a compiled bundle, and the units the model implies. The document comes from `--provision PATH|-`, `--cloud-init` or `/boot` (`locate_provisioning`).
- `addressing: external` (`include/f/sysconfig/model.h` `Addressing`) — f writes no networkd unit for the port and runs no networkctl / hostnamectl / timedatectl for it. `PlanNetworkd` and `PlanIpv6` skip it; `CheckAddressing` in `src/sysconfig/validate.cc` refuses what would break that (SC080–SC085); `DescribeAddressing` is the one wording of who owns what.
- `deploy/image/build_image.py` — debootstrap plus the manifest. Must be root (`build_image.py:main`); refuses a rootfs whose binaries do not load (`check_binaries_load`).
- `deploy/image/vm.py` — boots the image under `qemu-system-aarch64`, with a namespace host on each side of it and no address on the host bridges, so "nothing was forwarded" is a measurement. No board needed.
- `deploy/image/firstboot_walk.py` — the acceptance walk: factory boot, gateway boot with traffic through it, and the same disk with its bundle removed.
- `docs/install.md` — the operator path, walked on a real target.
- `einheit-f show install` runs `f-install verify` rather than keeping a
  second list (`adapters/cli/src/transport.cc` `HandleShowInstall`).

```bash
deploy/f_install.py verify          # what this box has of the set
sudo deploy/f_install.py install --build-dir build
pytest -q deploy/tests              # 78 tests, no build needed
deploy/image/vm.py check            # emulation prerequisites
```

**The image boots and firstboot is proven on one** (2026-08-15, `f-rig`): seven defects between `build_image.py` and a provisioned box, none of them previously reachable, the worst a permanent deadlock between `f-firstboot.service` and `fd.service`. `fd` refuses a missing and a corrupt bundle and attaches nothing — **and the box forwards anyway**, because `ip_forward` stays 1 and the kernel has connected routes on both zones. Measured both ways on real sockets. The evidence, and two open findings, are in `~/dev/workspaces/f-rig/context/image-boot-2026-08-15.md`.
