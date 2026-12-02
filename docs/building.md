# Building, running and testing f

## How It Works

`f` runs as a userspace daemon (`fd`) that loads an XDP program onto network interfaces. Packets are filtered at the earliest point in the kernel networking stack — before socket allocation, before iptables, before the kernel builds an `sk_buff`.

Policy does not live in a rule table that userspace edits. A `.fw` source file is compiled to a bundle — one BPF object per zone plus a manifest — and reloading means loading the new objects and replacing the running ones interface by interface with `XDP_FLAGS_REPLACE`. A policy change is therefore a compile step with real diagnostics, not a sequence of map writes that can half-apply.

Maps are classified by whether their contents outlive the policy that created them. Flow-keyed state (conntrack, NAT) is inherited across the swap, because an established connection is a fact about the wire rather than about the policy that admitted it. Anything sized or indexed by one compilation's analysis (counters, rate-limit buckets, log sampling) is replaced with it.

The path a packet takes is short and fixed: parse, de-NAT, the zone's rules, NAT, verdict. Everything else — the operator CLI, the dashboard, the file watcher that recompiles on change — talks to the daemon over its control socket and never touches a BPF map.


## Building

A clean checkout builds on its own. The `einheit-cli` and `einheit-ui` frameworks are fetched at the commits pinned in [`cmake/frameworks.cmake`](../cmake/frameworks.cmake), unless `../cli` and `../ui` exist beside the checkout, or `F_CLI_DIR` / `F_UI_DIR` name a tree.

The build dependencies, one Debian package per line, are in [`ci/build-deps.txt`](../ci/build-deps.txt):

```bash
sudo apt install $(grep -v '^#' ci/build-deps.txt)
```

(`$(...)` needs a checkout to read the file from; on a machine with nothing yet, `sudo apt install git ca-certificates` and clone first.) Then pick a preset:

| preset | for | tests | frameworks | installed paths |
|---|---|---|---|---|
| `default` | development | yes | `../cli`, `../ui` if present, else the pins | source tree compiled in, so `./build/einheit-f-ui` finds its pages |
| `debug` | development | yes | as `default` | as `default` |
| `ci` | what CI tests | yes | the pins only | `/usr` only |
| `release` | what ships | no (no googletest is fetched) | the pins only | `/usr` only |

```bash
cmake --preset default && cmake --build --preset default
```

The `.deb` and a tarball of the same tree come from the release preset:

```bash
cmake --preset release && cmake --build --preset release
cpack --config build-release/CPackConfig.cmake -B build-release/pkg
```

`ci/build.py` is what CI runs, and it runs the same way here: `test` (the `ci` preset, the C++ suite, the deploy tests and fwl's pytest), `package` (the release preset, the `.deb`, the tarball, an fwl wheel and `SHA256SUMS` in `dist/`, and the unpacked `.deb` checked against [`deploy/manifest.yaml`](../deploy/manifest.yaml)), `deb-smoke` (install the `.deb` on a clean Debian 13 container and compile a policy with it) and `image`. `ci/build.py all` runs the four.

`show version` names the f commit and both framework commits, and says where each framework came from. The release version is the one in [`VERSION`](../VERSION); CMake and `fwl` both read it.


## Running

Start the daemon. It attaches to the interfaces the bundle's zones name — there is no interface flag, because a list that disagreed with the policy was a box enforcing something nobody wrote:

```bash
sudo ./build/fd run --bundle-dir /var/lib/f/compiled
```

`fd` refuses to start without a compiled bundle at `<bundle-dir>/current`; [docs/install.md](install.md) shows how the first one gets there.

Start the web dashboard. It has no default login and serves only a setup page until an account exists, so create one first:

```bash
sudo ./build/einheit-f set ui user admin role admin
sudo ./build/einheit-f-ui --port 8080
```

It binds 127.0.0.1 unless told otherwise; reach it over `ssh -L`. Serving it on another address needs `--tls-cert` and `--tls-key`, because plain HTTP off loopback is refused unless `--insecure-http` says to accept it.

Use the CLI to control the engine:

```bash
./build/fctl status
./build/einheit-f show zones
```


## Testing

```bash
ctest --preset default
```

The three PTY suites (`ctest -R Pty`) drive `einheit-f` as root, because `apply system` needs the admin role; as any other user they fail at the first `apply`. `ci/build.py test` leaves them out for that reason, and `StorageReportTest.NoSuppressionRecordsIsACleanRead`, which reads the real disk of the machine running it and fails when that disk is over 90% full.

Run a single test:

```bash
./build/tests/test_types --gtest_filter='TypesTest.RuleKey*'
```

**Load and throughput** live in `tests/system/hw/` and need a rig, a traffic generator and root, so they do not run in CI:

```bash
./l13_02_rfc2544_throughput.py --dut-host f-rig --rx-iface eth1 \
    --tx-iface eth2 --gen-iface <generator NIC> --dst-mac <rx MAC>
```

It binary-searches for the highest lossless rate per frame size and refuses to report a trial the generator could not actually deliver. `l13_01_policy_cost_ladder.py` measures per-construct cost with a sampler that records every thermal sensor, per-cluster clocks, per-core softirq and NIC drop counters twice a second.


## Control surface

There is no REST API. A table of `/api/v1/...` endpoints stood here, served by an `f-api` binary that read the pinned maps of the v0.1 single-program datapath — `rules_a`, `counters`, `config` — none of which a compiled bundle pins. On every deployed box it answered `[]` for rules, one all-zero counter row, and `{"rules_installed": 0}` with HTTP 200 for a `PUT` in which every map write failed `EBADF`. It was removed with that datapath.

The daemon speaks one protocol: ZMQ REQ/REP at `ipc:///run/f/control.sock`, a request of `[1B Cmd][payload]`, a JSON reply. `include/f/protocol.h` lists the opcodes, and records which numbers are retired so they are never reused against an older client. `einheit-f`, `einheit-f-ui` and `fctl` are the three clients.

