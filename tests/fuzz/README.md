# f-l7's fuzz targets

libFuzzer targets for f-l7's core library (`src/l7/`, f.planning LAYER7_PHASE1.md milestone 3), built under ASan and UBSan with `-DF_FUZZ=ON` and clang. Each target holds the code to invariants beyond "no crash": a violated one aborts through `fuzz_check.h`, which libFuzzer reports with its input.

| target | what it runs | invariants |
|---|---|---|
| `fuzz_l7_tls` | `ParseClientHello` | fields within their bounds and canonical; the hello's own bytes parse to the same hello; every proper prefix needs more; an answer other than need-more does not change as bytes are appended |
| `fuzz_l7_http` | `ParseRequestHead`, `ExtractFacts`, `FinalFacts` | the same prefix properties; never TLS and HTTP at once |
| `fuzz_l7_reassembly` | `Reassembler` under a program of copies (out of order, overlapping, duplicated, around the sequence wrap), freezes and guard resends | agrees byte for byte with a plain model; frozen bytes never change; re-injecting the prefix gives back exactly its bytes, in order, with right checksums |
| `fuzz_l7_packets` | `BuildResend`, `BuildRst`, `ReadHeader`, `ChecksumsOk` over arbitrary held headers | every packet sent is well formed with right checksums, or nothing is sent |
| `fuzz_l7_ruleset` | `LoadRuleset`, `ParseTable`, `LoadTables`, `Evaluate` | a refusal says why; the default always decides; `l7_rule` is the deciding entry |
| `fuzz_l7_table_delta` | `ParseTableDelta`, `ApplyTableDelta`, `PrefixTable::Remove` | a refusal says why; an accepted delta is within its bounds and its generation follows its base; applied to empty tables, every add is found and every removal no add puts back is not; an address table holds as many entries as distinct masked adds, and removing them all leaves it empty and covering nothing |

Build and run one:

```sh
cmake -S . -B build-fuzz -G Ninja -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_C_COMPILER=clang -DF_CORE_ONLY=ON -DF_BUILD_TESTS=OFF -DF_FUZZ=ON
cmake --build build-fuzz --target fuzz_l7_tls
mkdir -p /tmp/work-tls
build-fuzz/tests/fuzz/fuzz_l7_tls -max_total_time=600 -max_len=40000 \
  /tmp/work-tls tests/fuzz/corpus/tls
```

`ci/build.py fuzz` builds every target and runs each for `--fuzz-seconds` (120 by default). Every build also replays each seed corpus through its target without libFuzzer (`L7FuzzCorpus.<target>` in ctest), so an input that once crashed and is kept in `corpus/` stays a regression test.

## The seed corpus

- `corpus/tls`, `corpus/http`: first flights captured from real clients by `capture_hellos.py`, inside a network namespace of its own (`unshare -rn`), with no external network; then the same hellos split across 2, 3 and many records, and request heads of the shapes servers disagree on, by `make_corpus.py`.
- `corpus/reassembly`, `corpus/packets`, `corpus/ruleset`: programs and seeds `make_corpus.py` writes from the captured hellos and from `tests/data/l7/l7.json`, the compiler's ruleset for `tests/data/l7/policy.fw`.
- `corpus/table_delta`: table deltas written by hand, one of each kind of table, a key removed and added again, and the refusals (another version, an entry not of its table, a source the ruleset does not read, a generation that does not follow its base).

## The differential test

`differential.py` runs every TLS and HTTP seed, a spread of each one's prefixes and single-byte changes, and optionally a fuzzer's corpus (`--extra DIR`), through f-l7's parsers (`l7_dump`) and `fwl/fwl/l7_parse.py`, and fails on any difference in status, reason, bytes consumed or fact. It is `L7Differential` in ctest. `check_ruleset_fixture.py` (`L7RulesetFixture`) holds `tests/data/l7/l7.json` to what fwl writes for its policy.
