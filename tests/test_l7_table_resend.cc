/// @file test_l7_table_resend.cc
/// @brief The ipcache told to f-l7 on every runtime write, end to end
/// without a cluster, both ways fwd has: the table whole (fwd's
/// `L7TableUpdate`, reading every table file f-l7 reads and comparing
/// it with what it last sent, then `SendHandoff`; f-l7's `RecvHandoff`,
/// `ApplyTableUpdate` into a `PrefixTable`), and a table delta (fwd's
/// `TableBatch` marking the keys, `TakeL7Changes`, `L7TableSender`;
/// f-l7's `PolicyStore::ApplyDelta`), on a socket pair, with real
/// files.
///
/// On a node with a FirewallPolicy's `proxy to` by name, f-l7 reads the
/// ipcache (every pod's address in the cluster), and every pod that
/// comes or goes changes it (docs/kubernetes-internals.md, "Handing
/// connections to a proxy"). The tests check that the change reaches
/// f-l7 and it decides by it, and that random churn through deltas,
/// merged sends, a lost delta and the whole send it is answered with
/// always leaves f-l7 with the tables the file holds. The benches
/// measure one whole resend, and one delta, at 1,000, 10,000 and 50,000
/// entries; they run only with `F_L7_RESEND_BENCH=1` in the environment
/// (they take a few seconds and their numbers mean something only on an
/// idle machine), and print a table.

#include <gtest/gtest.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "f/l7/eval.h"
#include "f/l7/handoff.h"
#include "f/l7/policy_store.h"
#include "f/l7/ruleset.h"
#include "f/l7/table_delta.h"
#include "f/l7_host.h"
#include "f/l7_tables.h"
#include "f/tables.h"

#include <spdlog/spdlog.h>

namespace f {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

constexpr uint64_t kNsPerSecond = 1'000'000'000;

/// A ruleset whose one rule by name reads the ipcache, as the agent's
/// by-name `proxy to` bound does (`not pkt.dst_ip in ipcache`), with the
/// table's file at `path`.
auto Ruleset(const std::string& path) -> std::string {
  return std::format(R"({{
    "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 1,
    "source_sha256": "",
    "tables": {{"0": {{"name": "ipcache", "kind": "cidr4",
                     "source": "{}", "writable": true}}}},
    "zones": {{"pods": {{
      "zone_id": 9, "fail": "closed", "names": "drops", "first_rule": 0,
      "bypass": null,
      "held": [{{"rule": 0, "proto": "tcp", "ports": [[443, 443]]}}],
      "rules": [
        {{"rule": 0, "line": 3,
         "text": "drop if pkt.dst_ip in ipcache and tls.sni == \"x\"",
         "action": "drop", "verdict": "deny",
         "when": {{"all": [
           {{"field": "pkt.dst_ip", "op": "in_table", "table": 0}},
           {{"field": "tls.sni", "op": "eq", "value": "x"}}]}}}},
        {{"rule": null, "line": 0, "text": "default allow",
         "action": "allow", "verdict": "allow", "when": {{"all": []}}}}]}}}}}})",
                     path);
}

/// Pod `i`'s address, in a /16 per 65,000 pods.
auto PodAddress(size_t i) -> std::string {
  return std::format("10.{}.{}.{}", 64 + (i >> 16), (i >> 8) & 0xFF,
                     i & 0xFF);
}

/// The ipcache file the agent has fwd write for `n` pods, with the
/// pod at `moved` (if any) given another address, and the cluster's
/// ranges as reserved identity 4, as on a node with a by-name proxy.
auto IpcacheText(size_t n, std::optional<size_t> moved = std::nullopt)
    -> std::string {
  std::string out = "# written by fd\n10.64.0.0/10=4\n10.96.0.0/12=4\n";
  out.reserve(out.size() + n * 26);
  for (size_t i = 0; i < n; ++i) {
    const auto addr =
        moved && *moved == i ? std::format("10.200.{}.{}", (i >> 8) & 0xFF,
                                           i & 0xFF)
                             : PodAddress(i);
    out += std::format("{}/32={}\n", addr, 1000 + (i % 3000));
  }
  return out;
}

auto ReadFile(const std::string& path) -> std::optional<std::string> {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  std::ostringstream s;
  s << in.rdbuf();
  return s.str();
}

auto WriteFile(const std::string& path, const std::string& text) -> void {
  std::ofstream(path, std::ios::binary | std::ios::trunc) << text;
}

auto Addr4(const std::string& text) -> decltype(l7::Tuple::saddr) {
  decltype(l7::Tuple::saddr) a{};
  unsigned b[4] = {};
  std::sscanf(text.c_str(), "%u.%u.%u.%u", &b[0], &b[1], &b[2], &b[3]);
  for (int i = 0; i < 4; ++i) a[i] = static_cast<uint8_t>(b[i]);
  return a;
}

/// One resend, measured: wall time of each step, and the CPU time each
/// side spent (CLOCK_THREAD_CPUTIME_ID), which is what churn costs.
struct Resend {
  double update_ms = 0;
  double send_ms = 0;
  double load_ms = 0;
  double wall_ms = 0;
  double fwd_cpu_ms = 0;
  double l7_cpu_ms = 0;
  size_t bytes = 0;
};

/// This thread's CPU time so far, in milliseconds.
auto ThreadCpuMs() -> double {
  timespec ts{};
  ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
  return static_cast<double>(ts.tv_sec) * 1e3 +
         static_cast<double>(ts.tv_nsec) / 1e6;
}

auto Ms(Clock::time_point a, Clock::time_point b) -> double {
  return std::chrono::duration<double, std::milli>(b - a).count();
}

/// fwd's offer, as it holds it after the handoff, and f-l7's policy.
struct Pair {
  std::string dir;
  std::string path;
  nlohmann::json offer;
  l7::Policy policy;
  int fwd = -1;
  int l7 = -1;

  explicit Pair(size_t n) {
    dir = (fs::temp_directory_path() /
           std::format("f-l7-resend-{}-{}", ::getpid(), n))
              .string();
    fs::create_directories(dir);
    path = dir + "/ipcache.txt";
    WriteFile(path, IpcacheText(n));
    offer = {{"ruleset", Ruleset(path)},
             {"tables", {{path, *ReadFile(path)}}}};
    auto p = l7::PolicyOf(offer);
    EXPECT_TRUE(p.has_value()) << p.error();
    if (p) policy = std::move(*p);
    int sv[2] = {-1, -1};
    EXPECT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    fwd = sv[0];
    l7 = sv[1];
  }
  ~Pair() {
    ::close(fwd);
    ::close(l7);
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  Pair(const Pair&) = delete;
  auto operator=(const Pair&) -> Pair& = delete;

  /// A runtime write has changed the file to `text`: fwd's half and
  /// f-l7's, timed. f-l7 reads on a thread of its own, as it does.
  auto Write(const std::string& text) -> Resend {
    WriteFile(path, text);
    Resend r;
    std::optional<l7::Policy> next;
    std::string error;
    Clock::time_point applied_at;
    std::thread reader([&] {
      const double cpu0 = ThreadCpuMs();
      auto got = l7::RecvHandoff(l7);
      if (!got) {
        error = got.error();
        return;
      }
      const auto t1 = Clock::now();
      auto applied = l7::ApplyTableUpdate(policy, got->doc);
      applied_at = Clock::now();
      r.load_ms = Ms(t1, applied_at);
      r.l7_cpu_ms = ThreadCpuMs() - cpu0;
      if (!applied) {
        error = applied.error();
        return;
      }
      next = std::move(*applied);
    });
    const double cpu0 = ThreadCpuMs();
    const auto t0 = Clock::now();
    auto update = L7TableUpdate(&offer, ReadFile);
    const auto t1 = Clock::now();
    const double cpu1 = ThreadCpuMs();
    EXPECT_TRUE(update.is_object());
    // The header (magic, version, length) and the document as sent;
    // this measuring dump is fwd's to make once, in the send, so it is
    // left out of the times.
    r.bytes = 12 + update.dump().size();
    const double cpu2 = ThreadCpuMs();
    const auto t2 = Clock::now();
    auto sent = l7::SendHandoff(fwd, std::move(update), {});
    const auto t3 = Clock::now();
    r.fwd_cpu_ms = (cpu1 - cpu0) + (ThreadCpuMs() - cpu2);
    EXPECT_TRUE(sent.has_value()) << sent.error();
    reader.join();
    EXPECT_TRUE(error.empty()) << error;
    if (next) policy = std::move(*next);
    r.update_ms = Ms(t0, t1);
    r.send_ms = Ms(t2, t3);
    r.wall_ms = Ms(t0, applied_at) - Ms(t1, t2);
    return r;
  }
};

// The resend carries the changed file whole, and f-l7 decides by it at
// once: a pod's new address is in the table, its old one is not.
TEST(L7TableResend, APodThatMovesIsDecidedByItsNewAddress) {
  Pair pair(1000);
  const auto& t = pair.policy.tables;
  EXPECT_TRUE(t.AddrIn(0, l7::kFamilyIpv4, Addr4(PodAddress(5))));
  EXPECT_TRUE(t.AddrIn(0, l7::kFamilyIpv4, Addr4("10.64.0.1")));
  EXPECT_FALSE(t.AddrIn(0, l7::kFamilyIpv4, Addr4("10.200.0.5")));
  const auto r = pair.Write(IpcacheText(1000, 5));
  // The whole file, in one document.
  EXPECT_GT(r.bytes, IpcacheText(1000).size());
  const auto& after = pair.policy.tables;
  EXPECT_TRUE(after.AddrIn(0, l7::kFamilyIpv4, Addr4("10.200.0.5")));
  EXPECT_TRUE(after.AddrIn(0, l7::kFamilyIpv4, Addr4(PodAddress(6))));
  // Said once: the same file again sends nothing.
  EXPECT_TRUE(L7TableUpdate(&pair.offer, ReadFile).is_null());
}

auto Median(std::vector<double> v) -> double {
  std::sort(v.begin(), v.end());
  return v.empty() ? 0 : v[v.size() / 2];
}

auto Max(const std::vector<double>& v) -> double {
  return v.empty() ? 0 : *std::max_element(v.begin(), v.end());
}

// One resend at 1,000, 10,000 and 50,000 entries, median of 21 (and the
// worst wall time): the bytes sent, fwd's read and compare
// (`L7TableUpdate`), its send (until f-l7 has read it all), f-l7's load
// (`ApplyTableUpdate`), the wall time from fwd's read to f-l7's policy
// in force, and each side's CPU time.
TEST(L7TableResend, Bench) {
  const char* on = std::getenv("F_L7_RESEND_BENCH");
  if (on == nullptr || std::string(on) != "1") {
    GTEST_SKIP() << "set F_L7_RESEND_BENCH=1 to measure";
  }
  std::printf("%8s %9s %9s %9s %9s %9s %9s %9s %9s\n", "entries",
              "bytes", "fwd r+c", "fwd send", "l7 load", "wall", "worst",
              "fwd cpu", "l7 cpu");
  for (size_t n : {size_t{1000}, size_t{10000}, size_t{50000}}) {
    Pair pair(n);
    std::vector<double> update, send, load, wall, fwd_cpu, l7_cpu;
    size_t bytes = 0;
    for (size_t i = 0; i < 21; ++i) {
      const auto r = pair.Write(IpcacheText(n, (i * 7919) % n));
      update.push_back(r.update_ms);
      send.push_back(r.send_ms);
      load.push_back(r.load_ms);
      wall.push_back(r.wall_ms);
      fwd_cpu.push_back(r.fwd_cpu_ms);
      l7_cpu.push_back(r.l7_cpu_ms);
      bytes = r.bytes;
    }
    std::printf("%8zu %9zu %6.2f ms %6.2f ms %6.2f ms %6.2f ms %6.2f ms "
                "%6.2f ms %6.2f ms\n",
                n, bytes, Median(update), Median(send), Median(load),
                Median(wall), Max(wall), Median(fwd_cpu), Median(l7_cpu));
  }
}

/// fwd's side as it runs: a table store holding the ipcache f-l7
/// reads (its writes put through to the file, or not, for the bench),
/// the sender, the offer; and f-l7's policy store, at the other end of
/// a socket pair, published as `Shared` would.
struct DeltaPair {
  std::string dir;
  std::string path;
  TableStore store;
  L7TableSender sender;
  nlohmann::json offer;
  std::shared_ptr<const l7::Policy> live;
  l7::PolicyStore l7store{
      [this](std::shared_ptr<const l7::Policy> p) { live = std::move(p); }};
  int fwd = -1;
  int l7 = -1;
  uint64_t now_ns = 0;

  /// `text` as the table's file, and the store loaded from it.
  DeltaPair(const std::string& name, const std::string& text, bool persist) {
    dir = (fs::temp_directory_path() /
           std::format("f-l7-delta-{}-{}", ::getpid(), name))
              .string();
    fs::create_directories(dir);
    path = dir + "/ipcache.txt";
    WriteFile(path, text);
    // Every batch is audited at info: not this test's subject.
    spdlog::set_level(spdlog::level::warn);
    store.now = [] { return int64_t{1700000000}; };
    if (!persist) {
      store.persist = [](const std::string&, const std::string&,
                         const std::vector<std::string>&) {
        return std::optional<std::string>();
      };
    }
    LiveTable t;
    t.spec.name = "ipcache";
    t.spec.valued = true;
    t.spec.max_entries = 1U << 20;
    t.spec.source = path;
    t.spec.writable = true;
    t.map = MakeMemoryTableMap();
    t.l7 = true;
    store.tables.emplace("ipcache", std::move(t));
    TableRequest all{.table = "ipcache", .entries = {}, .force = true};
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
      if (!line.empty() && line[0] != '#') {
        all.entries.push_back(line);
      }
    }
    auto r = TableReplace(store, all);
    EXPECT_FALSE(r.contains("error")) << r.dump();
    // What the load marked is not f-l7's news: the handoff carries it.
    store.tables.at("ipcache").l7_touched.clear();
    offer = {{"ruleset", Ruleset(path)},
             {"tables", {{path, *ReadFile(path)}}}};
    sender.Offered(nlohmann::json::parse(Ruleset(path)));
    auto p = l7::PolicyOf(offer);
    EXPECT_TRUE(p.has_value()) << p.error();
    if (p) {
      l7store.SetWhole(std::move(*p), sender.Handoff(now_ns));
    }
    sender.Told({{"v", 1},
                 {"delta", l7::kTableDeltaVersion},
                 {"generation", l7store.Generation()},
                 {"resync", false}});
    int sv[2] = {-1, -1};
    EXPECT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    fwd = sv[0];
    l7 = sv[1];
  }
  ~DeltaPair() {
    ::close(fwd);
    ::close(l7);
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  DeltaPair(const DeltaPair&) = delete;
  auto operator=(const DeltaPair&) -> DeltaPair& = delete;

  /// A batch of `table batch` ops on the ipcache.
  void Batch(const std::vector<std::string>& dels,
             const std::vector<std::string>& adds) {
    std::vector<TableBatchOp> ops;
    if (!adds.empty()) {
      ops.push_back({.op = "add",
                     .req = {.table = "ipcache", .entries = adds,
                             .force = false}});
    }
    if (!dels.empty()) {
      ops.push_back({.op = "del",
                     .req = {.table = "ipcache", .entries = dels,
                             .force = false}});
    }
    auto r = TableBatch(store, ops);
    EXPECT_FALSE(r.contains("error")) << r.dump();
  }

  /// fwd's turn at `at_ns`: the changes noted, and what the sender
  /// says is due sent and taken by f-l7 (on a thread of its own, as it
  /// reads), timed. `lose` drops the message instead, as a delta f-l7
  /// never took. Nothing sent: `bytes` is 0.
  auto Turn(uint64_t at_ns, bool lose = false) -> Resend {
    now_ns = at_ns;
    Resend r;
    std::string error;
    Clock::time_point applied_at;
    const double cpu0 = ThreadCpuMs();
    const auto t0 = Clock::now();
    auto& t = store.tables.at("ipcache");
    if (!t.l7_touched.empty()) {
      sender.Note("ipcache", t.entries.size(), TakeL7Changes(&t));
    }
    auto msg = sender.Next(
        at_ns, [this] { return L7TableUpdate(&offer, ReadFile, true); });
    const auto t1 = Clock::now();
    const double cpu1 = ThreadCpuMs();
    if (msg.is_null() || lose) {
      return r;
    }
    r.bytes = 12 + msg.dump().size();
    std::thread reader([&] {
      const double c0 = ThreadCpuMs();
      auto got = l7::RecvHandoff(l7);
      if (!got) {
        error = got.error();
        return;
      }
      const auto t2 = Clock::now();
      if (l7::IsTableDelta(got->doc)) {
        auto applied = l7store.ApplyDelta(got->doc);
        if (applied.outcome == l7::PolicyStore::Outcome::kGap) {
          // What f-l7 says over its datagram socket.
          sender.Told({{"v", 1},
                       {"delta", l7::kTableDeltaVersion},
                       {"generation", l7store.Generation()},
                       {"resync", true}});
        } else if (applied.outcome != l7::PolicyStore::Outcome::kApplied) {
          error = applied.error;
        }
      } else if (auto w = l7store.ApplyWhole(got->doc); !w) {
        error = w.error();
      }
      applied_at = Clock::now();
      r.load_ms = Ms(t2, applied_at);
      r.l7_cpu_ms = ThreadCpuMs() - c0;
    });
    const double cpu2 = ThreadCpuMs();
    const auto t2 = Clock::now();
    auto sent = l7::SendHandoff(fwd, std::move(msg), {});
    const auto t3 = Clock::now();
    r.fwd_cpu_ms = (cpu1 - cpu0) + (ThreadCpuMs() - cpu2);
    EXPECT_TRUE(sent.has_value()) << sent.error();
    reader.join();
    EXPECT_TRUE(error.empty()) << error;
    r.update_ms = Ms(t0, t1);
    r.send_ms = Ms(t2, t3);
    r.wall_ms = Ms(t0, applied_at) - Ms(t1, t2);
    return r;
  }
};

/// Pods alone, no cluster ranges, so each address is decided by its
/// own entry.
auto PodText(size_t n) -> std::string {
  std::string out;
  for (size_t i = 0; i < n; ++i) {
    out += std::format("{}/32={}\n", PodAddress(i), 1000 + (i % 3000));
  }
  return out;
}

auto Moved(size_t i, uint32_t round) -> std::string {
  return std::format("10.{}.{}.{}", 200 + (round % 8), (i >> 8) & 0xFF,
                     i & 0xFF);
}

/// f-l7's tables against the file's, at every address the churn below
/// can put a pod at.
void ExpectSameAsFile(const DeltaPair& pair, size_t n) {
  ASSERT_TRUE(pair.live != nullptr);
  auto rs = l7::LoadRuleset(Ruleset(pair.path));
  ASSERT_TRUE(rs.has_value());
  auto want = l7::LoadTables(*rs, ReadFile);
  ASSERT_TRUE(want.has_value()) << want.error();
  size_t differ = 0;
  for (size_t i = 0; i < n; ++i) {
    for (uint32_t round = 0; round <= 8; ++round) {
      auto a = Addr4(round == 8 ? PodAddress(i) : Moved(i, round));
      if (pair.live->tables.AddrIn(0, l7::kFamilyIpv4, a) !=
          want->AddrIn(0, l7::kFamilyIpv4, a)) {
        ++differ;
      }
    }
  }
  EXPECT_EQ(differ, 0U);
}

// A pod that moves, through a delta: f-l7 decides by its new address,
// and the message carries the change alone.
TEST(L7TableDelta, APodThatMovesIsDecidedByItsNewAddress) {
  DeltaPair pair("moves", IpcacheText(1000), true);
  ASSERT_TRUE(pair.live->tables.AddrIn(0, l7::kFamilyIpv4,
                                       Addr4(PodAddress(5))));
  pair.Batch({PodAddress(5) + "/32"}, {"10.200.0.5/32=1005"});
  const auto r = pair.Turn(kNsPerSecond);
  EXPECT_GT(r.bytes, 0U);
  EXPECT_LT(r.bytes, 300U);
  const auto& after = pair.live->tables;
  EXPECT_TRUE(after.AddrIn(0, l7::kFamilyIpv4, Addr4("10.200.0.5")));
  EXPECT_TRUE(after.AddrIn(0, l7::kFamilyIpv4, Addr4(PodAddress(6))));
  // Said once.
  EXPECT_EQ(pair.Turn(2 * kNsPerSecond).bytes, 0U);
  EXPECT_EQ(pair.l7store.Generation(), pair.sender.Generation());
}

// Random churn: pods come, go and move, in batches written closer
// together than the interval and further apart; now and then a delta
// is lost on the way, f-l7 refuses the next as a gap and is sent the
// tables whole; and now and then a batch is too big for a delta. After
// every turn that sent something, f-l7 holds what the file holds.
TEST(L7TableDelta, ChurnAlwaysLeavesFl7WithTheFile) {
  constexpr size_t kPods = 600;
  DeltaPair pair("churn", PodText(kPods), true);
  std::mt19937 rng(7);
  std::vector<uint32_t> where(kPods, 8);
  std::vector<bool> present(kPods, true);
  uint64_t at = kNsPerSecond;
  size_t sent = 0;
  size_t lost = 0;
  size_t gaps = 0;
  for (int turn = 0; turn < 400; ++turn) {
    // A few ops, or (rarely) a third of the table at once.
    size_t ops = turn % 97 == 50 ? kPods / 3 : 1 + rng() % 6;
    std::vector<std::string> dels;
    std::vector<std::string> adds;
    std::set<size_t> touched;
    for (size_t k = 0; k < ops; ++k) {
      size_t i = rng() % kPods;
      if (!touched.insert(i).second) {
        continue;
      }
      std::string addr = where[i] == 8 ? PodAddress(i) : Moved(i, where[i]);
      if (present[i]) {
        dels.push_back(addr + "/32");
        if (rng() % 2 == 0) {
          // A move.
          where[i] = rng() % 8;
          adds.push_back(std::format("{}/32={}", Moved(i, where[i]),
                                     2000 + rng() % 50));
        } else {
          present[i] = false;
        }
      } else {
        where[i] = rng() % 8;
        adds.push_back(std::format("{}/32={}", Moved(i, where[i]),
                                   3000 + rng() % 50));
        present[i] = true;
      }
    }
    pair.Batch(dels, adds);
    // Some turns come before the interval is up; those merge.
    at += (rng() % 3 == 0 ? 30 : 150) * 1'000'000ULL;
    bool lose = rng() % 41 == 0;
    auto r = pair.Turn(at, lose);
    lost += lose ? 1 : 0;
    if (r.bytes == 0) {
      continue;
    }
    ++sent;
    if (pair.l7store.Generation() == pair.sender.Generation()) {
      ExpectSameAsFile(pair, kPods);
    } else {
      // The delta after a lost one: refused as a gap, the tables left
      // as they were, and the whole tables asked for.
      ++gaps;
      EXPECT_EQ(pair.sender.Status()["resyncs"].get<size_t>(), gaps);
    }
  }
  // The last word, whatever is pending.
  for (int i = 0; i < 3; ++i) {
    at += kNsPerSecond;
    pair.Turn(at);
  }
  ExpectSameAsFile(pair, kPods);
  EXPECT_GT(sent, 200U);
  EXPECT_GT(lost, 0U);
  EXPECT_GT(gaps, 0U);
  const auto st = pair.sender.Status();
  EXPECT_GT(st["deltas"].get<int>(), 200);
  EXPECT_GT(st["merged"].get<int>(), 0);
  EXPECT_GT(st["resyncs"].get<int>(), 0);
  EXPECT_GT(st["too_big"].get<int>(), 0);
  // Copied whole after each whole state, never otherwise.
  EXPECT_LE(pair.l7store.StandbyCopies(),
            1 + st["whole"].get<uint64_t>());
}

// One pod moving (a removal and an add), and a merged send of ten
// changes (what 50 pods a second come to in one 100 ms interval), as
// deltas, at 1,000, 10,000 and 50,000 entries; median of 21.
TEST(L7TableDelta, Bench) {
  const char* on = std::getenv("F_L7_RESEND_BENCH");
  if (on == nullptr || std::string(on) != "1") {
    GTEST_SKIP() << "set F_L7_RESEND_BENCH=1 to measure";
  }
  std::printf("%8s %5s %9s %9s %9s %9s %9s %9s %9s %9s\n", "entries",
              "keys", "bytes", "fwd t+n", "fwd send", "l7 apply", "wall",
              "worst", "fwd cpu", "l7 cpu");
  for (size_t keys : {size_t{2}, size_t{10}}) {
    for (size_t n : {size_t{1000}, size_t{10000}, size_t{50000}}) {
      DeltaPair pair(std::format("bench-{}-{}", keys, n), IpcacheText(n),
                     false);
      std::vector<double> update, send, load, wall, fwd_cpu, l7_cpu;
      size_t bytes = 0;
      uint64_t at = kNsPerSecond;
      for (uint32_t round = 0; round < 21; ++round) {
        std::vector<std::string> dels;
        std::vector<std::string> adds;
        for (size_t k = 0; k < keys / 2; ++k) {
          size_t i = (round * 7919 + k * 104729) % n;
          dels.push_back(std::format("{}/32", PodAddress(i)));
          adds.push_back(std::format("{}/32={}", Moved(i, round), 1000));
        }
        pair.Batch(dels, adds);
        at += kNsPerSecond;
        const auto r = pair.Turn(at);
        // Back again, unmeasured, so the next round finds the pods.
        pair.Batch([&] {
          std::vector<std::string> back;
          for (const auto& a : adds) back.push_back(a.substr(0, a.find('=')));
          return back;
        }(), [&] {
          std::vector<std::string> back;
          for (const auto& d : dels) back.push_back(d + "=1000");
          return back;
        }());
        at += kNsPerSecond;
        pair.Turn(at);
        update.push_back(r.update_ms);
        send.push_back(r.send_ms);
        load.push_back(r.load_ms);
        wall.push_back(r.wall_ms);
        fwd_cpu.push_back(r.fwd_cpu_ms);
        l7_cpu.push_back(r.l7_cpu_ms);
        bytes = r.bytes;
      }
      std::printf("%8zu %5zu %9zu %6.3f ms %6.3f ms %6.3f ms %6.3f ms "
                  "%6.3f ms %6.3f ms %6.3f ms\n",
                  n, keys, bytes, Median(update), Median(send), Median(load),
                  Median(wall), Max(wall), Median(fwd_cpu), Median(l7_cpu));
    }
  }
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
