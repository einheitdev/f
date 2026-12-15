/// @file test_l7_table_resend.cc
/// @brief The ipcache sent to f-l7 again on every runtime write, end to
/// end without a cluster: fwd's half (`L7TableUpdate`, reading every
/// table file f-l7 reads and comparing it with what it last sent, then
/// `SendHandoff`) and f-l7's (`RecvHandoff`, `ApplyTableUpdate` into a
/// `PrefixTable`), on a socket pair, with real files.
///
/// On a node with a FirewallPolicy's `proxy to` by name, f-l7 reads the
/// ipcache (every pod's address in the cluster) and fwd sends it the
/// whole file whenever a table write changes it
/// (docs/kubernetes-internals.md, "Handing connections to a proxy").
/// The first test checks that the resend carries the change and f-l7
/// decides by it. The second measures one resend at 1,000, 10,000 and
/// 50,000 entries; it runs only with `F_L7_RESEND_BENCH=1` in the
/// environment (it takes a few seconds and its numbers mean something
/// only on an idle machine), and prints a table.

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
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "f/l7/eval.h"
#include "f/l7/handoff.h"
#include "f/l7_host.h"

namespace f {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

constexpr char kIpcachePath[] = "/var/lib/f/tables/ipcache.txt";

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

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
