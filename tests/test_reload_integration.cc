/// @file test_reload_integration.cc
/// @brief End-to-end reload pipeline test (no root required).
///
/// Exercises ReloadFromSource against a real `fwl` invocation,
/// validates the bundle artifacts and `current` symlink. Skips
/// if `fwl` is not on PATH.
///
/// With privileges, several tests really attach XDP to `lo`, some
/// with `default drop`. Each test therefore runs in a network
/// namespace of its own and goes back to the original one in
/// TearDown: a leftover program on the host's loopback dropped every
/// local TCP connection on a developer box (2026-12-01). A process
/// that could attach but cannot make the namespace skips instead.

#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "f/engine.h"
#include "f/reload.h"
#include "f/watcher.h"

namespace f {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

/// True if this process may attach programs to an interface, i.e. it
/// holds CAP_NET_ADMIN (bit 12 of CapEff).
auto MayAttach() -> bool {
  std::ifstream status("/proc/self/status");
  std::string line;
  while (std::getline(status, line)) {
    if (line.starts_with("CapEff:")) {
      auto eff = std::stoull(line.substr(7), nullptr, 16);
      return (eff >> 12) & 1;
    }
  }
  return false;
}

/// Brings `lo` up in the calling thread's network namespace.
auto LoopbackUp() -> bool {
  int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s < 0) return false;
  ifreq ifr{};
  std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
  bool ok = ::ioctl(s, SIOCGIFFLAGS, &ifr) == 0;
  if (ok) {
    ifr.ifr_flags |= IFF_UP;
    ok = ::ioctl(s, SIOCSIFFLAGS, &ifr) == 0;
  }
  ::close(s);
  return ok;
}

/// Skip test if fwl isn't on PATH.
auto FwlAvailable() -> bool {
  // Quick probe via system().
  return std::system("command -v fwl > /dev/null 2>&1") == 0;
}

auto WriteFile(const fs::path& p, std::string_view body)
    -> void {
  fs::create_directories(p.parent_path());
  std::ofstream(p) << body;
}

class ReloadIntegrationTest : public ::testing::Test {
 protected:
  void SetUp() override {
    if (!FwlAvailable()) {
      GTEST_SKIP() << "fwl not on PATH";
    }
    // A namespace of our own before anything can attach, so `lo` here
    // is never the host's. Threads the engine starts later inherit it.
    host_netns_ = ::open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    if (host_netns_ < 0 || ::unshare(CLONE_NEWNET) != 0 ||
        !LoopbackUp()) {
      if (MayAttach()) {
        GTEST_SKIP() << "could attach to the host's lo but cannot make "
                        "a network namespace of its own";
      }
    } else {
      isolated_ = true;
    }
    // Per PROCESS and per test, not one fixed name. `ctest` runs each
    // discovered test as its own process, so a shared directory means
    // every parallel sibling's SetUp deletes the tree the others are
    // working in — which presents as four tests that fail under `-j`
    // and pass one at a time, i.e. as a flake rather than as the
    // shared-state bug it is.
    workdir_ = fs::temp_directory_path() /
               std::format("fwl_reload_int_{}_{}",
                           static_cast<long>(::getpid()),
                           ::testing::UnitTest::GetInstance()
                               ->current_test_info()
                               ->name());
    fs::remove_all(workdir_);
    fs::create_directories(workdir_);
    source_ = workdir_ / "rules.fw";
    compiled_ = workdir_ / "compiled";
    fs::create_directories(compiled_);

    engine_ = std::make_unique<Engine>();
    engine_->watcher.source_path = source_.string();
    engine_->watcher.compiled_dir = compiled_.string();
    engine_->watcher.fwl_path = "fwl";
  }

  void TearDown() override {
    if (engine_) {
      WatcherStop(engine_->watcher);
      engine_.reset();
    }
    if (!workdir_.empty()) {
      fs::remove_all(workdir_);
    }
    // Back to the original namespace; the private one, and whatever
    // was attached in it, goes away with its last reference.
    if (isolated_) {
      EXPECT_EQ(::setns(host_netns_, CLONE_NEWNET), 0);
    }
    if (host_netns_ >= 0) {
      ::close(host_netns_);
    }
  }

  fs::path workdir_;
  fs::path source_;
  fs::path compiled_;
  std::unique_ptr<Engine> engine_;
  int host_netns_ = -1;
  bool isolated_ = false;
};

// Helper: locate the most recent bundle dir (regardless of
// whether the apply step succeeded and promoted `current`).
static auto LatestBundle(const fs::path& compiled) -> fs::path {
  fs::path latest;
  fs::file_time_type latest_mt{};
  for (const auto& e : fs::directory_iterator(compiled)) {
    if (!e.is_directory()) continue;
    auto mt = fs::last_write_time(e);
    if (latest.empty() || mt > latest_mt) {
      latest = e.path();
      latest_mt = mt;
    }
  }
  return latest;
}

// `reload firewall confirmed <minutes>` is what these two support:
// the policy is the change most likely to lock an operator out of
// the box, and until now it was the one change with no way back.
// `bundle.on_load_failure` covers a bundle the KERNEL rejects and
// does nothing for one the kernel accepts and that drops the
// management traffic -- from inside the box that reload succeeded.

TEST_F(ReloadIntegrationTest, RevertingToAMissingBundleSaysWhich) {
  // Named rather than a bare "revert failed": this fires when the
  // safety net itself has nothing to catch with, and an operator who
  // is not told which version is gone cannot act on it.
  auto r = RevertPolicy(*engine_, "20200101T000000Z");
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("20200101T000000Z"), std::string::npos)
      << r.error();
}

TEST_F(ReloadIntegrationTest, RevertingToNothingIsRefused) {
  auto r = RevertPolicy(*engine_, "");
  EXPECT_FALSE(r.has_value());
}

TEST_F(ReloadIntegrationTest, ARevertPutsCurrentBackWhereItWas) {
  // `lo`, not `eth0` like the tests around it: this one has to
  // actually ATTACH twice and revert, and a zone naming an interface
  // the machine does not have skips on every developer box and on
  // CI. Loopback is the one device every host has.
  WriteFile(source_, "@xdp(lo)\nallow\n");
  auto first = ReloadFromSource(*engine_);
  if (!first) {
    GTEST_SKIP() << "cannot attach XDP here: " << first.error().message;
  }
  const auto was = fs::read_symlink(compiled_ / "current").string();

  WriteFile(source_, "@xdp(lo)\ndefault drop\n");
  auto second = ReloadFromSource(*engine_);
  ASSERT_TRUE(second.has_value());
  ASSERT_NE(fs::read_symlink(compiled_ / "current").string(), was);

  auto back = RevertPolicy(*engine_, was);
  ASSERT_TRUE(back.has_value()) << back.error();
  // The symlink moves only after the attach succeeded; pointing
  // `current` at a bundle that failed to load would hand the next
  // boot the same trap.
  EXPECT_EQ(fs::read_symlink(compiled_ / "current").string(), was);
}

TEST_F(ReloadIntegrationTest, ARecompileOfTheSameTextGoesLiveAndSaysFromWhat) {
  // fwd's start on a bundle another fwl compiled (f/recompile.h): the
  // same text compiled again goes live, `current` moves to it, and it
  // names the bundle it was compiled from; an edited text does not.
  WriteFile(source_, "@xdp(lo)\ndefault drop\n");
  auto first = ReloadFromSource(*engine_);
  if (!first) {
    GTEST_SKIP() << "cannot attach XDP here: " << first.error().message;
  }
  const auto was = fs::read_symlink(compiled_ / "current").string();
  const auto sha = engine_->zone_bundle.policy_source.sha256;
  ASSERT_FALSE(sha.empty());
  EXPECT_FALSE(engine_->zone_bundle.compiler_version.empty());

  auto again = RecompileRunning(*engine_, sha, was);
  ASSERT_TRUE(again.has_value()) << again.error().message;
  const auto now = fs::read_symlink(compiled_ / "current").string();
  EXPECT_NE(now, was);
  EXPECT_EQ(now, again->version);
  std::string origin;
  std::ifstream(compiled_ / now / kRecompiledFromFile) >> origin;
  EXPECT_EQ(origin, was);
  EXPECT_EQ(engine_->zone_bundle.policy_source.sha256, sha);

  WriteFile(source_, "@xdp(lo)\nallow\n");
  auto edited = RecompileRunning(*engine_, sha, now);
  ASSERT_FALSE(edited.has_value());
  EXPECT_EQ(edited.error().code, ReloadError::kSourceChanged);
  EXPECT_EQ(fs::read_symlink(compiled_ / "current").string(), now);
}

TEST_F(ReloadIntegrationTest, Tier1SourceProducesBundle) {
  // v0.4 unified compilation: every source produces per-zone
  // BPF objects (`<zone>.bpf.o`) plus a bundle manifest. Bundle
  // exists regardless of whether the kernel load step succeeds.
  WriteFile(source_, R"(
@xdp(eth0)
allow if pkt.proto == tcp and (pkt.dst_port == 80 or pkt.dst_port == 443)
default drop
)");

  auto res = ReloadFromSource(*engine_);

  auto bundle = LatestBundle(compiled_);
  ASSERT_FALSE(bundle.empty());
  EXPECT_TRUE(fs::exists(bundle / "manifest.json"));
  EXPECT_TRUE(fs::exists(bundle / "eth0.bpf.c"));
  EXPECT_TRUE(fs::exists(bundle / "eth0.bpf.o"));

  json m = json::parse(
      std::ifstream(bundle / "manifest.json"));
  ASSERT_EQ(m["programs"].size(), 1u);
  EXPECT_EQ(m["programs"][0]["zone"].get<std::string>(),
            "eth0");
  EXPECT_EQ(m["programs"][0]["object"].get<std::string>(),
            "eth0.bpf.o");

  if (res) {
    // Privileged run: full success path.
    EXPECT_TRUE(res->program_updated);
    EXPECT_TRUE(fs::is_symlink(compiled_ / "current"));
  } else {
    // No CAP_BPF: apply failed at the load step.
    EXPECT_EQ(res.error().code, ReloadError::kApplyFailed);
    EXPECT_FALSE(fs::exists(compiled_ / "current"));
  }
}

TEST_F(ReloadIntegrationTest,
       Tier2BundleArtifactsCreatedEvenIfLoadDenied) {
  // Tier 2 source — produces a real .bpf.o that requires CAP_BPF
  // to load. Without privileges the apply step fails, but the
  // bundle artifacts (proving the compiler ran end-to-end) must
  // exist and `current` must NOT have been promoted.
  WriteFile(source_, R"(
@xdp(eth0)
def block_port(pkt):
  if pkt.proto == tcp and pkt.dst_port == 8080:
    drop
  allow
)");

  auto res = ReloadFromSource(*engine_);

  auto latest = LatestBundle(compiled_);
  ASSERT_FALSE(latest.empty());
  EXPECT_TRUE(fs::exists(latest / "manifest.json"));
  EXPECT_TRUE(fs::exists(latest / "eth0.bpf.c"));
  EXPECT_TRUE(fs::exists(latest / "eth0.bpf.o"));

  json m = json::parse(
      std::ifstream(latest / "manifest.json"));
  ASSERT_EQ(m["programs"].size(), 1u);
  EXPECT_EQ(m["programs"][0]["zone"].get<std::string>(),
            "eth0");

  if (!res) {
    // No CAP_BPF: apply failed, current NOT updated.
    EXPECT_EQ(res.error().code, ReloadError::kApplyFailed);
    EXPECT_FALSE(fs::exists(compiled_ / "current"));
  } else {
    // Privileged run: full success.
    EXPECT_TRUE(res->program_updated);
    EXPECT_TRUE(fs::is_symlink(compiled_ / "current"));
  }
}

TEST_F(ReloadIntegrationTest,
       SecondReloadProducesNewBundle) {
  // Both reloads now produce BPF programs (Tier 1 synthesizes
  // a wrapper). Verify two distinct bundle dirs land on disk
  // regardless of whether the kernel load step succeeds.
  WriteFile(source_, "@xdp(lo)\ndefault drop\n");
  ReloadFromSource(*engine_);

  // Snapshot directory list, sleep so timestamps differ, then
  // trigger a second reload.
  std::vector<fs::path> before;
  for (const auto& e : fs::directory_iterator(compiled_)) {
    if (e.is_directory()) before.push_back(e.path());
  }
  ASSERT_FALSE(before.empty());
  EXPECT_TRUE(fs::exists(LatestBundle(compiled_)
                         / "manifest.json"));

  std::this_thread::sleep_for(std::chrono::seconds(1));
  WriteFile(source_, "@xdp(eth0)\ndefault allow\n");
  ReloadFromSource(*engine_);

  std::vector<fs::path> after;
  for (const auto& e : fs::directory_iterator(compiled_)) {
    if (e.is_directory()) after.push_back(e.path());
  }
  EXPECT_GT(after.size(), before.size());
}

TEST_F(ReloadIntegrationTest,
       CompileFailureLeavesNoCurrent) {
  // Source with a semantic error: unknown packet field. (Unguarded
  // pkt.tcp access is legal since v0.4 — the compiler synthesizes
  // the protocol guard — so it no longer serves as a bad fixture.)
  WriteFile(source_, R"(
@xdp(eth0)
def bad(pkt):
  if pkt.nonsense == 1:
    drop
  allow
)");

  auto res = ReloadFromSource(*engine_);
  EXPECT_FALSE(res);
  EXPECT_EQ(res.error().code, ReloadError::kCompileFailed);

  // No current symlink should have been created.
  EXPECT_FALSE(fs::exists(compiled_ / "current"));
}

TEST_F(ReloadIntegrationTest,
       CompileFailurePreservesPreviousState) {
  // A successful reload, then a failing reload — current must
  // not be clobbered by the failure. (Skips the post-success
  // assertion when running without CAP_BPF — the first reload
  // will fail at apply, leaving no current to preserve.)
  WriteFile(source_, "@xdp(lo)\ndefault drop\n");
  auto good = ReloadFromSource(*engine_);
  if (!good) {
    GTEST_SKIP() << "no CAP_BPF: cannot establish prior state";
  }
  auto initial_target =
      fs::read_symlink(compiled_ / "current").string();

  std::this_thread::sleep_for(std::chrono::seconds(1));
  WriteFile(source_, "@xdp(eth0)\ndef bad(pkt):\n"
                     "  if pkt.nonsense == 1:\n    drop\n  allow\n");
  EXPECT_FALSE(ReloadFromSource(*engine_));

  // Symlink unchanged — last good version still active.
  EXPECT_EQ(fs::read_symlink(compiled_ / "current").string(),
            initial_target);
}

TEST_F(ReloadIntegrationTest,
       WatcherTriggersReloadEndToEnd) {
  // Tie the watcher thread to the reload pipeline. Touch the
  // source after the watcher starts; verify that we observe a
  // reload-requested signal and the bundle artifacts land.
  WriteFile(source_, "@xdp(lo)\ndefault drop\n");

  ASSERT_TRUE(WatcherInit(
      engine_->watcher, source_.string(), compiled_.string(),
      std::chrono::seconds(1)));
  WatcherStart(engine_->watcher);

  std::this_thread::sleep_for(
      std::chrono::milliseconds(200));
  EXPECT_FALSE(engine_->watcher.reload_requested.load());

  // Bump mtime; wait for the polling thread to notice.
  auto fut = std::filesystem::file_time_type::clock::now()
           + std::chrono::seconds(10);
  std::filesystem::last_write_time(source_, fut);

  auto deadline = std::chrono::steady_clock::now()
                + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline
         && !engine_->watcher.reload_requested.load()) {
    std::this_thread::sleep_for(
        std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(engine_->watcher.reload_requested.load());

  // Consume + drive the reload. Apply may fail without
  // CAP_BPF, but the bundle artifacts must always exist.
  EXPECT_TRUE(WatcherConsumeReload(engine_->watcher));
  ReloadFromSource(*engine_);
  auto bundle = LatestBundle(compiled_);
  ASSERT_FALSE(bundle.empty());
  EXPECT_TRUE(fs::exists(bundle / "manifest.json"));
}

}  // namespace
}  // namespace f
