/// @file test_l7_intake.cc
/// @brief What f-l7 makes of fwd's handoffs and table updates
/// (f/l7/intake.h): a refused handoff kept and taken with the next
/// tables sent whole, table updates refused while a handoff is held,
/// refusals one after another, the reporting channel carried through a
/// retry, a refusal cleared only by what f-l7 takes, and f-l7 started
/// again while one stands. The descriptors are real (a datagram socket
/// pair for the reporting channel, /dev/null for the maps), so what
/// fwd would hear is read off the socket, and every descriptor the
/// intake closes or keeps is counted.

#include "f/l7/intake.h"

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <array>
#include <filesystem>
#include <format>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "f/l7/report.h"
#include "f/l7_abi.h"

namespace f::l7 {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using nlohmann::json;

constexpr const char* kA = "/t/a.txt";
constexpr const char* kB = "/t/b.txt";
/// The bound every test sets: two entries in all.
constexpr size_t kBound = 2;

/// Two address tables, `a` (0) and `b` (1).
auto Ruleset() -> std::string {
  return std::format(R"({{
    "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 1,
    "source_sha256": "",
    "tables": {{"0": {{"name": "a", "kind": "cidr4", "source": "{}",
                     "writable": true}},
               "1": {{"name": "b", "kind": "cidr4", "source": "{}",
                     "writable": true}}}},
    "zones": {{"lan": {{
      "zone_id": 9, "fail": "closed", "names": "drops", "first_rule": 0,
      "bypass": null,
      "held": [{{"rule": 0, "proto": "tcp", "ports": [[443, 443]]}}],
      "rules": [
        {{"rule": 0, "line": 3,
         "text": "drop if pkt.dst_ip in a and tls.sni == \"x\"",
         "action": "drop", "verdict": "deny",
         "when": {{"all": [
           {{"field": "pkt.dst_ip", "op": "in_table", "table": 0}},
           {{"field": "tls.sni", "op": "eq", "value": "x"}}]}}}},
        {{"rule": null, "line": 0, "text": "default allow",
         "action": "allow", "verdict": "allow", "when": {{"all": []}}}}]}}}}}})",
                     kA, kB);
}

/// `n` addresses, one a line: table `a`'s text.
auto Addresses(int n) -> std::string {
  std::string out;
  for (int i = 1; i <= n; ++i) {
    out += std::format("10.0.0.{}/32\n", i);
  }
  return out;
}

auto Whole(uint64_t generation, int a) -> json {
  return {{"update", "tables"},
          {"generation", generation},
          {"tables", {{kA, Addresses(a)}, {kB, ""}}}};
}

auto Delta(uint64_t base, json add) -> json {
  json table = {{"add", std::move(add)}, {"del", json::array()}};
  return {{"update", "table_delta"}, {"v", 1}, {"base", base},
          {"generation", base + 1}, {"tables", {{kA, std::move(table)}}}};
}

/// Descriptors open in this process.
auto OpenFds() -> size_t {
  size_t n = 0;
  for (const auto& e : std::filesystem::directory_iterator("/proc/self/fd")) {
    (void)e;
    ++n;
  }
  return n;
}

auto IsOpen(int fd) -> bool {
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): fcntl(2).
  return fd >= 0 && ::fcntl(fd, F_GETFD) >= 0;
}

/// fwd's end of a handoff's datagram socket: what f-l7 tells it.
class Peer {
 public:
  Peer() = default;
  Peer(const Peer&) = delete;
  auto operator=(const Peer&) -> Peer& = delete;
  Peer(Peer&&) = delete;
  auto operator=(Peer&&) -> Peer& = delete;
  ~Peer() { Reset(-1); }

  /// fwd's end is `fd` now, the one before closed.
  void Reset(int fd) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = fd;
  }

  /// Every "FL7T" said since the last call, in order.
  [[nodiscard]] auto Tables() const -> std::vector<json> {
    std::vector<json> out;
    std::array<uint8_t, kDatagramMax> buf{};
    while (true) {
      auto n = ::recv(fd_, buf.data(), buf.size(), MSG_DONTWAIT);
      if (n <= 0) {
        return out;
      }
      std::span<const uint8_t> bytes(buf.data(), static_cast<size_t>(n));
      if (DatagramOf(bytes) != Datagram::kTables) {
        continue;
      }
      auto doc = DecodeTagged(bytes);
      EXPECT_TRUE(doc.has_value());
      if (doc) {
        out.push_back(*doc);
      }
    }
  }

  /// What was said so far, read and let go.
  void Drain() const { (void)Tables(); }

  /// The last "FL7T" said since the last call; null when none was.
  [[nodiscard]] auto Last() const -> json {
    auto all = Tables();
    return all.empty() ? json() : all.back();
  }

 private:
  int fd_ = -1;
};

/// A handoff as fwd sends one: the ruleset with table `a` of `a`
/// entries at table generation `generation`, the rings, conntrack, cfg
/// and raw4 (/dev/null: nothing here reads them) and a datagram socket,
/// whose other end `peer` gets. `rings` false leaves the rings out.
auto MakeHandoff(uint64_t generation, int a, Peer* peer, bool rings = true,
                 std::string ruleset = Ruleset()) -> Handoff {
  Handoff h;
  h.doc = {{"ruleset", std::move(ruleset)},
           {"tables", {{kA, Addresses(a)}, {kB, ""}}},
           {"table_generation", generation}};
  auto null = [] {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open(2).
    return ::open("/dev/null", O_RDONLY | O_CLOEXEC);
  };
  if (rings) {
    for (auto name : kRingMaps) {
      h.fds.push_back({std::string(name), null()});
    }
  }
  for (auto name : {kFdConntrack, kFdCfg, kFdRaw4}) {
    h.fds.push_back({std::string(name), null()});
  }
  if (peer != nullptr) {
    std::array<int, 2> sv{-1, -1};
    EXPECT_EQ(::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv.data()),
              0);
    h.fds.push_back({std::string(kFdDrops), sv[0]});
    peer->Reset(sv[1]);
  }
  return h;
}

/// f-l7's Service as the intake sees it: the handoff in force kept (the
/// one before closed, as f-l7 does), the reporting channel a real
/// socket.
class FakeHost : public Intake::Host {
 public:
  FakeHost() = default;
  FakeHost(const FakeHost&) = delete;
  auto operator=(const FakeHost&) -> FakeHost& = delete;
  FakeHost(FakeHost&&) = delete;
  auto operator=(FakeHost&&) -> FakeHost& = delete;
  ~FakeHost() override {
    if (held) {
      held->CloseAll();
    }
  }

  void Quiesce() override { ++quiesced; }
  auto Install(Handoff handoff) -> bool override {
    ++installs;
    // The workers' and terminators' sends go on the channel set first.
    installed_channel = channel;
    if (held) {
      held->CloseAll();
    }
    held = std::move(handoff);
    return install_ok;
  }
  void Failed(std::string why) override { failure = std::move(why); }
  void ReportOn(int fd) override { channel = fd; }
  void Report(const std::vector<uint8_t>& bytes) override {
    ++reports;
    if (channel >= 0) {
      ::send(channel, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    }
  }
  void Log(Intake::Level level, std::string_view text) override {
    logs.emplace_back(level, std::string(text));
  }

  /// The datagram socket of the handoff in force; -2 with none.
  [[nodiscard]] auto HeldDrops() const -> int {
    return held ? held->Fd(kFdDrops) : -2;
  }
  /// Its document; null with none.
  [[nodiscard]] auto HeldDoc() const -> json {
    return held ? held->doc : json();
  }

  int quiesced = 0;
  int installs = 0;
  int reports = 0;
  bool install_ok = true;
  std::optional<Handoff> held;
  int channel = -1;
  int installed_channel = -1;
  std::string failure;
  std::vector<std::pair<Intake::Level, std::string>> logs;
};

/// What stands refused, or an empty one.
auto Standing(const Intake& intake) -> Refusals::Refusal {
  return intake.Refused().Standing().value_or(Refusals::Refusal{});
}

/// One f-l7: its store, counters, host and intake, bounded.
struct L7 {
  L7() { store.SetMaxEntries(kBound); }
  PolicyStore store{[](const std::shared_ptr<const Policy>&) {}};
  Counters counters;
  FakeHost host;
  Intake intake{&store, &counters, &host, true};
};

TEST(L7IntakeTest, AHandoffWithinTheBoundIsTakenAndSaid) {
  L7 l7;
  Peer peer;
  ASSERT_TRUE(l7.intake.Take(MakeHandoff(3, 1, &peer)));
  EXPECT_EQ(l7.host.quiesced, 1);
  EXPECT_EQ(l7.host.installs, 1);
  EXPECT_EQ(l7.store.Generation(), 3U);
  auto said = peer.Last();
  EXPECT_EQ(said["generation"], 3);
  EXPECT_TRUE(said["refused"].is_null());
  EXPECT_EQ(said["acks"], kTablesAckVersion);
  EXPECT_EQ(said["ruleset_offer"], kRulesetOfferVersion);
  // The channel is the handoff's own socket, set before the install.
  EXPECT_EQ(l7.host.channel, l7.host.HeldDrops());
  EXPECT_EQ(l7.host.installed_channel, l7.host.channel);
}

// The first handoff of a connection, past the bound: refused, said on
// its own socket, kept; the next tables fwd sends whole, within the
// bound, take it.
TEST(L7IntakeTest, ARefusedHandoffIsTakenWithTheNextWholeTables) {
  L7 l7;
  Peer peer;
  auto h = MakeHandoff(1, 3, &peer);
  int drops = h.Fd(kFdDrops);
  EXPECT_FALSE(l7.intake.Take(std::move(h)));
  EXPECT_EQ(l7.host.installs, 0);
  EXPECT_EQ(l7.host.quiesced, 0);
  EXPECT_TRUE(l7.intake.Keeps());
  EXPECT_NE(l7.host.failure.find("handoff refused: its tables hold 3"),
            std::string::npos)
      << l7.host.failure;
  auto said = peer.Last();
  ASSERT_TRUE(said["refused"].is_object()) << said.dump();
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(said["refused"]["generation"], 1);
  // Nothing of this fwd's held.
  EXPECT_EQ(said["refused"]["held"], 0);
  EXPECT_EQ(said["generation"], 0);
  // fwd sends the tables whole after a runtime write brought them
  // within the bound.
  l7.intake.Update(Whole(2, 1));
  EXPECT_EQ(l7.host.installs, 1);
  EXPECT_FALSE(l7.intake.Keeps());
  EXPECT_FALSE(l7.intake.Refused().Standing().has_value());
  EXPECT_EQ(l7.store.Generation(), 2U);
  ASSERT_NE(l7.store.Live(), nullptr);
  EXPECT_EQ(l7.store.Live()->tables.Entries(), 1U);
  said = peer.Last();
  EXPECT_EQ(said["generation"], 2);
  EXPECT_TRUE(said["refused"].is_null());
  // The handoff taken is the one refused, with its own socket.
  EXPECT_EQ(l7.host.HeldDrops(), drops);
  EXPECT_EQ(l7.host.HeldDoc()["table_generation"], 2);
}

// A table update past the bound while a handoff is held: refused, what
// f-l7 held decides, said on the held handoff's socket; nothing is kept
// to retry, and a later one within the bound puts it right.
TEST(L7IntakeTest, ATableUpdateIsRefusedWhileAHandoffIsHeld) {
  L7 l7;
  Peer peer;
  ASSERT_TRUE(l7.intake.Take(MakeHandoff(1, 1, &peer)));
  peer.Drain();
  l7.intake.Update(Delta(1, {"10.0.0.8/32", "10.0.0.9/32"}));
  EXPECT_EQ(l7.store.Generation(), 1U);
  EXPECT_EQ(l7.store.Live()->tables.Entries(), 1U);
  EXPECT_FALSE(l7.intake.Keeps());
  auto said = peer.Last();
  EXPECT_EQ(said["generation"], 1);
  EXPECT_EQ(said["resync"], false);
  EXPECT_EQ(said["refused"]["what"], "tables");
  EXPECT_EQ(said["refused"]["generation"], 2);
  EXPECT_EQ(said["refused"]["held"], 1);
  EXPECT_EQ(l7.counters.table_update_errors.load(), 1U);
  // fwd's next delta is from past what f-l7 holds: a gap, which asks
  // for the tables whole; the refusal stands.
  l7.intake.Update(Delta(2, {"10.0.0.7/32"}));
  said = peer.Last();
  EXPECT_EQ(said["resync"], true);
  EXPECT_EQ(said["refused"]["generation"], 2);
  EXPECT_EQ(l7.counters.table_delta_gaps.load(), 1U);
  // Whole, still past the bound: refused, the later generation.
  l7.intake.Update(Whole(3, 3));
  said = peer.Last();
  EXPECT_EQ(said["refused"]["what"], "tables");
  EXPECT_EQ(said["refused"]["generation"], 3);
  EXPECT_EQ(said["refused"]["held"], 1);
  // Whole, within it: taken, nothing stands; no handoff was retried.
  l7.intake.Update(Whole(4, 2));
  said = peer.Last();
  EXPECT_EQ(said["generation"], 4);
  EXPECT_TRUE(said["refused"].is_null());
  EXPECT_EQ(l7.host.installs, 1);
  EXPECT_EQ(l7.store.Live()->tables.Entries(), 2U);
}

// A reload's handoff refused while one is held: the one held decides,
// the refusal is said and stands while the tables move on with the
// ruleset before.
TEST(L7IntakeTest, AReloadRefusedLeavesTheHandoffHeldInForce) {
  L7 l7;
  Peer first;
  ASSERT_TRUE(l7.intake.Take(MakeHandoff(1, 1, &first)));
  int held_drops = l7.host.HeldDrops();
  Peer second;
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(2, 3, &second)));
  EXPECT_EQ(l7.host.installs, 1);
  EXPECT_TRUE(IsOpen(held_drops));
  EXPECT_NE(l7.host.logs.back().second.find("the previous ruleset stays"),
            std::string::npos);
  // Said on the refused handoff's socket, which is fwd's connection's.
  auto said = second.Last();
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(said["refused"]["held"], 1);
  // A delta on the generation held is taken with the ruleset before;
  // the handoff's refusal stands, up to it.
  l7.intake.Update(Delta(1, {"10.0.0.9/32"}));
  EXPECT_EQ(l7.store.Generation(), 2U);
  said = second.Last();
  EXPECT_EQ(said["generation"], 2);
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(said["refused"]["generation"], 2);
  EXPECT_EQ(said["refused"]["held"], 1);
}

// Refused again and again: each retry with tables still past the bound
// is refused, said, and the handoff kept; no descriptor leaks, and none
// of the kept handoff's is closed until it is let go.
TEST(L7IntakeTest, RepeatedRefusalsKeepTheHandoffAndLeakNothing) {
  L7 l7;
  Peer peer;
  auto h = MakeHandoff(1, 3, &peer);
  int drops = h.Fd(kFdDrops);
  EXPECT_FALSE(l7.intake.Take(std::move(h)));
  peer.Drain();
  size_t fds = OpenFds();
  for (uint64_t g = 2; g <= 6; ++g) {
    l7.intake.Update(Whole(g, 3));
    EXPECT_TRUE(l7.intake.Keeps()) << g;
    EXPECT_EQ(OpenFds(), fds) << g;
    EXPECT_EQ(l7.host.channel, drops) << g;
    auto said = peer.Last();
    EXPECT_EQ(said["refused"]["what"], "handoff") << g;
    EXPECT_EQ(said["refused"]["generation"], g) << g;
    EXPECT_EQ(said["refused"]["held"], 0) << g;
  }
  EXPECT_EQ(l7.host.installs, 0);
  EXPECT_EQ(l7.host.quiesced, 0);
  // A reload's handoff refused for a ruleset that does not read takes
  // the kept one's place: the kept one and its socket are closed, and
  // the new one's socket says the refusal.
  Peer next;
  auto bad = MakeHandoff(7, 1, &next, true, R"({"schema": "nonsense"})");
  int next_drops = bad.Fd(kFdDrops);
  EXPECT_FALSE(l7.intake.Take(std::move(bad)));
  EXPECT_TRUE(l7.intake.Keeps());
  EXPECT_FALSE(IsOpen(drops));
  EXPECT_EQ(l7.host.channel, next_drops);
  // Its descriptors replace the old one's, as many; `next` is new.
  EXPECT_EQ(OpenFds(), fds + 1);
  auto said = next.Last();
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(said["refused"]["generation"], 7);
  EXPECT_TRUE(peer.Tables().empty());
  // Its tables brought within the bound do not make that ruleset read.
  l7.intake.Update(Whole(8, 1));
  said = next.Last();
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(said["refused"]["generation"], 8);
  EXPECT_EQ(l7.host.installs, 0);
  // A handoff that reads, within the bound: taken.
  Peer good;
  EXPECT_TRUE(l7.intake.Take(MakeHandoff(9, 1, &good)));
  EXPECT_FALSE(l7.intake.Keeps());
  EXPECT_TRUE(good.Last()["refused"].is_null());
}

// A handoff refused for want of its rings is not kept: there is
// nothing to retry with tables.
TEST(L7IntakeTest, AHandoffWithoutItsRingsIsNotKept) {
  L7 l7;
  Peer peer;
  size_t fds = OpenFds();
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(1, 1, &peer, false)));
  EXPECT_FALSE(l7.intake.Keeps());
  // Its socket alone is kept, as the channel, beside the peer's end.
  EXPECT_EQ(OpenFds(), fds + 2);
  auto said = peer.Last();
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_NE(said["refused"]["reason"].get<std::string>().find("no "),
            std::string::npos);
  // A whole update has no handoff to retry and no policy to go over.
  l7.intake.Update(Whole(2, 1));
  said = peer.Last();
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(l7.host.installs, 0);
}

// The bug kind_l7 L26 caught: a retried handoff lost its reporting
// channel. The socket the refusal was said on goes back into the
// handoff retried, is the channel while it is installed, and what f-l7
// says after (a delta taken) reaches the same fwd.
TEST(L7IntakeTest, TheReportingChannelSurvivesARetry) {
  L7 l7;
  Peer peer;
  auto h = MakeHandoff(1, 3, &peer);
  int drops = h.Fd(kFdDrops);
  EXPECT_FALSE(l7.intake.Take(std::move(h)));
  EXPECT_EQ(l7.host.channel, drops);
  l7.intake.Update(Whole(2, 3));
  EXPECT_EQ(l7.host.channel, drops);
  EXPECT_TRUE(IsOpen(drops));
  l7.intake.Update(Whole(3, 1));
  ASSERT_EQ(l7.host.installs, 1);
  EXPECT_EQ(l7.host.installed_channel, drops);
  EXPECT_EQ(l7.host.channel, drops);
  EXPECT_EQ(l7.host.HeldDrops(), drops);
  EXPECT_TRUE(IsOpen(drops));
  peer.Drain();
  l7.intake.Update(Delta(3, {"10.0.0.9/32"}));
  auto said = peer.Last();
  EXPECT_EQ(said["generation"], 4);
  EXPECT_TRUE(said["refused"].is_null());
}

// A refused handoff that carries no socket of its own (one before it
// did): the socket of the refusal before stays the channel and goes
// into this one when it is retried.
TEST(L7IntakeTest, AHandoffWithoutASocketTakesTheOneBefore) {
  L7 l7;
  Peer peer;
  auto h = MakeHandoff(1, 3, &peer);
  int drops = h.Fd(kFdDrops);
  EXPECT_FALSE(l7.intake.Take(std::move(h)));
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(2, 3, nullptr)));
  EXPECT_EQ(l7.host.channel, drops);
  EXPECT_TRUE(IsOpen(drops));
  EXPECT_EQ(peer.Last()["refused"]["generation"], 2);
  l7.intake.Update(Whole(3, 1));
  ASSERT_EQ(l7.host.installs, 1);
  EXPECT_EQ(l7.host.HeldDrops(), drops);
  EXPECT_TRUE(peer.Last()["refused"].is_null());
}

// Only what f-l7 takes clears a refusal: not a delta from another
// generation, not a whole update that does not read, not a handoff
// whose workers cannot start, not one refused.
TEST(L7IntakeTest, ARefusalIsClearedOnlyByWhatIsTaken) {
  L7 l7;
  Peer peer;
  ASSERT_TRUE(l7.intake.Take(MakeHandoff(1, 1, &peer)));
  l7.intake.Update(Whole(2, 3));
  ASSERT_TRUE(l7.intake.Refused().Standing().has_value());
  // A gap.
  l7.intake.Update(Delta(5, {"10.0.0.9/32"}));
  EXPECT_EQ(Standing(l7.intake).generation, 2U);
  // A delta that does not read.
  l7.intake.Update(Delta(1, {"nonsense"}));
  EXPECT_EQ(Standing(l7.intake).what, kRefusedTables);
  // A delta from before the refused generation, taken: f-l7 is at 2
  // now, which is the refused one's, so it is answered.
  l7.intake.Update(Delta(1, {"10.0.0.9/32"}));
  EXPECT_FALSE(l7.intake.Refused().Standing().has_value());
  // Refused again; a whole update that does not read refuses again.
  l7.intake.Update(Whole(3, 3));
  json bad = Whole(4, 1);
  bad["tables"][kA] = "nonsense\n";
  l7.intake.Update(bad);
  ASSERT_TRUE(l7.intake.Refused().Standing().has_value());
  EXPECT_EQ(Standing(l7.intake).generation, 4U);
  // A handoff whose workers do not start is not taken.
  l7.host.install_ok = false;
  Peer second;
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(5, 1, &second)));
  EXPECT_TRUE(l7.intake.Refused().Standing().has_value());
  EXPECT_EQ(second.Last(), json());
  // A refused one is what stands instead.
  l7.host.install_ok = true;
  Peer third;
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(6, 3, &third)));
  EXPECT_EQ(Standing(l7.intake).what, kRefusedHandoff);
  // One taken clears it.
  Peer fourth;
  EXPECT_TRUE(l7.intake.Take(MakeHandoff(7, 2, &fourth)));
  EXPECT_FALSE(l7.intake.Refused().Standing().has_value());
  EXPECT_TRUE(fourth.Last()["refused"].is_null());
}

// f-l7 started again while a refusal stands: the new process knows
// nothing of it, and fwd hands it everything whole on its new
// connection. Past the bound, that handoff is refused with nothing
// held; within it, taken.
TEST(L7IntakeTest, AnFl7StartedAgainIsRefusedOrTakesItWhole) {
  Peer peer;
  {
    L7 before;
    ASSERT_TRUE(before.intake.Take(MakeHandoff(4, 1, &peer)));
    before.intake.Update(Whole(5, 3));
    EXPECT_EQ(peer.Last()["refused"]["what"], "tables");
  }
  L7 l7;
  Peer again;
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(6, 3, &again)));
  auto said = again.Last();
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(said["refused"]["generation"], 6);
  EXPECT_EQ(said["refused"]["held"], 0);
  EXPECT_EQ(said["generation"], 0);
  EXPECT_NE(l7.host.logs.back().second.find("no ruleset is held"),
            std::string::npos);
  l7.intake.Update(Whole(7, 2));
  said = again.Last();
  EXPECT_EQ(said["generation"], 7);
  EXPECT_TRUE(said["refused"].is_null());
}

// f-l7 lost fwd and connected again: the handoff kept to retry was the
// connection's before, and is closed.
TEST(L7IntakeTest, ANewConnectionLetsTheKeptHandoffGo) {
  L7 l7;
  Peer peer;
  size_t fds = OpenFds();
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(1, 3, &peer)));
  EXPECT_TRUE(l7.intake.Keeps());
  l7.intake.ConnectionChanged();
  EXPECT_FALSE(l7.intake.Keeps());
  // The channel socket and the peer's end are what is left.
  EXPECT_EQ(OpenFds(), fds + 2);
}

// fwd started again while a refusal stands: its generations count from
// 1 again. What the old fwd was refused does not stand on the new
// connection; f-l7 says generation 0 (nothing of this fwd's) rather
// than the old fwd's number, and a delta of the new fwd's whose base
// happens to be the old number held is not applied to the old tables:
// it asks for them whole.
TEST(L7IntakeTest, FwdStartedAgainNumbersAfresh) {
  L7 l7;
  Peer old_fwd;
  ASSERT_TRUE(l7.intake.Take(MakeHandoff(30, 1, &old_fwd)));
  l7.intake.Update(Whole(31, 3));
  EXPECT_EQ(old_fwd.Last()["refused"]["generation"], 31);
  // The connection lost, and made to the new fwd.
  l7.intake.ConnectionChanged();
  l7.intake.ConnectionChanged();
  EXPECT_FALSE(l7.intake.Refused().Standing().has_value());
  // Its handoff, of the tables it kept on disk: past the bound.
  Peer fwd;
  EXPECT_FALSE(l7.intake.Take(MakeHandoff(1, 3, &fwd)));
  auto said = fwd.Last();
  EXPECT_EQ(said["generation"], 0);
  EXPECT_EQ(said["refused"]["what"], "handoff");
  EXPECT_EQ(said["refused"]["generation"], 1);
  EXPECT_EQ(said["refused"]["held"], 0);
  // The old fwd's tables still decide, at its generation.
  EXPECT_EQ(l7.store.Generation(), 30U);
  // A delta of the new fwd's from "30": not the tables f-l7 holds.
  l7.intake.Update(Delta(30, {"10.0.0.9/32"}));
  EXPECT_EQ(l7.store.Generation(), 30U);
  decltype(Tuple::saddr) nine{};
  nine[0] = 10;
  nine[3] = 9;
  ASSERT_NE(l7.store.Live(), nullptr);
  EXPECT_FALSE(l7.store.Live()->tables.AddrIn(0, kFamilyIpv4, nine));
  said = fwd.Last();
  EXPECT_EQ(said["resync"], true);
  EXPECT_EQ(said["generation"], 0);
  EXPECT_EQ(said["refused"]["generation"], 1);
  // The tables whole, within the bound: the kept handoff taken.
  l7.intake.Update(Whole(2, 1));
  said = fwd.Last();
  EXPECT_EQ(said["generation"], 2);
  EXPECT_TRUE(said["refused"].is_null());
  EXPECT_EQ(l7.host.installs, 2);
  // And its deltas from there are applied.
  l7.intake.Update(Delta(2, {"10.0.0.9/32"}));
  EXPECT_EQ(fwd.Last()["generation"], 3);
  EXPECT_TRUE(l7.store.Live()->tables.AddrIn(0, kFamilyIpv4, nine));
}

// The same with the new fwd's handoff taken: its numbering from there.
TEST(L7IntakeTest, FwdStartedAgainHandsWithinTheBound) {
  L7 l7;
  Peer old_fwd;
  ASSERT_TRUE(l7.intake.Take(MakeHandoff(30, 1, &old_fwd)));
  l7.intake.Update(Delta(30, {"10.0.0.8/32", "10.0.0.9/32"}));
  EXPECT_EQ(old_fwd.Last()["refused"]["what"], "tables");
  l7.intake.ConnectionChanged();
  l7.intake.ConnectionChanged();
  Peer fwd;
  ASSERT_TRUE(l7.intake.Take(MakeHandoff(1, 2, &fwd)));
  auto said = fwd.Last();
  EXPECT_EQ(said["generation"], 1);
  EXPECT_TRUE(said["refused"].is_null());
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
