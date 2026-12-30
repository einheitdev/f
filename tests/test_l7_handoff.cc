/// @file test_l7_handoff.cc
/// @brief The handoff from fwd to f-l7 over a socketpair: descriptors
/// and the document, refusals, and the policy read out of it.

#include "f/l7/handoff.h"

#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace f::l7 {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

class Pair {
 public:
  Pair() { EXPECT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds_.data()), 0); }
  Pair(const Pair&) = delete;
  auto operator=(const Pair&) -> Pair& = delete;
  Pair(Pair&&) = delete;
  auto operator=(Pair&&) -> Pair& = delete;
  ~Pair() {
    for (int fd : fds_) {
      if (fd >= 0) {
        ::close(fd);
      }
    }
  }
  [[nodiscard]] auto A() const -> int { return fds_[0]; }
  [[nodiscard]] auto B() const -> int { return fds_[1]; }
  void CloseA() {
    ::close(fds_[0]);
    fds_[0] = -1;
  }

 private:
  std::array<int, 2> fds_{-1, -1};
};

auto Inode(int fd) -> ino_t {
  struct stat st{};
  EXPECT_EQ(::fstat(fd, &st), 0);
  return st.st_ino;
}

TEST(L7HandoffTest, DescriptorsAndDocumentArrive) {
  Pair p;
  std::array<int, 2> pipe_fds{};
  ASSERT_EQ(::pipe(pipe_fds.data()), 0);
  std::vector<NamedFd> fds = {{"ring0", pipe_fds[0]}, {"raw4", pipe_fds[1]}};
  nlohmann::json doc = {{"abi", 1}, {"mark", 0x10000000}};
  ASSERT_TRUE(SendHandoff(p.A(), doc, fds).has_value());
  auto h = RecvHandoff(p.B());
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_EQ(h->doc["mark"], 0x10000000);
  ASSERT_EQ(h->fds.size(), 2U);
  EXPECT_EQ(h->fds[0].name, "ring0");
  // The same pipe, by another descriptor.
  EXPECT_NE(h->Fd("ring0"), pipe_fds[0]);
  EXPECT_EQ(Inode(h->Fd("ring0")), Inode(pipe_fds[0]));
  EXPECT_EQ(h->Fd("nope"), -1);
  // Received close-on-exec.
  EXPECT_NE(::fcntl(h->Fd("raw4"), F_GETFD) & FD_CLOEXEC, 0);
  ASSERT_EQ(::write(h->Fd("raw4"), "x", 1), 1);
  char c = 0;
  ASSERT_EQ(::read(pipe_fds[0], &c, 1), 1);
  EXPECT_EQ(c, 'x');
  h->CloseAll();
  ::close(pipe_fds[0]);
  ::close(pipe_fds[1]);
}

TEST(L7HandoffTest, TwoInARowAndALargeDocument) {
  Pair p;
  std::string big(1 << 20, 'a');
  std::thread sender([&] {
    EXPECT_TRUE(SendHandoff(p.A(), {{"n", 1}, {"big", big}}, {}).has_value());
    EXPECT_TRUE(SendHandoff(p.A(), {{"n", 2}}, {}).has_value());
  });
  auto one = RecvHandoff(p.B());
  auto two = RecvHandoff(p.B());
  sender.join();
  ASSERT_TRUE(one.has_value()) << one.error();
  ASSERT_TRUE(two.has_value()) << two.error();
  EXPECT_EQ(one->doc["big"].get<std::string>().size(), big.size());
  EXPECT_EQ(two->doc["n"], 2);
}

TEST(L7HandoffTest, ClosedIsSaid) {
  Pair p;
  p.CloseA();
  auto h = RecvHandoff(p.B());
  ASSERT_FALSE(h.has_value());
  EXPECT_EQ(h.error(), "closed");
}

TEST(L7HandoffTest, NotAHandoffIsRefused) {
  Pair p;
  std::array<uint32_t, 3> header = {0xDEADBEEF, 1, 2};
  ASSERT_EQ(::send(p.A(), header.data(), sizeof(header), 0),
            static_cast<ssize_t>(sizeof(header)));
  auto h = RecvHandoff(p.B());
  ASSERT_FALSE(h.has_value());
  EXPECT_NE(h.error().find("magic"), std::string::npos);
}

TEST(L7HandoffTest, NamesAndDescriptorsMustAgree) {
  Pair p;
  std::array<uint32_t, 3> header = {kHandoffMagic, kHandoffVersion, 0};
  std::string body = R"({"fds": ["a", "b"]})";
  header[2] = static_cast<uint32_t>(body.size());
  ASSERT_EQ(::send(p.A(), header.data(), sizeof(header), 0),
            static_cast<ssize_t>(sizeof(header)));
  ASSERT_EQ(::send(p.A(), body.data(), body.size(), 0),
            static_cast<ssize_t>(body.size()));
  auto h = RecvHandoff(p.B());
  ASSERT_FALSE(h.has_value());
  EXPECT_NE(h.error().find("2 descriptors named, 0 came"), std::string::npos);
}

TEST(L7HandoffTest, AnotherVersionIsRefused) {
  Pair p;
  std::array<uint32_t, 3> header = {kHandoffMagic, kHandoffVersion + 1, 0};
  ASSERT_EQ(::send(p.A(), header.data(), sizeof(header), 0),
            static_cast<ssize_t>(sizeof(header)));
  auto h = RecvHandoff(p.B());
  ASSERT_FALSE(h.has_value());
  EXPECT_NE(h.error().find("version"), std::string::npos);
}

auto RulesetWithTable(bool writable) -> std::string {
  return std::string(R"({
    "schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 1,
    "source_sha256": "",
    "tables": {"0": {"name": "names", "kind": "fqdn",
                     "source": "/var/lib/f/tables/names.txt",
                     "writable": )") +
         (writable ? "true" : "false") + R"(}},
    "zones": {"lan": {
      "zone_id": 9, "fail": "closed", "names": "drops", "first_rule": 0,
      "bypass": null,
      "held": [{"rule": 0, "proto": "tcp", "ports": [[443, 443]]}],
      "rules": [
        {"rule": 0, "line": 3, "text": "drop if tls.sni in names",
         "action": "drop", "verdict": "deny",
         "when": {"all": [{"field": "tls.sni", "op": "in_table",
                           "table": 0}]}},
        {"rule": null, "line": 0, "text": "default allow",
         "action": "allow", "verdict": "allow", "when": {"all": []}}]}}})";
}

TEST(L7HandoffTest, PolicyReadsTheTablesTheDocumentCarries) {
  nlohmann::json doc = {
      {"ruleset", RulesetWithTable(false)},
      {"tables", {{"/var/lib/f/tables/names.txt", "*.bad.example = 1\n"}}}};
  auto p = PolicyOf(doc);
  ASSERT_TRUE(p.has_value()) << p.error();
  EXPECT_TRUE(p->tables.NameIn(0, "x.bad.example"));
  EXPECT_FALSE(p->tables.NameIn(0, "good.example"));
  EXPECT_EQ(p->ruleset.zones.at(9).rules.size(), 2U);
}

TEST(L7HandoffTest, PolicyRefusesAMissingTableUnlessWritable) {
  auto missing = PolicyOf({{"ruleset", RulesetWithTable(false)}});
  EXPECT_FALSE(missing.has_value());
  auto writable = PolicyOf({{"ruleset", RulesetWithTable(true)}});
  EXPECT_TRUE(writable.has_value());
  EXPECT_FALSE(PolicyOf(nlohmann::json::object()).has_value());
  EXPECT_FALSE(PolicyOf({{"ruleset", "{}"}}).has_value());
}

// A gateway update (f/l7_gateway_host.h): told apart from a handoff, a
// table update and a ruleset offered ahead.
TEST(L7HandoffTest, AGatewayUpdateIsToldApart) {
  nlohmann::json g = {{"update", "gateway"}, {"gateway", {{"v", 1}}}};
  EXPECT_TRUE(IsGatewayUpdate(g));
  EXPECT_FALSE(IsTableUpdate(g));
  EXPECT_FALSE(IsRulesetOffer(g));
  EXPECT_FALSE(IsGatewayUpdate({{"update", "ruleset"}}));
  EXPECT_FALSE(IsGatewayUpdate({{"gateway", {{"v", 1}}}}));
  EXPECT_FALSE(IsGatewayUpdate(nlohmann::json::array()));
}

TEST(L7HandoffTest, FL7sHelloIsToldApartAndCarriesItsListeners) {
  nlohmann::json hello = {{"hello", kHelloVersion},
                          {"gateway", {29001}}};
  EXPECT_TRUE(IsHello(hello));
  EXPECT_FALSE(IsGatewayUpdate(hello));
  EXPECT_FALSE(IsHello({{"hello", "yes"}}));
  EXPECT_FALSE(IsHello({{"update", "gateway"}}));
  Pair p;
  std::array<int, 2> held{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, held.data()), 0);
  std::array<NamedFd, 1> fds{{{"gw.29001", held[0]}}};
  ASSERT_TRUE(SendHandoff(p.A(), hello, fds));
  ASSERT_TRUE(HandoffWhole(p.B()));
  auto h = RecvHandoff(p.B());
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_TRUE(IsHello(h->doc));
  EXPECT_EQ(Inode(h->Fd("gw.29001")), Inode(held[0]));
  h->CloseAll();
  ::close(held[0]);
  ::close(held[1]);
}

TEST(L7HandoffTest, AHelloSaysWhetherFL7HoldsTheProxyListeners) {
  nlohmann::json hello = {{"hello", kHelloVersion},
                          {"gateway", nlohmann::json::array()},
                          {"proxy_hold", kProxyHoldVersion}};
  EXPECT_TRUE(HelloHoldsProxy(hello));
  // An f-l7 from before says nothing of it.
  hello.erase("proxy_hold");
  EXPECT_TRUE(IsHello(hello));
  EXPECT_FALSE(HelloHoldsProxy(hello));
  EXPECT_FALSE(HelloHoldsProxy({{"hello", 1}, {"proxy_hold", "yes"}}));
  EXPECT_FALSE(HelloHoldsProxy({{"hello", 1}, {"proxy_hold", 0}}));
  EXPECT_FALSE(HelloHoldsProxy({{"update", "proxy_hold"}}));
}

TEST(L7HandoffTest, AProxyHoldUpdateIsToldApartAndCarriesTheLink) {
  nlohmann::json doc = {{"update", "proxy_hold"}, {"v", kProxyHoldVersion}};
  EXPECT_TRUE(IsProxyHoldUpdate(doc));
  EXPECT_FALSE(IsGatewayUpdate(doc));
  EXPECT_FALSE(IsTableUpdate(doc));
  EXPECT_FALSE(IsRulesetOffer(doc));
  EXPECT_FALSE(IsHello(doc));
  EXPECT_FALSE(IsProxyHoldUpdate({{"update", "gateway"}}));
  EXPECT_FALSE(IsProxyHoldUpdate({{"hello", 1}}));
  Pair p;
  std::array<int, 2> link{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, link.data()), 0);
  std::array<NamedFd, 1> fds{
      {{.name = std::string(kFdLookupLink), .fd = link[0]}}};
  ASSERT_TRUE(SendHandoff(p.A(), doc, fds));
  auto h = RecvHandoff(p.B());
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_TRUE(IsProxyHoldUpdate(h->doc));
  EXPECT_EQ(Inode(h->Fd(kFdLookupLink)), Inode(link[0]));
  h->CloseAll();
  ::close(link[0]);
  ::close(link[1]);
}

TEST(L7HandoffTest, AHandoffIsWholeOnlyOnceAllOfItCame) {
  Pair p;
  EXPECT_FALSE(HandoffWhole(p.B())) << "nothing yet";
  std::string body = R"({"hello": 1, "fds": []})";
  std::array<uint32_t, 3> header = {
      kHandoffMagic, kHandoffVersion, static_cast<uint32_t>(body.size())};
  ASSERT_EQ(::send(p.A(), header.data(), 6, 0), 6);
  EXPECT_FALSE(HandoffWhole(p.B())) << "half a header";
  // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  const char* rest = reinterpret_cast<const char*>(header.data()) + 6;
  ASSERT_EQ(::send(p.A(), rest, sizeof(header) - 6, 0),
            static_cast<ssize_t>(sizeof(header) - 6));
  ASSERT_EQ(::send(p.A(), body.data(), 5, 0), 5);
  EXPECT_FALSE(HandoffWhole(p.B())) << "part of the document";
  ASSERT_EQ(::send(p.A(), body.data() + 5, body.size() - 5, 0),
            static_cast<ssize_t>(body.size() - 5));
  EXPECT_TRUE(HandoffWhole(p.B()));
  auto h = RecvHandoff(p.B());
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_TRUE(IsHello(h->doc));
  // What is no handoff is "whole": the read refuses it at once.
  std::array<uint32_t, 3> bad = {0xDEADBEEF, 1, 2};
  ASSERT_EQ(::send(p.A(), bad.data(), sizeof(bad), 0),
            static_cast<ssize_t>(sizeof(bad)));
  EXPECT_TRUE(HandoffWhole(p.B()));
  EXPECT_FALSE(RecvHandoff(p.B()).has_value());
  p.CloseA();
  EXPECT_TRUE(HandoffWhole(p.B())) << "the end of the stream";
}

// A ruleset offered ahead of a reload: told apart from a handoff and a
// table update, and read as a handoff's ruleset and tables are.
TEST(L7HandoffTest, ARulesetOfferedAheadReadsAsAHandoffsPolicy) {
  nlohmann::json offer = {
      {"update", "ruleset"},
      {"bundle", "/var/lib/f/compiled/b"},
      {"ruleset", RulesetWithTable(true)},
      {"tables", {{"/var/lib/f/tables/names.txt", "*.bad.example = 1\n"}}}};
  EXPECT_TRUE(IsRulesetOffer(offer));
  EXPECT_FALSE(IsTableUpdate(offer));
  EXPECT_FALSE(IsRulesetOffer({{"update", "tables"}}));
  EXPECT_FALSE(IsRulesetOffer({{"ruleset", "{}"}}));
  EXPECT_FALSE(IsRulesetOffer(nlohmann::json::array()));
  auto p = PolicyOf(offer);
  ASSERT_TRUE(p.has_value()) << p.error();
  EXPECT_TRUE(p->tables.NameIn(0, "x.bad.example"));
}

// A runtime write to a table f-l7 reads: fwd sends the table's file
// again, with no descriptors, and f-l7 reads it into the policy in
// force without a reload.
TEST(L7HandoffTest, ATableUpdateRefillsTheTablesItNames) {
  nlohmann::json doc = {
      {"ruleset", RulesetWithTable(true)},
      {"tables", {{"/var/lib/f/tables/names.txt", "*.bad.example = 1\n"}}}};
  auto p = PolicyOf(doc);
  ASSERT_TRUE(p.has_value()) << p.error();
  nlohmann::json update = {
      {"update", "tables"},
      {"tables", {{"/var/lib/f/tables/names.txt", "new.example = 2\n"}}}};
  EXPECT_TRUE(IsTableUpdate(update));
  EXPECT_FALSE(IsTableUpdate(doc));
  auto next = ApplyTableUpdate(*p, update);
  ASSERT_TRUE(next.has_value()) << next.error();
  // Refilled, not added to: the old entry is gone.
  EXPECT_TRUE(next->tables.NameIn(0, "new.example"));
  EXPECT_FALSE(next->tables.NameIn(0, "x.bad.example"));
  // The policy it was made from is left as it was.
  EXPECT_TRUE(p->tables.NameIn(0, "x.bad.example"));
  // An emptied file empties the table.
  auto empty = ApplyTableUpdate(
      *next, {{"update", "tables"},
              {"tables", {{"/var/lib/f/tables/names.txt", ""}}}});
  ASSERT_TRUE(empty.has_value());
  EXPECT_FALSE(empty->tables.NameIn(0, "new.example"));
  // A file the ruleset does not read changes nothing.
  auto other = ApplyTableUpdate(
      *next, {{"update", "tables"}, {"tables", {{"/elsewhere", "a.b = 1"}}}});
  ASSERT_TRUE(other.has_value());
  EXPECT_TRUE(other->tables.NameIn(0, "new.example"));
}

TEST(L7HandoffTest, ATableUpdateThatIsNotEntriesChangesNothing) {
  auto p = PolicyOf({{"ruleset", RulesetWithTable(true)}});
  ASSERT_TRUE(p.has_value());
  auto bad = ApplyTableUpdate(
      *p, {{"update", "tables"},
           {"tables", {{"/var/lib/f/tables/names.txt", "not a name!\n"}}}});
  EXPECT_FALSE(bad.has_value());
  EXPECT_FALSE(ApplyTableUpdate(*p, {{"update", "other"}}).has_value());
}

// An update goes over the handoff's own stream, with no descriptors.
TEST(L7HandoffTest, ATableUpdateTravelsWithoutDescriptors) {
  Pair p;
  nlohmann::json update = {{"update", "tables"},
                           {"tables", {{"/x", "1.2.3.4/32\n"}}}};
  ASSERT_TRUE(SendHandoff(p.A(), update, {}).has_value());
  auto h = RecvHandoff(p.B());
  ASSERT_TRUE(h.has_value()) << h.error();
  EXPECT_TRUE(h->fds.empty());
  EXPECT_TRUE(IsTableUpdate(h->doc));
  EXPECT_EQ(h->doc["tables"]["/x"], "1.2.3.4/32\n");
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
