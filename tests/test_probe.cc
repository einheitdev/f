/// @file test_probe.cc
/// @brief f-probe: what its arguments may be, and a trace of loopback
/// in mtr's raw format.

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "f/probe.h"

namespace f::probe {
namespace {

auto Parse(std::vector<std::string> args) {
  return ParseTraceArgs(args);
}

TEST(ProbeArgs, ReadWhatTheConsoleSends) {
  const auto o = Parse({"-4", "-n", "-c", "5", "-m", "20", "-i", "500",
                        "-W", "800", "-I", "10.9.0.1", "--",
                        "10.9.0.2"});
  ASSERT_TRUE(o.has_value()) << o.error();
  EXPECT_EQ(o->family, 4);
  EXPECT_FALSE(o->names);
  EXPECT_EQ(o->cycles, 5);
  EXPECT_EQ(o->max_hops, 20);
  EXPECT_EQ(o->interval_ms, 500);
  EXPECT_EQ(o->wait_ms, 800);
  EXPECT_EQ(o->source, "10.9.0.1");
  EXPECT_EQ(o->target, "10.9.0.2");
  const auto d = Parse({"example.net"});
  ASSERT_TRUE(d.has_value());
  EXPECT_EQ(d->cycles, 10);
  EXPECT_EQ(d->max_hops, 30);
  EXPECT_TRUE(d->names);
}

TEST(ProbeArgs, RefuseWhatIsNotOneOfThem) {
  for (const auto& bad : std::vector<std::vector<std::string>>{
           {},
           {"--"},
           {"-c", "0", "x"},
           {"-c", "101", "x"},
           {"-c", "1e3", "x"},
           {"-c"},
           {"-m", "65", "x"},
           {"-i", "10", "x"},
           {"-W", "99999", "x"},
           {"-I", "eth0", "x"},
           {"-I", "1.2.3.4;id", "x"},
           {"-x", "x"},
           {"--help"},
           {"a", "b"},
           {"--", "a", "b"},
           {"--", "-c"},
           {std::string(300, 'a')}}) {
    EXPECT_FALSE(Parse(bad).has_value()) << ::testing::PrintToString(bad);
  }
}

// Whether this user may open an unprivileged ICMP socket here.
auto MayPing() -> bool {
  const int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  if (fd < 0) return false;
  close(fd);
  return true;
}

TEST(ProbeTrace, LoopbackIsOneHopInMtrsRawFormat) {
  if (!MayPing()) {
    GTEST_SKIP() << "net.ipv4.ping_group_range does not include this group";
  }
  TraceOptions o;
  o.target = "127.0.0.1";
  o.names = false;
  o.cycles = 3;
  o.max_hops = 5;
  o.interval_ms = 200;
  o.wait_ms = 300;
  std::vector<std::string> lines;
  const auto ran =
      RunTrace(o, [&lines](const std::string& l) { lines.push_back(l); });
  ASSERT_TRUE(ran.has_value()) << ran.error();
  int sent = 0;
  int answered = 0;
  int hops = 0;
  for (const auto& l : lines) {
    if (l.starts_with("x 0 ")) ++sent;
    if (l.starts_with("p 0 ")) ++answered;
    if (l == "h 0 127.0.0.1") ++hops;
    // Nothing beyond the first hop: the target answered it.
    EXPECT_FALSE(l.starts_with("x 1 ")) << l;
  }
  EXPECT_EQ(sent, 3);
  EXPECT_EQ(answered, 3);
  EXPECT_EQ(hops, 1);
}

}  // namespace
}  // namespace f::probe
