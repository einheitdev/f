/// @file test_l7_raw_socket.cc
/// @brief f-l7's sends (f/l7/raw_socket.h): the frame a packet leaves
/// as on the link the datapath forwarded its flow by, and the raw
/// socket it falls back to. The sockets themselves need CAP_NET_RAW to
/// make and are held to the wire by tests/system/test_l7_gateway.py
/// (`multiwan`); here the frame, and the fallback on sockets anyone
/// can make.

#include "f/l7/raw_socket.h"

#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <vector>

namespace f::l7 {
namespace {

// Frames are the subject here, so their bytes are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

auto Hop9() -> LinkHop {
  LinkHop hop;
  hop.ifindex = 9;
  hop.dmac = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  hop.smac = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
  return hop;
}

// A version and a length, of different widths.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto Packet(uint8_t version, size_t size) -> std::vector<uint8_t> {
  std::vector<uint8_t> p(size, 0x5A);
  p[0] = static_cast<uint8_t>((version << 4) | (version == 4 ? 5 : 0));
  return p;
}

TEST(BuildFrame, AnIpv4PacketBehindTheNextHopsAndTheLinksMacs) {
  auto packet = Packet(4, 60);
  std::vector<uint8_t> buf(2048);
  LinkHop hop = Hop9();
  auto frame = BuildFrame(packet, hop, buf);
  ASSERT_EQ(frame.size(), 14U + 60U);
  EXPECT_TRUE(std::equal(hop.dmac.begin(), hop.dmac.end(), frame.begin()));
  EXPECT_TRUE(std::equal(hop.smac.begin(), hop.smac.end(), frame.begin() + 6));
  EXPECT_EQ(frame[12], 0x08);
  EXPECT_EQ(frame[13], 0x00);
  EXPECT_TRUE(std::equal(packet.begin(), packet.end(), frame.begin() + 14));
}

TEST(BuildFrame, AnIpv6PacketIsTypedAsIpv6) {
  auto packet = Packet(6, 80);
  std::vector<uint8_t> buf(2048);
  auto frame = BuildFrame(packet, Hop9(), buf);
  ASSERT_EQ(frame.size(), 14U + 80U);
  EXPECT_EQ(frame[12], 0x86);
  EXPECT_EQ(frame[13], 0xDD);
}

TEST(BuildFrame, NeitherFamilyOrShortIsNoFrame) {
  std::vector<uint8_t> buf(2048);
  EXPECT_TRUE(BuildFrame(Packet(5, 60), Hop9(), buf).empty());
  EXPECT_TRUE(BuildFrame(Packet(4, 19), Hop9(), buf).empty());
  EXPECT_TRUE(BuildFrame(Packet(6, 39), Hop9(), buf).empty());
  EXPECT_TRUE(BuildFrame({}, Hop9(), buf).empty());
}

TEST(BuildFrame, APacketLongerThanTheBufferIsNoFrame) {
  std::vector<uint8_t> buf(14 + 59);
  EXPECT_TRUE(BuildFrame(Packet(4, 60), Hop9(), buf).empty());
  std::vector<uint8_t> fits(14 + 60);
  EXPECT_EQ(BuildFrame(Packet(4, 60), Hop9(), fits).size(), 74U);
}

/// A datagram socket pair: what is "sent" on one end is read on the
/// other. Not a packet socket, so the kernel refuses a link send on it.
class Pair {
 public:
  Pair() { ::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fds_.data()); }
  Pair(const Pair&) = delete;
  auto operator=(const Pair&) -> Pair& = delete;
  Pair(Pair&&) = delete;
  auto operator=(Pair&&) -> Pair& = delete;
  ~Pair() {
    ::close(fds_[0]);
    ::close(fds_[1]);
  }
  [[nodiscard]] auto Here() const -> int { return fds_[0]; }

 private:
  std::array<int, 2> fds_{-1, -1};
};

TEST(RawSender, WithoutALinkSocketAHopsLinkIsNotTried) {
  // No socket can be had here that takes a raw IPv4 send without the
  // privilege: what is held is that the send went the route's way and
  // failed there, not that it was tried on a link it has no socket for.
  RawSender sender(-1, -1);
  Hop hop{.ifindex = 3, .link = Hop9()};
  EXPECT_EQ(sender.Send(Packet(4, 60), hop), SendResult::kFailed);
  EXPECT_EQ(sender.LastError(), EAFNOSUPPORT);
}

TEST(RawSender, ALinkSendTheKernelRefusesFallsBackToTheRoute) {
  Pair link;
  RawSender sender(-1, -1, link.Here());
  Hop hop{.ifindex = 3, .link = Hop9()};
  EXPECT_EQ(sender.Send(Packet(4, 60), hop), SendResult::kFailed);
  // The route's error, after the link's: the fallback was taken.
  EXPECT_EQ(sender.LastError(), EAFNOSUPPORT);
}

TEST(RawSender, ANonIpPacketIsNotSentOnTheLink) {
  Pair link;
  RawSender sender(-1, -1, link.Here());
  Hop hop{.ifindex = 3, .link = Hop9()};
  EXPECT_EQ(sender.Send(Packet(5, 60), hop), SendResult::kFailed);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
