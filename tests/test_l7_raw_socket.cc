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
#include <span>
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

TEST(HopGivenBack, TheTtlIsOneMoreAndTheChecksumRight) {
  // An IPv4 header at TTL 63, as f-l7 builds a held segment of the
  // box's own flow from one its socket sent at 64.
  std::vector<uint8_t> packet = {0x45, 0, 0, 20, 0, 1, 0x40, 0, 63, 6,
                                 0,    0, 10, 0, 0, 1, 10,   0, 0, 2};
  std::vector<uint8_t> buf(64);
  auto back = HopGivenBack(packet, buf);
  ASSERT_EQ(back.size(), 20U);
  EXPECT_EQ(back[8], 64);
  // The header sums to all ones with its checksum in place.
  uint32_t sum = 0;
  for (size_t i = 0; i < 20; i += 2) {
    sum += (static_cast<uint32_t>(back[i]) << 8) | back[i + 1];
  }
  while ((sum >> 16) != 0) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }
  EXPECT_EQ(sum, 0xFFFFU);
  // The packet it was given is not touched.
  EXPECT_EQ(packet[8], 63);
}

TEST(HopGivenBack, AnIpv6HopLimitIsOneMore) {
  auto packet = Packet(6, 60);
  packet[7] = 63;
  std::vector<uint8_t> buf(64);
  auto back = HopGivenBack(packet, buf);
  ASSERT_EQ(back.size(), 60U);
  EXPECT_EQ(back[7], 64);
}

TEST(HopGivenBack, NoneForTheLargestTtlAShortBufferOrNoIp) {
  std::vector<uint8_t> buf(64);
  auto at255 = Packet(6, 60);
  at255[7] = 255;
  EXPECT_TRUE(HopGivenBack(at255, buf).empty());
  std::vector<uint8_t> small(59);
  EXPECT_TRUE(HopGivenBack(Packet(6, 60), small).empty());
  EXPECT_TRUE(HopGivenBack(Packet(5, 60), buf).empty());
  EXPECT_TRUE(HopGivenBack({}, buf).empty());
}

TEST(BuildFrame, APacketLongerThanTheBufferIsNoFrame) {
  std::vector<uint8_t> buf(14 + 59);
  EXPECT_TRUE(BuildFrame(Packet(4, 60), Hop9(), buf).empty());
  std::vector<uint8_t> fits(14 + 60);
  EXPECT_EQ(BuildFrame(Packet(4, 60), Hop9(), fits).size(), 74U);
}

// A real IPv4 header of 20 bytes, its checksum right, at TTL `ttl`.
auto Ipv4(uint8_t ttl) -> std::vector<uint8_t> {
  std::vector<uint8_t> p = {0x45, 0x00, 0x00, 0x3C, 0x12, 0x34, 0x40, 0x00,
                            ttl,  0x06, 0x00, 0x00, 10,   0,    0,    2,
                            198,  51,   100,  7};
  p.resize(60, 0x5A);
  uint32_t sum = 0;
  for (size_t i = 0; i < 20; i += 2) {
    sum += (static_cast<uint32_t>(p[i]) << 8) | p[i + 1];
  }
  while ((sum >> 16) != 0) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }
  p[10] = static_cast<uint8_t>((~sum >> 8) & 0xFF);
  p[11] = static_cast<uint8_t>(~sum & 0xFF);
  return p;
}

// Whether the IPv4 header at `ip` sums to 0xFFFF, as a right one does.
auto HeaderSumsRight(std::span<const uint8_t> ip) -> bool {
  uint32_t sum = 0;
  for (size_t i = 0; i < 20; i += 2) {
    sum += (static_cast<uint32_t>(ip[i]) << 8) | ip[i + 1];
  }
  while ((sum >> 16) != 0) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }
  return sum == 0xFFFF;
}

TEST(BuildFrame, IntoAPortTheTtlIsTheOneTheClientSent) {
  // f-l7 built the segment as forwarding sends it on (TTL 63 for the
  // client's 64); the kernel takes one off again as it forwards a frame
  // that enters a port.
  auto packet = Ipv4(63);
  std::vector<uint8_t> buf(2048);
  LinkHop hop = Hop9();
  hop.ingress = true;
  auto frame = BuildFrame(packet, hop, buf);
  ASSERT_EQ(frame.size(), 14U + 60U);
  EXPECT_TRUE(std::equal(hop.dmac.begin(), hop.dmac.end(), frame.begin()));
  EXPECT_EQ(frame[14 + 8], 64);
  EXPECT_TRUE(HeaderSumsRight(frame.subspan(14)));
  // Only the TTL and the checksum differ from what f-l7 built.
  for (size_t i = 0; i < packet.size(); ++i) {
    if (i == 8 || i == 10 || i == 11) {
      continue;
    }
    EXPECT_EQ(frame[14 + i], packet[i]) << i;
  }
  // The packet itself is not touched: a fallback sends it as built.
  EXPECT_EQ(packet[8], 63);
  // Out of a port, as forwarded already: as built.
  hop.ingress = false;
  auto out = BuildFrame(packet, hop, buf);
  ASSERT_EQ(out.size(), 74U);
  EXPECT_EQ(out[14 + 8], 63);
}

TEST(BuildFrame, IntoAPortTheHopLimitIsTheOneTheClientSent) {
  auto packet = Packet(6, 80);
  packet[7] = 63;
  std::vector<uint8_t> buf(2048);
  LinkHop hop = Hop9();
  hop.ingress = true;
  auto frame = BuildFrame(packet, hop, buf);
  ASSERT_EQ(frame.size(), 14U + 80U);
  EXPECT_EQ(frame[14 + 7], 64);
  EXPECT_EQ(packet[7], 63);
}

TEST(BuildFrame, IntoAPortATtlAtItsLargestIsNoFrame) {
  std::vector<uint8_t> buf(2048);
  LinkHop hop = Hop9();
  hop.ingress = true;
  EXPECT_TRUE(BuildFrame(Ipv4(255), hop, buf).empty());
  auto six = Packet(6, 80);
  six[7] = 255;
  EXPECT_TRUE(BuildFrame(six, hop, buf).empty());
  // An IPv4 header longer than the packet says it is no header.
  auto odd = Ipv4(63);
  odd[0] = 0x4F;
  odd.resize(40);
  EXPECT_TRUE(BuildFrame(odd, hop, buf).empty());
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
