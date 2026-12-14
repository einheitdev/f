/// @file test_l7_proxy_v2.cc
/// @brief The PROXY protocol v2 header f-l7 sends a `proxy to`
/// upstream (f/l7/proxy_v2.h), byte for byte against the specification
/// (haproxy.org's proxy-protocol.txt, § 2.2).

#include "f/l7/proxy_v2.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Addresses, ports and byte offsets are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

auto V4Flow() -> Tuple {
  Tuple t;
  t.family = kFamilyIpv4;
  t.saddr = testing::V4(192, 168, 1, 20);
  t.daddr = testing::V4(203, 0, 113, 9);
  t.sport = 51000;
  t.dport = 443;
  return t;
}

auto V6Flow() -> Tuple {
  Tuple t;
  t.family = kFamilyIpv6;
  t.saddr[0] = 0x20;
  t.saddr[1] = 0x01;
  t.saddr[2] = 0x0d;
  t.saddr[3] = 0xb8;
  t.saddr[15] = 2;
  t.daddr = t.saddr;
  t.daddr[5] = 1;
  t.daddr[15] = 9;
  t.sport = 40000;
  t.dport = 80;
  return t;
}

TEST(L7ProxyV2, Ipv4WithAuthorityIsTheSpecificationsBytes) {
  auto h = EncodeProxyV2(V4Flow(), "www.example.com");
  std::vector<uint8_t> want = {
      // The signature.
      0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54,
      0x0A,
      // Version 2, PROXY; TCP over IPv4; 12 + 3 + 15 bytes follow.
      0x21, 0x11, 0x00, 30,
      // 192.168.1.20 to 203.0.113.9, 51000 to 443.
      192, 168, 1, 20, 203, 0, 113, 9, 0xC7, 0x38, 0x01, 0xBB,
      // PP2_TYPE_AUTHORITY, 15 bytes.
      0x02, 0x00, 15};
  want.insert(want.end(), {'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l',
                           'e', '.', 'c', 'o', 'm'});
  EXPECT_EQ(h, want);
}

TEST(L7ProxyV2, Ipv4WithoutAuthorityHasNoTlv) {
  auto h = EncodeProxyV2(V4Flow(), "");
  ASSERT_EQ(h.size(), kProxyV2Fixed + 12);
  EXPECT_EQ(h[13], kProxyV2Inet);
  EXPECT_EQ(h[15], 12);
}

TEST(L7ProxyV2, Ipv6RoundTrips) {
  auto h = EncodeProxyV2(V6Flow(), "a.internal");
  ASSERT_EQ(h.size(), kProxyV2Fixed + 36 + 3 + 10);
  EXPECT_EQ(h[13], kProxyV2Inet6);
  auto back = DecodeProxyV2(h);
  ASSERT_TRUE(back);
  EXPECT_EQ(back->size, h.size());
  EXPECT_EQ(back->flow.family, kFamilyIpv6);
  EXPECT_EQ(back->flow.saddr, V6Flow().saddr);
  EXPECT_EQ(back->flow.daddr, V6Flow().daddr);
  EXPECT_EQ(back->flow.sport, 40000);
  EXPECT_EQ(back->flow.dport, 80);
  EXPECT_EQ(back->authority, "a.internal");
}

TEST(L7ProxyV2, ANameTooLongForDnsIsLeftOut) {
  std::string long_name(254, 'a');
  auto h = EncodeProxyV2(V4Flow(), long_name);
  EXPECT_EQ(h.size(), kProxyV2Fixed + 12);
  auto back = DecodeProxyV2(h);
  ASSERT_TRUE(back);
  EXPECT_TRUE(back->authority.empty());
}

TEST(L7ProxyV2, AnUnknownFamilyEncodesNothing) {
  Tuple t;
  EXPECT_TRUE(EncodeProxyV2(t, "x").empty());
}

TEST(L7ProxyV2, DecodeRefusesWhatIsNotAWholeHeader) {
  auto h = EncodeProxyV2(V4Flow(), "www.example.com");
  // Cut short.
  EXPECT_FALSE(DecodeProxyV2(std::span(h).first(h.size() - 1)));
  // Another signature.
  auto bad = h;
  bad[0] = 0;
  EXPECT_FALSE(DecodeProxyV2(bad));
  // A TLV whose length runs past the header.
  bad = h;
  bad[30] = 99;
  EXPECT_FALSE(DecodeProxyV2(bad));
  // What follows the header is not the header's.
  auto more = h;
  more.push_back('G');
  auto back = DecodeProxyV2(more);
  ASSERT_TRUE(back);
  EXPECT_EQ(back->size, h.size());
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
