/// @file test_sysconfig_edit.cc
/// @brief `set address` edits the system configuration, in place.
///
/// The interesting property is not that the address lands — it is that
/// nothing else moves. An operator's comments are why the file is
/// readable at 18:00 with a serial console in one hand, so an edit
/// that eats them is a regression even though the model would still
/// validate.

#include <gtest/gtest.h>

#include <string>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/model.h"
#include "f/sysconfig/parse.h"

namespace {

using f::sysconfig::AddressMode;
using f::sysconfig::ClearInterfaceAddress;
using f::sysconfig::InterfaceSeed;
using f::sysconfig::ParseSystemConfigString;
using f::sysconfig::RemoveInterfaceAddress;
using f::sysconfig::SetInterfaceAddress;

constexpr const char* kDoc = R"(# the appliance
zones:
  # the office-facing port
  wan:
  lan:

interfaces:
  # pinned to the port it was commissioned on
  wan0:
    mac: "52:54:00:aa:bb:01"
    address: dhcp
    zone: wan

  lan0:
    mac: "52:54:00:aa:bb:02"
    address: 10.10.0.1/24
    zone: lan
)";

auto AddressOf(const std::string& doc, const std::string& iface)
    -> std::string {
  auto parsed = ParseSystemConfigString(doc);
  if (!parsed) return "<parse failed>";
  for (const auto& i : parsed->interfaces) {
    if (i.name == iface) {
      if (i.mode == AddressMode::kDhcpClient) return "dhcp";
      if (i.mode == AddressMode::kUnconfigured) return "none";
      return i.address;
    }
  }
  return "<absent>";
}

TEST(SysconfigEdit, ReplacesTheAddressAndNothingElse) {
  auto out = SetInterfaceAddress(kDoc, "lan0", "192.168.4.1/24");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_EQ(AddressOf(*out, "lan0"), "192.168.4.1/24");
  // Untouched neighbours.
  EXPECT_EQ(AddressOf(*out, "wan0"), "dhcp");
  EXPECT_NE(out->find("# the office-facing port"),
            std::string::npos);
  EXPECT_NE(out->find("# pinned to the port it was commissioned on"),
            std::string::npos);
  EXPECT_NE(out->find("zone: lan"), std::string::npos);
  EXPECT_EQ(out->find("10.10.0.1/24"), std::string::npos);
}

TEST(SysconfigEdit, DhcpAndNoneAreAddressesToo) {
  auto dhcp = SetInterfaceAddress(kDoc, "lan0", "dhcp");
  ASSERT_TRUE(dhcp.has_value()) << dhcp.error();
  EXPECT_EQ(AddressOf(*dhcp, "lan0"), "dhcp");

  auto cleared = ClearInterfaceAddress(kDoc, "lan0");
  ASSERT_TRUE(cleared.has_value()) << cleared.error();
  EXPECT_EQ(AddressOf(*cleared, "lan0"), "none");
  EXPECT_NE(cleared->find("zone: lan"), std::string::npos);
}

TEST(SysconfigEdit, AddsAnAddressKeyWhenThereIsNone) {
  const std::string doc =
      "zones:\n"
      "  lan:\n"
      "interfaces:\n"
      "  lan0:\n"
      "    mac: \"52:54:00:aa:bb:02\"\n"
      "    zone: lan\n";
  auto out = SetInterfaceAddress(doc, "lan0", "10.0.0.1/24");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_EQ(AddressOf(*out, "lan0"), "10.0.0.1/24");
  EXPECT_NE(out->find("zone: lan"), std::string::npos);
}

TEST(SysconfigEdit, DeclaresAnUndeclaredInterfaceWithItsIdentity) {
  InterfaceSeed seed{.mac = "52:54:00:aa:bb:09"};
  auto out = SetInterfaceAddress(kDoc, "dmz0", "10.9.0.1/24", seed);
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_EQ(AddressOf(*out, "dmz0"), "10.9.0.1/24");
  auto parsed = ParseSystemConfigString(*out);
  ASSERT_TRUE(parsed.has_value());
  for (const auto& i : parsed->interfaces) {
    if (i.name == "dmz0") {
      EXPECT_EQ(i.match.value, "52:54:00:aa:bb:09")
          << "a name with no hardware identity survives nothing";
    }
  }
  // The interfaces already there are untouched.
  EXPECT_EQ(AddressOf(*out, "wan0"), "dhcp");
  EXPECT_EQ(AddressOf(*out, "lan0"), "10.10.0.1/24");
}

TEST(SysconfigEdit, RefusesToInventAnInterfaceWithoutIdentity) {
  auto out = SetInterfaceAddress(kDoc, "dmz0", "10.9.0.1/24");
  ASSERT_FALSE(out.has_value());
  EXPECT_NE(out.error().find("hardware address"), std::string::npos)
      << out.error();
}

TEST(SysconfigEdit, EditIsIdempotent) {
  auto once = SetInterfaceAddress(kDoc, "lan0", "192.168.4.1/24");
  ASSERT_TRUE(once.has_value());
  auto twice =
      SetInterfaceAddress(*once, "lan0", "192.168.4.1/24");
  ASSERT_TRUE(twice.has_value());
  EXPECT_EQ(*once, *twice);
}

// A document the parser rejects is not a document to edit.
TEST(SysconfigEdit, RefusesAnEditThatWouldNotParse) {
  const std::string doc =
      "zones:\n"
      "  lan:\n"
      "interfaces:\n"
      "  lan0:\n"
      "    mac: \"52:54:00:aa:bb:02\"\n"
      "    address: 10.0.0.1/24\n"
      "    nonsense: yes\n";
  auto out = SetInterfaceAddress(doc, "lan0", "10.0.0.2/24");
  EXPECT_FALSE(out.has_value());
}

TEST(SysconfigEdit, ClearRefusesAnUnknownInterface) {
  auto out = ClearInterfaceAddress(kDoc, "nope0");
  EXPECT_FALSE(out.has_value());
}

// -- both families, one verb -----------------------------------------
//
// `ip addr add` takes either, and so should this. Asking an operator
// to remember a second verb for the second protocol is asking them to
// remember which protocol they are in.

TEST(SysconfigEdit, AV6AddressGoesUnderAddress6) {
  auto out = SetInterfaceAddress(kDoc, "lan0", "2001:db8::1/64");
  ASSERT_TRUE(out.has_value()) << out.error();
  auto parsed = ParseSystemConfigString(*out);
  ASSERT_TRUE(parsed.has_value());
  const auto* i = parsed->FindInterface("lan0");
  ASSERT_NE(i, nullptr);
  EXPECT_EQ(i->address6, "2001:db8::1/64");
}

TEST(SysconfigEdit, AV6AddressLeavesTheV4One) {
  // The two are separate fields and setting one must not clear the
  // other: a dual-stack port is the normal case, not an edge one.
  auto four = SetInterfaceAddress(kDoc, "lan0", "192.168.4.1/24");
  ASSERT_TRUE(four.has_value()) << four.error();
  auto six = SetInterfaceAddress(*four, "lan0", "2001:db8::1/64");
  ASSERT_TRUE(six.has_value()) << six.error();
  auto parsed = ParseSystemConfigString(*six);
  ASSERT_TRUE(parsed.has_value());
  const auto* i = parsed->FindInterface("lan0");
  ASSERT_NE(i, nullptr);
  EXPECT_EQ(i->address, "192.168.4.1/24");
  EXPECT_EQ(i->address6, "2001:db8::1/64");
}

TEST(SysconfigEdit, RepointingAV6AddressReplacesIt) {
  auto first = SetInterfaceAddress(kDoc, "lan0", "2001:db8::1/64");
  ASSERT_TRUE(first.has_value()) << first.error();
  auto again = SetInterfaceAddress(*first, "lan0", "2001:db8::9/64");
  ASSERT_TRUE(again.has_value()) << again.error();
  auto parsed = ParseSystemConfigString(*again);
  ASSERT_TRUE(parsed.has_value());
  const auto* i = parsed->FindInterface("lan0");
  ASSERT_NE(i, nullptr);
  EXPECT_EQ(i->address6, "2001:db8::9/64");
}

TEST(SysconfigEdit, AV6AddressOnANewInterfaceGoesUnderAddress6) {
  // The port is not in the file yet. Its first line used to be
  // `address: 2001:db8::1/64`, which is an IPv4 key holding an IPv6
  // value.
  InterfaceSeed seed{.mac = "52:54:00:aa:bb:09"};
  auto out = SetInterfaceAddress(kDoc, "dmz0", "2001:db8:9::1/64", seed);
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_NE(out->find("address6: 2001:db8:9::1/64"), std::string::npos)
      << *out;
  auto parsed = ParseSystemConfigString(*out);
  ASSERT_TRUE(parsed.has_value());
  const auto* i = parsed->FindInterface("dmz0");
  ASSERT_NE(i, nullptr);
  EXPECT_EQ(i->address6, "2001:db8:9::1/64");
  EXPECT_TRUE(i->address.empty());
}

// -- no address <iface> [cidr] ---------------------------------------

/// kDoc with lan0 carrying both families.
auto DualStack() -> std::string {
  auto six = SetInterfaceAddress(kDoc, "lan0", "2001:db8::1/64");
  EXPECT_TRUE(six.has_value());
  return six.value_or(std::string());
}

TEST(SysconfigEdit, RemovingAV6AddressLeavesTheV4One) {
  auto out = RemoveInterfaceAddress(DualStack(), "lan0", "2001:db8::1/64");
  ASSERT_TRUE(out.has_value()) << out.error();
  auto parsed = ParseSystemConfigString(*out);
  ASSERT_TRUE(parsed.has_value());
  const auto* i = parsed->FindInterface("lan0");
  ASSERT_NE(i, nullptr);
  EXPECT_EQ(i->address, "10.10.0.1/24");
  EXPECT_TRUE(i->address6.empty());
  EXPECT_NE(out->find("# pinned to the port"), std::string::npos);
}

TEST(SysconfigEdit, RemovingAV4AddressLeavesTheV6One) {
  auto out = RemoveInterfaceAddress(DualStack(), "lan0", "10.10.0.1/24");
  ASSERT_TRUE(out.has_value()) << out.error();
  auto parsed = ParseSystemConfigString(*out);
  ASSERT_TRUE(parsed.has_value());
  const auto* i = parsed->FindInterface("lan0");
  ASSERT_NE(i, nullptr);
  EXPECT_TRUE(i->address.empty());
  EXPECT_EQ(i->address6, "2001:db8::1/64");
}

TEST(SysconfigEdit, RemovingAnAddressThatIsNotThereIsRefused) {
  auto out = RemoveInterfaceAddress(DualStack(), "lan0", "10.10.0.9/24");
  ASSERT_FALSE(out.has_value());
  // What was asked, what is there, and the command that would work.
  EXPECT_NE(out.error().find("10.10.0.9/24 is not configured"),
            std::string::npos) << out.error();
  EXPECT_NE(out.error().find("10.10.0.1/24 and 2001:db8::1/64"),
            std::string::npos) << out.error();
  EXPECT_NE(out.error().find("no address lan0 10.10.0.1/24"),
            std::string::npos) << out.error();
}

TEST(SysconfigEdit, RemovingAV6AddressFromAV4OnlyPortIsRefused) {
  auto out = RemoveInterfaceAddress(kDoc, "lan0", "2001:db8::1/64");
  ASSERT_FALSE(out.has_value());
  EXPECT_NE(out.error().find("which has 10.10.0.1/24"), std::string::npos)
      << out.error();
}

TEST(SysconfigEdit, WithoutACidrTwoFamiliesAreRefusedAndNamed) {
  auto out = RemoveInterfaceAddress(DualStack(), "lan0", "");
  ASSERT_FALSE(out.has_value());
  EXPECT_NE(out.error().find("no address lan0 10.10.0.1/24"),
            std::string::npos) << out.error();
  EXPECT_NE(out.error().find("no address lan0 2001:db8::1/64"),
            std::string::npos) << out.error();
}

TEST(SysconfigEdit, WithoutACidrTheOnlyAddressIsRemoved) {
  auto out = RemoveInterfaceAddress(kDoc, "lan0", "");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_EQ(AddressOf(*out, "lan0"), "none");
  auto v6 = RemoveInterfaceAddress(DualStack(), "lan0", "10.10.0.1/24");
  ASSERT_TRUE(v6.has_value()) << v6.error();
  auto only6 = RemoveInterfaceAddress(*v6, "lan0", "");
  ASSERT_TRUE(only6.has_value()) << only6.error();
  EXPECT_EQ(only6->find("address6"), std::string::npos);
}

TEST(SysconfigEdit, ACidrIsMatchedByValueNotBySpelling) {
  auto out = RemoveInterfaceAddress(DualStack(), "lan0",
                                    "2001:DB8:0::1/64");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_EQ(out->find("address6"), std::string::npos);
}

TEST(SysconfigEdit, NothingToRemoveIsRefused) {
  auto bare = RemoveInterfaceAddress(kDoc, "lan0", "");
  ASSERT_TRUE(bare.has_value());
  auto again = RemoveInterfaceAddress(*bare, "lan0", "");
  ASSERT_FALSE(again.has_value());
  EXPECT_NE(again.error().find("nothing to remove"), std::string::npos);
  EXPECT_FALSE(RemoveInterfaceAddress(kDoc, "nope0", "").has_value());
}

}  // namespace
