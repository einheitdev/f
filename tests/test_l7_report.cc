/// @file test_l7_report.cc
/// @brief What f-l7 tells fwd besides its drop events (f/l7/report.h):
/// the report and the name notices, told apart from drop records by
/// their first four bytes.

#include "f/l7/report.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "f/l7/handoff.h"

namespace f::l7 {
namespace {

auto Bytes(std::string_view s) -> std::vector<uint8_t> {
  return {s.begin(), s.end()};
}

TEST(L7ReportTest, ADropRecordIsToldByItsMagic) {
  DropNotice n;
  n.name = "x.example";
  EXPECT_EQ(DatagramOf(EncodeDropNotice(n)), Datagram::kDrop);
}

TEST(L7ReportTest, TaggedDatagramsAreToldByTheirTag) {
  nlohmann::json doc = {{"v", kReportVersion}, {"counters", {{"allowed", 3}}}};
  auto report = EncodeTagged(kReportTag, doc);
  EXPECT_EQ(DatagramOf(report), Datagram::kReport);
  EXPECT_EQ(DatagramOf(EncodeTagged(kNameTag, doc)), Datagram::kName);
  EXPECT_EQ(DatagramOf(Bytes("FL7X{}")), Datagram::kUnknown);
  EXPECT_EQ(DatagramOf(Bytes("FL7")), Datagram::kUnknown);
  EXPECT_EQ(DatagramOf({}), Datagram::kUnknown);
  auto back = DecodeTagged(report);
  ASSERT_TRUE(back.has_value()) << back.error();
  EXPECT_EQ((*back)["counters"]["allowed"], 3);
}

TEST(L7ReportTest, AnythingButThisVersionsObjectIsRefused) {
  EXPECT_FALSE(DecodeTagged(Bytes("FL7S")).has_value());
  EXPECT_FALSE(DecodeTagged(Bytes("FL7S{not json")).has_value());
  EXPECT_FALSE(DecodeTagged(Bytes("FL7S[1, 2]")).has_value());
  EXPECT_FALSE(DecodeTagged(Bytes(R"(FL7S{"v": 2})")).has_value());
  EXPECT_FALSE(DecodeTagged(Bytes(R"(FL7S{"counters": {}})")).has_value());
  EXPECT_TRUE(DecodeTagged(Bytes(R"(FL7N{"v": 1})")).has_value());
}

TEST(L7ReportTest, TuplesAreWrittenAsText) {
  Tuple t;
  t.family = kFamilyIpv6;
  t.saddr = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  t.daddr = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  t.sport = 40000;
  t.dport = 443;
  auto j = TupleJson(t);
  EXPECT_EQ(j["src"], "2001:db8::1");
  EXPECT_EQ(j["dst"], "2001:db8::2");
  EXPECT_EQ(j["family"], 6);
  Tuple v4;
  v4.family = kFamilyIpv4;
  v4.saddr = {192, 0, 2, 7};
  EXPECT_EQ(TupleJson(v4)["src"], "192.0.2.7");
}

// A name is attacker-chosen bytes; whatever f-l7 normalised, the
// datagram must stay one JSON document fwd can read.
TEST(L7ReportTest, ANameThatIsNotUtf8StillMakesADocument) {
  NameNotice n;
  n.name = std::string("bad\xff\xfe.example");
  auto bytes = EncodeTagged(kNameTag, NameNoticeJson(n));
  auto back = DecodeTagged(bytes);
  ASSERT_TRUE(back.has_value()) << back.error();
  EXPECT_EQ((*back)["verdict"], "deny");
  EXPECT_LE(bytes.size(), kDatagramMax);
}

}  // namespace
}  // namespace f::l7
