/// @file test_sysconfig_edit_shapes.cc
/// @brief The editor edits any valid YAML shape of the document.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/yaml_shape.h"

namespace {

namespace sc = f::sysconfig;

constexpr const char* kFlowMaps = R"(zones:
  lan: {ipv6: 'off'}
  dmz: {ipv6: 'off'}
interfaces:
  lan0: {mac: '52:54:00:aa:bb:01', addressing: f, address: 10.0.0.1/24, zone: lan}
  dmz0: {mac: '52:54:00:aa:bb:02', addressing: f, address: 10.77.0.1/24, zone: dmz}
services:
  dhcp:
    - {zone: lan, range: 10.0.0.100-10.0.0.150}
  ntp:
    - {zone: lan, upstream: [pool.ntp.org], serve: true}
)";

constexpr const char* kBlockLists = R"(zones:
  lan:
    ipv6: 'off'
  dmz:
    ipv6: 'off'
interfaces:
  lan0:
    mac: 52:54:00:aa:bb:01
    addressing: f
    address: 10.0.0.1/24
    zone: lan
  dmz0:
    mac: 52:54:00:aa:bb:02
    addressing: f
    address: 10.77.0.1/24
    zone: dmz
services:
  ntp:
    - zone: lan
      upstream:
        - pool.ntp.org
      serve: true
)";

// PyYAML's default: sequences at the column of their key.
constexpr const char* kIndentless = R"(zones:
  lan:
    ipv6: 'off'
interfaces:
  lan0:
    mac: 52:54:00:aa:bb:01
    addressing: f
    address: 10.0.0.1/24
    zone: lan
services:
  dhcp:
  - zone: lan
    range: 10.0.0.100-10.0.0.150
  ntp:
  - zone: lan
    upstream:
    - pool.ntp.org
    serve: true
)";

auto Model(const std::string& text) -> sc::SystemConfig {
  auto parsed = sc::ParseSystemConfigString(text);
  EXPECT_TRUE(parsed.has_value()) << text;
  return parsed ? *parsed : sc::SystemConfig{};
}

auto AddressOf(const sc::SystemConfig& cfg, const std::string& name)
    -> std::string {
  for (const auto& i : cfg.interfaces) {
    if (i.name == name) return i.address;
  }
  return "";
}

class EditShapes : public ::testing::TestWithParam<const char*> {};

TEST_P(EditShapes, AnAddressIsSetInAnyShape) {
  auto edited = sc::SetInterfaceAddress(GetParam(), "lan0", "10.0.5.1/24");
  ASSERT_TRUE(edited.has_value()) << edited.error();
  EXPECT_EQ(AddressOf(Model(*edited), "lan0"), "10.0.5.1/24");
}

TEST_P(EditShapes, NtpIsSetInAnyShape) {
  auto edited = sc::SetNtp(GetParam(), "lan", {"0.debian.pool.ntp.org"},
                           true);
  ASSERT_TRUE(edited.has_value()) << edited.error();
  const auto cfg = Model(*edited);
  ASSERT_EQ(cfg.ntp.size(), 1u);
  EXPECT_EQ(cfg.ntp[0].upstreams,
            std::vector<std::string>{"0.debian.pool.ntp.org"});
}

TEST_P(EditShapes, NothingElseChanges) {
  auto edited = sc::SetInterfaceAddress(GetParam(), "lan0", "10.0.5.1/24");
  ASSERT_TRUE(edited.has_value()) << edited.error();
  const auto before = Model(GetParam());
  const auto after = Model(*edited);
  ASSERT_EQ(before.ntp.size(), after.ntp.size());
  EXPECT_EQ(before.ntp[0].upstreams, after.ntp[0].upstreams);
  EXPECT_EQ(before.zones.size(), after.zones.size());
}

INSTANTIATE_TEST_SUITE_P(Shapes, EditShapes,
                         ::testing::Values(kFlowMaps, kBlockLists,
                                           kIndentless));

// The editor's own shape is left byte for byte, comments and all.
TEST(EditorShape, TheEditorsOwnShapeIsUntouched) {
  const std::string doc =
      "# the box\nzones:\n  lan:   # the office\n    ipv6: 'off'\n"
      "services:\n  ntp:\n    - zone: lan\n      upstream: [a, b]\n";
  EXPECT_EQ(sc::EditorShape(doc), doc);
}

TEST(EditorShape, WhatDoesNotParseIsLeftAlone) {
  const std::string doc = "zones: {lan: [\n";
  EXPECT_EQ(sc::EditorShape(doc), doc);
}

TEST(EditorShape, AFlowMappingBecomesABlock) {
  const auto shaped = sc::EditorShape("a:\n  b: {c: 1, d: [x, y]}\n");
  EXPECT_EQ(shaped, "a:\n  b:\n    c: 1\n    d: [x, y]\n");
}

}  // namespace
