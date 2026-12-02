/// @file test_cni_spec.cc
/// @brief f-cni against the CNI 1.1 contract: environment, configuration,
/// result and error shapes, version negotiation.

#include <gtest/gtest.h>

#include <map>
#include <string>

#include <nlohmann/json.hpp>

#include "f/cni/spec.h"

namespace f::cni {
namespace {

using json = nlohmann::json;

auto EnvOf(std::map<std::string, std::string> vars) -> Getenv {
  return [vars = std::move(vars)](const char* name) -> const char* {
    auto it = vars.find(name);
    return it == vars.end() ? nullptr : it->second.c_str();
  };
}

auto Conf(std::string version = "1.0.0") -> json {
  return json{{"cniVersion", version},
              {"name", "f"},
              {"type", "f-cni"},
              {"ipam",
               {{"type", "host-local"},
                {"ranges", json::array({json::array(
                               {json{{"subnet", "10.244.1.0/24"}}})})}}}};
}

TEST(CniEnv, AddNeedsContainerNetnsAndIfname) {
  auto ok = ParseEnv(EnvOf({{"CNI_COMMAND", "ADD"},
                            {"CNI_CONTAINERID", "abc123"},
                            {"CNI_NETNS", "/var/run/netns/x"},
                            {"CNI_IFNAME", "eth0"},
                            {"CNI_ARGS",
                             "K8S_POD_NAMESPACE=default;"
                             "K8S_POD_NAME=web-1;IgnoreUnknown=1"}}));
  ASSERT_TRUE(ok.has_value());
  EXPECT_EQ(ok->command, Command::kAdd);
  EXPECT_EQ(ok->args.at("K8S_POD_NAME"), "web-1");
  EXPECT_EQ(ok->args.at("K8S_POD_NAMESPACE"), "default");

  for (const char* missing : {"CNI_CONTAINERID", "CNI_NETNS", "CNI_IFNAME"}) {
    std::map<std::string, std::string> vars{
        {"CNI_COMMAND", "ADD"},
        {"CNI_CONTAINERID", "abc123"},
        {"CNI_NETNS", "/var/run/netns/x"},
        {"CNI_IFNAME", "eth0"}};
    vars.erase(missing);
    auto r = ParseEnv(EnvOf(vars));
    ASSERT_FALSE(r.has_value()) << missing;
    EXPECT_EQ(r.error().code, ErrorCode::kInvalidEnv) << missing;
  }
}

TEST(CniEnv, DelMayComeAfterTheNamespaceIsGone) {
  auto r = ParseEnv(EnvOf({{"CNI_COMMAND", "DEL"},
                           {"CNI_CONTAINERID", "abc123"},
                           {"CNI_IFNAME", "eth0"}}));
  EXPECT_TRUE(r.has_value());
}

TEST(CniEnv, VersionStatusAndGcNeedOnlyTheVerb) {
  for (const char* verb : {"VERSION", "STATUS", "GC"}) {
    EXPECT_TRUE(ParseEnv(EnvOf({{"CNI_COMMAND", verb}})).has_value()) << verb;
  }
}

TEST(CniEnv, RefusesAnUnknownVerbAndMalformedIds) {
  EXPECT_EQ(ParseEnv(EnvOf({{"CNI_COMMAND", "UP"}})).error().code,
            ErrorCode::kInvalidEnv);
  EXPECT_EQ(ParseEnv(EnvOf({})).error().code, ErrorCode::kInvalidEnv);
  auto bad_id = ParseEnv(EnvOf({{"CNI_COMMAND", "DEL"},
                                {"CNI_CONTAINERID", "-starts-with-dash"},
                                {"CNI_IFNAME", "eth0"}}));
  EXPECT_EQ(bad_id.error().code, ErrorCode::kInvalidEnv);
  auto bad_if = ParseEnv(EnvOf({{"CNI_COMMAND", "DEL"},
                                {"CNI_CONTAINERID", "abc"},
                                {"CNI_IFNAME", "a-name-far-too-long"}}));
  EXPECT_EQ(bad_if.error().code, ErrorCode::kInvalidEnv);
}

TEST(CniEnv, ContainerIdAndIfnameShapes) {
  EXPECT_TRUE(ValidContainerId("a1b2_c.d-e"));
  EXPECT_FALSE(ValidContainerId(""));
  EXPECT_FALSE(ValidContainerId("_x"));
  EXPECT_FALSE(ValidContainerId("a/b"));
  EXPECT_TRUE(ValidIfName("eth0"));
  EXPECT_TRUE(ValidIfName("123456789012345"));
  EXPECT_FALSE(ValidIfName("1234567890123456"));
  EXPECT_FALSE(ValidIfName("."));
  EXPECT_FALSE(ValidIfName(".."));
  EXPECT_FALSE(ValidIfName("a b"));
  EXPECT_FALSE(ValidIfName("a/b"));
  EXPECT_FALSE(ValidIfName("a:b"));
}

TEST(CniConf, ReadsTheRangeAndTheDefaults) {
  auto c = ParseNetConf(Conf().dump(), Command::kAdd);
  ASSERT_TRUE(c.has_value()) << c.error().msg;
  EXPECT_EQ(c->range->subnet.prefix, 24);
  EXPECT_EQ(FormatIpv4(c->range->start), "10.244.1.1");
  EXPECT_EQ(FormatIpv4(c->range->end), "10.244.1.254");
  EXPECT_EQ(c->socket, "/run/f/control.sock");
  EXPECT_EQ(c->zone, "pods");
  EXPECT_EQ(c->init_identity, 3u);
  EXPECT_EQ(FormatIpv4(c->gateway), "169.254.1.1");
  EXPECT_EQ(c->data_dir, "/var/lib/cni/networks");
}

TEST(CniConf, ReadsTheOptions) {
  auto j = Conf();
  j["mtu"] = 1450;
  j["socket"] = "ipc:///run/f/x.sock";
  j["zone"] = "vms";
  j["initIdentity"] = 7;
  j["ipam"]["ranges"][0][0]["rangeStart"] = "10.244.1.10";
  j["ipam"]["ranges"][0][0]["rangeEnd"] = "10.244.1.20";
  j["ipam"]["ranges"][0][0]["gateway"] = "10.244.1.10";
  j["ipam"]["dataDir"] = "/tmp/x";
  auto c = ParseNetConf(j.dump(), Command::kAdd);
  ASSERT_TRUE(c.has_value()) << c.error().msg;
  EXPECT_EQ(c->mtu, 1450);
  EXPECT_EQ(c->socket, "/run/f/x.sock");
  EXPECT_EQ(c->zone, "vms");
  EXPECT_EQ(c->init_identity, 7u);
  EXPECT_EQ(FormatIpv4(c->range->start), "10.244.1.10");
  EXPECT_EQ(FormatIpv4(c->range->end), "10.244.1.20");
  EXPECT_EQ(FormatIpv4(c->range->reserved), "10.244.1.10");
  EXPECT_EQ(c->data_dir, "/tmp/x");
}

TEST(CniConf, VersionNegotiation) {
  for (const char* v : {"0.3.0", "0.3.1", "0.4.0", "1.0.0", "1.1.0"}) {
    EXPECT_TRUE(ParseNetConf(Conf(v).dump(), Command::kAdd).has_value()) << v;
  }
  auto old = ParseNetConf(Conf("0.2.0").dump(), Command::kAdd);
  ASSERT_FALSE(old.has_value());
  EXPECT_EQ(old.error().code, ErrorCode::kIncompatibleVersion);
  // CHECK first exists in 0.4.0.
  auto check = ParseNetConf(Conf("0.3.1").dump(), Command::kCheck);
  ASSERT_FALSE(check.has_value());
  EXPECT_EQ(check.error().code, ErrorCode::kIncompatibleVersion);
  EXPECT_TRUE(ParseNetConf(Conf("0.4.0").dump(), Command::kCheck).has_value());
}

TEST(CniConf, RefusesWhatItCannotDo) {
  EXPECT_EQ(ParseNetConf("not json", Command::kAdd).error().code,
            ErrorCode::kDecodeFailure);
  auto j = Conf();
  j["ipam"]["type"] = "dhcp";
  EXPECT_EQ(ParseNetConf(j.dump(), Command::kAdd).error().code,
            ErrorCode::kUnsupportedField);
  j = Conf();
  j["ipam"]["ranges"][0][0]["subnet"] = "10.0.0.0/7";
  EXPECT_EQ(ParseNetConf(j.dump(), Command::kAdd).error().code,
            ErrorCode::kInvalidConfig);
  j = Conf();
  j["ipam"]["ranges"][0][0]["rangeStart"] = "10.9.9.9";
  EXPECT_EQ(ParseNetConf(j.dump(), Command::kAdd).error().code,
            ErrorCode::kInvalidConfig);
  j = Conf();
  j.erase("name");
  EXPECT_EQ(ParseNetConf(j.dump(), Command::kAdd).error().code,
            ErrorCode::kInvalidConfig);
  j = Conf();
  j["initIdentity"] = 0;
  EXPECT_EQ(ParseNetConf(j.dump(), Command::kAdd).error().code,
            ErrorCode::kInvalidConfig);
}

TEST(CniConf, ReadsValidAttachmentsForGc) {
  auto j = Conf("1.1.0");
  j["cni.dev/valid-attachments"] =
      json::array({json{{"containerID", "a"}, {"ifname", "eth0"}}});
  auto c = ParseNetConf(j.dump(), Command::kGc);
  ASSERT_TRUE(c.has_value()) << c.error().msg;
  ASSERT_EQ(c->valid_attachments.size(), 1u);
  EXPECT_EQ(c->valid_attachments[0].container_id, "a");
}

TEST(CniResult, ShapeFollowsTheVersion) {
  AddResult r{"f0123456789ab", "aa:bb:cc:dd:ee:01", "eth0",
              "aa:bb:cc:dd:ee:02", "/var/run/netns/x",
              *ParseIpv4("10.244.1.7"), *ParseIpv4("169.254.1.1")};
  const auto v1 = ResultJson(r, "1.1.0");
  EXPECT_EQ(v1["cniVersion"], "1.1.0");
  ASSERT_EQ(v1["interfaces"].size(), 2u);
  EXPECT_EQ(v1["interfaces"][1]["sandbox"], "/var/run/netns/x");
  EXPECT_FALSE(v1["interfaces"][0].contains("sandbox"));
  EXPECT_EQ(v1["ips"][0]["address"], "10.244.1.7/32");
  EXPECT_EQ(v1["ips"][0]["gateway"], "169.254.1.1");
  EXPECT_EQ(v1["ips"][0]["interface"], 1);
  EXPECT_FALSE(v1["ips"][0].contains("version"));
  EXPECT_EQ(v1["routes"][0]["dst"], "0.0.0.0/0");
  const auto v04 = ResultJson(r, "0.4.0");
  EXPECT_EQ(v04["ips"][0]["version"], "4");
}

TEST(CniResult, VersionAndErrorShapes) {
  const auto v = VersionJson();
  EXPECT_EQ(v["cniVersion"], "1.1.0");
  EXPECT_EQ(v["supportedVersions"].size(), 5u);
  const auto e = ErrorJson({ErrorCode::kTryAgainLater, "busy", "why"},
                           "1.0.0");
  EXPECT_EQ(e["cniVersion"], "1.0.0");
  EXPECT_EQ(e["code"], 11);
  EXPECT_EQ(e["msg"], "busy");
  EXPECT_EQ(e["details"], "why");
  EXPECT_FALSE(ErrorJson({ErrorCode::kIoFailure, "x", ""}, "1.0.0")
                   .contains("details"));
}

TEST(CniNames, HostVethIsDeterministicAndFitsIfnamsiz) {
  const auto a = HostVethName("container-1", "eth0");
  EXPECT_EQ(a, HostVethName("container-1", "eth0"));
  EXPECT_NE(a, HostVethName("container-2", "eth0"));
  EXPECT_NE(a, HostVethName("container-1", "net1"));
  EXPECT_EQ(a.size(), 13u);
  EXPECT_EQ(a[0], 'f');
  EXPECT_TRUE(ValidIfName(a));
}

TEST(CniAddr, Ipv4AndPrefixes) {
  EXPECT_EQ(FormatIpv4(*ParseIpv4("10.0.0.1")), "10.0.0.1");
  EXPECT_FALSE(ParseIpv4("10.0.0").has_value());
  EXPECT_FALSE(ParseIpv4("::1").has_value());
  auto c = ParseCidr4("10.244.1.77/24");
  ASSERT_TRUE(c.has_value());
  EXPECT_EQ(FormatIpv4(c->network), "10.244.1.0");
  EXPECT_EQ(FormatIpv4(c->Last()), "10.244.1.255");
  EXPECT_TRUE(c->Contains(*ParseIpv4("10.244.1.200")));
  EXPECT_FALSE(c->Contains(*ParseIpv4("10.244.2.1")));
  EXPECT_FALSE(ParseCidr4("10.0.0.0/33").has_value());
  EXPECT_TRUE(VersionAtLeast("1.0.0", 0, 4, 0));
  EXPECT_FALSE(VersionAtLeast("0.3.1", 0, 4, 0));
}

TEST(CniAddr, Ipv6AndPrefixes) {
  EXPECT_EQ(FormatIpv6(*ParseIpv6("fd00:10:244:1:0:0:0:7")),
            "fd00:10:244:1::7");
  EXPECT_FALSE(ParseIpv6("10.0.0.1").has_value());
  EXPECT_FALSE(ParseIpv6("fd00::1::2").has_value());
  auto c = ParseCidr6("fd00:10:244:1::77/64");
  ASSERT_TRUE(c.has_value());
  EXPECT_EQ(FormatIpv6(c->network), "fd00:10:244:1::");
  EXPECT_EQ(FormatIpv6(c->Last()), "fd00:10:244:1:ffff:ffff:ffff:ffff");
  EXPECT_TRUE(c->Contains(*ParseIpv6("fd00:10:244:1:1::")));
  EXPECT_FALSE(c->Contains(*ParseIpv6("fd00:10:244:2::1")));
  // A prefix that ends inside a byte.
  auto odd = ParseCidr6("fd00::f7/125");
  EXPECT_EQ(FormatIpv6(odd->First()), "fd00::f0");
  EXPECT_EQ(FormatIpv6(odd->Last()), "fd00::f7");
  EXPECT_FALSE(ParseCidr6("fd00::/129").has_value());
  EXPECT_FALSE(ParseCidr6("10.0.0.0/8").has_value());
  EXPECT_EQ(FormatIpv6(NextIpv6(*ParseIpv6("fd00::ffff"))), "fd00::1:0");
  EXPECT_EQ(FormatIpv6(NextIpv6(*ParseIpv6(
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"))),
            "::");
  EXPECT_EQ(FormatIpv6(DefaultGateway6()), "fe80::1");
}

TEST(CniConf, ReadsADualStackRangeInEitherOrder) {
  auto j = Conf();
  j["ipam"]["ranges"].push_back(
      json::array({json{{"subnet", "fd00:10:244:1::/64"}}}));
  auto c = ParseNetConf(j.dump(), Command::kAdd);
  ASSERT_TRUE(c.has_value()) << c.error().msg;
  ASSERT_TRUE(c->range6.has_value());
  EXPECT_EQ(FormatIpv4(c->range->start), "10.244.1.1");
  EXPECT_EQ(FormatIpv6(c->range6->start), "fd00:10:244:1::1");
  EXPECT_EQ(FormatIpv6(c->range6->end), "fd00:10:244:1:ffff:ffff:ffff:ffff");
  EXPECT_FALSE(c->range6->reserved.has_value());
  EXPECT_EQ(FormatIpv6(c->gateway6), "fe80::1");
  // IPv6 first, as a cluster whose primary family is IPv6 lists it.
  auto r = Conf();
  r["ipam"]["ranges"] = json::array(
      {json::array({json{{"subnet", "fd00:10:244:1::/64"},
                         {"rangeStart", "fd00:10:244:1::100"},
                         {"gateway", "fd00:10:244:1::100"}}}),
       json::array({json{{"subnet", "10.244.1.0/24"}}})});
  auto rc = ParseNetConf(r.dump(), Command::kAdd);
  ASSERT_TRUE(rc.has_value()) << rc.error().msg;
  EXPECT_EQ(FormatIpv6(rc->range6->start), "fd00:10:244:1::100");
  EXPECT_EQ(FormatIpv6(*rc->range6->reserved), "fd00:10:244:1::100");
  EXPECT_EQ(rc->range->subnet.prefix, 24);
}

TEST(CniConf, ASingleStackConfigurationHasNoIpv6) {
  auto c = ParseNetConf(Conf().dump(), Command::kAdd);
  ASSERT_TRUE(c.has_value());
  EXPECT_FALSE(c->range6.has_value());
}

TEST(CniConf, RefusesAnIpv6RangeItCannotServe) {
  auto with6 = [](json range6) {
    auto j = Conf();
    j["ipam"]["ranges"].push_back(json::array({range6}));
    return ParseNetConf(j.dump(), Command::kAdd);
  };
  // Too wide, too narrow, outside its subnet, not IPv6.
  EXPECT_FALSE(with6(json{{"subnet", "fd00::/32"}}).has_value());
  EXPECT_FALSE(with6(json{{"subnet", "fd00::/127"}}).has_value());
  EXPECT_FALSE(with6(json{{"subnet", "fd00::/64"},
                          {"rangeStart", "fd01::1"}})
                   .has_value());
  EXPECT_FALSE(with6(json{{"subnet", "fd00::/64"},
                          {"rangeEnd", "10.0.0.1"}})
                   .has_value());
  // Two of a family, three sets, a set of two ranges.
  auto j = Conf();
  j["ipam"]["ranges"].push_back(
      json::array({json{{"subnet", "10.244.2.0/24"}}}));
  EXPECT_FALSE(ParseNetConf(j.dump(), Command::kAdd).has_value());
  j = Conf();
  j["ipam"]["ranges"].push_back(json::array({json{{"subnet", "fd00::/64"}}}));
  j["ipam"]["ranges"].push_back(json::array({json{{"subnet", "fd01::/64"}}}));
  EXPECT_FALSE(ParseNetConf(j.dump(), Command::kAdd).has_value());
  j = Conf();
  j["ipam"]["ranges"][0].push_back(json{{"subnet", "fd00::/64"}});
  EXPECT_FALSE(ParseNetConf(j.dump(), Command::kAdd).has_value());
  // gateway6 must be link-local.
  j = Conf();
  j["gateway6"] = "fd00::1";
  EXPECT_FALSE(ParseNetConf(j.dump(), Command::kAdd).has_value());
  j["gateway6"] = "fe80::cafe";
  auto c = ParseNetConf(j.dump(), Command::kAdd);
  ASSERT_TRUE(c.has_value());
  EXPECT_EQ(FormatIpv6(c->gateway6), "fe80::cafe");
}

TEST(CniResult, ADualStackResultCarriesBothFamilies) {
  AddResult r{"f0123456789ab", "aa:bb:cc:dd:ee:01", "eth0",
              "aa:bb:cc:dd:ee:02", "/var/run/netns/x",
              *ParseIpv4("10.244.1.7"), *ParseIpv4("169.254.1.1"),
              *ParseIpv6("fd00:10:244:1::7"), DefaultGateway6()};
  const auto v = ResultJson(r, "1.1.0");
  ASSERT_EQ(v["ips"].size(), 2u);
  EXPECT_EQ(v["ips"][1]["address"], "fd00:10:244:1::7/128");
  EXPECT_EQ(v["ips"][1]["gateway"], "fe80::1");
  ASSERT_EQ(v["routes"].size(), 2u);
  EXPECT_EQ(v["routes"][1]["dst"], "::/0");
  EXPECT_EQ(ResultJson(r, "0.3.1")["ips"][1]["version"], "6");
}

// ---------------------------------------------------------------------
// IPv6-only: one range set, of IPv6
// ---------------------------------------------------------------------

auto Conf6Only(std::string version = "1.0.0") -> json {
  auto j = Conf(version);
  j["ipam"]["ranges"] =
      json::array({json::array({json{{"subnet", "fd00:10:244:1::/64"}}})});
  return j;
}

TEST(CniConf, ReadsAnIpv6OnlyRange) {
  auto c = ParseNetConf(Conf6Only().dump(), Command::kAdd);
  ASSERT_TRUE(c.has_value()) << c.error().msg;
  EXPECT_FALSE(c->range.has_value());
  ASSERT_TRUE(c->range6.has_value());
  EXPECT_EQ(FormatIpv6(c->range6->start), "fd00:10:244:1::1");
  // Every verb that reads ipam takes it.
  for (auto cmd : {Command::kDel, Command::kCheck, Command::kGc}) {
    EXPECT_TRUE(ParseNetConf(Conf6Only("1.1.0").dump(), cmd).has_value());
  }
}

TEST(CniConf, AnIpv4ConfigurationStillHasItsRange) {
  auto c = ParseNetConf(Conf().dump(), Command::kAdd);
  ASSERT_TRUE(c.has_value());
  ASSERT_TRUE(c->range.has_value());
  EXPECT_FALSE(c->range6.has_value());
}

TEST(CniConf, RefusesNoRangeAndTwoIpv6Sets) {
  auto j = Conf();
  j["ipam"]["ranges"] = json::array();
  EXPECT_EQ(ParseNetConf(j.dump(), Command::kAdd).error().code,
            ErrorCode::kInvalidConfig);
  j = Conf6Only();
  j["ipam"]["ranges"].push_back(json::array({json{{"subnet", "fd01::/64"}}}));
  const auto two = ParseNetConf(j.dump(), Command::kAdd);
  ASSERT_FALSE(two.has_value());
  EXPECT_EQ(two.error().msg, "ipam.ranges holds two IPv6 range sets");
  // No ranges and no subnet at all.
  j = Conf();
  j["ipam"].erase("ranges");
  EXPECT_FALSE(ParseNetConf(j.dump(), Command::kAdd).has_value());
  // The flat `subnet` is IPv4's.
  j["ipam"]["subnet"] = "fd00:10:244:1::/64";
  EXPECT_FALSE(ParseNetConf(j.dump(), Command::kAdd).has_value());
  j["ipam"]["subnet"] = "10.244.1.0/24";
  EXPECT_TRUE(ParseNetConf(j.dump(), Command::kAdd).has_value());
}

TEST(CniResult, AnIpv6OnlyResultHasNoIpv4) {
  AddResult r{"f0123456789ab",      "aa:bb:cc:dd:ee:01",
              "eth0",               "aa:bb:cc:dd:ee:02",
              "/var/run/netns/x",   std::nullopt,
              0,                    *ParseIpv6("fd00:10:244:1::7"),
              DefaultGateway6()};
  const auto v = ResultJson(r, "1.0.0");
  ASSERT_EQ(v["ips"].size(), 1u);
  EXPECT_EQ(v["ips"][0]["address"], "fd00:10:244:1::7/128");
  EXPECT_EQ(v["ips"][0]["gateway"], "fe80::1");
  EXPECT_EQ(v["ips"][0]["interface"], 1);
  EXPECT_FALSE(v["ips"][0].contains("version"));
  ASSERT_EQ(v["routes"].size(), 1u);
  EXPECT_EQ(v["routes"][0], (json{{"dst", "::/0"}, {"gw", "fe80::1"}}));
  const auto old = ResultJson(r, "0.4.0");
  ASSERT_EQ(old["ips"].size(), 1u);
  EXPECT_EQ(old["ips"][0]["version"], "6");
}

TEST(CniResult, AnIpv4ResultIsUnchanged) {
  AddResult r{"f0123456789ab", "aa:bb:cc:dd:ee:01", "eth0",
              "aa:bb:cc:dd:ee:02", "/var/run/netns/x",
              *ParseIpv4("10.244.1.7"), *ParseIpv4("169.254.1.1")};
  EXPECT_EQ(ResultJson(r, "1.0.0").dump(),
            R"({"cniVersion":"1.0.0","dns":{},"interfaces":[)"
            R"({"mac":"aa:bb:cc:dd:ee:01","name":"f0123456789ab"},)"
            R"({"mac":"aa:bb:cc:dd:ee:02","name":"eth0",)"
            R"("sandbox":"/var/run/netns/x"}],"ips":[)"
            R"({"address":"10.244.1.7/32","gateway":"169.254.1.1",)"
            R"("interface":1}],"routes":[)"
            R"({"dst":"0.0.0.0/0","gw":"169.254.1.1"}]})");
}

}  // namespace
}  // namespace f::cni
