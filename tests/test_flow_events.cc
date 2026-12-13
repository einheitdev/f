/// @file test_flow_events.cc
/// @brief The flow records' record, naming, keeping and answer
/// (f/flow_events.h), against `fwl/fwl/flow_abi.py`'s layout.

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/engine.h"
#include "f/flow_events.h"

namespace f {
namespace {

constexpr uint32_t kPolicyId = 0x9F86D081u;
constexpr char kPolicySha[] =
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// One record laid out as flow_abi.FORMAT says:
/// "<IHHQIIIBBBBHH16s16s16sHHII".
auto Record(uint32_t rule, uint8_t hook = 1, uint8_t family = 4,
            uint8_t flags = 0, uint32_t magic = kFlowEventMagic,
            uint16_t version = 1, uint16_t size = 96,
            uint32_t policy = kPolicyId) -> std::vector<uint8_t> {
  std::vector<uint8_t> b(96, 0);
  auto put = [&b](size_t off, const void* v, size_t n) {
    std::memcpy(b.data() + off, v, n);
  };
  const uint64_t ts = 5'000'000'000ULL;
  const uint32_t zone = 0x1234ABCDu;
  const uint32_t ifindex = 42;
  const uint16_t sport = 40000, dport = 8080, svc_port = 80;
  put(0, &magic, 4);
  put(4, &version, 2);
  put(6, &size, 2);
  put(8, &ts, 8);
  put(16, &zone, 4);
  put(20, &rule, 4);
  put(24, &ifindex, 4);
  b[28] = hook;
  b[29] = family;
  b[30] = 6;
  b[31] = flags;
  put(32, &sport, 2);
  put(34, &dport, 2);
  put(84, &svc_port, 2);
  put(88, &policy, 4);
  if (family == 4) {
    const uint8_t src[4] = {10, 244, 0, 10}, dst[4] = {10, 244, 0, 20};
    const uint8_t svc[4] = {10, 96, 0, 10};
    put(36, src, 4);
    put(52, dst, 4);
    put(68, svc, 4);
  } else if (family == 6) {
    const uint8_t src[16] = {0xfd, 0, 0, 0x10, 0x02, 0x44, 0, 0,
                             0,    0, 0, 0,    0,    0,    0, 0x10};
    const uint8_t svc[16] = {0xfd, 0, 0, 0x10, 0, 0x96, 0, 0,
                             0,    0, 0, 0,    0, 0,    0, 0x0a};
    put(36, src, 16);
    put(52, src, 16);
    put(68, svc, 16);
  }
  return b;
}

TEST(DecodeFlowRecord, ReadsEveryField) {
  const auto raw = Record(3, 2, 4, kFlowFlagService);
  auto r = DecodeFlowRecord(raw);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->timestamp_ns, 5'000'000'000ULL);
  EXPECT_EQ(r->zone_id, 0x1234ABCDu);
  EXPECT_EQ(r->rule_index, 3u);
  EXPECT_EQ(r->ifindex, 42u);
  EXPECT_EQ(r->hook, 2);
  EXPECT_EQ(r->family, 4);
  EXPECT_EQ(r->proto, 6);
  EXPECT_EQ(r->flags, kFlowFlagService);
  EXPECT_EQ(r->src_port, 40000);
  EXPECT_EQ(r->dst_port, 8080);
  EXPECT_EQ(r->src[0], 10);
  EXPECT_EQ(r->dst[3], 20);
  EXPECT_EQ(r->svc[1], 96);
  EXPECT_EQ(r->svc_port, 80);
  EXPECT_EQ(r->policy_id, kPolicyId);
}

TEST(DecodeFlowRecord, RefusesAForeignHeader) {
  EXPECT_FALSE(DecodeFlowRecord(Record(0, 1, 4, 0, 0x46445250u))
                   .has_value());
  EXPECT_FALSE(DecodeFlowRecord(Record(0, 1, 4, 0, kFlowEventMagic, 2))
                   .has_value());
  auto bad_size =
      DecodeFlowRecord(Record(0, 1, 4, 0, kFlowEventMagic, 1, 72));
  ASSERT_FALSE(bad_size.has_value());
  EXPECT_NE(bad_size.error().find("72"), std::string::npos);
  const auto raw = Record(0);
  EXPECT_FALSE(DecodeFlowRecord(std::span<const uint8_t>(raw.data(), 72))
                   .has_value());
}

/// A bundle with one endpoints zone whose ingress program has rules 0
/// and 1, and an endpoint on ifindex 42.
struct Fixture {
  ZoneBundleHandles bundle;
  EndpointMgr endpoints;

  Fixture() {
    bundle.endpoint_zone_ids["pods"] = 0x1234ABCDu;
    EndpointProgram in;
    in.zone = "pods";
    in.hook = TcHook::kIngress;
    LoadedRule established;
    established.log_rule_index = 0;
    established.line = 7;
    established.text =
        "allow if conntrack(pkt).state in [established, related]";
    LoadedRule tcp;
    tcp.log_rule_index = 1;
    tcp.line = 8;
    tcp.text = "allow if pkt.proto == tcp";
    in.rules.rules = {established, tcp};
    in.rules.default_action.line = 12;
    bundle.endpoint_programs.push_back(in);
    bundle.policy_source.known = true;
    bundle.policy_source.sha256 = kPolicySha;
    Endpoint ep;
    ep.ifname = "f0a1b2c3";
    ep.ifindex = 42;
    ep.ident = 300;
    endpoints.endpoints[ep.ifname] = ep;
  }
};

TEST(NameFlowRecord, NamesTheZoneTheRuleTheEndpointAndTheService) {
  Fixture f;
  auto r = DecodeFlowRecord(Record(1, 1, 4, kFlowFlagService));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameFlowRecord(*r, f.bundle, f.endpoints, 1'000);
  EXPECT_EQ(ev.zone, "pods");
  EXPECT_EQ(ev.hook, "tc_ingress");
  EXPECT_EQ(ev.rule_index, 1);
  EXPECT_EQ(ev.rule, "allow if pkt.proto == tcp");
  EXPECT_EQ(ev.line, 8);
  EXPECT_EQ(ev.endpoint, "f0a1b2c3");
  EXPECT_EQ(ev.ident, 300u);
  EXPECT_EQ(ev.src, "10.244.0.10");
  EXPECT_EQ(ev.dst, "10.244.0.20");
  EXPECT_EQ(ev.dst_port, 8080);
  EXPECT_EQ(ev.service, "10.96.0.10:80");
  EXPECT_EQ(ev.time_ns, 5'000'001'000);
  EXPECT_EQ(ev.policy_match, "match");
  const auto j = FlowEventToJson(ev);
  EXPECT_EQ(j["service"], "10.96.0.10:80");
  EXPECT_EQ(j["rule_index"], 1);
}

TEST(NameFlowRecord, NoServiceUnlessFlagged) {
  Fixture f;
  auto r = DecodeFlowRecord(Record(1));
  ASSERT_TRUE(r.has_value());
  EXPECT_TRUE(NameFlowRecord(*r, f.bundle, f.endpoints, 0).service.empty());
}

TEST(NameFlowRecord, AnIpv6ServiceIsBracketed) {
  Fixture f;
  auto r = DecodeFlowRecord(Record(1, 1, 6, kFlowFlagService));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameFlowRecord(*r, f.bundle, f.endpoints, 0);
  EXPECT_EQ(ev.src, "fd00:10:244::10");
  EXPECT_EQ(ev.service, "[fd00:10:96::a]:80");
}

TEST(NameFlowRecord, TheDefaultIsNamedAsSuch) {
  Fixture f;
  auto r = DecodeFlowRecord(Record(kFlowRuleDefault));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameFlowRecord(*r, f.bundle, f.endpoints, 0);
  EXPECT_EQ(ev.rule_index, -1);
  EXPECT_EQ(ev.rule, "default allow");
  EXPECT_EQ(ev.line, 12);
}

TEST(NameFlowRecord, ARecordOfAnotherCompilationIsNotNamedFromThisOne) {
  Fixture f;
  auto r = DecodeFlowRecord(
      Record(1, 1, 4, 0, kFlowEventMagic, 1, 96, kPolicyId ^ 1u));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameFlowRecord(*r, f.bundle, f.endpoints, 0);
  EXPECT_EQ(ev.policy_match, "differs");
  EXPECT_TRUE(ev.rule.empty());
  EXPECT_EQ(ev.line, 0);
}

// A record of a name f-l7 allowed (`l7_names = all`), made by fwd from
// f-l7's notice: the zone is an @xdp zone's, the rule its block's.
TEST(NameFlowRecord, AnL7RecordNamesItsZoneItsRuleAndItsName) {
  ZoneBundleHandles bundle;
  bundle.zone_ids["lan"] = 0x55u;
  ZoneProgramHandle lan;
  lan.zone = "lan";
  LoadedRule redirect;
  redirect.log_rule_index = 3;
  redirect.line = 9;
  redirect.text = "redirect to wan";
  lan.rules.rules = {redirect};
  lan.rules.default_action.action = "drop";
  lan.rules.default_action.line = 0;
  bundle.programs.push_back(lan);
  EndpointMgr endpoints;
  FlowRecord rec;
  rec.zone_id = 0x55u;
  rec.rule_index = 3;
  rec.hook = kFlowHookL7;
  rec.family = 4;
  rec.proto = 6;
  rec.src[0] = 10;
  rec.src[3] = 2;
  rec.dst[0] = 203;
  rec.dst[2] = 113;
  rec.dst[3] = 2;
  rec.src_port = 40000;
  rec.dst_port = 443;
  rec.name = "www.good.example";
  auto ev = NameFlowRecord(rec, bundle, endpoints, 0);
  EXPECT_EQ(ev.zone, "lan");
  EXPECT_EQ(ev.hook, "l7");
  EXPECT_EQ(ev.rule, "redirect to wan");
  EXPECT_EQ(ev.line, 9);
  EXPECT_EQ(ev.name, "www.good.example");
  EXPECT_EQ(ev.src, "10.0.0.2");
  EXPECT_EQ(ev.dst_port, 443);
  EXPECT_EQ(FlowEventToJson(ev)["name"], "www.good.example");
  rec.rule_index = kFlowRuleDefault;
  ev = NameFlowRecord(rec, bundle, endpoints, 0);
  EXPECT_EQ(ev.rule, "default drop");
  // A datapath record has no name.
  EXPECT_EQ(FlowEventToJson(FlowEvent{})["name"], "");
}

TEST(NameFlowRecord, WhatCannotBeNamedIsSaidPlainly) {
  ZoneBundleHandles bundle;
  EndpointMgr endpoints;
  auto r = DecodeFlowRecord(Record(0, 2));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameFlowRecord(*r, bundle, endpoints, 0);
  EXPECT_EQ(ev.zone, "0x1234abcd");
  EXPECT_EQ(ev.hook, "tc_egress");
  EXPECT_TRUE(ev.endpoint.empty());
  EXPECT_EQ(ev.policy_match, "unknown");
}

TEST(FlowEventLog, NumbersKeepsAndLetsTheOldestGo) {
  FlowEventLog log(3);
  for (int i = 0; i < 5; ++i) log.Add(FlowEvent{});
  EXPECT_EQ(log.Size(), 3u);
  EXPECT_EQ(log.Evicted(), 2u);
  EXPECT_EQ(log.NextSeq(), 6u);
  const auto all = log.Since(0, 10);
  ASSERT_EQ(all.size(), 3u);
  EXPECT_EQ(all.front().seq, 3u);
  EXPECT_EQ(log.Since(4, 10).size(), 1u);
}

TEST(FlowEventsReply, HandsOutWhatIsNewTheTallyAndWhereToAskNext) {
  FlowEventLog log;
  for (int i = 0; i < 4; ++i) log.Add(FlowEvent{.zone = "pods"});
  const std::vector<uint64_t> stats = {4, 9, 1, 30};
  auto j = FlowEventsReply(log, 1, 2, true, stats, 0);
  EXPECT_TRUE(j["enabled"].get<bool>());
  ASSERT_EQ(j["events"].size(), 2u);
  EXPECT_EQ(j["events"][0]["seq"], 2);
  EXPECT_EQ(j["next"], 3);
  EXPECT_EQ(j["stats"]["recorded"], 4);
  EXPECT_EQ(j["stats"]["suppressed"], 9);
  EXPECT_EQ(j["stats"]["lost"], 1);
  EXPECT_EQ(j["stats"]["unsampled"], 30);
  j = FlowEventsReply(log, 4, 10, true, stats, 0);
  EXPECT_TRUE(j["events"].empty());
  EXPECT_EQ(j["next"], 4);
  // A reader of a previous fd starts again.
  j = FlowEventsReply(log, 900, 10, true, stats, 0);
  EXPECT_EQ(j["events"].size(), 4u);
}

TEST(FlowEvents, ABundleWithoutTheRingRecordsNothing) {
  Engine e;
  EXPECT_FALSE(e.flow_reader.Bind(-1));
  EXPECT_EQ(ServiceFlowEvents(e), 0u);
  const auto j = FlowEventsAnswer(e, "");
  EXPECT_FALSE(j["enabled"].get<bool>());
  EXPECT_TRUE(j["events"].empty());
  EXPECT_TRUE(j["stats"].empty());
}

TEST(FlowEvents, AMalformedPayloadIsRefused) {
  Engine e;
  EXPECT_TRUE(FlowEventsAnswer(e, "{nope").contains("error"));
  EXPECT_TRUE(FlowEventsAnswer(e, "[1]").contains("error"));
  EXPECT_FALSE(FlowEventsAnswer(e, R"({"since": 0, "max": 5})")
                   .contains("error"));
}

}  // namespace
}  // namespace f
