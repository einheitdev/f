/// @file test_drop_events.cc
/// @brief The drop events' record, naming, keeping and answer
/// (f/drop_events.h), against `fwl/fwl/drop_abi.py`'s layout.

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/drop_events.h"
#include "f/engine.h"

namespace f {
namespace {

/// The policy id the records below carry, as a manifest's
/// `policy_source.sha256` gives it.
constexpr uint32_t kPolicyId = 0x9F86D081u;
constexpr char kPolicySha[] =
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// One record laid out as drop_abi.FORMAT says: "<IHHQIIIBBBxHH16s16sI".
auto Record(uint32_t rule, uint8_t hook = 1, uint8_t family = 4,
            uint32_t magic = kDropEventMagic, uint16_t version = 2,
            uint16_t size = 72,
            uint32_t policy = kPolicyId) -> std::vector<uint8_t> {
  std::vector<uint8_t> b(72, 0);
  auto put = [&b](size_t off, const void* v, size_t n) {
    std::memcpy(b.data() + off, v, n);
  };
  const uint64_t ts = 5'000'000'000ULL;
  const uint32_t zone = 0x1234ABCDu;
  const uint32_t ifindex = 42;
  const uint16_t sport = 40000, dport = 22;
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
  put(32, &sport, 2);
  put(34, &dport, 2);
  put(68, &policy, 4);
  if (family == 4) {
    const uint8_t src[4] = {10, 244, 0, 10}, dst[4] = {10, 244, 1, 20};
    put(36, src, 4);
    put(52, dst, 4);
  } else if (family == 6) {
    const uint8_t src[16] = {0xfd, 0, 0, 0x10, 0x02, 0x44, 0, 0,
                             0,    0, 0, 0,    0,    0,    0, 0x10};
    put(36, src, 16);
    put(52, src, 16);
  }
  return b;
}

TEST(DecodeDropRecord, ReadsEveryField) {
  const auto raw = Record(3, 2);
  auto r = DecodeDropRecord(raw);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->timestamp_ns, 5'000'000'000ULL);
  EXPECT_EQ(r->zone_id, 0x1234ABCDu);
  EXPECT_EQ(r->rule_index, 3u);
  EXPECT_EQ(r->ifindex, 42u);
  EXPECT_EQ(r->hook, 2);
  EXPECT_EQ(r->family, 4);
  EXPECT_EQ(r->proto, 6);
  EXPECT_EQ(r->src_port, 40000);
  EXPECT_EQ(r->dst_port, 22);
  EXPECT_EQ(r->src[0], 10);
  EXPECT_EQ(r->dst[3], 20);
  EXPECT_EQ(r->policy_id, kPolicyId);
}

TEST(DecodeDropRecord, AVersionOneRecordHasNoPolicyId) {
  // Version 1 padded where version 2 writes the policy id: whatever is
  // there is not one.
  auto r = DecodeDropRecord(Record(3, 2, 4, kDropEventMagic, 1));
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->policy_id, 0u);
  EXPECT_EQ(r->rule_index, 3u);
}

TEST(PolicyIdOf, IsTheFirstThirtyTwoBitsOfTheDigest) {
  EXPECT_EQ(PolicyIdOf(kPolicySha), kPolicyId);
  EXPECT_EQ(PolicyIdOf("9F86D081"), kPolicyId);
  EXPECT_EQ(PolicyIdOf(""), 0u);
  EXPECT_EQ(PolicyIdOf("9f86d08"), 0u);
  EXPECT_EQ(PolicyIdOf("9f86d08x"), 0u);
}

TEST(DecodeDropRecord, RefusesAForeignHeader) {
  EXPECT_FALSE(DecodeDropRecord(Record(0, 1, 4, 0x46464646u)).has_value());
  EXPECT_FALSE(DecodeDropRecord(Record(0, 1, 4, kDropEventMagic, 3))
                   .has_value());
  EXPECT_FALSE(DecodeDropRecord(Record(0, 1, 4, kDropEventMagic, 0))
                   .has_value());
  auto bad_size = DecodeDropRecord(Record(0, 1, 4, kDropEventMagic, 2, 40));
  ASSERT_FALSE(bad_size.has_value());
  EXPECT_NE(bad_size.error().find("40"), std::string::npos);
  const auto raw = Record(0);
  EXPECT_FALSE(DecodeDropRecord(std::span<const uint8_t>(raw.data(), 60))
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
    LoadedRule allow;
    allow.log_rule_index = 0;
    allow.line = 7;
    allow.text = "allow if conntrack(pkt).state in [established, related]";
    LoadedRule drop;
    drop.log_rule_index = 1;
    drop.line = 8;
    drop.text = "drop if pkt.endpoint in iso_eg and not (...)";
    in.rules.rules = {allow, drop};
    in.rules.default_action.line = 12;
    bundle.endpoint_programs.push_back(in);
    EndpointProgram out;
    out.zone = "pods";
    out.hook = TcHook::kEgress;
    bundle.endpoint_programs.push_back(out);
    bundle.policy_source.known = true;
    bundle.policy_source.sha256 = kPolicySha;
    Endpoint ep;
    ep.ifname = "f0a1b2c3";
    ep.ifindex = 42;
    ep.ident = 300;
    endpoints.endpoints[ep.ifname] = ep;
  }
};

TEST(NameDropRecord, NamesTheZoneTheRuleAndTheEndpoint) {
  Fixture f;
  auto r = DecodeDropRecord(Record(1));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameDropRecord(*r, f.bundle, f.endpoints, 1'000);
  EXPECT_EQ(ev.zone, "pods");
  EXPECT_EQ(ev.hook, "tc_ingress");
  EXPECT_EQ(ev.rule_index, 1);
  EXPECT_EQ(ev.rule, "drop if pkt.endpoint in iso_eg and not (...)");
  EXPECT_EQ(ev.line, 8);
  EXPECT_EQ(ev.endpoint, "f0a1b2c3");
  EXPECT_EQ(ev.ident, 300u);
  EXPECT_EQ(ev.src, "10.244.0.10");
  EXPECT_EQ(ev.dst, "10.244.1.20");
  EXPECT_EQ(ev.proto, "tcp");
  EXPECT_EQ(ev.time_ns, 5'000'001'000);
  EXPECT_EQ(ev.policy_id, kPolicyId);
  EXPECT_EQ(ev.policy_match, "match");
  const auto j = DropEventToJson(ev);
  EXPECT_EQ(j["policy_id"], kPolicyId);
  EXPECT_EQ(j["policy_match"], "match");
}

TEST(NameDropRecord, ARecordOfAnotherCompilationIsNotNamedFromThisOne) {
  // Rule 1 of another policy text is not this bundle's rule 1: the
  // record keeps its index and says why it has no text.
  Fixture f;
  auto r = DecodeDropRecord(
      Record(1, 1, 4, kDropEventMagic, 2, 72, kPolicyId ^ 1u));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameDropRecord(*r, f.bundle, f.endpoints, 0);
  EXPECT_EQ(ev.rule_index, 1);
  EXPECT_EQ(ev.policy_match, "differs");
  EXPECT_TRUE(ev.rule.empty());
  EXPECT_EQ(ev.line, 0);
}

TEST(NameDropRecord, AnOldRecordIsNamedFromTheRunningBundle) {
  // Version 1 carried no policy id: named as before, and said so.
  Fixture f;
  auto r = DecodeDropRecord(Record(1, 1, 4, kDropEventMagic, 1));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameDropRecord(*r, f.bundle, f.endpoints, 0);
  EXPECT_EQ(ev.policy_match, "unknown");
  EXPECT_EQ(ev.line, 8);
}

TEST(NameDropRecord, TheDefaultIsNamedAsSuch) {
  Fixture f;
  auto r = DecodeDropRecord(Record(kDropRuleDefault));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameDropRecord(*r, f.bundle, f.endpoints, 0);
  EXPECT_EQ(ev.rule_index, -1);
  EXPECT_EQ(ev.rule, "default drop");
  EXPECT_EQ(ev.line, 12);
}

TEST(NameDropRecord, TheHookChoosesTheRuleTable) {
  // Rule 1 of the egress program: it has none, so no text -- never the
  // ingress program's rule 1.
  Fixture f;
  auto r = DecodeDropRecord(Record(1, 2));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameDropRecord(*r, f.bundle, f.endpoints, 0);
  EXPECT_EQ(ev.hook, "tc_egress");
  EXPECT_TRUE(ev.rule.empty());
}

TEST(NameDropRecord, WhatCannotBeNamedIsSaidPlainly) {
  ZoneBundleHandles bundle;
  EndpointMgr endpoints;
  auto r = DecodeDropRecord(Record(0, 1, 6));
  ASSERT_TRUE(r.has_value());
  const auto ev = NameDropRecord(*r, bundle, endpoints, 0);
  EXPECT_EQ(ev.zone, "0x1234abcd");
  EXPECT_TRUE(ev.endpoint.empty());
  EXPECT_EQ(ev.ident, 0u);
  EXPECT_EQ(ev.family, 6);
  EXPECT_EQ(ev.src, "fd00:10:244::10");
}

TEST(DropEventLog, NumbersKeepsAndLetsTheOldestGo) {
  DropEventLog log(3);
  for (int i = 0; i < 5; ++i) log.Add(DropEvent{});
  EXPECT_EQ(log.Size(), 3u);
  EXPECT_EQ(log.Evicted(), 2u);
  EXPECT_EQ(log.NextSeq(), 6u);
  const auto all = log.Since(0, 10);
  ASSERT_EQ(all.size(), 3u);
  EXPECT_EQ(all.front().seq, 3u);
  EXPECT_EQ(all.back().seq, 5u);
  const auto after = log.Since(4, 10);
  ASSERT_EQ(after.size(), 1u);
  EXPECT_EQ(after[0].seq, 5u);
  EXPECT_EQ(log.Since(3, 1).size(), 1u);
}

TEST(DropEventsReply, HandsOutWhatIsNewAndWhereToAskNext) {
  DropEventLog log;
  for (int i = 0; i < 4; ++i) log.Add(DropEvent{.zone = "pods"});
  const std::vector<uint64_t> stats = {4, 9, 1};
  auto j = DropEventsReply(log, 1, 2, true, stats, 0);
  EXPECT_TRUE(j["enabled"].get<bool>());
  ASSERT_EQ(j["events"].size(), 2u);
  EXPECT_EQ(j["events"][0]["seq"], 2);
  EXPECT_EQ(j["next"], 3);
  EXPECT_EQ(j["stats"]["recorded"], 4);
  EXPECT_EQ(j["stats"]["suppressed"], 9);
  EXPECT_EQ(j["stats"]["lost"], 1);
  // Up to date: nothing, and the same place to ask from.
  j = DropEventsReply(log, 4, 10, true, stats, 0);
  EXPECT_TRUE(j["events"].empty());
  EXPECT_EQ(j["next"], 4);
}

TEST(DropEventsReply, AReaderOfAPreviousFdStartsAgain) {
  DropEventLog log;
  log.Add(DropEvent{});
  const auto j = DropEventsReply(log, 900, 10, true, {}, 0);
  ASSERT_EQ(j["events"].size(), 1u);
  EXPECT_EQ(j["next"], 1);
}

TEST(DropEvents, ABundleWithoutTheRingRecordsNothing) {
  Engine e;
  EXPECT_FALSE(e.drop_reader.Bind(-1));
  EXPECT_EQ(ServiceDropEvents(e), 0u);
  const auto j = DropEventsAnswer(e, "");
  EXPECT_FALSE(j["enabled"].get<bool>());
  EXPECT_TRUE(j["events"].empty());
  EXPECT_TRUE(j["stats"].empty());
}

TEST(DropEvents, AMalformedPayloadIsRefused) {
  Engine e;
  EXPECT_TRUE(DropEventsAnswer(e, "{nope").contains("error"));
  EXPECT_TRUE(DropEventsAnswer(e, "[1]").contains("error"));
  EXPECT_FALSE(DropEventsAnswer(e, R"({"since": 0, "max": 5})")
                   .contains("error"));
}

}  // namespace
}  // namespace f
