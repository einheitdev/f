/// @file test_l7_decided.cc
/// @brief A flow f-l7 allowed, across a reload (f/l7/decided.h): the
/// labels, carrying a decision into the ruleset in force, the remap of
/// labels whose zone is not known, and the sweep of conntrack.

#include "f/l7/decided.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "f/l7/eval.h"
#include "f/l7/ruleset.h"
#include "f/l7_abi.h"

namespace f::l7 {
namespace {

// Zone ids, keys, tags and conntrack fields read best as the numbers.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using Bytes = std::vector<uint8_t>;

/// One entry: its key and its tag (as `l7.json` gives them), its action.
auto Entry(uint64_t key, uint16_t tag, Action action = Action::kRedirect)
    -> Rule {
  Rule r;
  r.key = key;
  r.tag = tag;
  r.action = action;
  r.verdict = action == Action::kDrop ? State::kDeny : State::kAllow;
  r.to = action == Action::kRedirect ? "wan" : "";
  return r;
}

auto Zone(uint32_t id, std::vector<Rule> rules,
          std::optional<size_t> bypass = std::nullopt) -> ZoneRules {
  ZoneRules z;
  z.name = "z" + std::to_string(id);
  z.zone_id = id;
  z.rules = std::move(rules);
  z.bypass = bypass;
  return z;
}

auto Of(std::vector<ZoneRules> zones) -> Ruleset {
  Ruleset rs;
  for (auto& z : zones) {
    uint32_t id = z.zone_id;
    rs.zones.emplace(id, std::move(z));
  }
  return rs;
}

// A zone before a reload: drop bad (A), redirect a.good (B), redirect
// b.good (C), the default drop (D). Keys stand for what each is.
constexpr uint64_t kA = 0xA;
constexpr uint64_t kB = 0xB;
constexpr uint64_t kC = 0xC;
constexpr uint64_t kD = 0xD;
constexpr uint64_t kX = 0xE;
constexpr uint16_t kTa = 0x1111;
constexpr uint16_t kTb = 0x2222;
constexpr uint16_t kTc = 0x3333;
constexpr uint16_t kTd = 0x4444;
constexpr uint16_t kTx = 0x5555;

auto Before() -> ZoneRules {
  return Zone(7, {Entry(kA, kTa, Action::kDrop), Entry(kB, kTb),
                  Entry(kC, kTc), Entry(kD, kTd, Action::kDrop)});
}

/// A rule added above them all (X).
auto Inserted() -> ZoneRules {
  return Zone(7, {Entry(kX, kTx, Action::kDrop), Entry(kA, kTa, Action::kDrop),
                  Entry(kB, kTb), Entry(kC, kTc),
                  Entry(kD, kTd, Action::kDrop)});
}

/// The drop taken out.
auto Removed() -> ZoneRules {
  return Zone(7, {Entry(kB, kTb), Entry(kC, kTc),
                  Entry(kD, kTd, Action::kDrop)});
}

/// a.good's rule taken out.
auto Gone() -> ZoneRules {
  return Zone(7, {Entry(kA, kTa, Action::kDrop), Entry(kC, kTc),
                  Entry(kD, kTd, Action::kDrop)});
}

TEST(L7LabelTest, AnEntrysIndexAndTag) {
  auto z = Before();
  EXPECT_EQ(LabelOf(z, 1), (Label{.rule = 1, .tag = kTb}));
  EXPECT_FALSE(LabelOf(z, 4).has_value());
  EXPECT_FALSE(LabelOf(z, kRuleBypass).has_value());
  auto by = Zone(7, {Entry(kA, kTa, Action::kDrop), Entry(kB, kTb)}, 1);
  EXPECT_EQ(LabelOf(by, kRuleBypass), (Label{.rule = kRuleBypass, .tag = kTb}));
}

TEST(L7CarryTest, AMovedEntryIsFoundByItsKey) {
  auto from = Before();
  EXPECT_EQ(Carry(from, 1, Inserted()), (Label{.rule = 2, .tag = kTb}));
  EXPECT_EQ(Carry(from, 2, Removed()), (Label{.rule = 1, .tag = kTc}));
  // Unmoved: the same label.
  EXPECT_EQ(Carry(from, 1, Before()), (Label{.rule = 1, .tag = kTb}));
}

TEST(L7CarryTest, AGoneEntryIsNone) {
  EXPECT_FALSE(Carry(Before(), 1, Gone()).has_value());
  EXPECT_FALSE(Carry(Before(), 9, Before()).has_value());
}

TEST(L7CarryTest, TheBypassStaysTheBypassWhereItsEntryIs) {
  auto from = Zone(7, {Entry(kA, kTa, Action::kDrop), Entry(kB, kTb)}, 1);
  auto to = Zone(7, {Entry(kX, kTx, Action::kDrop),
                     Entry(kA, kTa, Action::kDrop), Entry(kB, kTb)}, 2);
  EXPECT_EQ(Carry(from, kRuleBypass, to),
            (Label{.rule = kRuleBypass, .tag = kTb}));
  // No bypass now: the entry that forwards as it did.
  to.bypass.reset();
  EXPECT_EQ(Carry(from, kRuleBypass, to), (Label{.rule = 2, .tag = kTb}));
}

TEST(L7CarryTest, ARulesetWithoutKeysIsByItsIndex) {
  auto from = Zone(7, {Entry(0, 0, Action::kDrop), Entry(0, 0)});
  EXPECT_EQ(Carry(from, 1, Inserted()), (Label{.rule = 1, .tag = 0}));
}

class RemapTest : public testing::Test {
 protected:
  // Before and after are named, and told apart in every call.
  // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
  static auto MapOf(const ZoneRules& before, const ZoneRules& after,
                    Label l, Label* out) -> Remap::Outcome {
    Ruleset old = Of({before});
    Ruleset now = Of({after});
    std::array<const Ruleset*, 1> older{&old};
    Remap r(now, older, {});
    return r.Map(l, out);
  }
};

TEST_F(RemapTest, AnUnmovedEntryIsKept) {
  Label out;
  EXPECT_EQ(MapOf(Before(), Inserted(), {.rule = 0, .tag = kTa}, &out),
            Remap::Outcome::kMove);
  EXPECT_EQ(out, (Label{.rule = 1, .tag = kTa}));
  EXPECT_EQ(MapOf(Before(), Removed(), {.rule = 2, .tag = kTc}, &out),
            Remap::Outcome::kMove);
  EXPECT_EQ(out, (Label{.rule = 1, .tag = kTc}));
  // a.good's rule taken out after it: c.good's stays where it was.
  auto after = Zone(7, {Entry(kA, kTa, Action::kDrop), Entry(kB, kTb),
                        Entry(kD, kTd, Action::kDrop)});
  EXPECT_EQ(MapOf(Before(), after, {.rule = 1, .tag = kTb}, &out),
            Remap::Outcome::kKeep);
}

TEST_F(RemapTest, AGoneEntryIsFailedClosed) {
  Label out;
  EXPECT_EQ(MapOf(Before(), Gone(), {.rule = 1, .tag = kTb}, &out),
            Remap::Outcome::kGone);
}

TEST_F(RemapTest, ALabelNoRulesetNamesIsFailedClosed) {
  Label out;
  EXPECT_EQ(MapOf(Before(), Inserted(), {.rule = 1, .tag = 0x7777}, &out),
            Remap::Outcome::kUnknown);
  // A tag at another index than any entry of it has.
  EXPECT_EQ(MapOf(Before(), Before(), {.rule = 3, .tag = kTb}, &out),
            Remap::Outcome::kUnknown);
}

TEST_F(RemapTest, AnEntryFromBeforeTheTagsIsKept) {
  Label out;
  EXPECT_EQ(MapOf(Before(), Gone(), {.rule = 1, .tag = 0}, &out),
            Remap::Outcome::kKeep);
}

TEST_F(RemapTest, ALabelOfTheRulesetInForceIsKept) {
  Label out;
  EXPECT_EQ(MapOf(Before(), Inserted(), {.rule = 0, .tag = kTx}, &out),
            Remap::Outcome::kKeep);
  EXPECT_EQ(MapOf(Before(), Inserted(), {.rule = 2, .tag = kTb}, &out),
            Remap::Outcome::kKeep);
}

TEST_F(RemapTest, AClashOfTwoEntriesThatWentTwoWaysIsFailedClosed) {
  // The old entry 1 and the new entry 1 are other rules that share a
  // tag (one in 65536): a flow labelled (1, tag) may be either's.
  auto before = Zone(7, {Entry(kA, kTa, Action::kDrop), Entry(kB, kTb)});
  auto after = Zone(7, {Entry(kA, kTa, Action::kDrop), Entry(kX, kTb)});
  Label out;
  EXPECT_EQ(MapOf(before, after, {.rule = 1, .tag = kTb}, &out),
            Remap::Outcome::kUnknown);
}

TEST_F(RemapTest, TheKeyNamesTheZone) {
  // Two zones, the same labels: each entry is carried in its own zone.
  Ruleset old = Of({Before(), Zone(8, {Entry(0xB8, kTb)})});
  Ruleset now = Of({Inserted(), Zone(8, {Entry(0xB8, kTb)})});
  std::array<const Ruleset*, 1> older{&old};
  Remap r(now, older, {});
  Label out;
  // (1, kTb) is zone 7's b alone, which moved; zone 8's b is (0, kTb),
  // which did not.
  EXPECT_EQ(r.Map({.rule = 1, .tag = kTb}, &out), Remap::Outcome::kMove);
  EXPECT_EQ(out, (Label{.rule = 2, .tag = kTb}));
  EXPECT_EQ(r.Map({.rule = 0, .tag = kTb}, &out), Remap::Outcome::kKeep);
}

TEST_F(RemapTest, ALabelOfARulesetOfferedAheadIsKept) {
  Ruleset now = Of({Before()});
  Ruleset next = Of({Inserted()});
  std::array<const Ruleset*, 1> newer{&next};
  Remap r(now, {}, newer);
  Label out;
  EXPECT_EQ(r.Map({.rule = 0, .tag = kTx}, &out), Remap::Outcome::kKeep);
}

/// A conntrack map in memory that can be walked.
class WalkCt : public CtMap {
 public:
  auto Lookup(std::span<const uint8_t> key, ConnValue* out) -> bool override {
    ++lookups;
    if (on_second_lookup && lookups % 2 == 0) {
      on_second_lookup(entries);
    }
    auto it = entries.find(Bytes(key.begin(), key.end()));
    if (it == entries.end()) {
      return false;
    }
    *out = it->second;
    return true;
  }
  auto UpdateExisting(std::span<const uint8_t> key, const ConnValue& value)
      -> int override {
    auto it = entries.find(Bytes(key.begin(), key.end()));
    if (it == entries.end()) {
      return ENOENT;
    }
    if (before_write) {
      before_write(it->second);
    }
    it->second = value;
    ++writes;
    return 0;
  }
  /// As the relabel program does it (fwl/fwl/l7_relabel.py), where
  /// `relabels`: in place, only while the entry is allowed by the label
  /// asked.
  auto Relabel(const RelabelRequest& r) -> RelabelResult override {
    if (!relabels) {
      return RelabelResult::kUnsupported;
    }
    auto it = entries.find(Bytes(r.key.begin(), r.key.begin() + kKey));
    if (it == entries.end()) {
      return RelabelResult::kGone;
    }
    if (before_write) {
      before_write(it->second);
    }
    auto& v = it->second;
    if (v.l7_state != static_cast<uint8_t>(State::kAllow) ||
        v.l7_rule != r.rule || v.l7_released != r.tag) {
      return RelabelResult::kChanged;
    }
    if (r.deny != 0) {
      v.l7_state = static_cast<uint8_t>(State::kDeny);
      v.l7_guard = 0;
      v.l7_released = 0;
    } else {
      v.l7_rule = r.to_rule;
      v.l7_released = r.to_tag;
    }
    ++relabelled;
    return RelabelResult::kWritten;
  }
  auto NextKey(std::span<const uint8_t> key, std::span<uint8_t> next)
      -> bool override {
    auto it = key.empty() ? entries.begin()
                          : entries.upper_bound(Bytes(key.begin(), key.end()));
    if (it == entries.end()) {
      return false;
    }
    std::memcpy(next.data(), it->first.data(), next.size());
    return true;
  }
  static constexpr size_t kKey = sizeof(ConnKey);
  std::map<Bytes, ConnValue> entries;
  std::function<void(std::map<Bytes, ConnValue>&)> on_second_lookup;
  /// The datapath, the moment before a write or a relabel lands.
  std::function<void(ConnValue&)> before_write;
  bool relabels = false;
  int lookups = 0;
  int writes = 0;
  int relabelled = 0;
};

constexpr size_t kKeySize = sizeof(ConnKey);

auto Key(uint8_t n) -> Bytes {
  Bytes k(kKeySize, 0);
  k[0] = n;
  return k;
}

// The rule, its tag and the conntrack state, each named at every call.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto Allowed(uint8_t rule, uint16_t tag, uint8_t state = 0x81) -> ConnValue {
  ConnValue v{};
  v.state = state;
  v.l7_state = static_cast<uint8_t>(State::kAllow);
  v.l7_rule = rule;
  v.l7_released = tag;
  v.l7_base = 1000;
  return v;
}

class SweepTest : public testing::Test {
 protected:
  void SetUp() override {
    old = Of({Before()});
    now = Of({Inserted()});
  }
  auto Sweep(size_t max_steps = size_t{1} << 20) -> SweepCounts {
    std::array<const Ruleset*, 1> older{&old};
    Remap r(now, older, {});
    return SweepDecided(ct, kKeySize, r, max_steps);
  }
  Ruleset old;
  Ruleset now;
  WalkCt ct;
};

TEST_F(SweepTest, MovedEntriesAreWrittenWithWhereTheirRuleIs) {
  ct.entries[Key(1)] = Allowed(1, kTb);
  ct.entries[Key(2)] = Allowed(2, kTc);
  // Decided by the ruleset in force already.
  ct.entries[Key(3)] = Allowed(2, kTb);
  auto n = Sweep();
  EXPECT_EQ(n.seen, 3U);
  EXPECT_EQ(n.moved, 2U);
  EXPECT_EQ(ct.entries[Key(1)].l7_rule, 2);
  EXPECT_EQ(ct.entries[Key(1)].l7_released, kTb);
  EXPECT_EQ(ct.entries[Key(2)].l7_rule, 3);
  EXPECT_EQ(ct.entries[Key(3)].l7_rule, 2);
  EXPECT_EQ(ct.writes, 2);
  // The rest of the entry as it was.
  EXPECT_EQ(ct.entries[Key(1)].l7_base, 1000U);
  EXPECT_EQ(ct.entries[Key(1)].l7_state, static_cast<uint8_t>(State::kAllow));
}

TEST_F(SweepTest, AnEntryWhoseRuleIsGoneIsDenied) {
  now = Of({Gone()});
  ct.entries[Key(1)] = Allowed(1, kTb);
  ct.entries[Key(2)] = Allowed(2, kTc);
  auto n = Sweep();
  EXPECT_EQ(n.gone, 1U);
  EXPECT_EQ(n.moved, 1U);
  EXPECT_EQ(ct.entries[Key(1)].l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(ct.entries[Key(1)].l7_released, 0);
  EXPECT_EQ(ct.entries[Key(2)].l7_rule, 1);
}

TEST_F(SweepTest, AnUnknownLabelIsDenied) {
  ct.entries[Key(1)] = Allowed(1, 0x7777);
  auto n = Sweep();
  EXPECT_EQ(n.unknown, 1U);
  EXPECT_EQ(ct.entries[Key(1)].l7_state, static_cast<uint8_t>(State::kDeny));
}

TEST_F(SweepTest, OthersAreLeftAsTheyAre) {
  // Pending, denied, from before the tags, and closed both ways or by
  // a RST: none is touched.
  ConnValue pending = Allowed(kRuleNone, 0);
  pending.l7_state = static_cast<uint8_t>(State::kPending);
  pending.l7_released = 300;
  ConnValue denied = Allowed(0, 0);
  denied.l7_state = static_cast<uint8_t>(State::kDeny);
  ct.entries[Key(1)] = pending;
  ct.entries[Key(2)] = denied;
  ct.entries[Key(3)] = Allowed(1, 0);
  ct.entries[Key(4)] = Allowed(1, kTb, 0x81 | 0x30);
  ct.entries[Key(5)] = Allowed(1, kTb, 0x81 | 0x04);
  auto before = ct.entries;
  auto n = Sweep();
  EXPECT_EQ(n.seen, 5U);
  EXPECT_EQ(ct.writes, 0);
  for (const auto& [k, v] : before) {
    EXPECT_EQ(std::memcmp(&ct.entries[k], &v, sizeof(v)), 0);
  }
}

TEST_F(SweepTest, AnEntryChangedUnderTheWalkIsLeft) {
  ct.entries[Key(1)] = Allowed(1, kTb);
  // Between the read and the check, the connection closed and a new
  // one on the tuple was parked afresh.
  ct.on_second_lookup = [](std::map<Bytes, ConnValue>& e) {
    auto& v = e[Key(1)];
    v.l7_state = static_cast<uint8_t>(State::kPending);
    v.l7_rule = kRuleNone;
    v.l7_released = 0;
  };
  auto n = Sweep();
  EXPECT_EQ(n.skipped, 1U);
  EXPECT_EQ(ct.writes, 0);
  EXPECT_EQ(ct.entries[Key(1)].l7_state,
            static_cast<uint8_t>(State::kPending));
}

// A new connection's SYN on the tuple, as the park writes it: PENDING
// from its own base, the rule none, the tag 0.
void NewConnection(ConnValue& v) {
  v.l7_state = static_cast<uint8_t>(State::kPending);
  v.l7_base = 70000;
  v.l7_rule = kRuleNone;
  v.l7_released = 0;
  v.l7_guard = 0;
}

TEST_F(SweepTest, WrittenWholeASynJustBeforeTheWriteIsWrittenOver) {
  // A map without the relabel program: the second read finds the entry
  // as it was, and a SYN lands before the write, which puts the old
  // connection's ALLOW back over the new one's PENDING.
  ct.entries[Key(1)] = Allowed(1, kTb);
  ct.before_write = NewConnection;
  auto n = Sweep();
  EXPECT_EQ(n.moved, 1U);
  EXPECT_EQ(ct.entries[Key(1)].l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(ct.entries[Key(1)].l7_base, 1000U);
}

TEST_F(SweepTest, RelabelledInPlaceWhereTheMapHasTheProgram) {
  ct.relabels = true;
  now = Of({Gone()});
  ct.entries[Key(1)] = Allowed(1, kTb);
  ct.entries[Key(2)] = Allowed(2, kTc);
  ct.entries[Key(3)] = Allowed(1, 0x7777);
  ct.entries[Key(1)].l7_guard = 300;
  auto n = Sweep();
  EXPECT_EQ(n.moved, 1U);
  EXPECT_EQ(n.gone, 1U);
  EXPECT_EQ(n.unknown, 1U);
  EXPECT_EQ(ct.relabelled, 3);
  // Nothing written whole, and nothing read a second time.
  EXPECT_EQ(ct.writes, 0);
  EXPECT_EQ(ct.lookups, 3);
  EXPECT_EQ(ct.entries[Key(1)].l7_state, static_cast<uint8_t>(State::kDeny));
  EXPECT_EQ(ct.entries[Key(1)].l7_guard, 0);
  EXPECT_EQ(ct.entries[Key(1)].l7_rule, 1);
  EXPECT_EQ(ct.entries[Key(2)].l7_rule, 1);
  EXPECT_EQ(ct.entries[Key(2)].l7_state, static_cast<uint8_t>(State::kAllow));
  EXPECT_EQ(ct.entries[Key(3)].l7_state, static_cast<uint8_t>(State::kDeny));
}

TEST_F(SweepTest, RelabelledInPlaceASynBeforeTheRelabelIsLeftPending) {
  ct.relabels = true;
  ct.entries[Key(1)] = Allowed(1, kTb);
  ct.entries[Key(2)] = Allowed(2, kTc);
  ct.before_write = NewConnection;
  auto n = Sweep();
  EXPECT_EQ(n.skipped, 2U);
  EXPECT_EQ(n.moved, 0U);
  EXPECT_EQ(ct.writes, 0);
  for (uint8_t k : {1, 2}) {
    EXPECT_EQ(ct.entries[Key(k)].l7_state,
              static_cast<uint8_t>(State::kPending));
    EXPECT_EQ(ct.entries[Key(k)].l7_base, 70000U);
  }
}

TEST_F(SweepTest, AnEntryGoneBeforeItsRelabelIsLeft) {
  ct.relabels = true;
  ct.entries[Key(1)] = Allowed(1, kTb);
  class Gone : public WalkCt {
   public:
    auto Relabel(const RelabelRequest& r) -> RelabelResult override {
      entries.erase(Bytes(r.key.begin(), r.key.begin() + kKey));
      return WalkCt::Relabel(r);
    }
  } gone;
  gone.relabels = true;
  gone.entries = ct.entries;
  std::array<const Ruleset*, 1> older{&old};
  Remap r(now, older, {});
  auto n = SweepDecided(gone, kKeySize, r);
  EXPECT_EQ(n.skipped, 1U);
  EXPECT_TRUE(gone.entries.empty());
}

TEST(FdCtMapTest, NoRelabelProgramIsUnsupported) {
  FdCtMap map(-1);
  EXPECT_EQ(map.Relabel(RelabelRequest{}), RelabelResult::kUnsupported);
  // A descriptor that is no program: the run fails, and the map goes
  // without the program from then on.
  map.SetRelabel(0x7FFFFFFF);
  EXPECT_EQ(map.Relabel(RelabelRequest{}), RelabelResult::kUnsupported);
  EXPECT_EQ(map.Relabel(RelabelRequest{}), RelabelResult::kUnsupported);
}

TEST(RelabelRequestTest, ItIsTheProgramsPacket) {
  // fwl/fwl/l7_relabel.py REQUEST_FORMAT "<40sBBHHBx".
  EXPECT_EQ(sizeof(RelabelRequest), 48U);
  EXPECT_EQ(offsetof(RelabelRequest, rule), 40U);
  EXPECT_EQ(offsetof(RelabelRequest, to_rule), 41U);
  EXPECT_EQ(offsetof(RelabelRequest, tag), 42U);
  EXPECT_EQ(offsetof(RelabelRequest, to_tag), 44U);
  EXPECT_EQ(offsetof(RelabelRequest, deny), 46U);
  EXPECT_GE(kRelabelKeyMax, sizeof(ConnKey6));
}

TEST_F(SweepTest, AtMostSoManyKeysAreRead) {
  for (uint8_t i = 1; i <= 10; ++i) {
    ct.entries[Key(i)] = Allowed(1, kTb);
  }
  auto n = Sweep(4);
  EXPECT_EQ(n.seen, 4U);
  EXPECT_EQ(n.moved, 4U);
}

TEST_F(SweepTest, AMapThatCannotBeWalkedIsLeft) {
  class NoWalk : public CtMap {
   public:
    auto Lookup(std::span<const uint8_t>, ConnValue*) -> bool override {
      return false;
    }
    auto UpdateExisting(std::span<const uint8_t>, const ConnValue&)
        -> int override {
      return ENOENT;
    }
  } map;
  std::array<const Ruleset*, 1> older{&old};
  Remap r(now, older, {});
  EXPECT_EQ(SweepDecided(map, kKeySize, r).seen, 0U);
}

TEST(L7VerdictTagTest, AnAllowCarriesItsTagAndADenyNone) {
  ConnValue old{};
  old.l7_released = 77;
  Verdict v{.state = State::kAllow, .guard = 10, .rule = 2, .tag = kTb};
  auto w = ApplyVerdict(old, v);
  EXPECT_EQ(w.l7_released, kTb);
  EXPECT_EQ(TagOf(w), kTb);
  v.state = State::kDeny;
  w = ApplyVerdict(old, v);
  EXPECT_EQ(w.l7_released, 0);
  EXPECT_EQ(TagOf(w), 0);
}

/// A ruleset of one zone whose first entry carries `fields` (text
/// spliced in before its `"rule"`).
auto OneEntry(const std::string& fields) -> std::string {
  return R"({"schema": "f-l7-ruleset/1", "abi": 1, "policy_id": 1,
    "source_sha256": "", "tables": {},
    "zones": {"lan": {"zone_id": 7, "fail": "closed", "names": "drops",
      "first_rule": 0, "bypass": null,
      "held": [{"rule": 0, "proto": "tcp", "ports": [[443, 443]]}],
      "rules": [{)" + fields +
         R"("rule": 0, "line": 3, "text": "allow if tls.sni == a.example",
        "action": "allow", "verdict": "allow",
        "when": {"all": [{"field": "tls.sni", "op": "eq",
                          "value": "a.example"}]}},
       {"rule": null, "line": 0, "text": "default drop",
        "action": "drop", "verdict": "deny", "when": {"all": []}}]}}})";
}

TEST(L7RulesetKeyTest, AnEntrysKeyAndTagAreRead) {
  auto rs = LoadRuleset(OneEntry(R"("key": "00ff00ff00ff00ff", "tag": 513, )"));
  ASSERT_TRUE(rs.has_value()) << rs.error();
  const auto& r = rs->zones.at(7).rules.at(0);
  EXPECT_EQ(r.key, 0x00ff00ff00ff00ffULL);
  EXPECT_EQ(r.tag, 513);
  // From before them: both 0.
  rs = LoadRuleset(OneEntry(""));
  ASSERT_TRUE(rs.has_value()) << rs.error();
  EXPECT_EQ(rs->zones.at(7).rules.at(0).key, 0U);
  EXPECT_EQ(rs->zones.at(7).rules.at(0).tag, 0);
}

TEST(L7RulesetKeyTest, ABadKeyOrTagIsRefused) {
  for (const char* bad : {
           R"("key": "00ff00ff00ff00f", "tag": 1, )",
           R"("key": "00FF00FF00FF00FF", "tag": 1, )",
           R"("key": "00ff00ff00ff00fg", "tag": 1, )",
           R"("key": 5, "tag": 1, )",
           R"("key": "00ff00ff00ff00ff", "tag": 0, )",
           R"("key": "00ff00ff00ff00ff", "tag": 65536, )",
           R"("key": "00ff00ff00ff00ff", )",
           R"("tag": 1, )"}) {
    EXPECT_FALSE(LoadRuleset(OneEntry(bad)).has_value()) << bad;
  }
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
