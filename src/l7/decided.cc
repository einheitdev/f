/// @file decided.cc
/// @brief A flow f-l7 allowed, across a reload; see f/l7/decided.h.

#include "f/l7/decided.h"

#include <algorithm>
#include <array>
#include <vector>

namespace f::l7 {

namespace {

/// The entry of `zone` the label's rule names: its index, its bypass
/// entry's for kRuleBypass; nullopt for none.
auto EntryOf(const ZoneRules& zone, uint8_t rule) -> std::optional<size_t> {
  if (rule == kRuleBypass) {
    return zone.bypass;
  }
  if (rule >= zone.rules.size()) {
    return std::nullopt;
  }
  return rule;
}

/// Both FINs, or a RST: the park's `fwl_l7_closed`.
constexpr uint8_t kBothFins = 0x30;
constexpr uint8_t kRst = 0x04;

auto Closed(uint8_t state) -> bool {
  return (state & kBothFins) == kBothFins || (state & kRst) != 0;
}

/// One entry written by the walk, counted by what was written.
void Count(Remap::Outcome outcome, SweepCounts* n) {
  if (outcome == Remap::Outcome::kMove) {
    ++n->moved;
  } else if (outcome == Remap::Outcome::kGone) {
    ++n->gone;
  } else {
    ++n->unknown;
  }
}

}  // namespace

auto LabelOf(const ZoneRules& zone, uint8_t rule) -> std::optional<Label> {
  auto at = EntryOf(zone, rule);
  if (!at) {
    return std::nullopt;
  }
  return Label{.rule = rule, .tag = zone.rules[*at].tag};
}

auto Carry(const ZoneRules& from, uint8_t rule, const ZoneRules& to)
    -> std::optional<Label> {
  auto at = EntryOf(from, rule);
  if (!at) {
    return std::nullopt;
  }
  uint64_t key = from.rules[*at].key;
  if (key == 0) {
    // A ruleset from before the keys: by the index, as before.
    return Label{.rule = rule, .tag = 0};
  }
  if (rule == kRuleBypass && to.bypass && to.rules[*to.bypass].key == key) {
    return Label{.rule = kRuleBypass, .tag = to.rules[*to.bypass].tag};
  }
  for (size_t i = 0; i < to.rules.size() && i < kRuleBypass; ++i) {
    if (to.rules[i].key == key) {
      return Label{.rule = static_cast<uint8_t>(i), .tag = to.rules[i].tag};
    }
  }
  return std::nullopt;
}

void Remap::AddLabels(const Ruleset& rs,
                      std::map<uint32_t, std::set<uint64_t>>* into) {
  for (const auto& [id, zone] : rs.zones) {
    for (size_t i = 0; i < zone.rules.size() && i < kRuleBypass; ++i) {
      const auto& r = zone.rules[i];
      if (r.tag == 0 || r.key == 0) {
        continue;
      }
      (*into)[Pack({.rule = static_cast<uint8_t>(i), .tag = r.tag})].insert(
          r.key);
    }
    if (zone.bypass && *zone.bypass < zone.rules.size()) {
      const auto& r = zone.rules[*zone.bypass];
      if (r.tag != 0 && r.key != 0) {
        (*into)[Pack({.rule = kRuleBypass, .tag = r.tag})].insert(r.key);
      }
    }
  }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
Remap::Remap(const Ruleset& in_force, std::span<const Ruleset* const> older,
             std::span<const Ruleset* const> newer) {
  AddLabels(in_force, &in_force_);
  for (const auto* rs : older) {
    AddLabels(*rs, &older_);
  }
  std::map<uint32_t, std::set<uint64_t>> offered;
  for (const auto* rs : newer) {
    AddLabels(*rs, &offered);
  }
  for (const auto& [label, keys] : offered) {
    newer_.insert(label);
  }
  for (const auto& [id, zone] : in_force.zones) {
    for (size_t i = 0; i < zone.rules.size() && i < kRuleBypass; ++i) {
      const auto& r = zone.rules[i];
      if (r.key != 0) {
        // The first of the key: a duplicate rule forwards alike.
        by_key_.try_emplace(
            r.key, Label{.rule = static_cast<uint8_t>(i), .tag = r.tag});
      }
    }
    if (zone.bypass && *zone.bypass < zone.rules.size()) {
      const auto& r = zone.rules[*zone.bypass];
      if (r.key != 0) {
        bypass_by_key_.try_emplace(r.key,
                                   Label{.rule = kRuleBypass, .tag = r.tag});
      }
    }
  }
}

auto Remap::Target(uint64_t key, bool bypass) const -> std::optional<Label> {
  if (bypass) {
    if (auto it = bypass_by_key_.find(key); it != bypass_by_key_.end()) {
      return it->second;
    }
  }
  if (auto it = by_key_.find(key); it != by_key_.end()) {
    return it->second;
  }
  return std::nullopt;
}

auto Remap::Map(Label label, Label* out) const -> Outcome {
  if (label.tag == 0) {
    // From before the tags: the dispatch reads its index alone.
    return Outcome::kKeep;
  }
  uint32_t packed = Pack(label);
  if (newer_.contains(packed)) {
    // A ruleset offered ahead of the next reload: its programs may be
    // on, and the flow was decided by one of its entries.
    return Outcome::kKeep;
  }
  // Every entry the label may be of: the ruleset in force's (decided by
  // it), and the older ones' (decided before the reload).
  std::set<uint64_t> keys;
  if (auto it = in_force_.find(packed); it != in_force_.end()) {
    keys.insert(it->second.begin(), it->second.end());
  }
  if (auto it = older_.find(packed); it != older_.end()) {
    keys.insert(it->second.begin(), it->second.end());
  }
  if (keys.empty()) {
    return Outcome::kUnknown;
  }
  std::optional<Label> to;
  size_t gone = 0;
  for (uint64_t key : keys) {
    auto t = Target(key, label.rule == kRuleBypass);
    if (!t) {
      ++gone;
      continue;
    }
    if (to && !(*to == *t)) {
      // Two entries of one label (two rulesets' tags agreeing, about
      // one in 65536) that went two ways: which decided is not known.
      return Outcome::kUnknown;
    }
    to = t;
  }
  if (gone == keys.size()) {
    return Outcome::kGone;
  }
  if (gone > 0) {
    // One of them went, one is in force: not known which decided.
    return Outcome::kUnknown;
  }
  if (*to == label) {
    return Outcome::kKeep;
  }
  *out = *to;
  return Outcome::kMove;
}

auto SweepDecided(CtMap& map, size_t key_size, const Remap& remap,
                  size_t max_steps) -> SweepCounts {
  SweepCounts n;
  std::array<uint8_t, sizeof(ConnKey6)> cur{};
  std::array<uint8_t, sizeof(ConnKey6)> next{};
  if (key_size == 0 || key_size > cur.size()) {
    return n;
  }
  std::span<uint8_t> next_key(next.data(), key_size);
  bool first = true;
  while (n.seen < max_steps) {
    std::span<const uint8_t> from =
        first ? std::span<const uint8_t>{}
              : std::span<const uint8_t>(cur.data(), key_size);
    if (!map.NextKey(from, next_key)) {
      break;
    }
    first = false;
    std::copy(next.begin(), next.begin() + static_cast<ptrdiff_t>(key_size),
              cur.begin());
    std::span<const uint8_t> key(cur.data(), key_size);
    ++n.seen;
    ConnValue v{};
    if (!map.Lookup(key, &v) ||
        v.l7_state != static_cast<uint8_t>(State::kAllow) || Closed(v.state)) {
      continue;
    }
    Label to;
    auto outcome = remap.Map({.rule = v.l7_rule, .tag = v.l7_released}, &to);
    if (outcome == Remap::Outcome::kKeep) {
      continue;
    }
    // In place, by the relabel program, where fwd handed one: only the
    // label (or, failed closed, the state, the guard and the tag)
    // changes, and only while the entry is allowed by the label read
    // here. A new connection's SYN on the tuple since then made it
    // PENDING, and it is left so.
    RelabelRequest req;
    std::copy(key.begin(), key.end(), req.key.begin());
    req.rule = v.l7_rule;
    req.tag = v.l7_released;
    if (outcome == Remap::Outcome::kMove) {
      req.to_rule = to.rule;
      req.to_tag = to.tag;
    } else {
      req.deny = 1;
    }
    auto relabelled = map.Relabel(req);
    if (relabelled != RelabelResult::kUnsupported) {
      if (relabelled != RelabelResult::kWritten) {
        ++n.skipped;
        continue;
      }
      Count(outcome, &n);
      continue;
    }
    // Without the program: read again, and written whole. What f-l7 or
    // the datapath wrote since the first read is not undone, but a SYN
    // between this read and the write is (FWL_V04_SPEC.md, "A decided
    // flow across a reload").
    ConnValue now{};
    if (!map.Lookup(key, &now) || now.l7_state != v.l7_state ||
        now.l7_rule != v.l7_rule || now.l7_released != v.l7_released ||
        now.l7_base != v.l7_base) {
      ++n.skipped;
      continue;
    }
    if (outcome == Remap::Outcome::kMove) {
      now.l7_rule = to.rule;
      now.l7_released = to.tag;
    } else {
      // Failed closed: every later packet of it, both ways, dropped.
      now.l7_state = static_cast<uint8_t>(State::kDeny);
      now.l7_guard = 0;
      now.l7_released = 0;
    }
    if (map.UpdateExisting(key, now) != 0) {
      ++n.skipped;
      continue;
    }
    Count(outcome, &n);
  }
  return n;
}

}  // namespace f::l7
