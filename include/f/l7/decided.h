/// @file decided.h
/// @brief A flow f-l7 allowed, across a reload (FWL_V04_SPEC.md
/// § Layer 7, "A decided flow across a reload").
///
/// The datapath forwards an allowed flow by the entry its conntrack
/// entry names: `l7_rule`, the entry's index in the zone's ruleset, and
/// beside it in `l7_released` (which a decided flow no longer needs)
/// the entry's tag, 16 bits of the way the entry forwards (its zone and
/// its action with its target: `l7.json`'s `tag`; its `key` is the same
/// as 64 bits). The dispatch has a case for each entry's (index, tag),
/// and drops a flow whose pair is none of them (`rule_moved`). A reload
/// that moves an entry (a rule added or taken out above it) leaves the
/// flows it decided with their old index:
///
/// - f-l7 writes, for a flow it decides by a ruleset older than the one
///   in force, the entry of the ruleset in force with the deciding
///   entry's key (`Carry`), or fails the flow closed where there is
///   none;
/// - and when a handoff puts a ruleset in force, before its workers
///   turn again, it walks conntrack and rewrites every allowed entry's
///   pair the same way (`SweepDecided`, by `Remap`), failing closed
///   (DENY) the flows no entry in force forwards the way they were
///   allowed, or whose pair no ruleset it holds names.
///
/// A flow whose index holds, after the reload, an entry that forwards
/// the same way is a case of both programs and never stops; another's
/// is dropped from the moment its zone's new program is on until the
/// sweep: a TCP retransmission.

#ifndef INCLUDE_F_L7_DECIDED_H_
#define INCLUDE_F_L7_DECIDED_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>

#include "f/l7/eval.h"
#include "f/l7_abi.h"

namespace f::l7 {

/// What the dispatch reads from an allowed flow's entry: `l7_rule`, and
/// the tag beside it (0: an entry from before the tags, forwarded by its
/// index alone).
struct Label {
  uint8_t rule = kRuleNone;
  uint16_t tag = 0;
  auto operator==(const Label&) const -> bool = default;
};

/// The label of the entry `rule` of `zone`, or of its bypass entry for
/// kRuleBypass: what f-l7 writes when that entry decides. nullopt for
/// no such entry.
auto LabelOf(const ZoneRules& zone, uint8_t rule) -> std::optional<Label>;

/// The label in `to` (the zone in the ruleset in force) of the flow the
/// entry `rule` of `from` (the zone of the same id in an older ruleset)
/// decided: the first entry of `to` with that entry's key, or the
/// bypass where `rule` is kRuleBypass and `to`'s bypass entry has it.
/// nullopt where `to` has no such entry: no entry forwards the flow the
/// way it was allowed, and it is failed closed. `rule` alone, with no tag, where `from` has no
/// keys (a ruleset compiled before them): forwarded by its index, as
/// before.
auto Carry(const ZoneRules& from, uint8_t rule, const ZoneRules& to)
    -> std::optional<Label>;

/// Where an allowed entry's label goes once a ruleset is in force, for
/// an entry whose zone is not known (a conntrack entry says none): by
/// the labels of every ruleset f-l7 holds. A label's entry is told by
/// its key, which names the zone too.
class Remap {
 public:
  /// `in_force`, and the rulesets f-l7 keeps beside it: `older` ones,
  /// in force before it (whose flows' labels move), and `newer` ones,
  /// offered ahead of the next reload (whose programs may be on
  /// already: their labels are left as they are).
  // The older and the newer are named, and told apart in every call.
  // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
  Remap(const Ruleset& in_force, std::span<const Ruleset* const> older,
        std::span<const Ruleset* const> newer);

  enum class Outcome : uint8_t {
    /// Forwarded by the entry it names, which forwards the way the
    /// deciding one did (or from before the tags).
    kKeep,
    /// Into another label: an entry that forwards that way elsewhere.
    kMove,
    /// No entry of the ruleset in force forwards that way: failed
    /// closed.
    kGone,
    /// No ruleset f-l7 holds names it, or two that do disagree: failed
    /// closed.
    kUnknown,
  };

  /// What becomes of an allowed entry labelled `label`; the label it
  /// moves to in `*out` for kMove.
  auto Map(Label label, Label* out) const -> Outcome;

 private:
  static auto Pack(Label l) -> uint32_t {
    return (static_cast<uint32_t>(l.tag) << 8) | l.rule;
  }
  static void AddLabels(const Ruleset& rs,
                        std::map<uint32_t, std::set<uint64_t>>* into);
  /// The label in force of the entry of key `key`; the bypass where
  /// `bypass` and the bypass entry has it.
  [[nodiscard]] auto Target(uint64_t key, bool bypass) const
      -> std::optional<Label>;

  std::map<uint32_t, std::set<uint64_t>> in_force_;
  std::map<uint32_t, std::set<uint64_t>> older_;
  std::set<uint32_t> newer_;
  /// The first entry in force of each key, and each bypass entry's.
  std::map<uint64_t, Label> by_key_;
  std::map<uint64_t, Label> bypass_by_key_;
};

/// What a sweep did.
struct SweepCounts {
  /// Entries read.
  size_t seen = 0;
  /// Allowed entries whose label moved, rewritten.
  size_t moved = 0;
  /// Allowed entries failed closed (written DENY): their way gone, or a
  /// label no ruleset f-l7 holds names.
  size_t gone = 0;
  size_t unknown = 0;
  /// Entries that changed between the read and the write (left as they
  /// are), or whose write failed.
  size_t skipped = 0;
};

/// Walks `map`, whose keys are `key_size` bytes, and rewrites the label
/// of every allowed entry `remap` moves, and fails closed (DENY) every
/// one it says is gone or unknown. An entry of a closed connection (a
/// FIN each way, or a RST) is left: nothing of it is forwarded, and a
/// new connection on the tuple is held afresh. Each is written in place
/// by the map's relabel program (`CtMap::Relabel`, fwl/fwl/l7_relabel.py):
/// its label alone (failed closed: its state, guard and tag), only
/// while it is allowed by the label the walk read, so an entry a new
/// connection's SYN made PENDING since is left PENDING, and no element
/// leaves the map. A map without the program is read again and written
/// whole, as before: an entry that changed between the two reads is
/// left alone, but a SYN between the second read and the write is
/// written over. At most `max_steps` keys are read (a map whose keys
/// are deleted while it is walked may start over).
auto SweepDecided(CtMap& map, size_t key_size, const Remap& remap,
                  size_t max_steps = size_t{1} << 20) -> SweepCounts;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_DECIDED_H_
