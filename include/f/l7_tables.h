/// @file l7_tables.h
/// @brief fwd's half of telling f-l7 what runtime writes did to the
/// tables its ruleset reads: the changes, coalesced, as table deltas
/// (f/l7/table_delta.h), and the tables whole where a delta will not
/// do.
///
/// Every runtime write to a table f-l7 reads marks the keys it changed
/// (`LiveTable::l7_touched`, f/tables.h). After the write, fwd takes
/// them as they then stand (`TakeL7Changes`) and gives them to an
/// `L7TableSender`, which merges what comes within `interval` of its
/// last send and sends at most once an interval: an agent's pass, its
/// adds and its removals, and a burst of passes cost f-l7 one apply.
/// The sender numbers each table state it sends f-l7 (the generation);
/// a delta goes from the generation before to its own. It sends the
/// tables whole (each file, read again) instead when f-l7 has not said
/// it reads deltas (an f-l7 that has just connected, or an older one),
/// when f-l7 asked (it refused a delta, or missed a generation), and
/// when a delta would hold more than a quarter of a table's entries.
/// A handoff (f-l7's connection, a policy load) is a whole state too,
/// and drops whatever was pending: the files already hold it.
///
/// The generations count from 1 in each fwd process: one started again
/// numbers from the start. So the sender has an epoch, drawn when it is
/// made, that its status says beside them: a generation means nothing
/// against one of another epoch (f-agent waits for a version's by the
/// epoch it was sent in, f_agent.status.by_name_against_fd).

#ifndef INCLUDE_F_L7_TABLES_H_
#define INCLUDE_F_L7_TABLES_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/tables.h"

namespace f {

/// One key's change, for f-l7: the key as the table's file spells it,
/// and its line now, or nothing where the key is gone.
struct L7Change {
  std::string key;
  std::optional<std::string> line;
};

/// The keys runtime writes changed in `t` since the last call, each as
/// it now stands; `t->l7_touched` is emptied.
auto TakeL7Changes(LiveTable* t) -> std::vector<L7Change>;

class L7TableSender {
 public:
  struct Settings {
    /// At most one send an interval: what comes within it is merged.
    uint64_t interval_ns = 100'000'000;
    /// A table whose delta holds more than a quarter of its entries,
    /// and more than this many, is sent whole.
    size_t whole_min = 64;
  };

  /// The whole tables update (`L7TableUpdate` with every table), or
  /// null when there is no ruleset.
  using Whole = std::function<nlohmann::json()>;

  L7TableSender() = default;
  explicit L7TableSender(Settings s) : settings_(s) {}

  /// What the generations are numbered in: this sender's, drawn when
  /// it was made, as 16 hex digits.
  [[nodiscard]] auto Epoch() const -> const std::string& { return epoch_; }

  /// The ruleset offered (`l7.json`, parsed): the tables it reads, by
  /// name, and their files. Whatever was pending is dropped.
  void Offered(const nlohmann::json& ruleset);
  /// A handoff is about to be sent: the generation it carries
  /// (`table_generation`). Pending changes are dropped (the handoff
  /// reads every file), and until f-l7 says it reads deltas, changes
  /// go whole.
  auto Handoff(uint64_t now_ns) -> uint64_t;
  /// f-l7 went: nothing is sent or kept until the next handoff.
  void Disconnected();
  /// f-l7's "FL7T" (f/l7/report.h): the delta format it reads,
  /// whether it asks for the tables whole, and the generation it holds.
  void Told(const nlohmann::json& doc);
  /// Whether f-l7 said an "FL7T" since it connected: until it does,
  /// what it holds of the handoff it was sent is not known.
  [[nodiscard]] auto ToldSince() const -> bool { return told_; }

  /// Table `name`'s changes, `size` the entries it now holds.
  void Note(const std::string& name, size_t size,
            std::vector<L7Change> changes);

  /// What to send f-l7 at `now_ns`: a delta, a whole update from
  /// `whole`, or null when nothing is pending or the interval since
  /// the last send has not passed.
  auto Next(uint64_t now_ns, const Whole& whole) -> nlohmann::json;
  /// Nanoseconds until `Next` has something to send, 0 for now;
  /// nothing when nothing is pending.
  [[nodiscard]] auto DueIn(uint64_t now_ns) const -> std::optional<uint64_t>;

  [[nodiscard]] auto Generation() const -> uint64_t { return generation_; }
  [[nodiscard]] auto DeltaOk() const -> bool { return delta_ok_; }
  /// The table generation f-l7 says it holds, from an f-l7 that says
  /// so after every update (`acks`, f/l7/report.h); nothing from one
  /// that does not, or before it said, since the last handoff.
  [[nodiscard]] auto Held() const -> std::optional<uint64_t>;
  /// What f-l7 says it refused and why, while that stands
  /// (f/l7/refusal.h): `{what, generation, held, reason}`, or null.
  [[nodiscard]] auto Refused() const -> const nlohmann::json& {
    return refused_;
  }
  /// Whether changes are noted that the next send carries.
  [[nodiscard]] auto HasPending() const -> bool {
    return resync_ || !pending_.empty();
  }
  /// For status: the generation sent, whether more is due (`pending`)
  /// and the one f-l7 holds (`held`, null: not said), what it refused
  /// (`refused`, null: nothing stands), the epoch the generations are
  /// numbered in (`epoch`), whether f-l7 said anything since it
  /// connected (`told`), deltas and whole
  /// updates sent, notes merged into a pending send, whole sends a
  /// delta's size called for, and f-l7's requests for the tables whole.
  /// The agent waits for `held` to reach the generation its writes
  /// went in (f_agent.status.l7_holds).
  [[nodiscard]] auto Status() const -> nlohmann::json;

 private:
  struct Pending {
    size_t size = 0;
    /// By key: the line, or nothing for a removal. The last write wins.
    std::map<std::string, std::optional<std::string>> keys;
  };

  [[nodiscard]] auto Due() const -> bool {
    return connected_ && (resync_ || !pending_.empty());
  }
  [[nodiscard]] auto TooBig() const -> bool;
  /// 64 random bits as 16 hex digits.
  static auto NewEpoch() -> std::string;

  Settings settings_;
  /// Table name -> its file, as the ruleset names it.
  std::map<std::string, std::string> sources_;
  std::map<std::string, Pending> pending_;
  uint64_t generation_ = 0;
  bool connected_ = false;
  bool delta_ok_ = false;
  bool resync_ = false;
  bool sent_ = false;
  /// What f-l7 last said it holds, and whether it says after every
  /// update (`acks`).
  uint64_t held_ = 0;
  bool acks_ = false;
  bool told_ = false;
  nlohmann::json refused_;
  std::string epoch_ = NewEpoch();
  uint64_t last_send_ns_ = 0;
  uint64_t deltas_ = 0;
  uint64_t wholes_ = 0;
  uint64_t merged_ = 0;
  uint64_t too_big_ = 0;
  uint64_t resyncs_ = 0;
};

}  // namespace f

#endif  // INCLUDE_F_L7_TABLES_H_
