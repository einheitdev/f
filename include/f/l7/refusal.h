/// @file refusal.h
/// @brief What f-l7 refused of what fwd sent it, said in its "FL7T"
/// (f/l7/report.h) until something it takes puts it right.
///
/// f-l7 refuses a handoff whose ruleset or tables do not read, or are
/// past its bound (`--max-table-entries`, f/l7/policy_store.h), and a
/// table update the same way. Either way it keeps what it held, and
/// fwd's status says nothing went wrong: the generation f-l7 says it
/// holds just never reaches the one fwd sent. So f-l7 says the refusal
/// with every "FL7T" while it stands: what it refused (`handoff`, the
/// node's ruleset and tables; `tables`, a table update), the table
/// generation that carried it, the one f-l7 held then (what it decides
/// by), and why. fwd's status says it (`l7.handoff.table_sends.
/// refused`), and f-agent says each version with rules by name that
/// came with it refused, with the reason (f_agent.status.l7_refusal).
///
/// A refused handoff stands until a handoff is taken: the tables f-l7
/// takes meanwhile are the ruleset's before, so its generation grows
/// with them and what it held stays. A refused table update stands
/// until a table update at or past its generation is taken.

#ifndef INCLUDE_F_L7_REFUSAL_H_
#define INCLUDE_F_L7_REFUSAL_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace f::l7 {

/// "FL7T" `refused` `what`: the node's ruleset and tables, handed whole.
inline constexpr std::string_view kRefusedHandoff = "handoff";
/// ... and a table update, whole or a delta.
inline constexpr std::string_view kRefusedTables = "tables";

class Refusals {
 public:
  struct Refusal {
    std::string what;
    /// The table generation that carried what was refused (or, for a
    /// handoff, the last f-l7 took with the ruleset before since).
    uint64_t generation = 0;
    /// The table generation f-l7 held when it refused: what it
    /// decided by, with the ruleset before.
    uint64_t held = 0;
    std::string reason;
  };

  /// A handoff of table generation `generation` refused, f-l7 holding
  /// `held` (0: nothing of this fwd's).
  void HandoffRefused(uint64_t generation, uint64_t held,
                      std::string reason);
  /// A table update of `generation` refused, f-l7 holding `held`. A
  /// refused handoff standing stays the refusal, up to `generation`.
  void TablesRefused(uint64_t generation, uint64_t held,
                     std::string reason);
  /// A handoff taken: nothing refused stands.
  void HandoffTaken();
  /// A table update taken, f-l7 now at `generation`: a refused one at
  /// or before it no longer stands; a refused handoff does, up to it.
  void TablesTaken(uint64_t generation);

  [[nodiscard]] auto Standing() const -> const std::optional<Refusal>& {
    return standing_;
  }
  /// "FL7T"'s `refused`: `{what, generation, held, reason}`, or null.
  [[nodiscard]] auto Json() const -> nlohmann::json;

 private:
  std::optional<Refusal> standing_;
};

/// A "FL7T" `refused` read back (fwd's side): the object when it has
/// every field of the right type, else null.
auto RefusalOf(const nlohmann::json& doc) -> nlohmann::json;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_REFUSAL_H_
