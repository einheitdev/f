/// @file intake.h
/// @brief What f-l7 makes of the handoffs and table updates fwd sends
/// it, and what it tells fwd back: the half of f-l7's handoff thread
/// that decides, apart from the half that starts and stops workers.
///
/// A handoff (f/l7/handoff.h) is taken when its ruleset and tables read
/// and are within the bound (`--max-table-entries`, f/l7/policy_store.h)
/// and it carries the rings, conntrack, cfg and raw4; else it is
/// refused, what f-l7 held stays in force, and the refusal stands
/// (f/l7/refusal.h) until something f-l7 takes puts it right. A table
/// update, whole or a delta (f/l7/table_delta.h), changes the tables in
/// the store or is refused the same way.
///
/// After each, f-l7 says to fwd ("FL7T", f/l7/report.h) the generation
/// it holds and what it refused, on the reporting channel: the datagram
/// socket of the handoff in force. A refused handoff's own datagram
/// socket is taken out of it and becomes the channel (the first handoff
/// of a connection can be refused, and fwd hears of it there) until a
/// handoff is taken.
///
/// The generations are fwd's numbering, which starts again when fwd
/// does: on a new connection f-l7 holds nothing of that fwd's until it
/// takes a handoff or the tables whole, says generation 0 until then,
/// and asks for the tables whole rather than apply a delta to tables
/// another fwd numbered. Nothing refused on a connection before stands.
///
/// A handoff refused for its ruleset or tables is kept, descriptors and
/// all, and tried again with the next tables fwd sends whole: fwd hands
/// no ruleset again before its next reload, so tables brought back
/// within the bound by a table write alone are taken then. The kept
/// handoff's datagram socket goes back into it for the retry, so the
/// handoff taken carries the channel on.
///
/// What starts and stops the workers, and every write to the kernel,
/// is the `Host`'s: f-l7's `Service`, or a test's fake.

#ifndef INCLUDE_F_L7_INTAKE_H_
#define INCLUDE_F_L7_INTAKE_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7/daemon.h"
#include "f/l7/handoff.h"
#include "f/l7/policy_store.h"
#include "f/l7/refusal.h"

namespace f::l7 {

class Intake {
 public:
  enum class Level : uint8_t { kInfo, kWarn, kError };

  /// What the intake drives.
  class Host {
   public:
    Host() = default;
    Host(const Host&) = delete;
    auto operator=(const Host&) -> Host& = delete;
    Host(Host&&) = delete;
    auto operator=(Host&&) -> Host& = delete;
    virtual ~Host() = default;

    /// Before a handoff is put in force: nothing reads the copy rings,
    /// so nothing sends on the reporting channel but the intake.
    virtual void Quiesce() = 0;
    /// Puts `handoff` in force, the store already holding its policy:
    /// its maps and sockets, and the workers started on them. False
    /// when they cannot be (the rings do not read).
    virtual auto Install(Handoff handoff) -> bool = 0;
    /// Why the last handoff was not taken, for the readiness probe
    /// (f/l7/health.h).
    virtual void Failed(std::string why) = 0;
    /// The reporting channel is datagram socket `fd` from now (-1:
    /// none). The intake owns what it sets here.
    virtual void ReportOn(int fd) = 0;
    /// One datagram on the reporting channel.
    virtual void Report(const std::vector<uint8_t>& bytes) = 0;
    virtual void Log(Level level, std::string_view text) = 0;
  };

  /// `store` holds the policy in force, `counters` count the table
  /// updates; `offers_ahead` is said to fwd (`ruleset_offer`). None is
  /// owned.
  Intake(PolicyStore* store, Counters* counters, Host* host,
         bool offers_ahead)
      : store_(store),
        counters_(counters),
        host_(host),
        offers_ahead_(offers_ahead) {}

  Intake(const Intake&) = delete;
  auto operator=(const Intake&) -> Intake& = delete;
  Intake(Intake&&) = delete;
  auto operator=(Intake&&) -> Intake& = delete;
  ~Intake();

  /// A handoff: taken (true) or refused.
  auto Take(Handoff handoff) -> bool;
  /// A table update, whole or a delta.
  void Update(const nlohmann::json& doc);
  /// f-l7 connected to fwd, or lost it: a new connection has had no
  /// handoff taken on it, a handoff kept to try again was the
  /// connection's before, and so was what stands refused.
  void ConnectionChanged();

  /// What stands refused.
  [[nodiscard]] auto Refused() const -> const Refusals& {
    return refusals_;
  }
  /// Whether a refused handoff is kept to try again.
  [[nodiscard]] auto Keeps() const -> bool { return refused_.has_value(); }

 private:
  /// Tells fwd the table delta format f-l7 reads and the generation it
  /// holds, asking for every table whole with `resync` (f/l7/report.h);
  /// that it reads a ruleset offered ahead of a reload; that it says
  /// so after every update it takes (`acks`); and what it refused.
  void SayTables(bool resync);
  /// A handoff refused for `why`; kept to try again with `keep`.
  void Refuse(Handoff handoff, const std::string& why, bool keep);
  /// A table update of `generation` refused for `why`.
  void RefuseTables(uint64_t generation, const std::string& why);
  /// The handoff refused before, with the tables of whole update `doc`
  /// over its own, taken now if it can be.
  void Retry(const nlohmann::json& doc);
  /// A refused handoff's datagram socket, taken out of it before it is
  /// closed: the reporting channel until a handoff is taken.
  void AdoptDrops(Handoff* h);
  void CloseOwnDrops();
  /// The refused handoff kept to try again, closed.
  void ForgetRefused();
  void Log(Level level, const std::string& text);

  PolicyStore* store_;
  Counters* counters_;
  Host* host_;
  bool offers_ahead_;
  /// The generation a whole update was last asked for at.
  uint64_t resync_asked_ = UINT64_MAX;
  /// What f-l7 refused, said to fwd with every "FL7T" while it stands.
  Refusals refusals_;
  /// A handoff refused for its ruleset or tables, with its
  /// descriptors, tried again with the next tables sent whole.
  std::optional<Handoff> refused_;
  /// Whether the store's tables are this connection's: a handoff or a
  /// whole update taken on it. Until then the generation the store
  /// holds is another fwd's numbering (one before a restart), which
  /// f-l7 does not say (it says 0: nothing of this fwd's) and no delta
  /// of this fwd's is applied on.
  bool here_ = false;
  /// A refused handoff's datagram socket, while it is the channel.
  int own_drops_ = -1;
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_INTAKE_H_
