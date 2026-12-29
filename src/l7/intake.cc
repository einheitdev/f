/// @file intake.cc
/// @brief What f-l7 makes of fwd's handoffs and table updates; see
/// f/l7/intake.h.

#include "f/l7/intake.h"

#include <unistd.h>

#include <algorithm>
#include <format>
#include <utility>

#include "f/l7/report.h"
#include "f/l7/table_delta.h"
#include "f/l7_abi.h"

namespace f::l7 {

Intake::~Intake() {
  ForgetRefused();
  CloseOwnDrops();
}

auto Intake::Take(Handoff handoff) -> bool {
  auto policy = PolicyOf(handoff.doc);
  if (!policy) {
    Refuse(std::move(handoff), policy.error(), true);
    return false;
  }
  if (auto over = BudgetError(policy->tables, store_->MaxEntries());
      !over.empty()) {
    Refuse(std::move(handoff), over, true);
    return false;
  }
  for (auto name : kRingMaps) {
    if (handoff.Fd(name) < 0) {
      Refuse(std::move(handoff), std::format("no {}", name), false);
      return false;
    }
  }
  if (handoff.Fd(kFdConntrack) < 0 || handoff.Fd(kFdCfg) < 0 ||
      handoff.Fd(kFdRaw4) < 0) {
    Refuse(std::move(handoff), "conntrack, cfg and raw4 are needed", false);
    return false;
  }
  uint64_t generation = TableGenerationOf(handoff.doc);
  store_->SetWhole(std::move(*policy), generation);
  host_->Quiesce();
  host_->ReportOn(handoff.Fd(kFdDrops));
  // A refused handoff's datagram socket, which said the refusal:
  // nothing reads the rings, and this one says what follows.
  CloseOwnDrops();
  if (!host_->Install(std::move(handoff))) {
    return false;
  }
  here_ = true;
  resync_asked_ = UINT64_MAX;
  // Taken: whatever was refused before (or kept to try again) is put
  // right by this ruleset and its tables.
  ForgetRefused();
  refusals_.HandoffTaken();
  SayTables(false);
  return true;
}

void Intake::Update(const nlohmann::json& doc) {
  auto& c = *counters_;
  if (IsTableDelta(doc)) {
    // The store's generation is another fwd's until this one's tables
    // are taken: a delta of this fwd's on it is a gap, whatever its
    // base says.
    auto r = here_ ? store_->ApplyDelta(doc)
                   : PolicyStore::Result{
                         .outcome = PolicyStore::Outcome::kGap,
                         .error = "nothing of this fwd's tables is held"};
    c.table_standby_copies.store(store_->StandbyCopies(),
                                 std::memory_order_relaxed);
    if (r.outcome == PolicyStore::Outcome::kApplied) {
      c.table_updates.fetch_add(1, std::memory_order_relaxed);
      c.table_deltas.fetch_add(1, std::memory_order_relaxed);
      Log(Level::kInfo,
          std::format("table update taken: a delta of {} entries, "
                      "generation {}",
                      r.entries, store_->Generation()));
      refusals_.TablesTaken(store_->Generation());
      // fwd says in its status which generation f-l7 decides by.
      SayTables(false);
      return;
    }
    c.table_update_errors.fetch_add(1, std::memory_order_relaxed);
    if (r.outcome == PolicyStore::Outcome::kOverBudget) {
      // It reads: the tables whole would be past the bound too. Said
      // to fwd; the next delta, from past what f-l7 holds, asks for
      // them whole again.
      RefuseTables(TableGenerationOf(doc), r.error);
      return;
    }
    if (r.outcome == PolicyStore::Outcome::kGap) {
      c.table_delta_gaps.fetch_add(1, std::memory_order_relaxed);
    }
    // Asked once per generation held: the deltas already on their way
    // are refused the same, and one whole update answers all.
    if (resync_asked_ != store_->Generation()) {
      Log(Level::kWarn,
          std::format("table delta refused: {}; the tables stay at "
                      "generation {}, asking fwd for them whole",
                      r.error, store_->Generation()));
      resync_asked_ = store_->Generation();
      SayTables(true);
    }
    return;
  }
  if (refused_) {
    // fwd hands no ruleset again before its next reload: the one
    // refused is tried again with these tables, which may now read.
    Retry(doc);
    return;
  }
  if (auto r = store_->ApplyWhole(doc); !r) {
    c.table_update_errors.fetch_add(1, std::memory_order_relaxed);
    RefuseTables(TableGenerationOf(doc), r.error());
    return;
  }
  here_ = true;
  refusals_.TablesTaken(store_->Generation());
  resync_asked_ = UINT64_MAX;
  c.table_updates.fetch_add(1, std::memory_order_relaxed);
  Log(Level::kInfo,
      std::format("table update taken: {} table(s), generation {}",
                  doc.value("tables", nlohmann::json::object()).size(),
                  store_->Generation()));
  SayTables(false);
}

void Intake::ConnectionChanged() {
  here_ = false;
  resync_asked_ = UINT64_MAX;
  ForgetRefused();
  // Said to the fwd it was refused by, which is gone or will hand
  // everything again.
  refusals_.HandoffTaken();
}

void Intake::SayTables(bool resync) {
  host_->Report(EncodeTagged(
      kTablesTag,
      {{"v", kReportVersion},
       {"delta", kTableDeltaVersion},
       {"ruleset_offer", offers_ahead_ ? kRulesetOfferVersion : 0},
       {"generation", here_ ? store_->Generation() : 0},
       {"resync", resync},
       {"acks", kTablesAckVersion},
       {"refused", refusals_.Json()}}));
}

void Intake::Refuse(Handoff handoff, const std::string& why, bool keep) {
  Log(Level::kError,
      std::format("handoff refused: {}; {}", why,
                  store_->Live() ? "the previous ruleset stays"
                                 : "no ruleset is held"));
  host_->Failed(std::format("handoff refused: {}", why));
  uint64_t generation = TableGenerationOf(handoff.doc);
  refusals_.HandoffRefused(generation, here_ ? store_->Generation() : 0,
                           why);
  AdoptDrops(&handoff);
  // The deltas that follow are from past what f-l7 holds: the first
  // asks for the tables whole, which `Retry` tries this one with.
  resync_asked_ = UINT64_MAX;
  ForgetRefused();
  if (keep) {
    refused_ = std::move(handoff);
  } else {
    handoff.CloseAll();
  }
  SayTables(false);
}

void Intake::RefuseTables(uint64_t generation, const std::string& why) {
  Log(Level::kError,
      std::format("table update of generation {} refused: {}; the tables "
                  "stay at generation {}",
                  generation, why, store_->Generation()));
  refusals_.TablesRefused(generation, here_ ? store_->Generation() : 0,
                         why);
  resync_asked_ = UINT64_MAX;
  SayTables(false);
}

void Intake::Retry(const nlohmann::json& doc) {
  if (!refused_) {
    return;
  }
  auto h = std::move(*refused_);
  refused_.reset();
  if (!h.doc.contains("tables") || !h.doc["tables"].is_object()) {
    h.doc["tables"] = nlohmann::json::object();
  }
  if (doc.contains("tables") && doc["tables"].is_object()) {
    for (const auto& [source, text] : doc["tables"].items()) {
      h.doc["tables"][source] = text;
    }
  }
  h.doc["table_generation"] = TableGenerationOf(doc);
  // Its datagram socket was taken out when it was refused
  // (`AdoptDrops`) and says what f-l7 tells fwd since: back in it,
  // which the handoff taken hands on as its own.
  if (h.Fd(kFdDrops) < 0 && own_drops_ >= 0) {
    auto it = std::ranges::find(h.fds, kFdDrops, &NamedFd::name);
    if (it == h.fds.end()) {
      h.fds.push_back({std::string(kFdDrops), own_drops_});
    } else {
      it->fd = own_drops_;
    }
    own_drops_ = -1;
  }
  Log(Level::kInfo,
      std::format("table update of generation {}: the handoff refused "
                  "before is tried again with it",
                  TableGenerationOf(doc)));
  Take(std::move(h));
}

void Intake::AdoptDrops(Handoff* h) {
  for (auto& f : h->fds) {
    if (f.name != kFdDrops || f.fd < 0) {
      continue;
    }
    host_->ReportOn(f.fd);
    CloseOwnDrops();
    own_drops_ = f.fd;
    f.fd = -1;
    return;
  }
}

void Intake::CloseOwnDrops() {
  if (own_drops_ >= 0) {
    ::close(own_drops_);
    own_drops_ = -1;
  }
}

void Intake::ForgetRefused() {
  if (refused_) {
    refused_->CloseAll();
    refused_.reset();
  }
}

void Intake::Log(Level level, const std::string& text) {
  host_->Log(level, text);
}

}  // namespace f::l7
