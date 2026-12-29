/// @file refusal.cc
/// @brief What f-l7 refused, while it stands; see f/l7/refusal.h.

#include "f/l7/refusal.h"

#include <algorithm>
#include <utility>

namespace f::l7 {

void Refusals::HandoffRefused(uint64_t generation, uint64_t held,
                              std::string reason) {
  standing_ = Refusal{.what = std::string(kRefusedHandoff),
                      .generation = generation,
                      .held = held,
                      .reason = std::move(reason)};
}

void Refusals::TablesRefused(uint64_t generation, uint64_t held,
                             std::string reason) {
  if (standing_ && standing_->what == kRefusedHandoff) {
    // The ruleset is still the one before: that is what stands.
    standing_->generation = std::max(standing_->generation, generation);
    return;
  }
  standing_ = Refusal{.what = std::string(kRefusedTables),
                      .generation = generation,
                      .held = held,
                      .reason = std::move(reason)};
}

void Refusals::HandoffTaken() { standing_.reset(); }

void Refusals::TablesTaken(uint64_t generation) {
  if (!standing_) {
    return;
  }
  if (standing_->what == kRefusedHandoff) {
    standing_->generation = std::max(standing_->generation, generation);
    return;
  }
  if (generation >= standing_->generation) {
    standing_.reset();
  }
}

auto Refusals::Json() const -> nlohmann::json {
  if (!standing_) {
    return nullptr;
  }
  return {{"what", standing_->what},
          {"generation", standing_->generation},
          {"held", standing_->held},
          {"reason", standing_->reason}};
}

auto RefusalOf(const nlohmann::json& doc) -> nlohmann::json {
  if (!doc.is_object() || !doc.contains("refused")) {
    return nullptr;
  }
  const auto& r = doc["refused"];
  auto unsigned_at = [&r](const char* key) {
    return r.contains(key) &&
           (r[key].is_number_unsigned() ||
            (r[key].is_number_integer() && r[key].get<int64_t>() >= 0));
  };
  if (!r.is_object() || !r.contains("what") || !r["what"].is_string() ||
      !r.contains("reason") || !r["reason"].is_string() ||
      !unsigned_at("generation") || !unsigned_at("held")) {
    return nullptr;
  }
  return {{"what", r["what"]},
          {"generation", r["generation"].get<uint64_t>()},
          {"held", r["held"].get<uint64_t>()},
          {"reason", r["reason"]}};
}

}  // namespace f::l7
