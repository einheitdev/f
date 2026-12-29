/// @file l7_tables.cc
/// @brief Runtime table writes told to f-l7; see f/l7_tables.h.

#include "f/l7_tables.h"

#include <algorithm>
#include <format>
#include <random>
#include <utility>

#include "f/l7/handoff.h"
#include "f/l7/refusal.h"
#include "f/l7/report.h"
#include "f/l7/table_delta.h"

namespace f {

auto TakeL7Changes(LiveTable* t) -> std::vector<L7Change> {
  std::vector<L7Change> out;
  out.reserve(t->l7_touched.size());
  for (const auto& key : t->l7_touched) {
    L7Change c;
    c.key = FormatTableKey(t->spec, key);
    if (auto it = t->entries.find(key); it != t->entries.end()) {
      c.line = FormatTableLine(t->spec, key, it->second);
    }
    out.push_back(std::move(c));
  }
  t->l7_touched.clear();
  return out;
}

void L7TableSender::Offered(const nlohmann::json& ruleset) {
  sources_.clear();
  pending_.clear();
  resync_ = false;
  if (!ruleset.is_object() || !ruleset.contains("tables") ||
      !ruleset["tables"].is_object()) {
    return;
  }
  for (const auto& [id, t] : ruleset["tables"].items()) {
    (void)id;
    if (t.is_object() && t.contains("name") && t["name"].is_string() &&
        t.contains("source") && t["source"].is_string()) {
      sources_[t["name"].get<std::string>()] = t["source"].get<std::string>();
    }
  }
}

auto L7TableSender::Handoff(uint64_t now_ns) -> uint64_t {
  pending_.clear();
  resync_ = false;
  delta_ok_ = false;
  connected_ = true;
  sent_ = true;
  last_send_ns_ = now_ns;
  // What f-l7 held stays said until it says it took this one: it
  // decides by the ruleset and tables before until then.
  return ++generation_;
}

void L7TableSender::Disconnected() {
  pending_.clear();
  resync_ = false;
  delta_ok_ = false;
  connected_ = false;
  acks_ = false;
  told_ = false;
  refused_ = nullptr;
}

void L7TableSender::Told(const nlohmann::json& doc) {
  if (!doc.is_object()) {
    return;
  }
  told_ = true;
  delta_ok_ = doc.value("delta", 0) == l7::kTableDeltaVersion;
  if (doc.value("resync", false)) {
    resync_ = true;
    ++resyncs_;
  }
  const auto& g = doc.contains("generation") ? doc["generation"]
                                             : nlohmann::json();
  if (doc.value("acks", 0) == l7::kTablesAckVersion &&
      (g.is_number_unsigned() ||
       (g.is_number_integer() && g.get<int64_t>() >= 0))) {
    held_ = g.get<uint64_t>();
    acks_ = true;
    // Said with every "FL7T" while it stands: none said, none stands.
    refused_ = l7::RefusalOf(doc);
  }
}

auto L7TableSender::Held() const -> std::optional<uint64_t> {
  if (!acks_) {
    return std::nullopt;
  }
  return held_;
}

void L7TableSender::Note(const std::string& name, size_t size,
                         std::vector<L7Change> changes) {
  if (!connected_ || changes.empty() || !sources_.contains(name)) {
    return;
  }
  if (!pending_.empty()) {
    ++merged_;
  }
  auto& p = pending_[name];
  p.size = size;
  for (auto& c : changes) {
    p.keys[std::move(c.key)] = std::move(c.line);
  }
}

auto L7TableSender::TooBig() const -> bool {
  size_t total = 0;
  for (const auto& [name, p] : pending_) {
    (void)name;
    total += p.keys.size();
    if (p.keys.size() > settings_.whole_min &&
        p.keys.size() * 4 > p.size) {
      return true;
    }
  }
  return total > l7::kTableDeltaEntriesMax;
}

auto L7TableSender::DueIn(uint64_t now_ns) const -> std::optional<uint64_t> {
  if (!Due()) {
    return std::nullopt;
  }
  if (!sent_ || now_ns >= last_send_ns_ + settings_.interval_ns) {
    return 0;
  }
  return last_send_ns_ + settings_.interval_ns - now_ns;
}

auto L7TableSender::Next(uint64_t now_ns, const Whole& whole)
    -> nlohmann::json {
  auto due = DueIn(now_ns);
  if (!due || *due > 0) {
    return nullptr;
  }
  nlohmann::json msg;
  bool big = TooBig();
  if (resync_ || !delta_ok_ || big) {
    msg = whole();
    if (!msg.is_object()) {
      pending_.clear();
      resync_ = false;
      return nullptr;
    }
    msg["generation"] = generation_ + 1;
    ++wholes_;
    too_big_ += big && !resync_ && delta_ok_ ? 1 : 0;
  } else {
    nlohmann::json tables = nlohmann::json::object();
    for (const auto& [name, p] : pending_) {
      nlohmann::json add = nlohmann::json::array();
      nlohmann::json del = nlohmann::json::array();
      for (const auto& [key, line] : p.keys) {
        if (line) {
          add.push_back(*line);
        } else {
          del.push_back(key);
        }
      }
      tables[sources_.at(name)] = {{"add", std::move(add)},
                                   {"del", std::move(del)}};
    }
    msg = {{"update", std::string(l7::kUpdateTableDelta)},
           {"v", l7::kTableDeltaVersion},
           {"base", generation_},
           {"generation", generation_ + 1},
           {"tables", std::move(tables)}};
    ++deltas_;
  }
  ++generation_;
  pending_.clear();
  resync_ = false;
  sent_ = true;
  last_send_ns_ = now_ns;
  return msg;
}

auto L7TableSender::NewEpoch() -> std::string {
  std::random_device rd;
  std::uniform_int_distribution<uint64_t> any;
  uint64_t bits = any(rd);
  return std::format("{:016x}", bits);
}

auto L7TableSender::Status() const -> nlohmann::json {
  auto held = Held();
  return {{"generation", generation_},
          {"pending", HasPending()},
          {"held", held ? nlohmann::json(*held) : nlohmann::json(nullptr)},
          {"refused", refused_},
          {"epoch", epoch_},
          {"told", told_},
          {"delta", delta_ok_},
          {"deltas", deltas_},
          {"whole", wholes_},
          {"merged", merged_},
          {"too_big", too_big_},
          {"resyncs", resyncs_}};
}

}  // namespace f
