/// @file table_delta.cc
/// @brief A table delta, read and applied; see f/l7/table_delta.h.

#include "f/l7/table_delta.h"

#include <format>
#include <utility>

#include "f/l7/ruleset.h"

namespace f::l7 {

namespace {

using nlohmann::json;

/// An unsigned number, or nothing.
auto Unsigned(const json& doc, std::string_view key)
    -> std::optional<uint64_t> {
  auto it = doc.find(key);
  if (it == doc.end() || !it->is_number_integer()) {
    return std::nullopt;
  }
  if (it->is_number_unsigned()) {
    return it->get<uint64_t>();
  }
  auto v = it->get<int64_t>();
  if (v < 0) {
    return std::nullopt;
  }
  return static_cast<uint64_t>(v);
}

/// The strings of `part[key]` read as entries of `info`'s table into
/// `out`; an absent list is none.
auto ReadList(const TableInfo& info, const json& part, std::string_view key,
              bool key_only, std::vector<TableEntry>* out)
    -> std::expected<void, std::string> {
  auto it = part.find(key);
  if (it == part.end()) {
    return {};
  }
  if (!it->is_array()) {
    return std::unexpected(
        std::format("table '{}': {} is not a list", info.name, key));
  }
  out->reserve(it->size());
  for (const auto& item : *it) {
    if (!item.is_string()) {
      return std::unexpected(
          std::format("table '{}': {} holds a non-string", info.name, key));
    }
    const auto& text = item.get_ref<const std::string&>();
    auto entry = text.size() <= kTableDeltaLineMax
                     ? ParseEntry(info, text, key_only)
                     : std::nullopt;
    if (!entry) {
      return std::unexpected(std::format(
          "table '{}': {} '{}' is not an entry of this table", info.name, key,
          text.substr(0, kTableDeltaLineMax)));
    }
    out->push_back(std::move(*entry));
  }
  return {};
}

}  // namespace

auto TableDelta::Entries() const -> size_t {
  size_t n = 0;
  for (const auto& t : tables) {
    n += t.del.size() + t.add.size();
  }
  return n;
}

auto IsTableDelta(const json& doc) -> bool {
  if (!doc.is_object()) {
    return false;
  }
  auto it = doc.find("update");
  return it != doc.end() && it->is_string() &&
         it->get_ref<const std::string&>() == kUpdateTableDelta;
}

auto TableGenerationOf(const json& doc) -> uint64_t {
  if (!doc.is_object()) {
    return 0;
  }
  auto g = Unsigned(doc, "table_generation");
  if (!g) {
    g = Unsigned(doc, "generation");
  }
  return g.value_or(0);
}

auto ParseTableDelta(const Ruleset& ruleset, const json& doc)
    -> std::expected<TableDelta, std::string> {
  if (!IsTableDelta(doc)) {
    return std::unexpected("not a table delta");
  }
  auto v = Unsigned(doc, "v");
  if (!v || *v != kTableDeltaVersion) {
    return std::unexpected(std::format("a table delta of version {}, this "
                                       "f-l7 reads {}",
                                       v ? std::to_string(*v) : "none",
                                       kTableDeltaVersion));
  }
  TableDelta delta;
  auto base = Unsigned(doc, "base");
  auto generation = Unsigned(doc, "generation");
  if (!base || !generation || *generation <= *base) {
    return std::unexpected("a table delta's base and generation");
  }
  delta.base = *base;
  delta.generation = *generation;
  auto tables = doc.find("tables");
  if (tables == doc.end() || !tables->is_object()) {
    return std::unexpected("a table delta with no tables");
  }
  // Bounded before anything is read.
  size_t count = 0;
  for (const auto& [source, part] : tables->items()) {
    if (!part.is_object()) {
      return std::unexpected(
          std::format("table delta: '{}' is not an object", source));
    }
    for (const auto& [key, list] : part.items()) {
      if (key != "add" && key != "del") {
        return std::unexpected(
            std::format("table delta: '{}' has '{}'", source, key));
      }
      if (list.is_array()) {
        count += list.size();
      }
    }
  }
  if (count > kTableDeltaEntriesMax) {
    return std::unexpected(std::format(
        "a table delta of {} entries, at most {}", count,
        kTableDeltaEntriesMax));
  }
  for (const auto& [source, part] : tables->items()) {
    bool known = false;
    for (const auto& [id, info] : ruleset.tables) {
      if (info.source != source) {
        continue;
      }
      known = true;
      TableOps ops;
      ops.id = id;
      if (auto r = ReadList(info, part, "del", true, &ops.del); !r) {
        return std::unexpected(r.error());
      }
      if (auto r = ReadList(info, part, "add", false, &ops.add); !r) {
        return std::unexpected(r.error());
      }
      delta.tables.push_back(std::move(ops));
    }
    if (!known) {
      return std::unexpected(std::format(
          "table delta: '{}' is no table the ruleset reads", source));
    }
  }
  return delta;
}

void ApplyTableDelta(const TableDelta& delta, MemoryTables* tables) {
  for (const auto& t : delta.tables) {
    for (const auto& e : t.del) {
      tables->Erase(t.id, e);
    }
    for (const auto& e : t.add) {
      tables->Insert(t.id, e);
    }
  }
}

}  // namespace f::l7
