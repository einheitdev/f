/// @file fuzz_l7_table_delta.cc
/// @brief libFuzzer target: a table delta (f/l7/table_delta.h) read
/// against a ruleset with a table of every kind, and applied. The
/// message is fwd's, not an attacker's, but f-l7 reads it at runtime,
/// on a node whose pods churn, and must neither crash nor half-apply.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7/eval.h"
#include "f/l7/table_delta.h"
#include "fuzz_check.h"

// The input is a raw pointer, as libFuzzer passes it; bit widths are
// literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index)

namespace {

using f::l7::fuzz::Check;
using Key = std::pair<uint8_t, std::array<uint8_t, 17>>;

/// Tables 0 to 5, one of each kind, at `/f/0` to `/f/5`.
auto Rules() -> f::l7::Ruleset {
  f::l7::Ruleset rs;
  uint32_t id = 0;
  for (auto kind : {f::l7::TableKind::kFqdn, f::l7::TableKind::kCidr4,
                    f::l7::TableKind::kCidr6, f::l7::TableKind::kIpv4,
                    f::l7::TableKind::kIpv6, f::l7::TableKind::kPort}) {
    rs.tables[id] = f::l7::TableInfo{.id = id,
                                     .name = "t" + std::to_string(id),
                                     .kind = kind,
                                     .source = "/f/" + std::to_string(id),
                                     .writable = true};
    ++id;
  }
  return rs;
}

auto IsAddr(f::l7::TableKind k) -> bool {
  return k != f::l7::TableKind::kFqdn && k != f::l7::TableKind::kPort;
}

/// A prefix as the table keys it: the family, the bits past its length
/// cleared, the length.
auto Masked(const f::l7::Prefix& p) -> Key {
  Key k;
  k.first = p.family;
  size_t bits = p.family == f::l7::kFamilyIpv4 ? 32 : 128;
  size_t len = std::min<size_t>(p.len, bits);
  k.second[16] = static_cast<uint8_t>(len);
  for (size_t i = 0; i < 16; ++i) {
    size_t from = i * 8;
    if (from + 8 <= len) {
      k.second[i] = p.addr[i];
    } else if (from < len) {
      k.second[i] =
          p.addr[i] & static_cast<uint8_t>(0xFF << (8 - (len - from)));
    }
  }
  return k;
}

}  // namespace

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
    -> int {
  auto doc = nlohmann::json::parse(data, data + size, nullptr, false);
  static const auto kRules = Rules();
  auto delta = f::l7::ParseTableDelta(kRules, doc);
  if (!delta) {
    Check(!delta.error().empty());
    return 0;
  }
  Check(delta->generation > delta->base);
  Check(delta->Entries() <= f::l7::kTableDeltaEntriesMax);
  f::l7::MemoryTables tables;
  f::l7::ApplyTableDelta(*delta, &tables);
  // Applied to empty tables: what is there is the adds, the last of a
  // key winning; a removal of a key no add puts back leaves it absent.
  for (const auto& t : delta->tables) {
    Check(kRules.tables.contains(t.id));
    const auto kind = kRules.tables.at(t.id).kind;
    for (const auto& e : t.add) {
      Check(e.kind == kind);
      switch (kind) {
        case f::l7::TableKind::kFqdn:
          if (e.name.kind == f::l7::FqdnTable::Pattern::Kind::kExact) {
            Check(tables.NameIn(t.id, e.name.name));
          }
          break;
        case f::l7::TableKind::kPort:
          Check(tables.PortIn(t.id, e.port));
          break;
        default:
          Check(tables.AddrIn(t.id, e.prefix.family, e.prefix.addr));
          break;
      }
    }
    if (kind == f::l7::TableKind::kPort) {
      std::set<uint16_t> added;
      for (const auto& e : t.add) {
        added.insert(e.port);
      }
      for (const auto& e : t.del) {
        Check(tables.PortIn(t.id, e.port) == added.contains(e.port));
      }
    }
  }
  // The address tables: as many entries as distinct masked adds, and
  // empty again, covering nothing, once each is removed.
  for (const auto& [id, info] : kRules.tables) {
    if (!IsAddr(info.kind)) {
      continue;
    }
    std::set<Key> model;
    std::vector<f::l7::Prefix> added;
    for (const auto& t : delta->tables) {
      if (t.id != id) {
        continue;
      }
      for (const auto& e : t.add) {
        model.insert(Masked(e.prefix));
        added.push_back(e.prefix);
      }
    }
    auto& p = tables.Prefixes(id);
    Check(p.Size() == model.size());
    for (const auto& a : added) {
      p.Remove(a);
    }
    Check(p.Size() == 0);
    for (const auto& a : added) {
      Check(!p.Covers(a.family, a.addr));
    }
  }
  return 0;
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index)
