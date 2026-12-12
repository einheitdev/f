/// @file fuzz_l7_ruleset.cc
/// @brief libFuzzer target: `l7.json`'s reader, the table files, and
/// the evaluator over whatever the reader accepts. The file is the
/// compiler's, not an attacker's, but a reader that crashes on a bad
/// bundle takes f-l7 down with it.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "f/l7/eval.h"
#include "f/l7/ruleset.h"
#include "fuzz_check.h"

// Offsets, widths and bounds of the input program are literals; the
// input is a raw pointer, as libFuzzer passes it.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)

namespace {

using f::l7::fuzz::Check;

/// Every table gets the input's text as its file: the table parser is
/// fuzzed by the same bytes.
auto Tables(const f::l7::Ruleset& rs, std::string_view text)
    -> f::l7::MemoryTables {
  auto loaded = f::l7::LoadTables(
      rs, [&](const std::string&) { return std::string(text); });
  if (loaded) {
    return std::move(*loaded);
  }
  Check(!loaded.error().empty());
  f::l7::MemoryTables tables;
  for (const auto& [id, info] : rs.tables) {
    (void)info;
    Check(tables.Fqdn(id).Add("*.example.com", 1));
    tables.Ports(id).insert(443);
  }
  return tables;
}

}  // namespace

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
    -> int {
  std::string bytes(data, data + size);
  std::string_view text(bytes);
  auto rs = f::l7::LoadRuleset(text);
  if (!rs) {
    Check(!rs.error().empty());
    // The same bytes as a table file of every kind.
    f::l7::MemoryTables t;
    for (auto kind : {f::l7::TableKind::kFqdn, f::l7::TableKind::kCidr4,
                      f::l7::TableKind::kCidr6, f::l7::TableKind::kIpv4,
                      f::l7::TableKind::kIpv6, f::l7::TableKind::kPort}) {
      f::l7::TableInfo info;
      info.kind = kind;
      auto parsed = f::l7::ParseTable(info, text, &t);
      Check(parsed.has_value() || !parsed.error().empty());
    }
    return 0;
  }
  auto tables = Tables(*rs, text);
  f::l7::Facts facts;
  facts.tls_present = true;
  facts.sni_status = f::l7::FieldStatus::kValid;
  facts.sni = "www.example.com";
  facts.alpn_status = f::l7::FieldStatus::kValid;
  facts.alpn = {"h2"};
  f::l7::FlowView flow;
  flow.wire.family = f::l7::kFamilyIpv4;
  flow.wire.dport = 443;
  for (const auto& [id, zone] : rs->zones) {
    Check(zone.zone_id == id);
    Check(zone.rules.size() >= 2 && zone.rules.size() <= f::l7::kRulesMax);
    for (const auto& f : {facts, f::l7::Facts{}}) {
      auto d = f::l7::Evaluate(zone, f, flow, tables);
      // The default always decides, so something does.
      Check(d.position < zone.rules.size());
      Check(d.rule == d.position && d.rule < f::l7::kRuleBypass);
      Check(d.state == zone.rules[d.position].verdict);
    }
  }
  return 0;
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-bounds-constant-array-index,bugprone-unchecked-optional-access)
