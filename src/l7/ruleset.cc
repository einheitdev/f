/// @file ruleset.cc
/// @brief `l7.json` into `Ruleset`, and its tables from their files:
/// the one place that knows the format.

#include "f/l7/ruleset.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <format>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <nlohmann/json.hpp>
#include <utility>

#include "f/l7/bounds.h"
#include "f/l7/name.h"

namespace f::l7 {

namespace {

using nlohmann::json;
using Error = std::unexpected<std::string>;

template <typename T>
using Result = std::expected<T, std::string>;

constexpr uint8_t kIpv4Bits = 32;
constexpr uint8_t kIpv6Bits = 128;
/// "/128" at most.
constexpr size_t kPrefixDigitsMax = 3;
constexpr size_t kSha256Hex = 64;
constexpr unsigned kDecimal = 10;

struct FieldSpec {
  std::string_view name;
  Field field;
};

constexpr std::array<FieldSpec, 15> kFields = {{
    {.name = "tls.present", .field = Field::kTlsPresent},
    {.name = "tls.sni", .field = Field::kTlsSni},
    {.name = "tls.alpn", .field = Field::kTlsAlpn},
    {.name = "tls.ech", .field = Field::kTlsEch},
    {.name = "quic.version", .field = Field::kQuicVersion},
    {.name = "http.present", .field = Field::kHttpPresent},
    {.name = "http.host", .field = Field::kHttpHost},
    {.name = "pkt.proto", .field = Field::kProto},
    {.name = "pkt.src_port", .field = Field::kSrcPort},
    {.name = "pkt.dst_port", .field = Field::kDstPort},
    {.name = "pkt.src_ip", .field = Field::kSrcIp},
    {.name = "pkt.dst_ip", .field = Field::kDstIp},
    {.name = "pkt.src_ip6", .field = Field::kSrcIp6},
    {.name = "pkt.dst_ip6", .field = Field::kDstIp6},
    {.name = "pkt.cgroup", .field = Field::kCgroup},
}};

struct OpSpec {
  std::string_view name;
  Op op;
};

constexpr std::array<OpSpec, 11> kOps = {{
    {.name = "true", .op = Op::kTrue},
    {.name = "eq", .op = Op::kEq},
    {.name = "ne", .op = Op::kNe},
    {.name = "lt", .op = Op::kLt},
    {.name = "gt", .op = Op::kGt},
    {.name = "le", .op = Op::kLe},
    {.name = "ge", .op = Op::kGe},
    {.name = "ends_with", .op = Op::kEndsWith},
    {.name = "in", .op = Op::kIn},
    {.name = "in_table", .op = Op::kInTable},
    {.name = "contains", .op = Op::kContains},
}};

struct KindSpec {
  std::string_view name;
  TableKind kind;
};

constexpr std::array<KindSpec, 6> kKinds = {{
    {.name = "fqdn", .kind = TableKind::kFqdn},
    {.name = "cidr4", .kind = TableKind::kCidr4},
    {.name = "cidr6", .kind = TableKind::kCidr6},
    {.name = "ipv4", .kind = TableKind::kIpv4},
    {.name = "ipv6", .kind = TableKind::kIpv6},
    {.name = "port", .kind = TableKind::kPort},
}};

template <typename Specs>
auto Find(const Specs& specs, std::string_view name) -> const
    typename Specs::value_type* {
  for (const auto& s : specs) {
    if (s.name == name) {
      return &s;
    }
  }
  return nullptr;
}

using Keys = std::initializer_list<std::string_view>;

/// `j` an object with every `required` key and no key but those and
/// the `optional` ones (the schema's `additionalProperties: false`).
auto Shape(const json& j, Keys required, Keys optional, std::string_view where)
    -> Result<bool> {
  if (!j.is_object()) {
    return Error(std::format("{}: not an object", where));
  }
  for (auto k : required) {
    if (!j.contains(std::string(k))) {
      return Error(std::format("{}: no '{}'", where, k));
    }
  }
  for (const auto& item : j.items()) {
    const auto& key = item.key();
    if (std::ranges::find(required, key) == required.end() &&
        std::ranges::find(optional, key) == optional.end()) {
      return Error(std::format("{}: unknown key '{}'", where, key));
    }
  }
  return true;
}

auto UInt(const json& j, uint64_t max) -> std::optional<uint64_t> {
  if (!j.is_number_unsigned() &&
      (!j.is_number_integer() || j.get<int64_t>() < 0)) {
    return std::nullopt;
  }
  auto v = j.get<uint64_t>();
  if (v > max) {
    return std::nullopt;
  }
  return v;
}

auto String(const json& j) -> std::optional<std::string> {
  if (!j.is_string()) {
    return std::nullopt;
  }
  return j.get<std::string>();
}

/// Decimal digits alone, at most `max`, as a number.
auto Decimal(std::string_view s, uint64_t max) -> std::optional<uint64_t> {
  if (s.empty() || s.size() > std::numeric_limits<uint64_t>::digits10 ||
      s.find_first_not_of("0123456789") != std::string_view::npos) {
    return std::nullopt;
  }
  uint64_t v = 0;
  for (char c : s) {
    v = (v * kDecimal) + static_cast<uint64_t>(c - '0');
  }
  if (v > max) {
    return std::nullopt;
  }
  return v;
}

/// An address alone, of either family, as a full-length prefix.
auto AddressOf(const std::string& text) -> std::optional<Prefix> {
  Prefix p;
  if (inet_pton(AF_INET, text.c_str(), p.addr.data()) == 1) {
    p.family = kFamilyIpv4;
    p.len = kIpv4Bits;
    return p;
  }
  if (inet_pton(AF_INET6, text.c_str(), p.addr.data()) == 1) {
    p.family = kFamilyIpv6;
    p.len = kIpv6Bits;
    return p;
  }
  return std::nullopt;
}

/// `address/len`, or with `bare` an address alone.
auto PrefixOf(std::string_view text, bool bare) -> std::optional<Prefix> {
  auto slash = text.find('/');
  if (slash == std::string_view::npos) {
    return bare ? AddressOf(std::string(text)) : std::nullopt;
  }
  auto p = AddressOf(std::string(text.substr(0, slash)));
  auto len = text.substr(slash + 1);
  if (!p || len.size() > kPrefixDigitsMax) {
    return std::nullopt;
  }
  auto n = Decimal(len, p->len);
  if (!n) {
    return std::nullopt;
  }
  p->len = static_cast<uint8_t>(*n);
  return p;
}

auto FamilyOf(Field f) -> uint8_t {
  return (f == Field::kSrcIp || f == Field::kDstIp) ? kFamilyIpv4 : kFamilyIpv6;
}

/// The kinds of table a field may be `in_table` of.
auto TableFits(Field f, TableKind k) -> bool {
  switch (f) {
    case Field::kTlsSni:
    case Field::kHttpHost:
      return k == TableKind::kFqdn;
    case Field::kSrcPort:
    case Field::kDstPort:
      return k == TableKind::kPort;
    case Field::kSrcIp:
    case Field::kDstIp:
      return k == TableKind::kCidr4 || k == TableKind::kIpv4;
    case Field::kSrcIp6:
    case Field::kDstIp6:
      return k == TableKind::kCidr6 || k == TableKind::kIpv6;
    default:
      return false;
  }
}

auto RangeOf(const json& j) -> std::optional<PortRange> {
  if (!j.is_array() || j.size() != 2) {
    return std::nullopt;
  }
  auto lo = UInt(j[0], UINT16_MAX);
  auto hi = UInt(j[1], UINT16_MAX);
  if (!lo || !hi || *lo > *hi) {
    return std::nullopt;
  }
  return PortRange{.lo = static_cast<uint16_t>(*lo),
                   .hi = static_cast<uint16_t>(*hi)};
}

auto RangesOf(const json& j) -> std::optional<std::vector<PortRange>> {
  if (!j.is_array() || j.empty()) {
    return std::nullopt;
  }
  std::vector<PortRange> out;
  for (const auto& r : j) {
    auto range = RangeOf(r);
    if (!range) {
      return std::nullopt;
    }
    out.push_back(*range);
  }
  return out;
}

/// A JSON string whose characters are all U+0000 to U+00FF, as the
/// bytes Latin-1 gives them (an ALPN protocol, compared as bytes).
auto Latin1(const std::string& utf8) -> std::optional<std::string> {
  constexpr uint8_t kAscii = 0x80;
  constexpr uint8_t kLeadMin = 0xc2;
  constexpr uint8_t kLeadMax = 0xc3;
  constexpr uint8_t kContMask = 0xc0;
  constexpr uint8_t kCont = 0x80;
  constexpr uint8_t kContBits = 0x3f;
  constexpr uint8_t kLeadBits = 0x1f;
  constexpr unsigned kContShift = 6;
  std::string out;
  for (size_t i = 0; i < utf8.size();) {
    auto c = static_cast<uint8_t>(utf8[i]);
    if (c < kAscii) {
      out.push_back(static_cast<char>(c));
      ++i;
      continue;
    }
    if (c < kLeadMin || c > kLeadMax || i + 1 >= utf8.size()) {
      return std::nullopt;
    }
    auto c2 = static_cast<uint8_t>(utf8[i + 1]);
    if ((c2 & kContMask) != kCont) {
      return std::nullopt;
    }
    out.push_back(
        static_cast<char>(((c & kLeadBits) << kContShift) | (c2 & kContBits)));
    i += 2;
  }
  return out;
}

/// Conditions of one ruleset, its tables known.
class CondReader {
 public:
  explicit CondReader(const Ruleset& rs) : rs_(&rs) {}

  auto Condition(const json& j, const std::string& where, size_t depth)
      -> Result<Expr>;

 private:
  auto Comparison(const json& j, const std::string& where) -> Result<Expr>;
  auto Table(const json& j, Field field, const std::string& where)
      -> Result<uint32_t>;
  auto Names(const json& j, Expr e, const std::string& at) -> Result<Expr>;
  auto Ports(const json& j, Expr e, const std::string& at) -> Result<Expr>;
  auto Addrs(const json& j, Expr e, const std::string& at) -> Result<Expr>;

  const Ruleset* rs_;
};

auto Refuse(const std::string& at) -> Error {
  return Error(std::format("{}: not a comparison this field takes", at));
}

auto CondReader::Table(const json& j, Field field, const std::string& where)
    -> Result<uint32_t> {
  auto id = UInt(j, UINT32_MAX);
  if (!id) {
    return Error(std::format("{}: table is an id", where));
  }
  auto it = rs_->tables.find(static_cast<uint32_t>(*id));
  if (it == rs_->tables.end()) {
    return Error(std::format("{}: table {} is not in tables", where, *id));
  }
  if (!TableFits(field, it->second.kind)) {
    return Error(
        std::format("{}: table '{}' is not of a kind this field is read in",
                    where, it->second.name));
  }
  return static_cast<uint32_t>(*id);
}

auto CondReader::Names(const json& j, Expr e, const std::string& at)
    -> Result<Expr> {
  if (e.op == Op::kInTable) {
    if (auto s = Shape(j, {"field", "op", "table"}, {}, at); !s) {
      return Error(s.error());
    }
    auto id = Table(j["table"], e.field, at);
    if (!id) {
      return Error(id.error());
    }
    e.table = *id;
    return e;
  }
  if (e.op != Op::kEq && e.op != Op::kNe && e.op != Op::kEndsWith) {
    return Refuse(at);
  }
  if (auto s = Shape(j, {"field", "op", "value"}, {}, at); !s) {
    return Error(s.error());
  }
  e.text = String(j["value"]).value_or("");
  if (e.op == Op::kEndsWith) {
    if (!e.text.starts_with(".") ||
        !IsCanonicalName(std::string_view(e.text).substr(1))) {
      return Error(std::format("{}: a suffix is '.' and a name", at));
    }
  } else if (!IsCanonicalName(e.text)) {
    return Error(std::format("{}: '{}' is not a canonical name", at, e.text));
  }
  return e;
}

auto CondReader::Ports(const json& j, Expr e, const std::string& at)
    -> Result<Expr> {
  if (e.op == Op::kIn) {
    if (auto s = Shape(j, {"field", "op", "ranges"}, {}, at); !s) {
      return Error(s.error());
    }
    auto ranges = RangesOf(j["ranges"]);
    if (!ranges) {
      return Error(std::format("{}: ranges are [lo, hi] lists", at));
    }
    e.ports = std::move(*ranges);
    return e;
  }
  if (e.op == Op::kInTable) {
    if (auto s = Shape(j, {"field", "op", "table"}, {}, at); !s) {
      return Error(s.error());
    }
    auto id = Table(j["table"], e.field, at);
    if (!id) {
      return Error(id.error());
    }
    e.table = *id;
    return e;
  }
  if (e.op == Op::kTrue || e.op == Op::kEndsWith || e.op == Op::kContains) {
    return Refuse(at);
  }
  if (auto s = Shape(j, {"field", "op", "value"}, {}, at); !s) {
    return Error(s.error());
  }
  auto p = UInt(j["value"], UINT16_MAX);
  if (!p) {
    return Refuse(at);
  }
  e.port = static_cast<uint16_t>(*p);
  return e;
}

auto CondReader::Addrs(const json& j, Expr e, const std::string& at)
    -> Result<Expr> {
  uint8_t family = FamilyOf(e.field);
  if (e.op == Op::kInTable) {
    if (auto s = Shape(j, {"field", "op", "table"}, {}, at); !s) {
      return Error(s.error());
    }
    auto id = Table(j["table"], e.field, at);
    if (!id) {
      return Error(id.error());
    }
    e.table = *id;
    return e;
  }
  if (e.op == Op::kIn) {
    if (auto s = Shape(j, {"field", "op", "prefixes"}, {}, at); !s) {
      return Error(s.error());
    }
    const json& ps = j["prefixes"];
    if (!ps.is_array() || ps.empty()) {
      return Refuse(at);
    }
    for (const auto& v : ps) {
      auto p = PrefixOf(String(v).value_or(""), false);
      if (!p || p->family != family) {
        return Error(std::format("{}: not a prefix of the field's family", at));
      }
      e.prefixes.push_back(*p);
    }
    return e;
  }
  if (e.op != Op::kEq && e.op != Op::kNe) {
    return Refuse(at);
  }
  if (auto s = Shape(j, {"field", "op", "value"}, {}, at); !s) {
    return Error(s.error());
  }
  auto p = AddressOf(String(j["value"]).value_or(""));
  if (!p || p->family != family) {
    return Error(std::format("{}: not an address of the field's family", at));
  }
  e.prefixes.push_back(*p);
  return e;
}

/// The flags, `tls.alpn`, `tls.ech`, `quic.version` and `pkt.proto`.
auto Others(const json& j, Expr e, const std::string& at) -> Result<Expr> {
  switch (e.field) {
    case Field::kTlsPresent:
    case Field::kHttpPresent: {
      auto s = Shape(j, {"field", "op"}, {}, at);
      if (e.op != Op::kTrue) {
        return Refuse(at);
      }
      return s ? Result<Expr>(e) : Error(s.error());
    }
    case Field::kTlsAlpn: {
      if (e.op != Op::kContains) {
        return Refuse(at);
      }
      if (auto s = Shape(j, {"field", "op", "value"}, {}, at); !s) {
        return Error(s.error());
      }
      auto bytes = Latin1(String(j["value"]).value_or(""));
      if (!bytes || bytes->empty() || bytes->size() > kAlpnNameMax) {
        return Error(std::format("{}: 1 to 255 Latin-1 characters", at));
      }
      e.text = std::move(*bytes);
      return e;
    }
    case Field::kTlsEch: {
      if (e.op != Op::kEq && e.op != Op::kNe) {
        return Refuse(at);
      }
      if (auto s = Shape(j, {"field", "op", "value"}, {}, at); !s) {
        return Error(s.error());
      }
      auto v = String(j["value"]).value_or("");
      if (v != "present" && v != "none") {
        return Error(std::format("{}: tls.ech is present or none", at));
      }
      e.flag = v == "present";
      return e;
    }
    case Field::kQuicVersion: {
      if (e.op != Op::kEq && e.op != Op::kNe) {
        return Refuse(at);
      }
      if (auto s = Shape(j, {"field", "op", "value"}, {}, at); !s) {
        return Error(s.error());
      }
      auto v = String(j["value"]).value_or("");
      if (v == "v1") {
        e.quic = QuicVersion::kV1;
      } else if (v == "v2") {
        e.quic = QuicVersion::kV2;
      } else if (v == "other") {
        e.quic = QuicVersion::kOther;
      } else {
        return Error(
            std::format("{}: quic.version is v1, v2 or other", at));
      }
      return e;
    }
    case Field::kProto: {
      bool in = e.op == Op::kIn;
      if (!in && e.op != Op::kEq && e.op != Op::kNe) {
        return Refuse(at);
      }
      const auto* key = in ? "values" : "value";
      if (auto s = Shape(j, {"field", "op", key}, {}, at); !s) {
        return Error(s.error());
      }
      json values = in ? j[key] : json::array({j[key]});
      if (!values.is_array() || values.empty()) {
        return Refuse(at);
      }
      for (const auto& v : values) {
        auto p = UInt(v, UINT8_MAX);
        if (!p) {
          return Refuse(at);
        }
        e.protos.push_back(static_cast<uint8_t>(*p));
      }
      return e;
    }
    case Field::kCgroup: {
      // `{"field": "pkt.cgroup", "op": "in", "bit": k}`: the copy
      // event's bit k.
      if (e.op != Op::kIn) {
        return Refuse(at);
      }
      if (auto s = Shape(j, {"field", "op", "bit"}, {}, at); !s) {
        return Error(s.error());
      }
      auto bit = UInt(j["bit"], kCgroupBits - 1);
      if (!bit) {
        return Error(std::format("{}: bit is 0 to {}", at, kCgroupBits - 1));
      }
      e.bit = static_cast<uint8_t>(*bit);
      return e;
    }
    default:
      return Refuse(at);
  }
}

auto CondReader::Comparison(const json& j, const std::string& where)
    -> Result<Expr> {
  if (!j.contains("field") || !j.contains("op")) {
    return Error(std::format("{}: a comparison has a field and an op", where));
  }
  auto fname = String(j["field"]).value_or("");
  auto oname = String(j["op"]).value_or("");
  const auto* field = Find(kFields, fname);
  const auto* op = Find(kOps, oname);
  if (field == nullptr) {
    return Error(std::format("{}: unknown field '{}'", where, fname));
  }
  if (op == nullptr) {
    return Error(std::format("{}: unknown op '{}'", where, oname));
  }
  Expr e;
  e.kind = Expr::Kind::kCmp;
  e.field = field->field;
  e.op = op->op;
  std::string at = std::format("{} ({} {})", where, fname, oname);
  switch (e.field) {
    case Field::kTlsSni:
    case Field::kHttpHost:
      return Names(j, std::move(e), at);
    case Field::kSrcPort:
    case Field::kDstPort:
      return Ports(j, std::move(e), at);
    case Field::kSrcIp:
    case Field::kDstIp:
    case Field::kSrcIp6:
    case Field::kDstIp6:
      return Addrs(j, std::move(e), at);
    default:
      return Others(j, std::move(e), at);
  }
}

auto CondReader::Condition(const json& j, const std::string& where,
                           size_t depth) -> Result<Expr> {
  if (depth > kExprDepthMax) {
    return Error(
        std::format("{}: nested deeper than {}", where, kExprDepthMax));
  }
  if (!j.is_object()) {
    return Error(std::format("{}: a condition is an object", where));
  }
  Expr e;
  for (const auto& [key, kind] : {std::pair{"all", Expr::Kind::kAll},
                                  std::pair{"any", Expr::Kind::kAny}}) {
    if (!j.contains(key)) {
      continue;
    }
    if (j.size() != 1 || !j[key].is_array()) {
      return Error(std::format("{}: '{}' is a list, alone", where, key));
    }
    e.kind = kind;
    for (size_t i = 0; i < j[key].size(); ++i) {
      auto child = Condition(j[key][i], std::format("{}.{}[{}]", where, key, i),
                             depth + 1);
      if (!child) {
        return child;
      }
      e.children.push_back(std::move(*child));
    }
    return e;
  }
  if (j.contains("not")) {
    if (j.size() != 1) {
      return Error(std::format("{}: 'not' alone", where));
    }
    auto child = Condition(j["not"], where + ".not", depth + 1);
    if (!child) {
      return child;
    }
    e.kind = Expr::Kind::kNot;
    e.children.push_back(std::move(*child));
    return e;
  }
  return Comparison(j, where);
}

auto ActionOf(std::string_view s) -> std::optional<Action> {
  if (s == "allow") {
    return Action::kAllow;
  }
  if (s == "drop") {
    return Action::kDrop;
  }
  if (s == "reject") {
    return Action::kReject;
  }
  if (s == "redirect") {
    return Action::kRedirect;
  }
  if (s == "proxy") {
    return Action::kProxy;
  }
  return std::nullopt;
}

/// `^[a-z_][a-z0-9_]*$`: a zone's or a table's name.
auto IsIdentifier(std::string_view s) -> bool {
  if (s.empty() || ((s[0] < 'a' || s[0] > 'z') && s[0] != '_')) {
    return false;
  }
  return std::ranges::all_of(s, [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
  });
}

/// An entry's `key`: 16 lowercase hex digits, as 64 bits.
auto HexKey(std::string_view s) -> std::optional<uint64_t> {
  constexpr size_t kDigits = 16;
  constexpr int kBitsPerDigit = 4;
  constexpr uint64_t kTen = 10;
  if (s.size() != kDigits) {
    return std::nullopt;
  }
  uint64_t k = 0;
  for (char c : s) {
    uint64_t d = 0;
    if (c >= '0' && c <= '9') {
      d = static_cast<uint64_t>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      d = static_cast<uint64_t>(c - 'a') + kTen;
    } else {
      return std::nullopt;
    }
    k = (k << kBitsPerDigit) | d;
  }
  return k;
}

auto RuleOf(CondReader& reader, const json& j, const std::string& where)
    -> Result<Rule> {
  if (auto s = Shape(j, {"rule", "line", "text", "action", "verdict", "when"},
                     {"to", "upstream", "key", "tag"}, where);
      !s) {
    return Error(s.error());
  }
  Rule r;
  if (!j["rule"].is_null()) {
    auto idx = UInt(j["rule"], UINT32_MAX);
    if (!idx) {
      return Error(std::format("{}: rule is an index or null", where));
    }
    r.block_rule = static_cast<uint32_t>(*idx);
  }
  auto line = UInt(j["line"], UINT32_MAX);
  auto text = String(j["text"]);
  auto action = ActionOf(String(j["action"]).value_or(""));
  auto verdict = String(j["verdict"]).value_or("");
  if (!line || !text || !action) {
    return Error(std::format("{}: line, text or action", where));
  }
  r.line = static_cast<uint32_t>(*line);
  r.text = std::move(*text);
  r.action = *action;
  bool allows = r.action == Action::kAllow || r.action == Action::kRedirect;
  bool proxies = r.action == Action::kProxy;
  std::string_view want = proxies ? "proxy" : allows ? "allow" : "deny";
  if (verdict != want) {
    return Error(
        std::format("{}: verdict '{}' is not the action's", where, verdict));
  }
  r.verdict = proxies  ? State::kTerminate
              : allows ? State::kAllow
                       : State::kDeny;
  if (proxies) {
    auto up = j.contains("upstream") ? String(j["upstream"]) : std::nullopt;
    if (!up || !IsIdentifier(*up)) {
      return Error(
          std::format("{}: a proxy names its upstream (upstream)", where));
    }
    r.upstream = std::move(*up);
  } else if (j.contains("upstream")) {
    return Error(std::format("{}: only a proxy has 'upstream'", where));
  }
  if (r.action == Action::kRedirect) {
    auto to = j.contains("to") ? String(j["to"]) : std::nullopt;
    if (!to || !IsIdentifier(*to)) {
      return Error(std::format("{}: a redirect names its zone (to)", where));
    }
    r.to = std::move(*to);
  } else if (j.contains("to")) {
    return Error(std::format("{}: only a redirect has 'to'", where));
  }
  // What the entry is across compiles, for a flow decided by it before
  // a reload: absent (0) from a ruleset compiled before them.
  if (j.contains("tag")) {
    auto tag = UInt(j["tag"], UINT16_MAX);
    if (!tag || *tag == 0) {
      return Error(std::format("{}: tag is 1 to 65535", where));
    }
    r.tag = static_cast<uint16_t>(*tag);
  }
  if (j.contains("key")) {
    auto key = String(j["key"]);
    auto k = key ? HexKey(*key) : std::nullopt;
    if (!k) {
      return Error(std::format("{}: key is 16 hex digits", where));
    }
    r.key = *k;
  }
  if (j.contains("tag") != j.contains("key")) {
    return Error(std::format("{}: key and tag come together", where));
  }
  auto when = reader.Condition(j["when"], where + ".when", 0);
  if (!when) {
    return Error(when.error());
  }
  r.when = std::move(*when);
  return r;
}

auto HeldOf(const json& j, const std::string& where) -> Result<Held> {
  if (auto s = Shape(j, {"rule", "proto", "ports"}, {"port_table"}, where);
      !s) {
    return Error(s.error());
  }
  Held h;
  auto rule = UInt(j["rule"], UINT32_MAX);
  if (!rule || (j["proto"] != "tcp" && j["proto"] != "udp") ||
      !j["ports"].is_array()) {
    return Error(std::format("{}: rule, proto tcp or udp, ports", where));
  }
  h.rule = static_cast<uint32_t>(*rule);
  h.proto = j["proto"] == "udp" ? kIpProtoUdp : kIpProtoTcp;
  for (const auto& r : j["ports"]) {
    auto range = RangeOf(r);
    if (!range) {
      return Error(std::format("{}: a port range is [lo, hi]", where));
    }
    h.ports.push_back(*range);
  }
  if (j.contains("port_table")) {
    auto t = UInt(j["port_table"], UINT32_MAX);
    if (!t) {
      return Error(std::format("{}: port_table is an id", where));
    }
    h.port_table = static_cast<uint32_t>(*t);
  }
  return h;
}

auto ZoneHeader(const std::string& name, const json& z,
                const std::string& where) -> Result<ZoneRules> {
  if (!IsIdentifier(name)) {
    return Error(std::format("{}: not a zone name", where));
  }
  if (auto s = Shape(
          z,
          {"zone_id", "fail", "names", "first_rule", "held", "rules", "bypass"},
          {"tail", "terminate"}, where);
      !s) {
    return Error(s.error());
  }
  ZoneRules zone;
  zone.name = name;
  auto id = UInt(z["zone_id"], UINT32_MAX);
  auto first = UInt(z["first_rule"], UINT32_MAX);
  auto fail = String(z["fail"]).value_or("");
  auto names = String(z["names"]).value_or("");
  if (!id || !first || (fail != "closed" && fail != "bypass") ||
      (names != "drops" && names != "all")) {
    return Error(std::format("{}: zone_id, first_rule, fail or names", where));
  }
  zone.zone_id = static_cast<uint32_t>(*id);
  zone.first_rule = static_cast<uint32_t>(*first);
  zone.fail = fail == "bypass" ? FailMode::kBypass : FailMode::kClosed;
  zone.names = names == "all" ? Names::kAll : Names::kDrops;
  if (!z["held"].is_array() || z["held"].empty()) {
    return Error(std::format("{}: held is a non-empty list", where));
  }
  for (size_t i = 0; i < z["held"].size(); ++i) {
    auto h = HeldOf(z["held"][i], std::format("{}.held[{}]", where, i));
    if (!h) {
      return Error(h.error());
    }
    zone.held.push_back(std::move(*h));
  }
  if (z.contains("terminate")) {
    const json& t = z["terminate"];
    if (!t.is_array() || t.empty()) {
      return Error(std::format("{}: terminate is a non-empty list", where));
    }
    for (size_t i = 0; i < t.size(); ++i) {
      auto h = HeldOf(t[i], std::format("{}.terminate[{}]", where, i));
      if (!h || h->proto != kIpProtoTcp) {
        return Error(h ? std::format("{}.terminate[{}]: tcp only", where, i)
                       : h.error());
      }
      zone.terminate.push_back(std::move(*h));
    }
  }
  return zone;
}

auto ZoneOf(const Ruleset& rs, const std::string& name, const json& z)
    -> Result<ZoneRules> {
  std::string where = "zones." + name;
  auto zone = ZoneHeader(name, z, where);
  if (!zone) {
    return zone;
  }
  const json& rules = z["rules"];
  if (!rules.is_array() || rules.size() < 2 || rules.size() > kRulesMax) {
    return Error(
        std::format("{}: rules are 2 to {} entries", where, kRulesMax));
  }
  CondReader reader(rs);
  for (size_t i = 0; i < rules.size(); ++i) {
    auto r = RuleOf(reader, rules[i], std::format("{}.rules[{}]", where, i));
    if (!r) {
      return Error(r.error());
    }
    zone->rules.push_back(std::move(*r));
  }
  // The default is last, and always decides.
  const Rule& last = zone->rules.back();
  if (last.block_rule || last.when.kind != Expr::Kind::kAll ||
      !last.when.children.empty()) {
    return Error(std::format(
        "{}: the last rule is the default: rule null, when {{\"all\": []}}",
        where));
  }
  if (zone->rules.front().block_rule != zone->first_rule) {
    return Error(std::format("{}: first_rule is not rules[0]'s", where));
  }
  if (!z["bypass"].is_null()) {
    auto b = UInt(z["bypass"], zone->rules.size() - 1);
    if (!b || zone->rules[*b].verdict != State::kAllow) {
      return Error(
          std::format("{}: bypass is an allowing entry or null", where));
    }
    zone->bypass = static_cast<size_t>(*b);
  }
  if (z.contains("tail")) {
    // At least one rule by name before it, and no fail mode that would
    // let a flow past what only the datapath reads.
    auto t = UInt(z["tail"], zone->rules.size() - 1);
    if (!t || *t == 0 || zone->bypass) {
      return Error(std::format(
          "{}: tail is an entry after the first, in a zone that fails "
          "closed",
          where));
    }
    zone->tail = static_cast<size_t>(*t);
  }
  return zone;
}

auto UpstreamOf(const std::string& name, const json& u)
    -> Result<Upstream> {
  std::string where = "upstreams." + name;
  if (!IsIdentifier(name)) {
    return Error(std::format("{}: not an upstream name", where));
  }
  if (auto s = Shape(u, {"address", "family", "port", "mode"}, {}, where);
      !s) {
    return Error(s.error());
  }
  Upstream up;
  up.name = name;
  auto family = UInt(u["family"], kFamilyIpv6);
  auto port = UInt(u["port"], UINT16_MAX);
  auto addr = String(u["address"]);
  auto mode = String(u["mode"]).value_or("");
  if (!family || (*family != kFamilyIpv4 && *family != kFamilyIpv6) ||
      !port || *port == 0 || !addr ||
      (mode != "proxy_v2" && mode != "transparent")) {
    return Error(std::format("{}: address, family, port or mode", where));
  }
  up.transparent = mode == "transparent";
  auto p = PrefixOf(*addr, true);
  if (!p || p->family != *family) {
    return Error(std::format("{}: '{}' is not an IPv{} address", where, *addr,
                             *family));
  }
  up.family = static_cast<uint8_t>(*family);
  up.addr = p->addr;
  up.port = static_cast<uint16_t>(*port);
  return up;
}

auto IsHex64(std::string_view s) -> bool {
  return s.empty() ||
         (s.size() == kSha256Hex && std::ranges::all_of(s, [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
          }));
}

auto TableOf(const std::string& key, const json& t) -> Result<TableInfo> {
  std::string where = "tables." + key;
  auto id = (key == "0" || !key.starts_with("0")) ? Decimal(key, UINT32_MAX)
                                                  : std::nullopt;
  if (!id) {
    return Error(std::format("{}: the key is a table id", where));
  }
  if (auto s = Shape(t, {"name", "kind", "source", "writable"}, {}, where);
      !s) {
    return Error(s.error());
  }
  TableInfo info;
  info.id = static_cast<uint32_t>(*id);
  auto name = String(t["name"]);
  const auto* kind = Find(kKinds, String(t["kind"]).value_or(""));
  auto source = String(t["source"]);
  if (!name || !IsIdentifier(*name) || kind == nullptr || !source ||
      source->empty() || !t["writable"].is_boolean()) {
    return Error(std::format("{}: name, kind, source or writable", where));
  }
  info.name = std::move(*name);
  info.kind = kind->kind;
  info.source = std::move(*source);
  info.writable = t["writable"].get<bool>();
  return info;
}

/// The key of a table file's line, up to a `=` or a blank, and the
/// value after it.
auto KeyOf(std::string_view item, std::string_view* value) -> std::string_view {
  auto end = item.find_first_of(" \t=");
  if (end == std::string_view::npos) {
    *value = {};
    return item;
  }
  auto rest = item.substr(end + 1);
  auto b = rest.find_first_not_of(" \t=");
  *value = b == std::string_view::npos ? std::string_view() : rest.substr(b);
  return item.substr(0, end);
}

auto Trimmed(std::string_view s) -> std::string_view {
  auto b = s.find_first_not_of(" \t\r");
  if (b == std::string_view::npos) {
    return {};
  }
  auto e = s.find_last_not_of(" \t\r");
  return s.substr(b, e - b + 1);
}

/// One line's key and value read as an entry of `info`'s table.
// NOLINTBEGIN(bugprone-easily-swappable-parameters)
auto EntryOf(const TableInfo& info, std::string_view key,
             std::string_view value, bool key_only)
    -> std::optional<TableEntry> {
  TableEntry e;
  e.kind = info.kind;
  switch (info.kind) {
    case TableKind::kFqdn: {
      auto name = FqdnTable::Parse(key);
      if (!name) {
        return std::nullopt;
      }
      e.name = std::move(*name);
      if (key_only) {
        return e;
      }
      auto cls = Decimal(value, UINT32_MAX);
      if (!cls || *cls == 0) {
        return std::nullopt;
      }
      e.cls = static_cast<uint32_t>(*cls);
      return e;
    }
    case TableKind::kPort: {
      auto port = Decimal(key, UINT16_MAX);
      if (!port) {
        return std::nullopt;
      }
      e.port = static_cast<uint16_t>(*port);
      return e;
    }
    case TableKind::kCidr4:
    case TableKind::kCidr6:
    case TableKind::kIpv4:
    case TableKind::kIpv6: {
      bool v4 = info.kind == TableKind::kCidr4 || info.kind == TableKind::kIpv4;
      bool exact =
          info.kind == TableKind::kIpv4 || info.kind == TableKind::kIpv6;
      // A feed spells its prefixes out; an exact table takes a bare
      // address, or one of full length.
      auto p = PrefixOf(key, exact);
      uint8_t full = v4 ? kIpv4Bits : kIpv6Bits;
      if (!p || p->family != (v4 ? kFamilyIpv4 : kFamilyIpv6) ||
          (exact && p->len != full)) {
        return std::nullopt;
      }
      e.prefix = *p;
      return e;
    }
  }
  return std::nullopt;
}

// NOLINTEND(bugprone-easily-swappable-parameters)

}  // namespace

auto LoadRuleset(std::string_view text) -> std::expected<Ruleset, std::string> {
  json doc = json::parse(text, nullptr, false);
  if (doc.is_discarded()) {
    return Error("l7.json: not JSON");
  }
  if (auto s = Shape(
          doc,
          {"schema", "abi", "policy_id", "source_sha256", "tables", "zones"},
          {"upstreams", "stamp"}, "l7.json");
      !s) {
    return Error(s.error());
  }
  if (String(doc["schema"]).value_or("") != kRulesetSchema) {
    return Error(std::format("l7.json: schema {} only", kRulesetSchema));
  }
  Ruleset rs;
  auto abi = UInt(doc["abi"], UINT32_MAX);
  if (!abi || *abi != kEventVersion) {
    return Error(std::format("l7.json: abi {} only", kEventVersion));
  }
  rs.abi = static_cast<uint32_t>(*abi);
  auto pid = UInt(doc["policy_id"], UINT32_MAX);
  auto sha = String(doc["source_sha256"]);
  if (!pid || !sha || !IsHex64(*sha)) {
    return Error("l7.json: policy_id or source_sha256");
  }
  rs.policy_id = static_cast<uint32_t>(*pid);
  rs.source_sha256 = std::move(*sha);
  if (doc.contains("stamp")) {
    auto stamp = UInt(doc["stamp"], kStampMax);
    if (!stamp || *stamp == 0) {
      return Error(std::format("l7.json: stamp 1 to {}", kStampMax));
    }
    rs.stamp = static_cast<uint32_t>(*stamp);
  }
  if (!doc["tables"].is_object()) {
    return Error("tables: an object");
  }
  for (const auto& item : doc["tables"].items()) {
    auto info = TableOf(item.key(), item.value());
    if (!info) {
      return Error(info.error());
    }
    rs.tables.emplace(info->id, std::move(*info));
  }
  if (doc.contains("upstreams")) {
    if (!doc["upstreams"].is_object()) {
      return Error("upstreams: an object");
    }
    for (const auto& item : doc["upstreams"].items()) {
      auto up = UpstreamOf(item.key(), item.value());
      if (!up) {
        return Error(up.error());
      }
      rs.upstreams.emplace(item.key(), std::move(*up));
    }
  }
  if (!doc["zones"].is_object() || doc["zones"].empty()) {
    return Error("zones: a non-empty object");
  }
  for (const auto& item : doc["zones"].items()) {
    auto zone = ZoneOf(rs, item.key(), item.value());
    if (!zone) {
      return Error(zone.error());
    }
    for (const auto& r : zone->rules) {
      if (r.action == Action::kProxy && !rs.upstreams.contains(r.upstream)) {
        return Error(std::format("zones.{}: proxy to '{}', which upstreams "
                                 "does not declare",
                                 item.key(), r.upstream));
      }
    }
    uint32_t id = zone->zone_id;
    if (!rs.zones.emplace(id, std::move(*zone)).second) {
      return Error(std::format("zones.{}: zone_id {} twice", item.key(), id));
    }
  }
  return rs;
}

auto ReadFile(const std::string& path) -> std::optional<std::string> {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

auto ParseTable(const TableInfo& info, std::string_view text,
                MemoryTables* tables) -> std::expected<void, std::string> {
  size_t lineno = 0;
  size_t start = 0;
  while (start < text.size()) {
    auto nl = text.find('\n', start);
    auto line =
        text.substr(start, nl == std::string_view::npos ? std::string_view::npos
                                                        : nl - start);
    start = nl == std::string_view::npos ? text.size() : nl + 1;
    ++lineno;
    if (auto hash = line.find('#'); hash != std::string_view::npos) {
      line = line.substr(0, hash);
    }
    auto item = Trimmed(line);
    if (item.empty()) {
      continue;
    }
    auto entry = ParseEntry(info, item, false);
    if (!entry) {
      return std::unexpected(
          std::format("table '{}': {}:{}: '{}' is not an entry of this table",
                      info.name, info.source, lineno, item));
    }
    tables->Insert(info.id, *entry);
  }
  return {};
}

auto ParseEntry(const TableInfo& info, std::string_view item, bool key_only)
    -> std::optional<TableEntry> {
  item = Trimmed(item);
  if (item.empty()) {
    return std::nullopt;
  }
  std::string_view value;
  auto key = KeyOf(item, &value);
  if (key_only && !value.empty()) {
    return std::nullopt;
  }
  return EntryOf(info, key, value, key_only);
}

auto LoadTables(const Ruleset& ruleset, const FileReader& read)
    -> std::expected<MemoryTables, std::string> {
  MemoryTables tables;
  for (const auto& [id, info] : ruleset.tables) {
    (void)id;
    auto text = read(info.source);
    if (!text) {
      if (info.writable) {
        continue;
      }
      return std::unexpected(
          std::format("table '{}': cannot read '{}'", info.name, info.source));
    }
    if (auto r = ParseTable(info, *text, &tables); !r) {
      return std::unexpected(r.error());
    }
  }
  return tables;
}

}  // namespace f::l7
