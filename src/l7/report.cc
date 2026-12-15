/// @file report.cc
/// @brief f-l7's report and name notices to fwd. See f/l7/report.h.

#include "f/l7/report.h"

#include <arpa/inet.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <format>

namespace f::l7 {

namespace {

constexpr size_t kTagSize = 4;
// drop_abi.MAGIC, "FDRP", as its bytes arrive (little-endian u32).
constexpr std::array<uint8_t, kTagSize> kDropBytes = {'P', 'R', 'D', 'F'};

auto HasTag(std::span<const uint8_t> bytes, std::string_view tag) -> bool {
  return bytes.size() >= kTagSize &&
         std::equal(tag.begin(), tag.end(), bytes.begin(),
                    [](char a, uint8_t b) {
                      return static_cast<uint8_t>(a) == b;
                    });
}

auto AddressText(uint8_t family, const decltype(Tuple::saddr)& addr)
    -> std::string {
  std::array<char, INET6_ADDRSTRLEN> buf{};
  int af = family == kFamilyIpv6 ? AF_INET6 : AF_INET;
  if (::inet_ntop(af, addr.data(), buf.data(), buf.size()) == nullptr) {
    return {};
  }
  return {buf.data()};
}

}  // namespace

auto DatagramOf(std::span<const uint8_t> bytes) -> Datagram {
  if (bytes.size() >= kTagSize &&
      std::equal(kDropBytes.begin(), kDropBytes.end(), bytes.begin())) {
    return Datagram::kDrop;
  }
  if (HasTag(bytes, kReportTag)) {
    return Datagram::kReport;
  }
  if (HasTag(bytes, kNameTag)) {
    return Datagram::kName;
  }
  if (HasTag(bytes, kTablesTag)) {
    return Datagram::kTables;
  }
  return Datagram::kUnknown;
}

auto EncodeTagged(std::string_view tag, const nlohmann::json& doc)
    -> std::vector<uint8_t> {
  std::string text = doc.dump(-1, ' ', false,
                              nlohmann::json::error_handler_t::replace);
  std::vector<uint8_t> out;
  out.reserve(tag.size() + text.size());
  out.insert(out.end(), tag.begin(), tag.end());
  out.insert(out.end(), text.begin(), text.end());
  return out;
}

auto DecodeTagged(std::span<const uint8_t> bytes)
    -> std::expected<nlohmann::json, std::string> {
  if (bytes.size() <= kTagSize) {
    return std::unexpected("a tagged datagram with nothing after its tag");
  }
  auto body = bytes.subspan(kTagSize);
  auto doc = nlohmann::json::parse(body.begin(), body.end(), nullptr, false);
  if (!doc.is_object()) {
    return std::unexpected("a tagged datagram that is not a JSON object");
  }
  auto v = doc.value("v", 0);
  if (v != kReportVersion) {
    return std::unexpected(
        std::format("a tagged datagram of version {}, not {}", v,
                    kReportVersion));
  }
  return doc;
}

auto TupleJson(const Tuple& t) -> nlohmann::json {
  return {{"family", t.family},
          {"src", AddressText(t.family, t.saddr)},
          {"dst", AddressText(t.family, t.daddr)},
          {"sport", t.sport},
          {"dport", t.dport}};
}

auto NameNoticeJson(const NameNotice& n) -> nlohmann::json {
  return {{"v", kReportVersion},
          {"ts_ns", n.ts_ns},
          {"verdict", n.allowed ? "allow" : "deny"},
          {"zone_id", n.zone_id},
          {"rule", n.rule},
          {"block_rule", n.block_rule.has_value()
                             ? nlohmann::json(*n.block_rule)
                             : nlohmann::json(nullptr)},
          {"ifindex", n.ifindex},
          {"policy_id", n.policy_id},
          {"name", n.name},
          {"proto", n.proto},
          {"key", TupleJson(n.key)},
          {"wire", TupleJson(n.wire)}};
}

}  // namespace f::l7
