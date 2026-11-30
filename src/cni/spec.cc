/// @file spec.cc
/// @brief The CNI 1.1 contract of `f-cni`.

#include "f/cni/spec.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>

#include "f/sha256.h"

namespace f::cni {
namespace {

using json = nlohmann::json;

auto Fail(ErrorCode code, std::string msg, std::string details = "")
    -> std::unexpected<CniError> {
  return std::unexpected(
      CniError{code, std::move(msg), std::move(details)});
}

/// `1.0.0` -> {1, 0, 0}; nullopt when it is not three numbers.
auto SplitVersion(std::string_view v) -> std::optional<std::array<int, 3>> {
  std::array<int, 3> out{};
  size_t at = 0;
  for (int i = 0; i < 3; ++i) {
    const size_t dot = i < 2 ? v.find('.', at) : v.size();
    if (dot == std::string_view::npos) return std::nullopt;
    const auto part = v.substr(at, dot - at);
    if (part.empty()) return std::nullopt;
    auto [p, ec] = std::from_chars(part.data(), part.data() + part.size(),
                                   out[i]);
    if (ec != std::errc{} || p != part.data() + part.size()) {
      return std::nullopt;
    }
    at = dot + 1;
  }
  return out;
}

auto ParseArgs(std::string_view text) -> std::map<std::string, std::string> {
  std::map<std::string, std::string> out;
  size_t at = 0;
  while (at <= text.size()) {
    size_t semi = text.find(';', at);
    if (semi == std::string_view::npos) semi = text.size();
    const auto kv = text.substr(at, semi - at);
    const size_t eq = kv.find('=');
    if (eq != std::string_view::npos && eq > 0) {
      out[std::string(kv.substr(0, eq))] = std::string(kv.substr(eq + 1));
    }
    at = semi + 1;
  }
  return out;
}

/// The range of `ipam`: `ranges: [[{subnet, rangeStart, rangeEnd,
/// gateway}]]`, or the older flat `subnet` beside them.
auto ParseRange(const json& ipam) -> std::expected<Range, CniError> {
  const json* r = &ipam;
  if (ipam.contains("ranges")) {
    const auto& ranges = ipam["ranges"];
    if (!ranges.is_array() || ranges.size() != 1 || !ranges[0].is_array() ||
        ranges[0].size() != 1 || !ranges[0][0].is_object()) {
      return Fail(ErrorCode::kInvalidConfig,
                  "ipam.ranges must hold exactly one range set of one "
                  "IPv4 range",
                  "f-cni allocates one IPv4 address per pod from the "
                  "node's podCIDR");
    }
    r = &ranges[0][0];
  }
  if (!r->contains("subnet") || !(*r)["subnet"].is_string()) {
    return Fail(ErrorCode::kInvalidConfig, "ipam has no subnet");
  }
  const auto subnet = ParseCidr4((*r)["subnet"].get<std::string>());
  if (!subnet || subnet->prefix > 30 || subnet->prefix < 8) {
    return Fail(ErrorCode::kInvalidConfig,
                std::format("ipam subnet {} is not an IPv4 prefix of "
                            "/8 to /30",
                            (*r)["subnet"].dump()));
  }
  Range out;
  out.subnet = *subnet;
  out.start = subnet->First() + 1;
  out.end = subnet->Last() - 1;
  for (const auto& [key, field] :
       {std::pair{"rangeStart", &out.start}, std::pair{"rangeEnd", &out.end},
        std::pair{"gateway", &out.reserved}}) {
    if (!r->contains(key)) continue;
    const auto& v = (*r)[key];
    auto a = v.is_string() ? ParseIpv4(v.get<std::string>()) : std::nullopt;
    if (!a || !subnet->Contains(*a)) {
      return Fail(ErrorCode::kInvalidConfig,
                  std::format("ipam {} {} is not an address in {}", key,
                              v.dump(), (*r)["subnet"].dump()));
    }
    *field = *a;
  }
  if (out.start > out.end) {
    return Fail(ErrorCode::kInvalidConfig,
                "ipam rangeStart is after rangeEnd");
  }
  return out;
}

auto ParseAttachments(const json& conf)
    -> std::expected<std::vector<Attachment>, CniError> {
  std::vector<Attachment> out;
  if (!conf.contains("cni.dev/valid-attachments")) return out;
  const auto& list = conf["cni.dev/valid-attachments"];
  if (!list.is_array()) {
    return Fail(ErrorCode::kInvalidConfig,
                "cni.dev/valid-attachments is not a list");
  }
  for (const auto& a : list) {
    if (!a.is_object() || !a.value("containerID", json()).is_string() ||
        !a.value("ifname", json()).is_string()) {
      return Fail(ErrorCode::kInvalidConfig,
                  std::format("valid attachment {} is not "
                              "{{containerID, ifname}}",
                              a.dump()));
    }
    out.push_back({a["containerID"].get<std::string>(),
                   a["ifname"].get<std::string>()});
  }
  return out;
}

}  // namespace

auto SupportedVersions() -> const std::vector<std::string>& {
  static const std::vector<std::string> kVersions = {
      "0.3.0", "0.3.1", "0.4.0", "1.0.0", "1.1.0"};
  return kVersions;
}

auto ParseCommand(std::string_view text) -> std::optional<Command> {
  if (text == "ADD") return Command::kAdd;
  if (text == "DEL") return Command::kDel;
  if (text == "CHECK") return Command::kCheck;
  if (text == "VERSION") return Command::kVersion;
  if (text == "STATUS") return Command::kStatus;
  if (text == "GC") return Command::kGc;
  return std::nullopt;
}

auto ValidContainerId(std::string_view id) -> bool {
  if (id.empty() || !std::isalnum(static_cast<unsigned char>(id[0]))) {
    return false;
  }
  return std::ranges::all_of(id, [](char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_' ||
           c == '.' || c == '-';
  });
}

auto ValidIfName(std::string_view name) -> bool {
  if (name.empty() || name.size() > 15 || name == "." || name == "..") {
    return false;
  }
  return std::ranges::none_of(name, [](char c) {
    return c == '/' || c == ':' ||
           std::isspace(static_cast<unsigned char>(c));
  });
}

auto ParseEnv(const Getenv& getenv) -> std::expected<Env, CniError> {
  auto get = [&](const char* name) -> std::string {
    const char* v = getenv(name);
    return v != nullptr ? std::string(v) : std::string();
  };
  Env env;
  const auto cmd_text = get("CNI_COMMAND");
  const auto cmd = ParseCommand(cmd_text);
  if (!cmd) {
    return Fail(ErrorCode::kInvalidEnv,
                cmd_text.empty()
                    ? "CNI_COMMAND is not set"
                    : std::format("CNI_COMMAND {} is not a CNI verb",
                                  cmd_text));
  }
  env.command = *cmd;
  env.container_id = get("CNI_CONTAINERID");
  env.netns = get("CNI_NETNS");
  env.ifname = get("CNI_IFNAME");
  env.path = get("CNI_PATH");
  env.args = ParseArgs(get("CNI_ARGS"));

  const bool per_container = env.command == Command::kAdd ||
                             env.command == Command::kDel ||
                             env.command == Command::kCheck;
  if (!per_container) return env;
  if (env.container_id.empty()) {
    return Fail(ErrorCode::kInvalidEnv, "CNI_CONTAINERID is not set");
  }
  if (!ValidContainerId(env.container_id)) {
    return Fail(ErrorCode::kInvalidEnv,
                std::format("CNI_CONTAINERID {} is not a container ID",
                            env.container_id));
  }
  if (env.ifname.empty()) {
    return Fail(ErrorCode::kInvalidEnv, "CNI_IFNAME is not set");
  }
  if (!ValidIfName(env.ifname)) {
    return Fail(ErrorCode::kInvalidEnv,
                std::format("CNI_IFNAME {} is not an interface name",
                            env.ifname));
  }
  // DEL may come after the namespace is gone; ADD and CHECK need it.
  if (env.command != Command::kDel && env.netns.empty()) {
    return Fail(ErrorCode::kInvalidEnv, "CNI_NETNS is not set");
  }
  return env;
}

auto ParseIpv4(std::string_view text) -> std::optional<Ipv4> {
  std::string s(text);
  in_addr a{};
  if (s.empty() || inet_pton(AF_INET, s.c_str(), &a) != 1) {
    return std::nullopt;
  }
  return ntohl(a.s_addr);
}

auto FormatIpv4(Ipv4 addr) -> std::string {
  return std::format("{}.{}.{}.{}", (addr >> 24) & 0xFF, (addr >> 16) & 0xFF,
                     (addr >> 8) & 0xFF, addr & 0xFF);
}

auto Cidr4::First() const -> Ipv4 {
  return prefix == 0 ? 0 : network & (~0U << (32 - prefix));
}

auto Cidr4::Last() const -> Ipv4 {
  return prefix == 0 ? ~0U : First() | ~(~0U << (32 - prefix));
}

auto Cidr4::Contains(Ipv4 addr) const -> bool {
  return addr >= First() && addr <= Last();
}

auto ParseCidr4(std::string_view text) -> std::optional<Cidr4> {
  const size_t slash = text.find('/');
  if (slash == std::string_view::npos) return std::nullopt;
  const auto addr = ParseIpv4(text.substr(0, slash));
  if (!addr) return std::nullopt;
  const auto len = text.substr(slash + 1);
  int prefix = -1;
  auto [p, ec] = std::from_chars(len.data(), len.data() + len.size(), prefix);
  if (ec != std::errc{} || p != len.data() + len.size() || prefix < 0 ||
      prefix > 32) {
    return std::nullopt;
  }
  Cidr4 c{*addr, prefix};
  c.network = c.First();
  return c;
}

auto VersionAtLeast(std::string_view version, int major, int minor,
                    int patch) -> bool {
  const auto v = SplitVersion(version);
  if (!v) return false;
  return *v >= std::array<int, 3>{major, minor, patch};
}

auto ParseNetConf(std::string_view text, Command command)
    -> std::expected<NetConf, CniError> {
  const auto conf = json::parse(text, nullptr, false);
  if (conf.is_discarded() || !conf.is_object()) {
    return Fail(ErrorCode::kDecodeFailure,
                "the network configuration on stdin is not a JSON object");
  }
  NetConf out;
  if (!conf.contains("cniVersion") || !conf["cniVersion"].is_string()) {
    return Fail(ErrorCode::kInvalidConfig, "cniVersion is missing");
  }
  out.cni_version = conf["cniVersion"].get<std::string>();
  const auto& versions = SupportedVersions();
  if (std::ranges::find(versions, out.cni_version) == versions.end()) {
    return Fail(ErrorCode::kIncompatibleVersion,
                std::format("cniVersion {} is not supported",
                            out.cni_version),
                "f-cni supports 0.3.0, 0.3.1, 0.4.0, 1.0.0 and 1.1.0");
  }
  if (command == Command::kVersion) return out;

  out.name = conf.value("name", std::string());
  if (out.name.empty() || !ValidContainerId(out.name)) {
    return Fail(ErrorCode::kInvalidConfig,
                "name is missing or not a network name");
  }
  out.type = conf.value("type", std::string());
  if (command == Command::kCheck && !VersionAtLeast(out.cni_version, 0, 4, 0)) {
    return Fail(ErrorCode::kIncompatibleVersion,
                std::format("CHECK does not exist in cniVersion {}",
                            out.cni_version));
  }
  if (conf.contains("mtu")) {
    if (!conf["mtu"].is_number_integer() || conf["mtu"].get<int>() < 576 ||
        conf["mtu"].get<int>() > 65535) {
      return Fail(ErrorCode::kInvalidConfig, "mtu is not 576..65535");
    }
    out.mtu = conf["mtu"].get<int>();
  }
  if (conf.contains("socket")) {
    if (!conf["socket"].is_string()) {
      return Fail(ErrorCode::kInvalidConfig, "socket is not a path");
    }
    auto s = conf["socket"].get<std::string>();
    if (s.starts_with("ipc://")) s = s.substr(6);
    if (s.empty() || s[0] != '/') {
      return Fail(ErrorCode::kInvalidConfig,
                  "socket must be an absolute path or ipc:// address");
    }
    out.socket = s;
  }
  if (conf.contains("zone")) {
    if (!conf["zone"].is_string() || conf["zone"].get<std::string>().empty()) {
      return Fail(ErrorCode::kInvalidConfig, "zone is not a zone name");
    }
    out.zone = conf["zone"].get<std::string>();
  }
  if (conf.contains("initIdentity")) {
    const auto& v = conf["initIdentity"];
    if (!v.is_number_unsigned() || v.get<uint64_t>() == 0 ||
        v.get<uint64_t>() > 0xFFFFFFFFULL) {
      return Fail(ErrorCode::kInvalidConfig,
                  "initIdentity must be an identity, 1..4294967295");
    }
    out.init_identity = v.get<uint32_t>();
  }
  if (conf.contains("recordDir")) {
    if (!conf["recordDir"].is_string()) {
      return Fail(ErrorCode::kInvalidConfig, "recordDir is not a path");
    }
    out.record_dir = conf["recordDir"].get<std::string>();
  }
  if (conf.contains("gateway")) {
    const auto& v = conf["gateway"];
    auto g = v.is_string() ? ParseIpv4(v.get<std::string>()) : std::nullopt;
    if (!g) return Fail(ErrorCode::kInvalidConfig, "gateway is not IPv4");
    out.gateway = *g;
  }
  if (conf.contains("prevResult")) out.prev_result = conf["prevResult"];
  auto attachments = ParseAttachments(conf);
  if (!attachments) return std::unexpected(attachments.error());
  out.valid_attachments = std::move(*attachments);

  if (command == Command::kStatus) return out;
  if (!conf.contains("ipam") || !conf["ipam"].is_object()) {
    return Fail(ErrorCode::kInvalidConfig, "ipam is missing");
  }
  const auto& ipam = conf["ipam"];
  out.ipam_type = ipam.value("type", std::string());
  if (out.ipam_type != "host-local") {
    return Fail(ErrorCode::kUnsupportedField,
                std::format("ipam.type {} is not supported",
                            ipam.value("type", json()).dump()),
                "f-cni implements host-local itself; use "
                "\"type\": \"host-local\"");
  }
  if (ipam.contains("dataDir")) {
    if (!ipam["dataDir"].is_string()) {
      return Fail(ErrorCode::kInvalidConfig, "ipam.dataDir is not a path");
    }
    out.data_dir = ipam["dataDir"].get<std::string>();
  }
  auto range = ParseRange(ipam);
  if (!range) return std::unexpected(range.error());
  out.range = *range;
  return out;
}

auto ResultJson(const AddResult& r, std::string_view version) -> json {
  json ip{{"address", FormatIpv4(r.address) + "/32"},
          {"gateway", FormatIpv4(r.gateway)},
          {"interface", 1}};
  if (!VersionAtLeast(version, 1, 0, 0)) ip["version"] = "4";
  return json{
      {"cniVersion", std::string(version)},
      {"interfaces",
       json::array({json{{"name", r.host_ifname}, {"mac", r.host_mac}},
                    json{{"name", r.pod_ifname},
                         {"mac", r.pod_mac},
                         {"sandbox", r.sandbox}}})},
      {"ips", json::array({ip})},
      {"routes", json::array({json{{"dst", "0.0.0.0/0"},
                                   {"gw", FormatIpv4(r.gateway)}}})},
      {"dns", json::object()},
  };
}

auto VersionJson() -> json {
  return json{{"cniVersion", std::string(kPluginCniVersion)},
              {"supportedVersions", SupportedVersions()}};
}

auto ErrorJson(const CniError& e, std::string_view version) -> json {
  json out{{"cniVersion", std::string(version)},
           {"code", static_cast<int>(e.code)},
           {"msg", e.msg}};
  if (!e.details.empty()) out["details"] = e.details;
  return out;
}

auto HostVethName(std::string_view container_id, std::string_view ifname)
    -> std::string {
  const auto digest =
      Sha256Hex(std::string(container_id) + "/" + std::string(ifname));
  return "f" + digest.substr(0, 12);
}

}  // namespace f::cni
