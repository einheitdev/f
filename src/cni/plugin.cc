/// @file plugin.cc
/// @brief The verbs of `f-cni`.

#include "f/cni/plugin.h"

#include <algorithm>
#include <array>
#include <filesystem>
#include <format>
#include <fstream>
#include <set>
#include <system_error>
#include <utility>

#include "f/cni/ipam.h"
#include "f/cni/zmtp.h"

namespace f::cni {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

/// Long enough for a reload's verifier pass to finish in front of us.
constexpr int kFdTimeoutMs = 15000;

auto Fail(ErrorCode code, std::string msg, std::string details = "")
    -> std::unexpected<CniError> {
  return std::unexpected(
      CniError{code, std::move(msg), std::move(details)});
}

/// The IPv4 store. An IPv6-only node still has one, over an empty
/// range, so DEL and GC free an IPv4 address an earlier configuration
/// gave out; nothing is ever allocated from it.
auto StoreFor(const NetConf& conf) -> HostLocalStore {
  return HostLocalStore(fs::path(conf.data_dir) / conf.name,
                        conf.range.value_or(Range{}));
}

/// The IPv6 store, beside the IPv4 one in the same directory. A node
/// with no IPv6 range still has one, over an empty range, so DEL and GC
/// free an IPv6 address a dual-stack configuration gave out before the
/// node lost its IPv6 range.
auto StoreFor6(const NetConf& conf) -> HostLocalStore6 {
  return HostLocalStore6(fs::path(conf.data_dir) / conf.name,
                         conf.range6.value_or(Range6{}));
}

auto RecordPath(const NetConf& conf, const std::string& host) -> fs::path {
  return fs::path(conf.record_dir) / (host + ".json");
}

/// tmp + rename, so the agent never reads half a record.
auto WriteRecord(const fs::path& path, const json& body) -> bool {
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  if (ec) return false;
  const auto tmp = path.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) return false;
    out << body.dump() << "\n";
    if (!out) return false;
  }
  fs::rename(tmp, path, ec);
  return !ec;
}

/// The first IPv6 address of a prevResult, if it has one.
auto PrevAddress6(const json& prev) -> std::optional<Ipv6> {
  if (!prev.is_object() || !prev.contains("ips") || !prev["ips"].is_array()) {
    return std::nullopt;
  }
  for (const auto& ip : prev["ips"]) {
    if (!ip.is_object() || !ip.value("address", json()).is_string()) continue;
    const auto text = ip["address"].get<std::string>();
    if (text.find(':') == std::string::npos) continue;
    return ParseIpv6(text.substr(0, text.find('/')));
  }
  return std::nullopt;
}

/// The first IPv4 address of a prevResult.
auto PrevAddress(const json& prev) -> std::optional<Ipv4> {
  if (!prev.is_object() || !prev.contains("ips") || !prev["ips"].is_array()) {
    return std::nullopt;
  }
  for (const auto& ip : prev["ips"]) {
    if (!ip.is_object() || !ip.value("address", json()).is_string()) continue;
    const auto cidr = ParseCidr4(ip["address"].get<std::string>());
    if (!cidr) continue;
    // ParseCidr4 cleared the host bits of a /32, which are none.
    const auto text = ip["address"].get<std::string>();
    return ParseIpv4(text.substr(0, text.find('/')));
  }
  return std::nullopt;
}

}  // namespace

auto ZmtpFdCall() -> FdCall {
  return [](const std::string& socket, uint8_t op,
            const std::string& payload) -> FdReply {
    std::string request(1, static_cast<char>(op));
    request += payload;
    auto reply = ZmtpRequest(socket, request, kFdTimeoutMs);
    if (!reply) return FdReply{false, json(), reply.error().message};
    auto body = json::parse(*reply, nullptr, false);
    if (body.is_discarded()) {
      return FdReply{true, json(), "fd's reply is not JSON"};
    }
    return FdReply{true, std::move(body), ""};
  };
}

auto RecordJson(const Env& env, const AddResult& r) -> json {
  auto arg = [&](const char* k) {
    auto it = env.args.find(k);
    return it == env.args.end() ? std::string() : it->second;
  };
  json out{{"containerID", env.container_id},
           {"ifname", env.ifname},
           {"netns", env.netns},
           {"hostInterface", r.host_ifname},
           {"mac", r.pod_mac},
           {"namespace", arg("K8S_POD_NAMESPACE")},
           {"pod", arg("K8S_POD_NAME")},
           {"podUID", arg("K8S_POD_UID")}};
  // An IPv6-only pod's record has `address6` alone.
  if (r.address) out["address"] = FormatIpv4(*r.address);
  if (r.address6) out["address6"] = FormatIpv6(*r.address6);
  return out;
}

Plugin::Plugin(Dataplane& dataplane, FdCall fd)
    : dp_(dataplane), fd_(std::move(fd)) {}

auto Plugin::Log(std::string line) -> void {
  log_ += "f-cni: " + line + "\n";
}

auto Plugin::Run(const Getenv& getenv, std::string_view stdin_text)
    -> Outcome {
  log_.clear();
  // The version an error is reported in: the configuration's, when it
  // can be read at all.
  std::string version(kPluginCniVersion);
  if (auto v = json::parse(stdin_text, nullptr, false);
      v.is_object() && v.value("cniVersion", json()).is_string()) {
    const auto want = v["cniVersion"].get<std::string>();
    if (std::ranges::find(SupportedVersions(), want) !=
        SupportedVersions().end()) {
      version = want;
    }
  }
  auto fail = [&](const CniError& e) {
    return Outcome{ErrorJson(e, version).dump() + "\n", log_, 1};
  };

  auto env = ParseEnv(getenv);
  if (!env) return fail(env.error());
  if (env->command == Command::kVersion) {
    return Outcome{VersionJson().dump() + "\n", "", 0};
  }
  auto conf = ParseNetConf(stdin_text, env->command);
  if (!conf) return fail(conf.error());
  version = conf->cni_version;

  switch (env->command) {
    case Command::kAdd: {
      auto r = Add(*env, *conf);
      if (!r) return fail(r.error());
      return Outcome{r->dump() + "\n", log_, 0};
    }
    case Command::kDel: {
      auto r = Del(*env, *conf);
      if (!r) return fail(r.error());
      return Outcome{"", log_, 0};
    }
    case Command::kCheck: {
      auto r = Check(*env, *conf);
      if (!r) return fail(r.error());
      return Outcome{"", log_, 0};
    }
    case Command::kStatus: {
      auto r = Status(*conf);
      if (!r) return fail(r.error());
      return Outcome{"", log_, 0};
    }
    case Command::kGc: {
      auto r = Gc(*conf);
      if (!r) return fail(r.error());
      return Outcome{"", log_, 0};
    }
    case Command::kVersion:
      break;
  }
  return Outcome{VersionJson().dump() + "\n", "", 0};
}

auto Plugin::DisableVethIpv6(const Env& env, const std::string& host)
    -> void {
  // The kernel would give both ends a link-local address once the pair
  // has a carrier, and each would announce it (duplicate-address
  // detection, MLD reports, a router solicitation) into a pod whose
  // IPv4-only policy drops them as noise. Before ConfigurePod brings
  // the pod's end up, so the pair has never had a carrier.
  const std::array<std::pair<std::string, std::string>, 2> ends{
      {{env.netns, env.ifname}, {"", host}}};
  for (const auto& [netns, ifname] : ends) {
    const auto where =
        netns.empty() ? ifname : std::format("{} {}", netns, ifname);
    auto r = dp_.DisableIpv6(netns, ifname);
    if (!r) {
      Log(std::format("could not turn IPv6 off on {}: {}", where,
                      r.error()));
    } else if (!*r) {
      Log("IPv6 is disabled on this node; nothing to turn off");
      return;
    }
  }
}

auto Plugin::Add(const Env& env, const NetConf& conf)
    -> std::expected<json, CniError> {
  if (!dp_.NetnsExists(env.netns)) {
    return Fail(ErrorCode::kUnknownContainer,
                std::format("network namespace {} does not exist",
                            env.netns));
  }
  const auto host = HostVethName(env.container_id, env.ifname);
  // Undo, newest first. Each step that succeeds pushes its inverse.
  std::vector<std::function<void()>> undo;
  auto store = StoreFor(conf);
  std::optional<Ipv4> addr;
  if (conf.range) {
    auto a4 = store.Allocate(env.container_id, env.ifname);
    if (!a4) return std::unexpected(a4.error());
    addr = *a4;
    undo.push_back([&] { (void)store.Release(env.container_id, env.ifname); });
  }
  // A dual-stack or IPv6-only node: an IPv6 address, from the IPv6
  // range set.
  auto store6 = StoreFor6(conf);
  std::optional<Ipv6> addr6;
  if (conf.range6) {
    auto a6 = store6.Allocate(env.container_id, env.ifname);
    if (!a6) {
      for (auto it = undo.rbegin(); it != undo.rend(); ++it) (*it)();
      return std::unexpected(a6.error());
    }
    addr6 = *a6;
    undo.push_back(
        [&] { (void)store6.Release(env.container_id, env.ifname); });
  }
  auto unwind = [&](ErrorCode code, std::string msg, std::string details = "")
      -> std::unexpected<CniError> {
    for (auto it = undo.rbegin(); it != undo.rend(); ++it) (*it)();
    return Fail(code, std::move(msg), std::move(details));
  };

  // A veth of this name is an earlier ADD of the same container that
  // did not finish; it is replaced, not reused, so this ADD starts from
  // a known state.
  if (dp_.LinkExists(host)) {
    Log(std::format("replacing {} left by an earlier ADD", host));
    if (auto d = dp_.DeleteLink(host); !d) {
      return unwind(ErrorCode::kNetlink, d.error());
    }
  }
  auto host_mac =
      dp_.CreateVeth({host, env.ifname, env.netns, conf.mtu});
  if (!host_mac) return unwind(ErrorCode::kNetlink, host_mac.error());
  undo.push_back([&] { (void)dp_.DeleteLink(host); });
  if (!addr6) DisableVethIpv6(env, host);

  auto pod_mac = dp_.ConfigurePod(
      env.netns, env.ifname,
      {addr, conf.gateway, *host_mac, addr6, conf.gateway6});
  if (!pod_mac) return unwind(ErrorCode::kNetlink, pod_mac.error());
  if (addr) {
    if (auto r = dp_.AddHostRoute(host, *addr); !r) {
      return unwind(ErrorCode::kNetlink, r.error());
    }
  }
  if (addr6) {
    if (auto r = dp_.AddHostRoute6(host, *addr6, *pod_mac); !r) {
      return unwind(ErrorCode::kNetlink, r.error());
    }
  }

  // Every address in one attach: the source check admits each, and
  // delivery finds the pod by either.
  json addrs = json::array();
  if (addr) addrs.push_back(FormatIpv4(*addr));
  if (addr6) addrs.push_back(FormatIpv6(*addr6));
  const json attach{{"ifname", host},
                    {"ident", conf.init_identity},
                    {"zone", conf.zone},
                    {"addrs", addrs},
                    {"mac", *pod_mac}};
  const auto reply = fd_(conf.socket, kOpEndpointAttach, attach.dump());
  if (!reply.reached) {
    return unwind(ErrorCode::kTryAgainLater,
                  std::format("fd is not answering on {}", conf.socket),
                  reply.error);
  }
  if (!reply.body.is_object() || reply.body.contains("error")) {
    const auto why = reply.body.is_object() &&
                             reply.body["error"].is_string()
                         ? reply.body["error"].get<std::string>()
                         : reply.error;
    return unwind(ErrorCode::kDatapathRefused,
                  std::format("fd refused to attach {}", host), why);
  }

  AddResult result{host,      *host_mac, env.ifname,   *pod_mac,
                   env.netns, addr,      conf.gateway, addr6,
                   conf.gateway6};
  // The agent relabels from this record. A record that cannot be
  // written leaves the pod on `init` until the agent finds it through
  // `fd`'s endpoint list and the API's pod IP, so it is a warning and
  // not a failed ADD.
  if (!WriteRecord(RecordPath(conf, host), RecordJson(env, result))) {
    Log(std::format("could not write {}", RecordPath(conf, host).string()));
  }
  return ResultJson(result, conf.cni_version);
}

auto Plugin::Del(const Env& env, const NetConf& conf)
    -> std::expected<void, CniError> {
  const auto host = HostVethName(env.container_id, env.ifname);
  const auto reply =
      fd_(conf.socket, kOpEndpointDetach, json{{"ifname", host}}.dump());
  if (!reply.reached) {
    Log(std::format("fd did not answer the detach of {} ({}); deleting "
                    "the veth takes its programs with it",
                    host, reply.error));
  } else if (reply.body.is_object() && reply.body.contains("error")) {
    Log(std::format("fd: {}", reply.body["error"].dump()));
  }
  auto deleted = dp_.DeleteLink(host);
  if (!deleted) return Fail(ErrorCode::kNetlink, deleted.error());
  auto store = StoreFor(conf);
  auto released = store.Release(env.container_id, env.ifname);
  if (!released) return std::unexpected(released.error());
  auto store6 = StoreFor6(conf);
  auto released6 = store6.Release(env.container_id, env.ifname);
  if (!released6) return std::unexpected(released6.error());
  std::error_code ec;
  fs::remove(RecordPath(conf, host), ec);
  return {};
}

auto Plugin::Check(const Env& env, const NetConf& conf)
    -> std::expected<void, CniError> {
  if (conf.prev_result.is_null()) {
    return Fail(ErrorCode::kInvalidConfig, "CHECK needs a prevResult");
  }
  const auto want = PrevAddress(conf.prev_result);
  const auto want6 = PrevAddress6(conf.prev_result);
  // An IPv6-only node's prevResult has no IPv4 address to read back.
  if (!want && (conf.range || !want6)) {
    return Fail(ErrorCode::kInvalidConfig,
                "prevResult has no IPv4 address");
  }
  const auto host = HostVethName(env.container_id, env.ifname);
  if (want && StoreFor(conf).Find(env.container_id, env.ifname) != want) {
    return Fail(ErrorCode::kCheckFailed,
                std::format("{} is not allocated to this container",
                            FormatIpv4(*want)));
  }
  if (!dp_.LinkExists(host)) {
    return Fail(ErrorCode::kCheckFailed,
                std::format("the node side of the veth, {}, is gone", host));
  }
  auto view = dp_.InspectPod(env.netns, env.ifname);
  if (!view) return Fail(ErrorCode::kCheckFailed, view.error());
  if (!view->up) {
    return Fail(ErrorCode::kCheckFailed,
                std::format("{} in the pod is down", env.ifname));
  }
  if (want) {
    if (view->address != *want) {
      return Fail(ErrorCode::kCheckFailed,
                  std::format("{} in the pod is up with {}, not {}",
                              env.ifname, FormatIpv4(view->address),
                              FormatIpv4(*want)));
    }
    if (view->default_gateway != conf.gateway) {
      return Fail(ErrorCode::kCheckFailed,
                  std::format("the pod's default route is via {}, not {}",
                              FormatIpv4(view->default_gateway),
                              FormatIpv4(conf.gateway)));
    }
  }
  if (want6) {
    if (StoreFor6(conf).Find(env.container_id, env.ifname) != want6) {
      return Fail(ErrorCode::kCheckFailed,
                  std::format("{} is not allocated to this container",
                              FormatIpv6(*want6)));
    }
    if (std::ranges::find(view->addresses6, *want6) ==
        view->addresses6.end()) {
      return Fail(ErrorCode::kCheckFailed,
                  std::format("{} in the pod does not have {}", env.ifname,
                              FormatIpv6(*want6)));
    }
    if (view->default_gateway6 != conf.gateway6) {
      return Fail(ErrorCode::kCheckFailed,
                  std::format("the pod's IPv6 default route is via {}, "
                              "not {}",
                              view->default_gateway6
                                  ? FormatIpv6(*view->default_gateway6)
                                  : std::string("nothing"),
                              FormatIpv6(conf.gateway6)));
    }
  }
  const auto reply = fd_(conf.socket, kOpEndpointList, "");
  if (!reply.reached) {
    return Fail(ErrorCode::kTryAgainLater,
                std::format("fd is not answering on {}", conf.socket),
                reply.error);
  }
  const auto rows = reply.body.is_object()
                        ? reply.body.value("endpoints", json::array())
                        : json::array();
  for (const auto& row : rows) {
    if (row.value("endpoint", std::string()) != host) continue;
    const auto addrs = row.value("addrs", json::array());
    auto holds = [&](const std::string& text) {
      return std::ranges::any_of(addrs, [&](const json& a) {
        return a.is_string() && a.get<std::string>() == text;
      });
    };
    const bool has_addr = (!want || holds(FormatIpv4(*want))) &&
                          (!want6 || holds(FormatIpv6(*want6)));
    if (!row.value("present", false) || !has_addr) {
      return Fail(ErrorCode::kCheckFailed,
                  std::format("fd has {} but not as this pod's endpoint",
                              host),
                  row.dump());
    }
    return {};
  }
  return Fail(ErrorCode::kCheckFailed,
              std::format("fd has no endpoint {}", host));
}

auto Plugin::Status(const NetConf& conf) -> std::expected<void, CniError> {
  const auto reply = fd_(conf.socket, kOpEndpointList, "");
  if (!reply.reached) {
    return Fail(ErrorCode::kNotAvailable,
                std::format("fd is not answering on {}", conf.socket),
                reply.error);
  }
  const auto zones = reply.body.is_object()
                         ? reply.body.value("zones", json::array())
                         : json::array();
  const bool have = std::ranges::any_of(zones, [&](const json& z) {
    return z.is_string() && z.get<std::string>() == conf.zone;
  });
  if (!have) {
    return Fail(ErrorCode::kNotAvailable,
                std::format("fd's running policy has no endpoints zone {}",
                            conf.zone),
                "the agent has not loaded the cluster policy yet");
  }
  return {};
}

auto Plugin::Gc(const NetConf& conf) -> std::expected<void, CniError> {
  const std::set<Attachment> keep(conf.valid_attachments.begin(),
                                  conf.valid_attachments.end());
  auto store = StoreFor(conf);
  auto freed = store.ReleaseAllExcept(keep);
  if (!freed) return std::unexpected(freed.error());
  auto store6 = StoreFor6(conf);
  auto freed6 = store6.ReleaseAllExcept(keep);
  if (!freed6) return std::unexpected(freed6.error());
  // Each attachment once, whichever families it held.
  std::set<Attachment> gone;
  for (const auto& f : *freed) {
    Log(std::format("gc: {} of {}/{}", FormatIpv4(f.address),
                    f.container_id, f.ifname));
    gone.insert({f.container_id, f.ifname});
  }
  for (const auto& f : *freed6) {
    Log(std::format("gc: {} of {}/{}", FormatIpv6(f.address),
                    f.container_id, f.ifname));
    gone.insert({f.container_id, f.ifname});
  }
  for (const auto& a : gone) {
    const auto host = HostVethName(a.container_id, a.ifname);
    (void)fd_(conf.socket, kOpEndpointDetach, json{{"ifname", host}}.dump());
    (void)dp_.DeleteLink(host);
    std::error_code ec;
    fs::remove(RecordPath(conf, host), ec);
  }
  return {};
}

}  // namespace f::cni
