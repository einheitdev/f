/// @file plugin.cc
/// @brief The verbs of `f-cni`.

#include "f/cni/plugin.h"

#include <algorithm>
#include <filesystem>
#include <format>
#include <fstream>
#include <set>
#include <system_error>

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

auto StoreFor(const NetConf& conf) -> HostLocalStore {
  return HostLocalStore(fs::path(conf.data_dir) / conf.name, conf.range);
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
  return json{{"containerID", env.container_id},
              {"ifname", env.ifname},
              {"netns", env.netns},
              {"hostInterface", r.host_ifname},
              {"address", FormatIpv4(r.address)},
              {"mac", r.pod_mac},
              {"namespace", arg("K8S_POD_NAMESPACE")},
              {"pod", arg("K8S_POD_NAME")},
              {"podUID", arg("K8S_POD_UID")}};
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

auto Plugin::Add(const Env& env, const NetConf& conf)
    -> std::expected<json, CniError> {
  if (!dp_.NetnsExists(env.netns)) {
    return Fail(ErrorCode::kUnknownContainer,
                std::format("network namespace {} does not exist",
                            env.netns));
  }
  auto store = StoreFor(conf);
  auto addr = store.Allocate(env.container_id, env.ifname);
  if (!addr) return std::unexpected(addr.error());
  const auto host = HostVethName(env.container_id, env.ifname);

  // Undo, newest first. Each step that succeeds pushes its inverse.
  std::vector<std::function<void()>> undo;
  undo.push_back([&] { (void)store.Release(env.container_id, env.ifname); });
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

  auto pod_mac = dp_.ConfigurePod(env.netns, env.ifname,
                                  {*addr, conf.gateway, *host_mac});
  if (!pod_mac) return unwind(ErrorCode::kNetlink, pod_mac.error());
  if (auto r = dp_.AddHostRoute(host, *addr); !r) {
    return unwind(ErrorCode::kNetlink, r.error());
  }

  const json attach{{"ifname", host},
                    {"ident", conf.init_identity},
                    {"zone", conf.zone},
                    {"addrs", json::array({FormatIpv4(*addr)})},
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

  AddResult result{host,  *host_mac,     env.ifname, *pod_mac,
                   env.netns, *addr, conf.gateway};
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
  if (!want) {
    return Fail(ErrorCode::kInvalidConfig,
                "prevResult has no IPv4 address");
  }
  const auto host = HostVethName(env.container_id, env.ifname);
  auto store = StoreFor(conf);
  if (store.Find(env.container_id, env.ifname) != want) {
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
  if (!view->up || view->address != *want) {
    return Fail(ErrorCode::kCheckFailed,
                std::format("{} in the pod is {} with {}, not up with {}",
                            env.ifname, view->up ? "up" : "down",
                            FormatIpv4(view->address), FormatIpv4(*want)));
  }
  if (view->default_gateway != conf.gateway) {
    return Fail(ErrorCode::kCheckFailed,
                std::format("the pod's default route is via {}, not {}",
                            FormatIpv4(view->default_gateway),
                            FormatIpv4(conf.gateway)));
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
    const bool has_addr =
        std::ranges::any_of(addrs, [&](const json& a) {
          return a.is_string() && a.get<std::string>() == FormatIpv4(*want);
        });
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
  for (const auto& f : *freed) {
    const auto host = HostVethName(f.container_id, f.ifname);
    Log(std::format("gc: {} of {}/{} via {}", FormatIpv4(f.address),
                    f.container_id, f.ifname, host));
    (void)fd_(conf.socket, kOpEndpointDetach, json{{"ifname", host}}.dump());
    (void)dp_.DeleteLink(host);
    std::error_code ec;
    fs::remove(RecordPath(conf, host), ec);
  }
  return {};
}

}  // namespace f::cni
