/// @file health_probes.cc
/// @brief f's four declarative health checks.

#include "f/health_probes.h"

#include <arpa/inet.h>
#include <sys/wait.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <zmq.hpp>

#include "f/protocol.h"
#include "f/sysconfig/service_status.h"

namespace f {
namespace {

namespace confd = einheit::cli::confd;
using confd::HealthContext;
using confd::HealthResult;
using confd::HealthVerdict;
using json = nlohmann::json;

auto Trim(std::string s) -> std::string {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' ||
                        s.back() == ' ')) {
    s.pop_back();
  }
  return s;
}

auto Verdict(HealthVerdict v, std::string detail) -> HealthResult {
  HealthResult r;
  r.verdict = v;
  r.detail = std::move(detail);
  return r;
}

auto RunCapture(const std::string& cmd) -> std::string {
  std::string out;
  FILE* p = popen((cmd + " 2>/dev/null").c_str(), "r");
  if (p == nullptr) return out;
  std::array<char, 256> buf{};
  while (std::fgets(buf.data(), buf.size(), p) != nullptr) {
    out += buf.data();
  }
  pclose(p);
  return out;
}

/// A unit name must be a unit name. It is pasted into a shell command
/// below, and a check is a string an operator typed.
auto SafeUnitName(const std::string& s) -> bool {
  if (s.empty() || s.size() > 128) return false;
  for (const char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-' ||
                    c == '_' || c == '@' || c == ':' || c == '\\';
    if (!ok) return false;
  }
  return true;
}

/// An interface name must be an interface name, for the same reason
/// and because it is used to build a path under /sys.
auto SafeIfaceName(const std::string& s) -> bool {
  if (s.empty() || s.size() > 32) return false;
  for (const char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-' ||
                    c == '_';
    if (!ok) return false;
  }
  return true;
}

auto IsAddressLiteral(const std::string& s) -> bool {
  std::array<unsigned char, 16> buf{};
  if (::inet_pton(AF_INET, s.c_str(), buf.data()) == 1) return true;
  return ::inet_pton(AF_INET6, s.c_str(), buf.data()) == 1;
}

auto ReadWholeFile(const std::filesystem::path& p)
    -> std::optional<std::string> {
  std::ifstream in(p);
  if (!in.is_open()) return std::nullopt;
  std::string out;
  std::getline(in, out);
  return Trim(out);
}

// ---------------------------------------------------------------------
// service <unit> active
// ---------------------------------------------------------------------

class ServiceProbe : public confd::Probe {
 public:
  ServiceProbe(HealthProbeDeps deps, std::string unit)
      : deps_(std::move(deps)), unit_(std::move(unit)) {}

  auto Evaluate(const HealthContext&) -> HealthResult override {
    if (!deps_.unit) {
      return Verdict(HealthVerdict::kCouldNotRun,
                     "this box has no way to ask systemd");
    }
    const auto obs = deps_.unit(unit_);
    if (!obs.asked) {
      return Verdict(
          HealthVerdict::kCouldNotRun,
          std::format("systemd could not be asked about {}", unit_));
    }
    // The same classifier `show services` uses. Reading systemd for
    // real rather than restating intent is the whole point: a probe
    // that answered from the model would agree with the model by
    // construction and be evidence about nothing.
    const auto state = sysconfig::ClassifyState(
        obs.active_state, /*expected=*/true, obs.restarts, obs.result,
        obs.load_state);
    const auto word = sysconfig::ServiceStateName(state);
    switch (state) {
      case sysconfig::ServiceState::kRunning:
        return Verdict(HealthVerdict::kHealthy,
                       std::format("{} is {}", unit_, word));
      case sysconfig::ServiceState::kActivating:
        // Not yet, not never. The probe is repeatable and the window is
        // still open, so a unit that is coming up gets to come up.
        return Verdict(HealthVerdict::kNoEvidence,
                       std::format("{} is {}", unit_, word));
      case sysconfig::ServiceState::kRestarting:
      case sysconfig::ServiceState::kFailed:
      case sysconfig::ServiceState::kNotInstalled:
      case sysconfig::ServiceState::kStopped:
      case sysconfig::ServiceState::kUnexpected:
        return Verdict(HealthVerdict::kUnhealthy,
                       std::format("{} is {}{}{}", unit_, word,
                                   obs.result.empty() ||
                                           obs.result == "success"
                                       ? ""
                                       : " — systemd Result=",
                                   obs.result == "success" ? "" : obs.result));
      case sysconfig::ServiceState::kNotConfigured:
      case sysconfig::ServiceState::kUnknown:
        break;
    }
    return Verdict(
        HealthVerdict::kCouldNotRun,
        std::format("systemd reports '{}' for {}, which is not a state "
                    "this box has a word for",
                    Trim(obs.active_state), unit_));
  }

 private:
  HealthProbeDeps deps_;
  std::string unit_;
};

// ---------------------------------------------------------------------
// link <interface> up
// ---------------------------------------------------------------------

class LinkProbe : public confd::Probe {
 public:
  LinkProbe(HealthProbeDeps deps, std::string ifname)
      : deps_(std::move(deps)), ifname_(std::move(ifname)) {}

  auto Evaluate(const HealthContext&) -> HealthResult override {
    if (!deps_.link) {
      return Verdict(HealthVerdict::kCouldNotRun,
                     "this box has no way to read link state");
    }
    const auto obs = deps_.link(ifname_);
    if (!obs.present) {
      // A `.link` rename that has not landed yet produces exactly this,
      // and it resolves on its own inside the window. Calling it a
      // failure would be right about the instant and wrong about the
      // box.
      return Verdict(
          HealthVerdict::kNoEvidence,
          std::format("there is no interface called {} yet — a pending "
                      "rename looks like this",
                      ifname_));
    }
    const auto state = Trim(obs.operstate);
    if (state == "up") {
      return Verdict(HealthVerdict::kHealthy,
                     std::format("{} is up", ifname_));
    }
    if (state == "unknown" || state.empty()) {
      // veth, tun, and anything else whose driver does not implement
      // operstate. Carrier is the only signal left, and when there is
      // no carrier either the honest answer is that this device cannot
      // be asked the question.
      if (obs.carrier.has_value()) {
        return *obs.carrier
                   ? Verdict(HealthVerdict::kHealthy,
                             std::format("{} reports no operational "
                                         "state, and carrier is up",
                                         ifname_))
                   : Verdict(HealthVerdict::kUnhealthy,
                             std::format("{} has no carrier", ifname_));
      }
      return Verdict(
          HealthVerdict::kCouldNotRun,
          std::format("{}'s driver reports neither an operational state "
                      "nor a carrier",
                      ifname_));
    }
    if (state == "dormant" || state == "testing") {
      return Verdict(HealthVerdict::kNoEvidence,
                     std::format("{} is {}", ifname_, state));
    }
    return Verdict(HealthVerdict::kUnhealthy,
                   std::format("{} is {}", ifname_, state));
  }

 private:
  HealthProbeDeps deps_;
  std::string ifname_;
};

// ---------------------------------------------------------------------
// ping <address>
// ---------------------------------------------------------------------

class PingProbe : public confd::Probe {
 public:
  PingProbe(HealthProbeDeps deps, std::string address)
      : deps_(std::move(deps)), address_(std::move(address)) {}

  auto Evaluate(const HealthContext& ctx) -> HealthResult override {
    if (!deps_.run) {
      return Verdict(HealthVerdict::kCouldNotRun,
                     "this box has no way to run ping");
    }
    // One packet, and a wait that cannot outlive the evaluation.
    auto wait_s = ctx.timeout.count() / 1000;
    if (wait_s < 1) wait_s = 1;
    if (wait_s > 5) wait_s = 5;
    HealthContext inner = ctx;
    auto res = deps_.run({"/bin/ping", "-n", "-q", "-c", "1", "-W",
                          std::to_string(wait_s), address_},
                         inner);
    if (res.verdict == HealthVerdict::kHealthy) {
      return Verdict(HealthVerdict::kHealthy,
                     std::format("{} answered", address_));
    }
    if (res.verdict == HealthVerdict::kCouldNotRun) {
      return Verdict(HealthVerdict::kCouldNotRun,
                     std::format("could not run ping: {}", res.detail));
    }
    // Everything else — no reply, a timeout, ping itself killed — is
    // NO EVIDENCE, never a failure. The commit under test is a firewall
    // policy, and a policy that has just started correctly dropping
    // ICMP produces this exact result. Rolling back on it would mean
    // the box reverts good configurations, which is worse than having
    // no health check at all.
    return Verdict(
        HealthVerdict::kNoEvidence,
        std::format("no answer from {} ({}) — this proves nothing on "
                    "its own: the policy you just committed may be "
                    "filtering ICMP correctly",
                    address_, res.detail));
  }

 private:
  HealthProbeDeps deps_;
  std::string address_;
};

// ---------------------------------------------------------------------
// counter <name> increasing
// ---------------------------------------------------------------------

class CounterProbe : public confd::Probe {
 public:
  CounterProbe(HealthProbeDeps deps, std::string name)
      : deps_(std::move(deps)), name_(std::move(name)) {}

  auto Evaluate(const HealthContext&) -> HealthResult override {
    if (!deps_.counters) {
      return Verdict(HealthVerdict::kCouldNotRun,
                     "this box has no way to ask fd for counters");
    }
    auto zones = deps_.counters();
    if (!zones) {
      return Verdict(
          HealthVerdict::kCouldNotRun,
          "fd could not be asked for the loaded policy's counters");
    }
    const auto q = FindCounter(*zones, name_);
    if (q.verdict == CounterLookup::kCannotTell) {
      // "I did not find it" is not "it is not there" — one zone's
      // table was unreadable, so the absence is not established.
      return Verdict(
          HealthVerdict::kCouldNotRun,
          std::format("no counter called {} in what could be read, and "
                      "at least one zone's table could not be read",
                      name_));
    }
    if (q.verdict == CounterLookup::kNoSuchName) {
      // Every table was read and none of them names it. This is a fact
      // about the policy that was just committed, and it is a fault:
      // the check can never pass, so say so rather than let the
      // operator watch a silent five-minute countdown.
      return Verdict(
          HealthVerdict::kUnhealthy,
          std::format("the policy on this box declares no counter "
                      "called {} — this check can never pass",
                      name_));
    }

    std::uint64_t total = 0;
    bool any_read = false;
    for (const auto& z : q.zones) {
      for (const auto& c : z.counters) {
        if (c.name != name_) continue;
        if (!c.read) continue;
        any_read = true;
        total += c.packets;
      }
    }
    if (!any_read) {
      // A slot that could not be read is never counted as zero. That
      // is what `show counters` refuses to do and this must refuse it
      // too, or an unreadable map becomes a counter that never moves.
      return Verdict(
          HealthVerdict::kCouldNotRun,
          std::format("{} is declared, and no slot holding it could be "
                      "read",
                      name_));
    }

    if (!baseline_.has_value()) {
      baseline_ = total;
      return Verdict(
          HealthVerdict::kNoEvidence,
          std::format("{} reads {}; watching for it to move", name_,
                      total));
    }
    if (total > *baseline_) {
      return Verdict(HealthVerdict::kHealthy,
                     std::format("{} moved {} -> {} (+{} packets)",
                                 name_, *baseline_, total,
                                 total - *baseline_));
    }
    if (total < *baseline_) {
      // The counter map lives for as long as the policy does, so a
      // reload restarts it at zero. That is a re-baseline, not a
      // fault — treating a smaller number as a fault would make every
      // `reload firewall` inside a confirm window look like a broken
      // box.
      const auto was = *baseline_;
      baseline_ = total;
      return Verdict(
          HealthVerdict::kNoEvidence,
          std::format("{} went backwards ({} -> {}); the policy was "
                      "reloaded and its counters are policy-lifetime, "
                      "so this is a new baseline",
                      name_, was, total));
    }
    return Verdict(
        HealthVerdict::kNoEvidence,
        std::format("{} has not moved from {} — a quiet link is not a "
                    "failed one, so this is not a verdict; still "
                    "watching",
                    name_, total));
  }

 private:
  HealthProbeDeps deps_;
  std::string name_;
  std::optional<std::uint64_t> baseline_;
};

/// Ask fd one opcode and parse the JSON it answers with.
auto AskFd(const std::string& socket, Cmd cmd) -> std::optional<json> {
  try {
    zmq::context_t ctx(1);
    zmq::socket_t sock(ctx, zmq::socket_type::req);
    sock.set(zmq::sockopt::linger, 0);
    sock.set(zmq::sockopt::rcvtimeo, 2000);
    sock.set(zmq::sockopt::sndtimeo, 2000);
    sock.connect(socket);
    const char b = static_cast<char>(static_cast<std::uint8_t>(cmd));
    zmq::message_t req(1);
    std::memcpy(req.data(), &b, 1);
    if (!sock.send(req, zmq::send_flags::none)) return std::nullopt;
    zmq::message_t reply;
    if (!sock.recv(reply, zmq::recv_flags::none)) return std::nullopt;
    auto body = json::parse(std::string(
        static_cast<char*>(reply.data()), reply.size()));
    if (body.is_object() && body.contains("error")) return std::nullopt;
    return body;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

}  // namespace

auto DefaultHealthProbeDeps(const std::string& fd_socket)
    -> HealthProbeDeps {
  HealthProbeDeps d;
  d.unit = [](const std::string& unit) -> UnitObservation {
    UnitObservation obs;
    if (!SafeUnitName(unit)) return obs;
    obs.active_state =
        Trim(RunCapture("systemctl is-active " + unit));
    if (obs.active_state.empty()) return obs;
    obs.asked = true;
    obs.result = Trim(RunCapture(
        "systemctl show " + unit + " -p Result --value"));
    obs.load_state = Trim(RunCapture(
        "systemctl show " + unit + " -p LoadState --value"));
    const auto restarts = Trim(RunCapture(
        "systemctl show " + unit + " -p NRestarts --value"));
    if (!restarts.empty()) {
      char* end = nullptr;
      const long v = std::strtol(restarts.c_str(), &end, 10);
      if (end != restarts.c_str() && *end == '\0') {
        obs.restarts = static_cast<int>(v);
      }
    }
    return obs;
  };
  d.link = [](const std::string& ifname) -> LinkObservation {
    LinkObservation obs;
    if (!SafeIfaceName(ifname)) return obs;
    const std::filesystem::path base =
        std::filesystem::path("/sys/class/net") / ifname;
    std::error_code ec;
    if (!std::filesystem::exists(base, ec)) return obs;
    obs.present = true;
    if (auto s = ReadWholeFile(base / "operstate")) obs.operstate = *s;
    if (auto c = ReadWholeFile(base / "carrier")) {
      if (*c == "1") obs.carrier = true;
      if (*c == "0") obs.carrier = false;
    }
    return obs;
  };
  d.counters = [fd_socket]()
      -> std::optional<std::vector<ZoneCounters>> {
    auto body = AskFd(fd_socket, Cmd::kGetFwlCounters);
    if (!body) return std::nullopt;
    try {
      return ZoneCountersFromJson(*body);
    } catch (const std::exception&) {
      return std::nullopt;
    }
  };
  d.run = [](const std::vector<std::string>& argv,
             const einheit::cli::confd::HealthContext& ctx) {
    return einheit::cli::confd::RunScriptCheck(argv, ctx);
  };
  return d;
}

auto MakeServiceProbe(HealthProbeDeps deps, std::string unit)
    -> std::unique_ptr<confd::Probe> {
  if (!SafeUnitName(unit)) return nullptr;
  return std::make_unique<ServiceProbe>(std::move(deps),
                                        std::move(unit));
}

auto MakeLinkProbe(HealthProbeDeps deps, std::string ifname)
    -> std::unique_ptr<confd::Probe> {
  if (!SafeIfaceName(ifname)) return nullptr;
  return std::make_unique<LinkProbe>(std::move(deps),
                                     std::move(ifname));
}

auto MakePingProbe(HealthProbeDeps deps, const std::string& address)
    -> std::unique_ptr<confd::Probe> {
  if (!IsAddressLiteral(address)) return nullptr;
  return std::make_unique<PingProbe>(std::move(deps), address);
}

auto MakeCounterProbe(HealthProbeDeps deps, std::string name)
    -> std::unique_ptr<confd::Probe> {
  if (name.empty() || name.size() > 128) return nullptr;
  return std::make_unique<CounterProbe>(std::move(deps),
                                        std::move(name));
}

auto RegisterHealthProbes(confd::HealthRegistry* registry,
                          HealthProbeDeps deps) -> void {
  if (registry == nullptr) return;

  confd::ProbeSpec service;
  service.kind = "service";
  service.grammar = {"<unit>", "active"};
  service.help =
      "systemd's own answer for a unit, through the classifier `show "
      "services` uses";
  registry->Register(service, [deps](const std::vector<std::string>& a) {
    return MakeServiceProbe(deps, a[0]);
  });

  confd::ProbeSpec link;
  link.kind = "link";
  link.grammar = {"<interface>", "up"};
  link.help = "the kernel's operational state for one interface";
  registry->Register(link, [deps](const std::vector<std::string>& a) {
    return MakeLinkProbe(deps, a[0]);
  });

  confd::ProbeSpec ping;
  ping.kind = "ping";
  ping.grammar = {"<address>"};
  ping.help =
      "one ICMP echo from this box (an ACTIVE probe: the policy you "
      "just committed may be filtering it correctly, so no answer is "
      "never read as a failure)";
  registry->Register(ping, [deps](const std::vector<std::string>& a) {
    return MakePingProbe(deps, a[0]);
  });

  confd::ProbeSpec counter;
  counter.kind = "counter";
  counter.grammar = {"<name>", "increasing"};
  counter.help =
      "a `count <name>` statement in the loaded policy, watched for "
      "movement — passive evidence from traffic that was happening "
      "anyway";
  registry->Register(counter, [deps](const std::vector<std::string>& a) {
    return MakeCounterProbe(deps, a[0]);
  });
}

}  // namespace f
