/// @file service_module.cc
/// @brief The standard service modules and the touched-only change
///     engine every one of them goes through.

#include "f/sysconfig/service_module.h"

#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "f/sysconfig/chrony.h"
#include "f/sysconfig/rsyslog.h"

namespace f::sysconfig {
namespace {

auto RunCapture(const std::string& cmd)
    -> std::pair<int, std::string> {
  std::string out;
  FILE* p = popen((cmd + " 2>&1").c_str(), "r");
  if (p == nullptr) return {-1, "popen failed"};
  std::array<char, 512> buf{};
  while (std::fgets(buf.data(), buf.size(), p) != nullptr) {
    out += buf.data();
  }
  int rc = pclose(p);
  if (rc == -1) return {-1, out};
  return {WIFEXITED(rc) ? WEXITSTATUS(rc) : -1, out};
}

auto ReadFile(const std::string& path) -> std::optional<std::string> {
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto Find(const std::vector<ServiceModule>& modules,
          const std::string& name) -> const ServiceModule* {
  for (const auto& m : modules) {
    if (m.name == name) return &m;
  }
  return nullptr;
}

}  // namespace

auto CheckWithRsyslog(const std::string& content,
                      const std::string& rsyslogd_path)
    -> std::expected<std::string, Error<BackendError>> {
  std::error_code ec;
  if (!std::filesystem::exists(rsyslogd_path, ec)) {
    return MakeError(
        BackendError::kToolMissing,
        std::format("rsyslogd not found at {}", rsyslogd_path));
  }
  auto tmp = std::filesystem::temp_directory_path() /
             std::format("f-rsyslog-check-{}.conf", ::getpid());
  {
    std::ofstream out(tmp);
    if (!out) {
      return MakeError(BackendError::kWriteFailed,
                       std::format("cannot write {}", tmp.string()));
    }
    out << content;
  }
  // -N1: parse the configuration and exit, binding and forwarding
  // nothing. The fragment is checked alone, which is the part f wrote.
  auto [rc, output] = RunCapture(
      std::format("{} -N1 -f {}", rsyslogd_path, tmp.string()));
  std::filesystem::remove(tmp, ec);
  if (rc != 0) {
    return MakeError(
        BackendError::kToolRejected,
        std::format("rsyslogd rejected the generated config: {}",
                    output));
  }
  return output;
}

auto ServiceModuleUnit(const std::string& name)
    -> std::optional<std::string> {
  static const std::pair<const char*, const char*> kUnits[] = {
      {"dnsmasq", "f-dnsmasq.service"},
      {"chrony", "f-chrony.service"},
      {"rsyslog", "rsyslog.service"},
      {"ssh", "ssh.service"},
  };
  for (const auto& [short_name, unit] : kUnits) {
    if (name == short_name || name == unit) return std::string(unit);
  }
  return std::nullopt;
}

auto StandardModules(const ModulePaths& paths)
    -> std::vector<ServiceModule> {
  std::vector<ServiceModule> out;

  ServiceModule dnsmasq;
  dnsmasq.name = "dnsmasq";
  dnsmasq.unit = "f-dnsmasq.service";
  dnsmasq.artifact = paths.dnsmasq_conf;
  dnsmasq.render = [](const SystemConfig& cfg) {
    auto plan = PlanDnsmasq(cfg);
    return ModuleRender{plan.needed, plan.needed, plan.content};
  };
  dnsmasq.check = [bin = paths.dnsmasq_path](const std::string& text) {
    return CheckWithDnsmasq(text, bin);
  };
  out.push_back(std::move(dnsmasq));

  ServiceModule chrony;
  chrony.name = "chrony";
  chrony.unit = "f-chrony.service";
  chrony.artifact = paths.chrony_conf;
  chrony.render = [](const SystemConfig& cfg) {
    auto plan = PlanChrony(cfg);
    return ModuleRender{plan.needed, plan.needed, plan.content};
  };
  chrony.check = [bin = paths.chronyd_path,
                  near = paths.chrony_conf](const std::string& text) {
    return CheckWithChrony(text, bin, near);
  };
  out.push_back(std::move(chrony));

  ServiceModule rsyslog;
  rsyslog.name = "rsyslog";
  rsyslog.unit = "rsyslog.service";
  rsyslog.owns_unit = false;
  rsyslog.artifact = paths.rsyslog_conf;
  rsyslog.remove_when_unused = true;
  rsyslog.render = [](const SystemConfig& cfg) {
    auto plan = PlanRsyslog(cfg);
    return ModuleRender{plan.needed, plan.needed, plan.content};
  };
  rsyslog.check = [bin = paths.rsyslogd_path](const std::string& text) {
    return CheckWithRsyslog(text, bin);
  };
  out.push_back(std::move(rsyslog));

  return out;
}

auto PlanModuleChanges(const std::vector<ServiceModule>& modules,
                       const SystemConfig* prior,
                       const SystemConfig& next, bool touch_all)
    -> std::vector<ModuleChange> {
  std::vector<ModuleChange> out;
  for (const auto& m : modules) {
    ModuleChange c;
    c.name = m.name;
    c.unit = m.unit;
    c.owns_unit = m.owns_unit;
    c.artifact = m.artifact;
    c.next = m.render(next);

    std::error_code ec;
    const bool on_disk = std::filesystem::exists(m.artifact, ec);
    if (c.next.has_artifact) {
      c.drift = CheckArtifactDrift(m.artifact, c.next.content);
    } else {
      c.drift = on_disk ? DriftKind::kStale : DriftKind::kNone;
    }

    if (prior == nullptr) {
      c.touched = true;
      c.why = "there is no running configuration to compare with";
      c.was_wanted = false;
      out.push_back(std::move(c));
      continue;
    }
    const auto before = m.render(*prior);
    c.was_wanted = before.wanted;

    if (touch_all) {
      c.touched = true;
      c.why = "every service is checked on a forced apply";
    } else if (before.wanted != c.next.wanted ||
               before.has_artifact != c.next.has_artifact ||
               before.content != c.next.content) {
      c.touched = true;
      c.why = "its configuration changed";
    } else if (c.next.has_artifact && c.drift == DriftKind::kAbsent) {
      c.touched = true;
      c.why = "its generated file is missing";
    } else if (c.drift == DriftKind::kStale &&
               (c.next.has_artifact ? true : m.remove_when_unused) &&
               ArtifactIsGenerated(m.artifact)) {
      // f wrote it, from a document or a version of f that is not this
      // one: bringing it up to date is a change to this service.
      c.touched = true;
      c.why = c.next.has_artifact
                  ? "its generated file is out of date"
                  : "a generated file is left from an earlier "
                    "configuration";
    }
    out.push_back(std::move(c));
  }
  return out;
}

auto CheckModuleChanges(const std::vector<ServiceModule>& modules,
                        const std::vector<ModuleChange>& changes,
                        bool force, std::vector<std::string>* notes)
    -> std::expected<void, ModuleRefusal> {
  for (const auto& c : changes) {
    if (!c.touched) continue;
    const auto* m = Find(modules, c.name);
    if (m == nullptr) continue;
    std::error_code ec;
    const bool on_disk = std::filesystem::exists(c.artifact, ec);

    if (!c.next.has_artifact) {
      // Nothing to write. A file still there is removed only when the
      // module says so, and only when f wrote it: deleting a file a
      // person wrote is never acceptable.
      if (m->remove_when_unused && on_disk &&
          !ArtifactIsGenerated(c.artifact)) {
        return std::unexpected(ModuleRefusal{
            c.name, BackendError::kDrift,
            std::format("{}: {} was not generated by f; refusing to "
                        "remove it",
                        c.name, c.artifact)});
      }
      continue;
    }

    if (c.drift == DriftKind::kHandEdited && !force) {
      // The hand edit is worth keeping only if the service could run
      // on it. One its own checker refuses is what broke the service,
      // and refusing to replace it would refuse the repair.
      bool broken = false;
      if (auto text = ReadFile(c.artifact); text && m->check) {
        auto verdict = m->check(*text);
        broken = !verdict &&
                 verdict.error().code == BackendError::kToolRejected;
      }
      if (!broken) {
        return std::unexpected(ModuleRefusal{
            c.name, BackendError::kDrift,
            std::format(
                "{} was edited by hand. It is a generated artifact, so "
                "the edit would be lost: fold the change into the "
                "system config, or re-apply with force to discard it.",
                c.artifact)});
      }
      if (notes != nullptr) {
        notes->push_back(std::format(
            "{}: {} had been edited by hand into a file {} itself "
            "refuses; it is replaced by the generated one",
            c.name, c.artifact, c.name));
      }
    }

    if (m->check) {
      auto verdict = m->check(c.next.content);
      if (!verdict) {
        return std::unexpected(ModuleRefusal{
            c.name, verdict.error().code,
            std::format("{}: {}", c.name, verdict.error().message)});
      }
    }
  }
  return {};
}

auto WriteModuleChanges(const std::vector<ServiceModule>& modules,
                        const std::vector<ModuleChange>& changes)
    -> std::expected<std::vector<std::string>, ModuleRefusal> {
  std::vector<std::string> rewritten;
  for (const auto& c : changes) {
    if (!c.touched) continue;
    const auto* m = Find(modules, c.name);
    if (m == nullptr) continue;
    if (c.next.has_artifact) {
      auto installed = InstallArtifact(c.artifact, c.next.content);
      if (!installed) {
        return std::unexpected(ModuleRefusal{
            c.name, BackendError::kWriteFailed,
            std::format("{}: {}", c.name, installed.error())});
      }
      if (*installed) rewritten.push_back(c.unit);
      continue;
    }
    std::error_code ec;
    if (m->remove_when_unused &&
        std::filesystem::exists(c.artifact, ec) &&
        ArtifactIsGenerated(c.artifact)) {
      if (std::filesystem::remove(c.artifact, ec)) {
        rewritten.push_back(c.unit);
      }
    }
  }
  return rewritten;
}

auto TouchedUnits(const std::vector<ModuleChange>& changes)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& c : changes) {
    if (c.touched) out.push_back(c.unit);
  }
  return out;
}

auto UntouchedDrift(const std::vector<ModuleChange>& changes)
    -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& c : changes) {
    if (c.touched || c.drift != DriftKind::kHandEdited) continue;
    out.push_back(std::format(
        "{}: {} was edited by hand and this change does not touch {}, "
        "so it was left as it is",
        c.name, c.artifact, c.name));
  }
  return out;
}

}  // namespace f::sysconfig
