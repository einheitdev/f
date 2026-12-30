/// @file ipv6_forwarding.cc
/// @brief IPv6 forwarding closed while fd is not filtering, and given
/// back as it was (f/ipv6_forwarding.h).

#include "f/ipv6_forwarding.h"

#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <spdlog/spdlog.h>

namespace f {

namespace {

/// The value without the whitespace /proc puts after it.
auto Trim(std::string s) -> std::string {
  while (!s.empty() && (s.back() == '\n' || s.back() == ' ' ||
                        s.back() == '\t' || s.back() == '\r')) {
    s.pop_back();
  }
  return s;
}

class ProcIpv6Conf : public Ipv6ConfAccess {
 public:
  explicit ProcIpv6Conf(std::string proc_sys)
      : dir_(std::move(proc_sys) + "/net/ipv6/conf") {}

  auto Entries() const -> std::vector<std::string> override {
    std::vector<std::string> out;
    std::error_code ec;
    for (const auto& d : std::filesystem::directory_iterator(dir_, ec)) {
      out.push_back(d.path().filename().string());
    }
    return out;
  }

  auto Get(const std::string& entry) const
      -> std::optional<std::string> override {
    std::ifstream in(Path(entry));
    std::string value;
    if (!in || !std::getline(in, value)) return std::nullopt;
    return Trim(value);
  }

  auto Set(const std::string& entry, const std::string& value)
      -> std::expected<void, std::string> override {
    std::string path = Path(entry);
    std::ofstream out(path, std::ios::trunc);
    if (!out) {
      return std::unexpected(
          std::format("cannot open {} for writing", path));
    }
    out << value << "\n";
    out.close();
    if (!out) {
      return std::unexpected(std::format("write to {} failed", path));
    }
    return {};
  }

 private:
  auto Path(const std::string& entry) const -> std::string {
    return std::format("{}/{}/forwarding", dir_, entry);
  }

  std::string dir_;
};

/// Write `path` whole or not at all.
auto WriteAtomically(const std::string& path, const std::string& text)
    -> std::expected<void, std::string> {
  std::string tmp = path + ".tmp";
  {
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) {
      return std::unexpected(std::format("cannot open {}", tmp));
    }
    out << text << "\n";
    out.close();
    if (!out) return std::unexpected(std::format("write to {} failed", tmp));
  }
  std::error_code ec;
  std::filesystem::rename(tmp, path, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return std::unexpected(
        std::format("cannot rename {} to {}", tmp, path));
  }
  return {};
}

}  // namespace

auto MakeProcIpv6Conf(std::string proc_sys)
    -> std::shared_ptr<Ipv6ConfAccess> {
  return std::make_shared<ProcIpv6Conf>(std::move(proc_sys));
}

auto SetAllForwardingKeepingEach(Ipv6ConfAccess& conf,
                                 const std::string& value)
    -> std::vector<std::string> {
  // What every entry but `all` holds now, which the write below
  // overwrites: the kernel copies `all` into `default` and into each
  // interface (f/ipv6_forwarding.h, "Which knob").
  std::map<std::string, std::string> before;
  for (const auto& entry : conf.Entries()) {
    if (entry == "all") continue;
    if (auto v = conf.Get(entry)) before[entry] = *v;
  }
  std::vector<std::string> failed;
  if (auto wrote = conf.Set("all", value); !wrote) {
    failed.push_back(wrote.error());
    return failed;
  }
  for (const auto& [entry, was] : before) {
    auto now = conf.Get(entry);
    // Gone since it was read: nothing to put back.
    if (!now || *now == was) continue;
    if (auto wrote = conf.Set(entry, was); !wrote) {
      failed.push_back(wrote.error());
    }
  }
  return failed;
}

auto Ipv6Forwarding::Saved() const -> std::optional<std::string> {
  if (saved_path.empty()) return std::nullopt;
  std::ifstream in(saved_path);
  std::string value;
  if (!in || !std::getline(in, value)) return std::nullopt;
  value = Trim(value);
  if (value.empty()) return std::nullopt;
  return value;
}

auto Ipv6Forwarding::Lower(std::string_view why) -> void {
  if (!conf || saved_path.empty()) return;
  auto live = conf->Get("all");
  // No IPv6 on this box, or it forwards none already. A value saved by
  // an earlier lowering stays: it is what to give back.
  if (!live || *live == "0") return;
  // Kept before the write, so that the value survives this process
  // whatever happens next. Not being able to keep it does not stop the
  // lowering: an IPv6 router with nothing filtering is the fault this
  // exists for, and one that does not route is visible.
  if (auto kept = WriteAtomically(saved_path, *live); !kept) {
    spdlog::error(
        "forwarding: could not keep net.ipv6.conf.all.forwarding={} "
        "({}); lowering it anyway. The next fd start will not raise "
        "it again: sysctl -w net.ipv6.conf.all.forwarding={}",
        *live, kept.error(), *live);
  }
  auto failed = SetAllForwardingKeepingEach(*conf, "0");
  if (conf->Get("all") != "0") {
    spdlog::critical(
        "forwarding: could not lower net.ipv6.conf.all.forwarding ({}). "
        "This box may still be FORWARDING IPv6 WITHOUT FILTERING. Set "
        "it by hand: sysctl -w net.ipv6.conf.all.forwarding=0",
        failed.empty() ? "it reads back as not 0" : failed.front());
    return;
  }
  spdlog::warn(
      "forwarding: net.ipv6.conf.all.forwarding {} -> 0 ({}). This box "
      "is NOT routing IPv6 between zones; each port's own forwarding "
      "is kept as it was, and fd gives {} back once it filters again.",
      *live, why, *live);
  for (const auto& f : failed) {
    spdlog::warn("forwarding: could not put a port's IPv6 forwarding "
                 "back: {}", f);
  }
}

auto Ipv6Forwarding::Restore(std::string_view why) -> void {
  if (!conf || saved_path.empty()) return;
  auto saved = Saved();
  std::error_code ec;
  if (!saved) {
    std::filesystem::remove(saved_path, ec);
    return;
  }
  auto live = conf->Get("all");
  if (live && *live == "0" && *saved != "0") {
    auto failed = SetAllForwardingKeepingEach(*conf, *saved);
    if (conf->Get("all") != *saved) {
      // Kept, so the next arming tries again.
      spdlog::error(
          "forwarding: could not raise net.ipv6.conf.all.forwarding "
          "back to {} ({}). The datapath is armed and this box does not "
          "route IPv6.",
          *saved, failed.empty() ? "it reads back otherwise"
                                 : failed.front());
      return;
    }
    spdlog::info("forwarding: net.ipv6.conf.all.forwarding 0 -> {} ({}), "
                 "as it was before fd lowered it.", *saved, why);
    for (const auto& f : failed) {
      spdlog::warn("forwarding: could not put a port's IPv6 forwarding "
                   "back: {}", f);
    }
  } else if (live && *live != "0") {
    spdlog::info("forwarding: net.ipv6.conf.all.forwarding is {}, set "
                 "since fd lowered it; left as it is.", *live);
  }
  std::filesystem::remove(saved_path, ec);
}

auto Ipv6Forwarding::GetState() const -> nlohmann::json {
  nlohmann::json j = {{"all", nullptr}, {"saved", nullptr}};
  if (conf) {
    if (auto v = conf->Get("all")) j["all"] = *v;
  }
  if (auto v = Saved()) j["saved"] = *v;
  return j;
}

}  // namespace f
