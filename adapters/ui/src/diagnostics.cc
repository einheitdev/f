/// @file diagnostics.cc
/// @brief Network, Diagnostics: plans, the runner, the neighbour table.

#include "adapters/fw/diagnostics.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <format>
#include <random>
#include <sstream>
#include <thread>
#include <utility>

#include "f/sysconfig/parse.h"

extern "C" char** environ;

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;
using Clock = std::chrono::steady_clock;

auto Word(const json& j, const char* key) -> std::string {
  const auto it = j.find(key);
  if (it == j.end()) return {};
  if (it->is_string()) {
    auto s = it->get<std::string>();
    const auto a = s.find_first_not_of(" \t");
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(" \t") - a + 1);
  }
  if (it->is_number_integer()) return std::to_string(it->get<long long>());
  return {};
}

// A whole number from `low` to `most`, or `fallback` for an empty
// field; why not otherwise.
auto Capped(const std::string& text, const char* what, int low, int most,
            int fallback) -> std::expected<int, std::string> {
  if (text.empty()) return fallback;
  if (text.size() > 3 ||
      text.find_first_not_of("0123456789") != std::string::npos) {
    return std::unexpected(
        std::format("{}: '{}' is not a whole number", what, text));
  }
  const int v = std::stoi(text);
  if (v < low || v > most) {
    return std::unexpected(std::format("{}: {} is not from {} to {}", what,
                                       v, low, most));
  }
  return v;
}

auto Joined(const std::vector<std::string>& words) -> std::string {
  std::string out;
  for (const auto& w : words) out += (out.empty() ? "" : " ") + w;
  return out;
}

auto RandomId() -> std::string {
  std::random_device rd;
  return std::format("{:08x}{:08x}", rd(), rd());
}

}  // namespace

auto IsDiagAddress(const std::string& s) -> bool {
  unsigned char buf[sizeof(in6_addr)];
  return !s.empty() && s.size() <= 45 &&
         (inet_pton(AF_INET, s.c_str(), buf) == 1 ||
          inet_pton(AF_INET6, s.c_str(), buf) == 1);
}

auto IsDiagHostName(std::string_view s) -> bool {
  if (s.empty() || s.size() > 253) return false;
  std::size_t label = 0;
  char prev = '.';
  for (const char c : s) {
    const bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9');
    if (c == '.') {
      // No empty label, and none that ends in a hyphen.
      if (prev == '.' || prev == '-') return false;
      label = 0;
    } else if (c == '-') {
      if (prev == '.') return false;
      ++label;
    } else if (alnum) {
      ++label;
    } else {
      return false;
    }
    if (label > 63) return false;
    prev = c;
  }
  return prev != '.' && prev != '-';
}

auto PlanDiagnostic(const json& form, const HasProgram& has)
    -> std::expected<DiagnosticPlan, std::string> {
  DiagnosticPlan plan;
  plan.tool = Word(form, "tool");
  if (plan.tool != "ping" && plan.tool != "traceroute" &&
      plan.tool != "lookup") {
    return std::unexpected(std::format(
        "'{}' is not something this page runs: ping, traceroute or "
        "lookup",
        plan.tool));
  }
  const auto target = Word(form, "target");
  if (target.empty()) {
    return std::unexpected(
        std::string("which target? An address or a host name"));
  }
  const bool address = IsDiagAddress(target);
  if (!address && !IsDiagHostName(target)) {
    return std::unexpected(std::format(
        "'{}' is not a target: an IPv4 or IPv6 address, or a host name "
        "of letters, digits, hyphens and dots",
        target.size() > 80 ? target.substr(0, 80) + "..." : target));
  }
  const auto count = Capped(Word(form, "count"), "count", 1,
                            kDiagMostCount, kDiagCount);
  if (!count) return std::unexpected(count.error());
  const auto wait = Capped(Word(form, "wait"), "wait", 1, kDiagMostWaitS,
                           kDiagWaitS);
  if (!wait) return std::unexpected(wait.error());

  if (plan.tool == "ping") {
    if (!has("ping")) {
      return std::unexpected(std::string(
          "ping is not installed on this box (the package iputils-ping "
          "holds it)"));
    }
    // -n: no name is looked up for an answer. -w: the run ends by
    // itself, whatever comes back.
    plan.deadline_s = *count * *wait + 2;
    plan.argv = {"ping", "-n", "-c", std::to_string(*count), "-W",
                 std::to_string(*wait), "-w",
                 std::to_string(*count * *wait + 1), "--", target};
  } else if (plan.tool == "traceroute") {
    if (has("traceroute")) {
      plan.argv = {"traceroute", "-n", "-q", "1", "-w",
                   std::to_string(*wait), "-m",
                   std::to_string(kDiagMostHops), "--", target};
    } else if (has("tracepath")) {
      plan.argv = {"tracepath", "-n", "-m", std::to_string(kDiagMostHops),
                   "--", target};
    } else {
      return std::unexpected(std::string(
          "neither traceroute nor tracepath is installed on this box "
          "(the packages traceroute and iputils-tracepath hold them)"));
    }
    plan.deadline_s = kDiagMostHops * *wait + 5;
  } else {
    if (!has("getent")) {
      return std::unexpected(
          std::string("getent is not installed on this box"));
    }
    // The box's own resolver, as its own programs use it. An address
    // is looked up backwards.
    plan.argv = {"getent", address ? "hosts" : "ahosts", "--", target};
    plan.deadline_s = 15;
  }
  plan.words = Joined(plan.argv);
  return plan;
}

auto DiagProgramDirs() -> const std::vector<std::string>& {
  static const std::vector<std::string> dirs = {"/usr/bin", "/usr/sbin",
                                                "/bin", "/sbin"};
  return dirs;
}

auto FindDiagProgram(const std::string& name) -> std::string {
  if (name.empty() || name.find('/') != std::string::npos) return {};
  for (const auto& dir : DiagProgramDirs()) {
    const auto path = dir + "/" + name;
    if (access(path.c_str(), X_OK) == 0) return path;
  }
  return {};
}

auto DiagLimiter::Admit(const std::string& user, Clock::time_point now)
    -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  const auto it = last_.find(user);
  if (it != last_.end() && now - it->second < pause_) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        pause_ - (now - it->second));
    return std::format(
        "one run every {} seconds: wait {} more", pause_.count() / 1000,
        std::max<long>(1, (left.count() + 999) / 1000));
  }
  last_[user] = now;
  return {};
}

struct DiagRunner::Job {
  std::string id;
  std::string user;
  std::string words;
  std::mutex mu;
  std::string out;
  bool done = false;
  bool cut = false;
  std::string state = "running";
  std::string note;
  pid_t pid = -1;
  bool stop = false;
  std::thread reader;
};

DiagRunner::DiagRunner() = default;

DiagRunner::~DiagRunner() {
  std::vector<std::shared_ptr<Job>> jobs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [id, job] : jobs_) jobs.push_back(job);
  }
  for (auto& job : jobs) {
    {
      std::lock_guard<std::mutex> lk(job->mu);
      job->stop = true;
      if (!job->done && job->pid > 0) kill(job->pid, SIGKILL);
    }
    if (job->reader.joinable()) job->reader.join();
  }
}

auto DiagRunner::Busy() -> bool {
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& [id, job] : jobs_) {
    std::lock_guard<std::mutex> jl(job->mu);
    if (!job->done) return true;
  }
  return false;
}

auto DiagRunner::Start(const DiagnosticPlan& plan,
                       const std::string& program, const std::string& user)
    -> std::expected<std::string, std::string> {
  if (plan.argv.empty() || program.empty() || program.front() != '/') {
    return std::unexpected(std::string("there is nothing to run"));
  }
  if (Busy()) {
    return std::unexpected(std::string(
        "another diagnostic is still running on this box: one at a "
        "time. It ends by itself within a minute"));
  }
  int fds[2];
  if (pipe2(fds, O_CLOEXEC) != 0) {
    return std::unexpected(std::string("the box is out of file handles"));
  }
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  // Nothing to read from, and both streams into the pipe.
  posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY,
                                   0);
  posix_spawn_file_actions_adddup2(&fa, fds[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&fa, fds[1], STDERR_FILENO);
  std::vector<char*> args;
  for (const auto& a : plan.argv) {
    args.push_back(const_cast<char*>(a.c_str()));
  }
  args.push_back(nullptr);
  // The program's own words, and nothing of the console's environment.
  char path_env[] = "PATH=/usr/bin:/usr/sbin:/bin:/sbin";
  char lang_env[] = "LC_ALL=C";
  char* env[] = {path_env, lang_env, nullptr};
  pid_t pid = 0;
  // posix_spawn, not posix_spawnp: the full path, and no search.
  const int rc =
      posix_spawn(&pid, program.c_str(), &fa, nullptr, args.data(), env);
  posix_spawn_file_actions_destroy(&fa);
  close(fds[1]);
  if (rc != 0) {
    close(fds[0]);
    return std::unexpected(std::format("{} could not be started: {}",
                                       plan.argv[0], std::strerror(rc)));
  }
  auto job = std::make_shared<Job>();
  job->user = user;
  job->words = plan.words;
  job->pid = pid;
  {
    std::lock_guard<std::mutex> lk(mu_);
    job->id = RandomId();
    jobs_[job->id] = job;
    order_.push_back(job->id);
    // The last few runs are kept for whoever is still reading one.
    while (order_.size() > 8) {
      const auto old = jobs_.find(order_.front());
      if (old != jobs_.end()) {
        bool finished = false;
        {
          std::lock_guard<std::mutex> jl(old->second->mu);
          finished = old->second->done;
        }
        if (!finished) break;
        if (old->second->reader.joinable()) old->second->reader.join();
        jobs_.erase(old);
      }
      order_.erase(order_.begin());
    }
  }
  const int fd = fds[0];
  const auto deadline = Clock::now() + std::chrono::seconds(plan.deadline_s);
  job->reader = std::thread([job, fd, deadline, pid] {
    char buf[4096];
    bool killed = false;
    while (true) {
      bool stop = false;
      {
        std::lock_guard<std::mutex> lk(job->mu);
        stop = job->stop;
      }
      const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
          deadline - Clock::now());
      if (stop || left.count() <= 0) {
        kill(pid, SIGKILL);
        killed = !stop;
        break;
      }
      pollfd p{fd, POLLIN, 0};
      const int ready = poll(
          &p, 1, static_cast<int>(std::min<long>(left.count(), 200)));
      if (ready <= 0) continue;
      const auto n = read(fd, buf, sizeof(buf));
      if (n <= 0) break;
      std::lock_guard<std::mutex> lk(job->mu);
      if (job->out.size() < kDiagMostOutput) {
        job->out.append(buf, std::min(static_cast<std::size_t>(n),
                                      kDiagMostOutput - job->out.size()));
      } else {
        job->cut = true;
      }
    }
    close(fd);
    int status = 0;
    waitpid(pid, &status, 0);
    std::lock_guard<std::mutex> lk(job->mu);
    job->done = true;
    if (job->stop) {
      job->state = "stopped";
      job->note = "stopped";
    } else if (killed) {
      job->state = "killed";
      job->note = "ended after its time was up";
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
      job->state = "finished";
    } else {
      job->state = "failed";
      job->note = WIFEXITED(status)
                      ? std::format("exit status {}", WEXITSTATUS(status))
                      : std::string("ended by a signal");
    }
    if (job->cut) job->note += (job->note.empty() ? "" : "; ") +
                               std::string("output cut at 64 KiB");
  });
  return job->id;
}

auto DiagRunner::Read(const std::string& id, const std::string& user,
                      std::size_t from) -> json {
  std::shared_ptr<Job> job;
  {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = jobs_.find(id);
    if (it != jobs_.end()) job = it->second;
  }
  if (!job || job->user != user) {
    return {{"ok", false},
            {"error", "there is no such run of yours: it ended and was "
                      "forgotten, or it was never started"}};
  }
  std::lock_guard<std::mutex> lk(job->mu);
  from = std::min(from, job->out.size());
  // What a program printed is bytes; the page is given text.
  std::string out = job->out.substr(from);
  for (auto& c : out) {
    const auto u = static_cast<unsigned char>(c);
    if ((u < 0x20 && c != '\n' && c != '\t') || u >= 0x7f) c = '?';
  }
  return {{"ok", true},      {"out", out},
          {"next", job->out.size()}, {"done", job->done},
          {"state", job->state},     {"words", job->words},
          {"note", job->note}};
}

auto DiagRunner::Stop(const std::string& id, const std::string& user)
    -> bool {
  std::shared_ptr<Job> job;
  {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = jobs_.find(id);
    if (it != jobs_.end()) job = it->second;
  }
  if (!job || job->user != user) return false;
  std::lock_guard<std::mutex> lk(job->mu);
  if (job->done) return false;
  job->stop = true;
  return true;
}

namespace {

// A MAC as six pairs of hex digits, or nothing.
auto MacOrEmpty(const std::string& s) -> std::string {
  if (s.size() != 17) return {};
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                     (c >= 'A' && c <= 'F');
    if (i % 3 == 2 ? c != ':' : !hex) return {};
  }
  return s;
}

auto IsPortName(const std::string& s) -> bool {
  if (s.empty() || s.size() > 15) return false;
  for (const char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                    c == '.' || c == '@';
    if (!ok) return false;
  }
  return true;
}

auto SortRows(json rows) -> json {
  std::sort(rows.begin(), rows.end(), [](const json& a, const json& b) {
    const auto key = [](const json& r) {
      return std::tuple(r.value("dev", std::string()),
                        r.value("family", 4),
                        r.value("address", std::string()));
    };
    return key(a) < key(b);
  });
  return rows;
}

}  // namespace

auto ParseIpNeighbours(std::string_view text) -> json {
  json out = json::array();
  const auto parsed = json::parse(text, nullptr, false);
  if (!parsed.is_array()) return out;
  for (const auto& n : parsed) {
    if (!n.is_object()) continue;
    const auto address = n.value("dst", std::string());
    const auto dev = n.value("dev", std::string());
    if (!IsDiagAddress(address) || !IsPortName(dev)) continue;
    std::string state;
    if (const auto it = n.find("state"); it != n.end() && it->is_array()) {
      for (const auto& s : *it) {
        if (!s.is_string()) continue;
        std::string word = s.get<std::string>();
        std::transform(word.begin(), word.end(), word.begin(), [](char c) {
          return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a')
                                      : c;
        });
        if (word.find_first_not_of("abcdefghijklmnopqrstuvwxyz_") !=
            std::string::npos) {
          continue;
        }
        state += (state.empty() ? "" : " ") + word;
      }
    }
    out.push_back(
        {{"address", address},
         {"mac", MacOrEmpty(n.value("lladdr", std::string()))},
         {"dev", dev},
         {"state", state.empty() ? std::string("unknown") : state},
         {"family", address.find(':') != std::string::npos ? 6 : 4},
         {"router", n.contains("router")}});
  }
  return SortRows(std::move(out));
}

auto ParseProcArp(std::string_view text) -> json {
  json out = json::array();
  std::istringstream in{std::string(text)};
  std::string line;
  std::getline(in, line);
  while (std::getline(in, line)) {
    std::istringstream cols(line);
    std::string address, hw_type, flags, mac, mask, dev;
    if (!(cols >> address >> hw_type >> flags >> mac >> mask >> dev)) {
      continue;
    }
    if (!IsDiagAddress(address) || !IsPortName(dev)) continue;
    // ATF_COM: the entry is complete.
    const bool complete =
        flags.size() <= 6 && flags.starts_with("0x") &&
        flags.find_first_not_of("0123456789abcdefABCDEFx") ==
            std::string::npos &&
        (std::stoul(flags, nullptr, 16) & 0x2U) != 0;
    out.push_back({{"address", address},
                   {"mac", complete ? MacOrEmpty(mac) : std::string()},
                   {"dev", dev},
                   {"state", complete ? "reachable" : "incomplete"},
                   {"family", 4},
                   {"router", false}});
  }
  return SortRows(std::move(out));
}

auto NeighboursView(const json& rows, bool read, const std::string& source,
                    std::string_view system_live) -> json {
  const auto cfg = ::f::sysconfig::ParseSystemConfigString(system_live);
  json out = json::array();
  for (auto row : rows.is_array() ? rows : json::array()) {
    const auto state = row.value("state", std::string());
    std::string zone;
    if (cfg) {
      if (const auto* i =
              cfg->FindInterface(row.value("dev", std::string()))) {
        zone = i->zone;
      }
    }
    row["zone"] = zone;
    // Answering now, known a moment ago, or asked for and silent.
    row["state_class"] =
        state.find("failed") != std::string::npos ||
                state.find("incomplete") != std::string::npos
            ? "bad"
            : state.find("reachable") != std::string::npos ||
                      state.find("permanent") != std::string::npos
                  ? "good"
                  : "";
    out.push_back(std::move(row));
  }
  return {{"neighbours", out},
          {"read", read},
          {"source", source},
          {"count", out.size()}};
}

}  // namespace einheit::adapters::fw
