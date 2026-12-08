/// @file tool_runs.cc
/// @brief Runs of a network tool: the runner, the scrollback, the
/// attached pages and the history. See tool_runs.h.

#include "adapters/fw/tool_runs.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <random>
#include <sstream>
#include <thread>
#include <utility>

namespace einheit::adapters::fw {
namespace {

using nlohmann::json;
using Clock = std::chrono::steady_clock;

// Finished runs kept in memory for a page that attaches again; older
// ones are read back from their files.
constexpr std::size_t kFinishedInMemory = 16;

auto RandomId() -> std::string {
  std::random_device rd;
  return std::format("{:08x}{:08x}", rd(), rd());
}

auto IsRunId(std::string_view id) -> bool {
  return id.size() == 16 &&
         id.find_first_not_of("0123456789abcdef") == std::string::npos;
}

auto SystemNow() -> std::int64_t {
  return static_cast<std::int64_t>(std::time(nullptr));
}

auto Joined(const std::vector<std::string>& words) -> std::string {
  std::string out;
  for (const auto& w : words) out += (out.empty() ? "" : " ") + w;
  return out;
}

// The length of a valid UTF-8 sequence at `s[i]`, or 0.
auto Utf8Length(std::string_view s, std::size_t i) -> std::size_t {
  const auto c = static_cast<unsigned char>(s[i]);
  std::size_t n = 0;
  if (c >= 0xc2 && c <= 0xdf) {
    n = 2;
  } else if (c >= 0xe0 && c <= 0xef) {
    n = 3;
  } else if (c >= 0xf0 && c <= 0xf4) {
    n = 4;
  } else {
    return 0;
  }
  if (i + n > s.size()) return 0;
  for (std::size_t k = 1; k < n; ++k) {
    if ((static_cast<unsigned char>(s[i + k]) & 0xc0) != 0x80) return 0;
  }
  return n;
}

}  // namespace

auto ToolText(std::string_view bytes) -> std::string {
  std::string out;
  out.reserve(bytes.size());
  for (std::size_t i = 0; i < bytes.size();) {
    const auto c = static_cast<unsigned char>(bytes[i]);
    if (c >= 0x80) {
      const auto n = Utf8Length(bytes, i);
      if (n == 0) {
        out += '?';
        ++i;
      } else {
        out.append(bytes.substr(i, n));
        i += n;
      }
      continue;
    }
    out += (c < 0x20 && c != '\t') || c == 0x7f ? '?' : static_cast<char>(c);
    ++i;
  }
  return out;
}

auto FindToolProgram(const std::string& name) -> std::string {
  if (name.empty() || name.find('/') != std::string::npos) return {};
  for (const char* dir : {"/usr/bin", "/usr/sbin", "/bin", "/sbin"}) {
    const auto path = std::string(dir) + "/" + name;
    if (access(path.c_str(), X_OK) == 0) return path;
  }
  return {};
}

auto ToolEntryMessage(const std::string& id, const ToolEntry& e) -> json {
  json m = {{"id", id}, {"seq", e.seq}, {"step", e.step}};
  if (e.kind == "event") {
    m["type"] = "event";
    m["e"] = e.event;
  } else {
    m["type"] = e.kind == "note" ? "note" : "line";
    m["s"] = e.kind;
    m["t"] = e.text;
  }
  return m;
}

struct ToolRuns::Run {
  std::string id;
  ToolPlan plan;
  ToolCaller who;
  std::int64_t started = 0;
  std::int64_t ended = 0;
  std::mutex mu;
  std::deque<ToolEntry> lines;
  std::uint64_t seq = 0;
  std::size_t bytes = 0;
  std::string state = "running";
  std::string note;
  std::string summary;
  bool stop = false;
  bool done = false;
  pid_t pid = -1;
  std::map<std::uint64_t, Sink> sinks;
  std::unique_ptr<ToolParser> parser;
  std::thread reader;
};

ToolRuns::ToolRuns(ToolLimits limits, std::string history_dir,
                   ToolParserFactory parsers, Now now)
    : limits_(limits),
      dir_(std::move(history_dir)),
      parsers_(std::move(parsers)),
      now_(now ? std::move(now) : Now(SystemNow)) {}

ToolRuns::~ToolRuns() {
  std::vector<std::shared_ptr<Run>> runs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [id, run] : live_) runs.push_back(run);
    handles_.clear();
  }
  for (auto& run : runs) {
    {
      std::lock_guard<std::mutex> lk(run->mu);
      run->stop = true;
      run->sinks.clear();
      if (!run->done && run->pid > 0) killpg(run->pid, SIGKILL);
    }
    if (run->reader.joinable()) run->reader.join();
  }
}

auto ToolRuns::Find(const std::string& id) -> std::shared_ptr<Run> {
  std::lock_guard<std::mutex> lk(mu_);
  const auto it = live_.find(id);
  return it == live_.end() ? nullptr : it->second;
}

auto ToolRuns::Refusal(const std::string& user) -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  int going = 0;
  int mine = 0;
  for (const auto& [id, run] : live_) {
    std::lock_guard<std::mutex> rl(run->mu);
    if (run->done) continue;
    ++going;
    if (run->who.user == user) ++mine;
  }
  if (mine >= limits_.most_running_user) {
    return limits_.most_running_user == 1
               ? std::string("your last run is still going: stop it, or "
                             "wait for it to end")
               : std::format("{} runs of yours are still going",
                             mine);
  }
  if (going >= limits_.most_running) {
    return std::format(
        "{} runs are going on this box already, the most there may be: "
        "wait for one to end",
        going);
  }
  const auto it = last_.find(user);
  const auto now = Clock::now();
  if (it != last_.end() && now - it->second < limits_.pause) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        limits_.pause - (now - it->second));
    return std::format("one run every {} seconds: wait {} more",
                       limits_.pause.count() / 1000,
                       std::max<long>(1, (left.count() + 999) / 1000));
  }
  return {};
}

auto ToolRuns::Start(const ToolPlan& plan, const ToolCaller& who)
    -> std::expected<std::string, std::string> {
  if (plan.steps.empty()) {
    return std::unexpected(std::string("there is nothing to run"));
  }
  for (const auto& s : plan.steps) {
    if (s.argv.empty() || s.program.empty() || s.program.front() != '/') {
      return std::unexpected(std::string("there is nothing to run"));
    }
  }
  if (const auto why = Refusal(who.user); !why.empty()) {
    return std::unexpected(why);
  }
  auto run = std::make_shared<Run>();
  run->plan = plan;
  if (run->plan.words.empty()) {
    for (const auto& s : plan.steps) {
      run->plan.words += (run->plan.words.empty() ? "" : "; ") +
                         Joined(s.argv);
    }
  }
  run->who = who;
  run->started = now_();
  if (parsers_) run->parser = parsers_(plan);
  {
    std::lock_guard<std::mutex> lk(mu_);
    do {
      run->id = RandomId();
    } while (live_.contains(run->id) || kept_.contains(run->id));
    live_[run->id] = run;
    last_[who.user] = Clock::now();
    // Finished runs beyond the few kept in memory are on disk.
    std::vector<std::pair<std::int64_t, std::string>> finished;
    for (const auto& [id, r] : live_) {
      std::lock_guard<std::mutex> rl(r->mu);
      if (r->done) finished.emplace_back(r->ended, id);
    }
    std::sort(finished.begin(), finished.end());
    while (finished.size() > kFinishedInMemory) {
      const auto old = live_.find(finished.front().second);
      if (old != live_.end()) {
        if (old->second->reader.joinable()) old->second->reader.join();
        for (auto h = handles_.begin(); h != handles_.end();) {
          h = h->second == old->second ? handles_.erase(h) : std::next(h);
        }
        live_.erase(old);
      }
      finished.erase(finished.begin());
    }
  }
  run->reader = std::thread([this, run] { Reader(run); });
  return run->id;
}

auto ToolRuns::Append(Run& run, ToolEntry e) -> void {
  e.seq = ++run.seq;
  if (e.kind == "event" && e.event.value("type", std::string()) ==
                               "summary") {
    run.summary = e.event.value("text", std::string());
  }
  const auto msg = ToolEntryMessage(run.id, e);
  run.lines.push_back(std::move(e));
  while (run.lines.size() > limits_.most_lines) run.lines.pop_front();
  for (auto& [h, sink] : run.sinks) sink(msg);
}

auto ToolRuns::SetState(Run& run, const std::string& state,
                        const std::string& note) -> void {
  run.state = state;
  run.note = note;
  const json msg = {{"type", "state"},     {"id", run.id},
                    {"state", run.state},  {"note", run.note},
                    {"done", run.done},    {"seq", run.seq},
                    {"summary", run.summary}};
  for (auto& [h, sink] : run.sinks) sink(msg);
}

namespace {

// Spawn one step with its output on two pipes. Returns the pid, or
// -errno.
auto SpawnStep(const ToolStep& step, int* out_fd, int* err_fd) -> pid_t {
  int out[2];
  int err[2];
  if (pipe2(out, O_CLOEXEC) != 0) return -errno;
  if (pipe2(err, O_CLOEXEC) != 0) {
    const int e = errno;
    close(out[0]);
    close(out[1]);
    return -e;
  }
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null",
                                   O_RDONLY, 0);
  posix_spawn_file_actions_adddup2(&fa, out[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&fa, err[1], STDERR_FILENO);
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  // Its own process group, so that a stop reaches whatever it
  // started; default signal handling and no signal blocked, whatever
  // the console's threads have.
  sigset_t none;
  sigemptyset(&none);
  sigset_t all;
  sigfillset(&all);
  posix_spawnattr_setsigmask(&attr, &none);
  posix_spawnattr_setsigdefault(&attr, &all);
  posix_spawnattr_setpgroup(&attr, 0);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP |
                                      POSIX_SPAWN_SETSIGMASK |
                                      POSIX_SPAWN_SETSIGDEF);
  std::vector<char*> args;
  for (const auto& a : step.argv) args.push_back(const_cast<char*>(a.c_str()));
  args.push_back(nullptr);
  // The program's own words, and nothing of the console's
  // environment: no HOME, so no tool reads a file of the console
  // user's for its options.
  char path_env[] = "PATH=/usr/bin:/usr/sbin:/bin:/sbin";
  char lang_env[] = "LC_ALL=C";
  char home_env[] = "HOME=/nonexistent";
  char* env[] = {path_env, lang_env, home_env, nullptr};
  pid_t pid = 0;
  // posix_spawn, not posix_spawnp: the full path, and no search.
  const int rc = posix_spawn(&pid, step.program.c_str(), &fa, &attr,
                             args.data(), env);
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&attr);
  close(out[1]);
  close(err[1]);
  if (rc != 0) {
    close(out[0]);
    close(err[0]);
    return -rc;
  }
  *out_fd = out[0];
  *err_fd = err[0];
  return pid;
}

}  // namespace

auto ToolRuns::Reader(std::shared_ptr<Run> run) -> void {
  const auto deadline =
      Clock::now() + std::chrono::seconds(run->plan.deadline_s);
  std::string end_state;
  std::string end_note;
  std::vector<std::string> failures;
  const auto emit = [this, &run](int step, const std::string& kind,
                                 std::string text) {
    std::lock_guard<std::mutex> lk(run->mu);
    Append(*run, {.kind = kind, .step = step, .text = std::move(text)});
  };
  const auto events = [this, &run](int step, std::vector<json> got) {
    if (got.empty()) return;
    std::lock_guard<std::mutex> lk(run->mu);
    for (auto& e : got) {
      Append(*run, {.kind = "event", .step = step, .event = std::move(e)});
    }
  };
  const auto n = static_cast<int>(run->plan.steps.size());
  for (int i = 0; i < n && end_state.empty(); ++i) {
    const auto& step = run->plan.steps[static_cast<std::size_t>(i)];
    emit(i, "note", "$ " + Joined(step.argv));
    int out_fd = -1;
    int err_fd = -1;
    const pid_t pid = SpawnStep(step, &out_fd, &err_fd);
    if (pid < 0) {
      emit(i, "note", std::format("{} could not be started: {}",
                                  step.argv.front(), std::strerror(-pid)));
      failures.push_back(step.argv.front() + " did not start");
      if (run->parser) events(i, run->parser->End(i, -1));
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(run->mu);
      run->pid = pid;
    }
    std::string partial[2];
    int fds[2] = {out_fd, err_fd};
    bool open[2] = {true, true};
    bool killed = false;
    Clock::time_point kill_at{};
    const auto flush_line = [&](int which, std::string line) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      const auto most = run->plan.most_line > 0 ? run->plan.most_line
                                                : limits_.most_line;
      if (line.size() > most) {
        line.resize(most);
        line += " [cut]";
      }
      auto text = ToolText(line);
      std::vector<json> got;
      if (run->parser) got = run->parser->Line(i, which == 1, text);
      emit(i, which == 0 ? "out" : "err", std::move(text));
      events(i, std::move(got));
    };
    while (open[0] || open[1]) {
      bool stop = false;
      {
        std::lock_guard<std::mutex> lk(run->mu);
        stop = run->stop;
      }
      const auto now = Clock::now();
      if (!killed && (stop || now >= deadline)) {
        if (end_state.empty()) {
          end_state = stop ? "stopped" : "timeout";
          end_note = stop ? "stopped"
                          : std::format("ended after its {} seconds",
                                        run->plan.deadline_s);
        }
        killpg(pid, SIGTERM);
        killed = true;
        kill_at = now + std::chrono::milliseconds(800);
      }
      if (killed && now >= kill_at) {
        killpg(pid, SIGKILL);
        kill_at = now + std::chrono::hours(1);
      }
      pollfd p[2];
      nfds_t count = 0;
      int which[2];
      for (int k = 0; k < 2; ++k) {
        if (!open[k]) continue;
        p[count] = {fds[k], POLLIN, 0};
        which[count] = k;
        ++count;
      }
      const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
          deadline - now);
      const int wait = static_cast<int>(
          std::clamp<long>(left.count(), 10, 200));
      if (poll(p, count, wait) <= 0) continue;
      for (nfds_t k = 0; k < count; ++k) {
        if ((p[k].revents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;
        char buf[8192];
        const auto got = read(p[k].fd, buf, sizeof(buf));
        const int w = which[k];
        if (got <= 0) {
          open[w] = false;
          if (!partial[w].empty()) flush_line(w, std::move(partial[w]));
          partial[w].clear();
          continue;
        }
        bool over = false;
        {
          std::lock_guard<std::mutex> lk(run->mu);
          run->bytes += static_cast<std::size_t>(got);
          over = run->bytes > limits_.most_bytes;
        }
        if (over) {
          if (end_state.empty()) {
            end_state = "cut";
            end_note = std::format("printed more than {} KiB and was ended",
                                   limits_.most_bytes / 1024);
          }
          if (!killed) {
            killpg(pid, SIGKILL);
            killed = true;
            kill_at = Clock::now() + std::chrono::hours(1);
          }
          continue;
        }
        partial[w].append(buf, static_cast<std::size_t>(got));
        std::size_t start = 0;
        for (std::size_t c = 0; c < partial[w].size(); ++c) {
          if (partial[w][c] != '\n') continue;
          flush_line(w, partial[w].substr(start, c - start));
          start = c + 1;
        }
        partial[w].erase(0, start);
        // A line that never ends is cut where the cap is.
        if (partial[w].size() > std::max(limits_.most_line,
                                          run->plan.most_line) *
                                    2) {
          flush_line(w, std::move(partial[w]));
          partial[w].clear();
        }
      }
    }
    close(out_fd);
    close(err_fd);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    // Whatever the step left in its group goes with it.
    killpg(pid, SIGKILL);
    {
      std::lock_guard<std::mutex> lk(run->mu);
      run->pid = -1;
      // A stop may have ended the step before this loop saw it asked.
      if (run->stop && end_state.empty()) {
        end_state = "stopped";
        end_note = "stopped";
      }
    }
    int code = -1;
    if (WIFEXITED(status)) {
      code = WEXITSTATUS(status);
      if (code != 0) {
        failures.push_back(n > 1 ? std::format("{} ({}): exit status {}",
                                               step.argv.front(),
                                               step.label, code)
                                 : std::format("exit status {}", code));
      }
    } else if (end_state.empty()) {
      failures.push_back(std::format("{} was ended by signal {}",
                                     step.argv.front(), WTERMSIG(status)));
    }
    if (run->parser) events(i, run->parser->End(i, code));
  }
  if (end_state.empty()) {
    if (failures.empty()) {
      end_state = "finished";
    } else {
      end_state = "failed";
      for (const auto& f : failures) {
        end_note += (end_note.empty() ? "" : "; ") + f;
      }
    }
  }
  {
    std::lock_guard<std::mutex> lk(run->mu);
    run->done = true;
    run->ended = now_();
    run->state = end_state;
    run->note = end_note;
  }
  Persist(*run);
  // Kept before anybody is told it ended, so that what they ask next
  // (the history, a snapshot) already has it.
  std::lock_guard<std::mutex> lk(mu_);
  std::lock_guard<std::mutex> rl(run->mu);
  kept_[run->id] = HeaderOf(*run);
  Prune();
  SetState(*run, end_state, end_note);
}

auto ToolRuns::HeaderOf(const Run& run) const -> json {
  return {{"id", run.id},
          {"tool", run.plan.tool},
          {"target", run.plan.target},
          {"words", run.plan.words},
          {"params", run.plan.params},
          {"outside", run.plan.outside},
          {"user", run.who.user},
          {"role", run.who.role},
          {"from", run.who.from},
          {"started", run.started},
          {"ended", run.ended},
          {"state", run.state},
          {"note", run.note},
          {"summary", run.summary},
          {"seq", run.seq},
          {"done", run.done}};
}

auto ToolRuns::Persist(const Run& run) -> void {
  if (dir_.empty()) return;
  json doc;
  {
    auto& r = const_cast<Run&>(run);
    std::lock_guard<std::mutex> lk(r.mu);
    doc = HeaderOf(run);
    doc["entries"] = json::array();
    const auto skip = run.lines.size() > limits_.history_lines
                          ? run.lines.size() - limits_.history_lines
                          : 0;
    for (std::size_t i = skip; i < run.lines.size(); ++i) {
      const auto& e = run.lines[i];
      json j = {{"seq", e.seq}, {"kind", e.kind}, {"step", e.step}};
      if (e.kind == "event") {
        j["event"] = e.event;
      } else {
        j["text"] = e.text;
      }
      doc["entries"].push_back(std::move(j));
    }
  }
  std::error_code ec;
  std::filesystem::create_directories(dir_, ec);
  const auto path = std::filesystem::path(dir_) / (run.id + ".json");
  const auto tmp = std::filesystem::path(dir_) / (run.id + ".json.tmp");
  {
    std::ofstream f(tmp, std::ios::trunc);
    if (!f) return;
    f << doc.dump(-1, ' ', false, json::error_handler_t::replace);
    if (!f) return;
  }
  chmod(tmp.c_str(), 0640);
  std::filesystem::rename(tmp, path, ec);
}

auto ToolRuns::Load() -> void {
  if (dir_.empty()) return;
  std::error_code ec;
  std::filesystem::directory_iterator it(dir_, ec);
  if (ec) return;
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& entry : it) {
    const auto name = entry.path().filename().string();
    if (name.ends_with(".json.tmp")) {
      std::filesystem::remove(entry.path(), ec);
      continue;
    }
    if (!name.ends_with(".json")) continue;
    const auto id = name.substr(0, name.size() - 5);
    if (!IsRunId(id)) continue;
    std::ifstream f(entry.path());
    std::stringstream ss;
    ss << f.rdbuf();
    auto doc = json::parse(ss.str(), nullptr, false);
    if (!doc.is_object() || doc.value("id", std::string()) != id ||
        !doc.contains("user")) {
      continue;
    }
    doc.erase("entries");
    kept_[id] = std::move(doc);
  }
  Prune();
}

auto ToolRuns::Prune() -> void {
  const auto now = now_();
  std::map<std::string, std::vector<std::pair<std::int64_t, std::string>>>
      by_user;
  std::vector<std::string> drop;
  for (const auto& [id, h] : kept_) {
    const auto started = h.value("started", std::int64_t{0});
    if (now - started > limits_.history_age.count()) {
      drop.push_back(id);
      continue;
    }
    by_user[h.value("user", std::string())].emplace_back(started, id);
  }
  for (auto& [user, runs] : by_user) {
    std::sort(runs.begin(), runs.end(), std::greater<>());
    for (std::size_t i = limits_.history_runs; i < runs.size(); ++i) {
      drop.push_back(runs[i].second);
    }
  }
  for (const auto& id : drop) {
    kept_.erase(id);
    if (!dir_.empty()) {
      std::error_code ec;
      std::filesystem::remove(std::filesystem::path(dir_) / (id + ".json"),
                              ec);
    }
  }
}

auto ToolRuns::Stop(const std::string& id, const std::string& user)
    -> bool {
  const auto run = Find(id);
  if (!run) return false;
  std::lock_guard<std::mutex> lk(run->mu);
  if (run->who.user != user || run->done) return false;
  run->stop = true;
  if (run->pid > 0) killpg(run->pid, SIGTERM);
  return true;
}

auto ToolRuns::ReadKept(const std::string& id) -> json {
  if (dir_.empty() || !IsRunId(id)) return nullptr;
  std::ifstream f(std::filesystem::path(dir_) / (id + ".json"));
  if (!f) return nullptr;
  std::stringstream ss;
  ss << f.rdbuf();
  auto doc = json::parse(ss.str(), nullptr, false);
  return doc.is_object() ? doc : json(nullptr);
}

auto ToolRuns::Attach(const std::string& id, const std::string& user,
                      std::uint64_t from, Sink sink)
    -> std::expected<std::uint64_t, std::string> {
  const auto unknown = std::string(
      "there is no such run of yours: it was never started, or it is no "
      "longer kept");
  if (!IsRunId(id)) return std::unexpected(unknown);
  if (const auto run = Find(id)) {
    std::lock_guard<std::mutex> lk(run->mu);
    if (run->who.user != user) return std::unexpected(unknown);
    const auto first = run->lines.empty() ? run->seq + 1
                                          : run->lines.front().seq;
    if (from == 0) from = 1;
    if (from < first) {
      sink({{"type", "gap"}, {"id", id}, {"from", from}, {"to", first}});
    }
    for (const auto& e : run->lines) {
      if (e.seq >= from) sink(ToolEntryMessage(id, e));
    }
    sink({{"type", "state"},    {"id", id},
          {"state", run->state}, {"note", run->note},
          {"done", run->done},   {"seq", run->seq},
          {"summary", run->summary}, {"run", HeaderOf(*run)}});
    if (run->done) return 0;
    std::lock_guard<std::mutex> ml(mu_);
    const auto h = next_handle_++;
    run->sinks[h] = std::move(sink);
    handles_[h] = run;
    return h;
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = kept_.find(id);
    if (it == kept_.end() || it->second.value("user", "") != user) {
      return std::unexpected(unknown);
    }
  }
  const auto doc = ReadKept(id);
  if (!doc.is_object()) return std::unexpected(unknown);
  for (const auto& e : doc.value("entries", json::array())) {
    const auto seq = e.value("seq", std::uint64_t{0});
    if (seq < from) continue;
    ToolEntry te{.seq = seq,
                 .kind = e.value("kind", std::string("out")),
                 .step = e.value("step", 0),
                 .text = e.value("text", std::string()),
                 .event = e.value("event", json())};
    sink(ToolEntryMessage(id, te));
  }
  auto header = doc;
  header.erase("entries");
  sink({{"type", "state"},
        {"id", id},
        {"state", doc.value("state", std::string())},
        {"note", doc.value("note", std::string())},
        {"done", true},
        {"seq", doc.value("seq", std::uint64_t{0})},
        {"summary", doc.value("summary", std::string())},
        {"run", header}});
  return 0;
}

auto ToolRuns::Detach(std::uint64_t handle) -> void {
  if (handle == 0) return;
  std::shared_ptr<Run> run;
  {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = handles_.find(handle);
    if (it == handles_.end()) return;
    run = it->second;
    handles_.erase(it);
  }
  std::lock_guard<std::mutex> lk(run->mu);
  run->sinks.erase(handle);
}

auto ToolRuns::Snapshot(const std::string& id, const std::string& user,
                        std::uint64_t from) -> json {
  json entries = json::array();
  json state;
  const auto got = Attach(id, user, from, [&](const json& m) {
    if (m.value("type", "") == "state") {
      state = m;
    } else {
      entries.push_back(m);
    }
  });
  if (!got) return {{"ok", false}, {"error", got.error()}};
  Detach(*got);
  return {{"ok", true}, {"run", state.value("run", json::object())},
          {"state", state}, {"entries", entries}};
}

auto ToolRuns::History(const std::string& user) -> json {
  std::vector<json> rows;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [id, run] : live_) {
      std::lock_guard<std::mutex> rl(run->mu);
      // A finished run is listed while the history keeps it.
      if (run->who.user == user && (!run->done || kept_.contains(id))) {
        rows.push_back(HeaderOf(*run));
      }
    }
    for (const auto& [id, h] : kept_) {
      if (h.value("user", "") != user || live_.contains(id)) continue;
      rows.push_back(h);
    }
  }
  std::sort(rows.begin(), rows.end(), [](const json& a, const json& b) {
    return a.value("started", std::int64_t{0}) >
           b.value("started", std::int64_t{0});
  });
  json out = json::array();
  for (auto& r : rows) out.push_back(std::move(r));
  return out;
}

auto ToolRuns::Running() -> int {
  std::lock_guard<std::mutex> lk(mu_);
  int n = 0;
  for (const auto& [id, run] : live_) {
    std::lock_guard<std::mutex> rl(run->mu);
    if (!run->done) ++n;
  }
  return n;
}

}  // namespace einheit::adapters::fw
