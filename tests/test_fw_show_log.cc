/// @file test_fw_show_log.cc
/// @brief `show log` end to end: the CLI's transport asks an f-confd
/// that runs the real `journal` verb over a fake journalctl, and the
/// shell prints what it answered (adapters/fw/log_command.h).
///
/// The f-confd here is a ROUTER socket that speaks the framework's
/// envelope and hands `journal` to f::confd::JournalVerb, the verb the
/// daemon registers. So the argument vector journalctl is given is the
/// one the daemon builds from the CLI's flags, and the lines that come
/// back are parsed by the daemon's own parser.

#include <gtest/gtest.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <mutex>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>
#include <zmq.hpp>

#include "adapters/fw/adapter.h"
#include "adapters/fw/log_command.h"
#include "adapters/fw/transport.h"
#include "einheit/cli/protocol/envelope.h"
#include "einheit/cli/protocol/msgpack_codec.h"
#include "einheit/cli/render/theme.h"
#include "einheit/cli/shell.h"
#include "f/confd/journal_verb.h"

namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;

// 2026-12-09 14:03:22 UTC.
constexpr int64_t kT = 1796825002;

/// journalctl's `-o json` line for one entry.
auto JournalLine(int64_t s, const std::string& unit, int priority,
                 const std::string& message, int n) -> std::string {
  return json{{"__REALTIME_TIMESTAMP", std::to_string(s * 1000000)},
              {"__CURSOR", std::format("s=a;i={}", n)},
              {"_SYSTEMD_UNIT", unit},
              {"PRIORITY", std::to_string(priority)},
              {"_PID", "42"},
              {"SYSLOG_IDENTIFIER", unit.substr(0, unit.find('.'))},
              {"MESSAGE", message}}
      .dump();
}

/// An f-confd with the journal verb and nothing else.
class FakeConfd {
 public:
  explicit FakeConfd(std::string endpoint)
      : endpoint_(std::move(endpoint)) {}
  ~FakeConfd() { Stop(); }

  /// What journalctl prints.
  auto SetJournal(std::string out) -> void {
    std::lock_guard<std::mutex> lk(mu_);
    journal_ = std::move(out);
  }

  /// Every argument vector the verb ran.
  auto Ran() -> std::vector<std::vector<std::string>> {
    std::lock_guard<std::mutex> lk(mu_);
    return ran_;
  }

  auto Start() -> void {
    thread_ = std::thread([this] { Serve(); });
    while (!bound_.load() && !failed_.load()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  }

  auto Stop() -> void {
    stop_.store(true);
    if (thread_.joinable()) thread_.join();
  }

 private:
  auto Answer(const proto::Request& req) -> proto::Response {
    if (req.command == f::confd::kJournalVerb) {
      auto verb = f::confd::JournalVerb(
          "/usr/bin/journalctl",
          [this](const std::vector<std::string>& argv) {
            std::lock_guard<std::mutex> lk(mu_);
            ran_.push_back(argv);
            return std::pair<int, std::string>{0, journal_};
          });
      auto r = verb(req);
      r.id = req.id;
      return r;
    }
    proto::Response r;
    r.id = req.id;
    if (req.command != "show_status") {
      r.status = proto::ResponseStatus::Error;
      r.error = proto::ResponseError{"unknown", "unknown command", ""};
    }
    return r;
  }

  auto Serve() -> void {
    try {
      zmq::context_t ctx(1);
      zmq::socket_t sock(ctx, zmq::socket_type::router);
      sock.set(zmq::sockopt::linger, 0);
      sock.set(zmq::sockopt::rcvtimeo, 50);
      sock.bind(endpoint_);
      bound_.store(true);
      while (!stop_.load()) {
        zmq::message_t id;
        if (!sock.recv(id, zmq::recv_flags::none)) continue;
        zmq::message_t empty;
        zmq::message_t body;
        (void)sock.recv(empty, zmq::recv_flags::none);
        (void)sock.recv(body, zmq::recv_flags::none);
        const auto* p = static_cast<const std::uint8_t*>(body.data());
        auto req = proto::DecodeRequest(
            std::span<const std::uint8_t>(p, body.size()));
        proto::Response resp;
        if (req) resp = Answer(*req);
        auto out = proto::EncodeResponse(resp);
        sock.send(id, zmq::send_flags::sndmore);
        sock.send(zmq::message_t(), zmq::send_flags::sndmore);
        sock.send(zmq::message_t(out->data(), out->size()),
                  zmq::send_flags::none);
      }
    } catch (const zmq::error_t&) {
      failed_.store(true);
    }
  }

  std::string endpoint_;
  std::mutex mu_;
  std::string journal_;
  std::vector<std::vector<std::string>> ran_;
  std::thread thread_;
  std::atomic<bool> stop_{false};
  std::atomic<bool> bound_{false};
  std::atomic<bool> failed_{false};
};

auto HasArg(const std::vector<std::string>& argv, const std::string& a)
    -> bool {
  return std::find(argv.begin(), argv.end(), a) != argv.end();
}

class ShowLog : public ::testing::Test {
 protected:
  void SetUp() override {
    // A unix socket's path is short; a deep temp path would not bind.
    dir_ = std::filesystem::path("/tmp") /
           std::format("f-showlog-{}", ::getpid());
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    cfg_.system_config = (dir_ / "system.yaml").string();
    std::ofstream(cfg_.system_config) << "zones:\n  lan:\n";
    cfg_.fd_socket = "ipc://" + (dir_ / "fd.sock").string();
    cfg_.confd_socket = "ipc://" + (dir_ / "confd.sock").string();
    cfg_.policy_state_dir = (dir_ / "policy").string();
    cfg_.parse_time = [](std::string_view text, int64_t now, int64_t)
        -> std::expected<int64_t, std::string> {
      if (text == "1h") return now - 3600;
      return std::unexpected("not a time");
    };
    confd_ = std::make_unique<FakeConfd>(cfg_.confd_socket);
    confd_->SetJournal(
        JournalLine(kT, "fd.service", 6, "attached lan0", 1) + "\n" +
        JournalLine(kT + 1, "f-dnsmasq.service", 3, "lease refused", 2) +
        "\n" + "Hint: not a JSON line\n");
  }

  void TearDown() override {
    confd_.reset();
    std::filesystem::remove_all(dir_);
  }

  auto Send(const std::string& command, std::vector<std::string> args,
            const std::string& role = "operator") -> proto::Response {
    auto tx = fw::NewFLocalTransport(cfg_);
    EXPECT_TRUE(tx.has_value());
    proto::Request req;
    req.id = "t";
    req.role = role;
    req.command = command;
    req.args = std::move(args);
    auto resp = (*tx)->SendRequest(req, std::chrono::seconds(10));
    EXPECT_TRUE(resp.has_value());
    return *resp;
  }

  static auto Body(const proto::Response& r) -> json {
    return json::parse(r.data.begin(), r.data.end(), nullptr, false);
  }

  std::filesystem::path dir_;
  fw::FLocalConfig cfg_;
  std::unique_ptr<FakeConfd> confd_;
};

TEST_F(ShowLog, AsksTheJournalVerbWithTheFilter) {
  confd_->Start();
  const auto resp = Send("show_log", {"fd", "dnsmasq", "priority", "err",
                                      "grep", "a.b", "since", "1h"});
  ASSERT_EQ(resp.status, proto::ResponseStatus::Ok)
      << (resp.error ? resp.error->message : "");
  const auto body = Body(resp);
  ASSERT_EQ(body["entries"].size(), 2U);
  EXPECT_EQ(body["entries"][0]["unit"], "fd");
  EXPECT_EQ(body["entries"][1]["unit"], "dnsmasq");
  EXPECT_EQ(body["entries"][1]["priority"], 3);
  EXPECT_EQ(body["cursor"], "s=a;i=2");
  const auto ran = confd_->Ran();
  ASSERT_EQ(ran.size(), 1U);
  const auto& argv = ran[0];
  EXPECT_TRUE(HasArg(argv, "--unit=fd.service"));
  EXPECT_TRUE(HasArg(argv, "--unit=f-dnsmasq.service"));
  EXPECT_FALSE(HasArg(argv, "--unit=ssh.service"));
  EXPECT_TRUE(HasArg(argv, "--priority=0..3"));
  // The text is matched literally, as the console's is.
  EXPECT_TRUE(HasArg(argv, "--grep=a\\.b"));
  EXPECT_TRUE(HasArg(argv, "--lines=50"));
  bool since = false;
  for (const auto& a : argv) since = since || a.starts_with("--since=@");
  EXPECT_TRUE(since);
}

TEST_F(ShowLog, TheDefaultIsEveryUnitInfoTheNewestFifty) {
  confd_->Start();
  ASSERT_EQ(Send("show_log", {}).status, proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("show_log", {"20"}).status, proto::ResponseStatus::Ok);
  const auto ran = confd_->Ran();
  ASSERT_EQ(ran.size(), 2U);
  EXPECT_TRUE(HasArg(ran[0], "--unit=fd.service"));
  EXPECT_TRUE(HasArg(ran[0], "--unit=ssh.service"));
  EXPECT_TRUE(HasArg(ran[0], "--priority=0..6"));
  EXPECT_TRUE(HasArg(ran[0], "--lines=50"));
  // `show log <lines>` still works.
  EXPECT_TRUE(HasArg(ran[1], "--lines=20"));
}

TEST_F(ShowLog, AViewerMayNotReadTheLogs) {
  confd_->Start();
  for (const auto* cmd : {"show_log", fw::kLogJournalWire}) {
    const auto resp = Send(cmd, {}, "readonly");
    ASSERT_EQ(resp.status, proto::ResponseStatus::Error);
    EXPECT_EQ(resp.error->code, "permission_denied");
  }
  EXPECT_TRUE(confd_->Ran().empty());
}

TEST_F(ShowLog, RefusalsSayWhy) {
  confd_->Start();
  auto resp = Send("show_log", {"nginx"});
  ASSERT_EQ(resp.status, proto::ResponseStatus::Error);
  EXPECT_NE(resp.error->message.find("not a unit"), std::string::npos);
  resp = Send("show_log", {"since", "soon"});
  ASSERT_EQ(resp.status, proto::ResponseStatus::Error);
  EXPECT_EQ(resp.error->message, "since: not a time");
  resp = Send("show_log", {"follow"});
  ASSERT_EQ(resp.status, proto::ResponseStatus::Error);
  EXPECT_EQ(resp.error->code, "no_terminal");
  resp = Send(fw::kLogExploreWire, {});
  ASSERT_EQ(resp.status, proto::ResponseStatus::Error);
  EXPECT_EQ(resp.error->code, "no_terminal");
}

TEST_F(ShowLog, TheShellsOwnAskPassesTheVerbsFlags) {
  confd_->Start();
  auto tx = fw::NewFLocalTransport(cfg_);
  ASSERT_TRUE(tx.has_value());
  cli::auth::CallerIdentity caller;
  caller.user = "op";
  caller.role = cli::RoleGate::OperatorOrAdmin;
  const auto source = fw::TransportJournal(**tx, caller);
  const auto got =
      source({{"units", "sshd"}, {"after", "s=a;i=1"}, {"limit", "500"}});
  ASSERT_TRUE(got.has_value()) << got.error();
  EXPECT_EQ((*got)["entries"].size(), 2U);
  const auto ran = confd_->Ran();
  ASSERT_EQ(ran.size(), 1U);
  EXPECT_TRUE(HasArg(ran[0], "--unit=ssh.service"));
  EXPECT_TRUE(HasArg(ran[0], "--after-cursor=s=a;i=1"));
  // A flag f-confd refuses is refused with its reason.
  const auto bad = source({{"units", "nginx"}});
  ASSERT_FALSE(bad.has_value());
  EXPECT_NE(bad.error().find("not one of the units"), std::string::npos);
}

TEST_F(ShowLog, WithNoConfdTheSameVerbRunsHere) {
  // No f-confd started: the CLI runs journalctl itself, with the
  // daemon's argument vector, and says where the lines came from.
  const auto fake = dir_ / "journalctl";
  {
    std::ofstream out(fake);
    out << "#!/bin/sh\n"
        << "echo \"$@\" > " << (dir_ / "argv").string() << "\n"
        << "cat <<'EOF'\n"
        << JournalLine(kT, "fd.service", 4, "slow", 7) << "\nEOF\n";
  }
  std::filesystem::permissions(fake, std::filesystem::perms::owner_all);
  cfg_.journalctl = fake.string();
  const auto resp = Send("show_log", {"fd", "priority", "warning"});
  ASSERT_EQ(resp.status, proto::ResponseStatus::Ok)
      << (resp.error ? resp.error->message : "");
  const auto body = Body(resp);
  ASSERT_EQ(body["entries"].size(), 1U);
  EXPECT_EQ(body["entries"][0]["message"], "slow");
  EXPECT_NE(body.value("note", "").find("f-confd is not answering"),
            std::string::npos);
  std::ifstream argv(dir_ / "argv");
  std::string line;
  std::getline(argv, line);
  EXPECT_NE(line.find("--unit=fd.service"), std::string::npos) << line;
  EXPECT_NE(line.find("--priority=0..4"), std::string::npos) << line;
}

TEST_F(ShowLog, TheAdapterDrawsTheTable) {
  confd_->Start();
  const auto resp = Send("show_log", {});
  auto adapter = fw::NewFwAdapter();
  cli::CommandSpec spec;
  for (const auto& c : adapter->Commands()) {
    if (c.path == "show log") spec = c;
  }
  ASSERT_EQ(spec.wire_command, "show_log");
  cli::render::TerminalCaps caps;
  caps.width = 100;
  std::ostringstream out;
  cli::render::Renderer r(out, caps, cli::render::OutputFormat::Table,
                          cli::render::EinheitDarkTheme());
  adapter->RenderResponse(spec, resp, r);
  const auto text = out.str();
  // The filter and the period first, then the columns, the time's
  // headed with the box's zone.
  EXPECT_EQ(text.find(" f's units, info and more urgent; any time\n"), 0U)
      << text;
  EXPECT_NE(text.find("\n TIME ("), std::string::npos) << text;
  EXPECT_NE(text.find(" | UNIT       | PRIORITY | MESSAGE\n"),
            std::string::npos)
      << text;
  EXPECT_NE(text.find("| fd         | info     | attached lan0\n"),
            std::string::npos)
      << text;
  EXPECT_LT(text.find("attached lan0"), text.find("lease refused"));

  std::ostringstream js;
  cli::render::Renderer jr(js, caps, cli::render::OutputFormat::Json,
                           cli::render::EinheitDarkTheme());
  adapter->RenderResponse(spec, resp, jr);
  std::istringstream lines(js.str());
  std::vector<json> parsed;
  for (std::string l; std::getline(lines, l);) {
    parsed.push_back(json::parse(l));
  }
  ASSERT_EQ(parsed.size(), 2U);
  EXPECT_EQ(parsed[1]["priority"], "err");
  EXPECT_EQ(parsed[1]["unit"], "dnsmasq");
}

/// `show log` the way `einheit-f show log ...` runs it: the framework's
/// one-shot shell, pipes and all, over this transport and adapter.
class ShellShowLog : public ShowLog {
 protected:
  struct Ran {
    bool ok = false;
    std::string out;
  };

  auto Run(const std::vector<std::string>& line, cli::RoleGate role,
           cli::render::OutputFormat format =
               cli::render::OutputFormat::Table,
           bool real_times = false) -> Ran {
    // The real grammar in a box at UTC, or the fixture's stand-in.
    if (real_times) cfg_.parse_time = nullptr;
    cfg_.log_clock = [] { return kT; };
    cfg_.log_zone = [](int64_t) { return fw::Zone{0, "UTC"}; };
    cli::shell::Shell s;
    auto tx = fw::NewFLocalTransport(cfg_);
    EXPECT_TRUE(tx.has_value());
    s.tx = std::move(*tx);
    s.adapter = fw::NewFwAdapter();
    for (auto& c : s.adapter->Commands()) {
      (void)cli::Register(s.tree, std::move(c));
    }
    s.caps.width = 100;
    s.format = format;
    s.caller.user = "op";
    s.caller.role = role;
    s.theme = cli::render::EinheitDarkTheme();
    std::ostringstream out;
    auto* old = std::cout.rdbuf(out.rdbuf());
    const auto r = cli::shell::RunOneshot(s, line);
    std::cout.rdbuf(old);
    return {.ok = r.has_value() &&
                  !(r->response && fw::IsRefusal(*r->response)),
            .out = out.str()};
  }
};

TEST_F(ShellShowLog, PrintsTheLinesNewestLast) {
  confd_->Start();
  const auto r =
      Run({"show", "log", "dnsmasq", "fd"}, cli::RoleGate::AdminOnly);
  ASSERT_TRUE(r.ok) << r.out;
  EXPECT_EQ(r.out.find(" dnsmasq, fd, info and more urgent; any time\n"
                       " TIME (UTC) "),
            0U)
      << r.out;
  EXPECT_LT(r.out.find("attached lan0"), r.out.find("lease refused"));
  EXPECT_EQ(
      r.out.substr(r.out.size() - std::string("lease refused\n").size()),
      "lease refused\n");
}

TEST_F(ShellShowLog, ThroughGrepTheCaptionAndTheHeaderStay) {
  confd_->Start();
  auto r = Run({"show", "log", "|", "grep", "lease"},
               cli::RoleGate::AdminOnly);
  ASSERT_TRUE(r.ok) << r.out;
  EXPECT_NE(r.out.find("f's units, info and more urgent; any time"),
            std::string::npos)
      << r.out;
  EXPECT_NE(r.out.find("TIME (UTC)"), std::string::npos) << r.out;
  EXPECT_NE(r.out.find("lease refused"), std::string::npos) << r.out;
  EXPECT_EQ(r.out.find("attached lan0"), std::string::npos) << r.out;
  // No mark reaches the reader.
  EXPECT_EQ(r.out.find('\x1e'), std::string::npos);
  r = Run({"show", "log", "|", "tail", "1"}, cli::RoleGate::AdminOnly);
  EXPECT_NE(r.out.find("TIME (UTC)"), std::string::npos) << r.out;
  EXPECT_NE(r.out.find("lease refused"), std::string::npos) << r.out;
  EXPECT_EQ(r.out.find("attached lan0"), std::string::npos) << r.out;
  r = Run({"show", "log", "|", "count"}, cli::RoleGate::AdminOnly);
  EXPECT_NE(r.out.find("2"), std::string::npos) << r.out;
}

TEST_F(ShellShowLog, ThroughAPipeAnEntryIsOneLine) {
  confd_->SetJournal(JournalLine(kT, "fd.service", 6,
                                 std::string(150, 'x') + " tail-word", 1));
  confd_->Start();
  const auto r = Run({"show", "log", "|", "grep", "tail-word"},
                     cli::RoleGate::AdminOnly);
  ASSERT_TRUE(r.ok) << r.out;
  // Wrapped, the matching line would be the continuation alone.
  EXPECT_NE(r.out.find("| fd         | info     | xxx"), std::string::npos)
      << r.out;
}

TEST_F(ShellShowLog, TimesInTheConsolesGrammarAndTheBoxsZone) {
  confd_->Start();
  const auto r = Run({"show", "log", "since", "2h"}, cli::RoleGate::AdminOnly,
                     cli::render::OutputFormat::Table, true);
  ASSERT_TRUE(r.ok) << r.out;
  EXPECT_NE(r.out.find(" f's units, info and more urgent; Last 2 hours"),
            std::string::npos)
      << r.out;
  EXPECT_NE(r.out.find(" TIME (UTC) "), std::string::npos) << r.out;
  const auto ran = confd_->Ran();
  ASSERT_EQ(ran.size(), 1U);
  EXPECT_TRUE(HasArg(ran[0], std::format("--since=@{}", kT - 7200)));
  // today until 10:00, in the box's zone (UTC here).
  const auto midnight = kT - (14 * 3600 + 3 * 60 + 22);
  const auto r2 = Run({"show", "log", "since", "today", "until", "10:00"},
                      cli::RoleGate::AdminOnly,
                      cli::render::OutputFormat::Table, true);
  ASSERT_TRUE(r2.ok) << r2.out;
  EXPECT_NE(r2.out.find("9 Dec 00:00 to 10:00"), std::string::npos)
      << r2.out;
  const auto ran2 = confd_->Ran();
  ASSERT_EQ(ran2.size(), 2U);
  EXPECT_TRUE(HasArg(ran2[1], std::format("--since=@{}", midnight)));
  EXPECT_TRUE(HasArg(ran2[1], std::format("--until=@{}", midnight + 36000)));
}

TEST_F(ShellShowLog, ABadTimeIsRefusedWithWhyAndAsksNothing) {
  confd_->Start();
  const auto r = Run({"show", "log", "since", "whenever"},
                     cli::RoleGate::AdminOnly,
                     cli::render::OutputFormat::Table, true);
  EXPECT_FALSE(r.ok);
  EXPECT_NE(r.out.find("'whenever' is not a time"), std::string::npos)
      << r.out;
  EXPECT_TRUE(confd_->Ran().empty());
}

TEST_F(ShellShowLog, LogsIsShowLog) {
  confd_->Start();
  const auto r = Run({"logs", "fd"}, cli::RoleGate::AdminOnly,
                     cli::render::OutputFormat::Json);
  ASSERT_TRUE(r.ok) << r.out;
  EXPECT_EQ(r.out.find("{"), 0U) << r.out;
  EXPECT_NE(r.out.find("\"time\":\"2026-12-09T14:03:22.000000Z\""),
            std::string::npos)
      << r.out;
}

TEST_F(ShellShowLog, AViewerIsRefused) {
  confd_->Start();
  const auto r = Run({"show", "log"}, cli::RoleGate::AnyAuthenticated);
  EXPECT_FALSE(r.ok);
  EXPECT_TRUE(confd_->Ran().empty());
}

TEST_F(ShellShowLog, TheExplorerCannotBePiped) {
  confd_->Start();
  const auto r = Run({"log", "explore", "|", "grep", "x"},
                     cli::RoleGate::AdminOnly);
  EXPECT_FALSE(r.ok);
  EXPECT_TRUE(confd_->Ran().empty());
}

/// The shell's own runner: follow and the explorer, nothing else.
class RunLog : public ShowLog {
 protected:
  auto Run(const std::vector<std::string>& line, cli::RoleGate role)
      -> std::optional<int> {
    cli::shell::Shell s;
    auto tx = fw::NewFLocalTransport(cfg_);
    EXPECT_TRUE(tx.has_value());
    s.tx = std::move(*tx);
    s.adapter = fw::NewFwAdapter();
    for (auto& c : s.adapter->Commands()) {
      (void)cli::Register(s.tree, std::move(c));
    }
    s.caller.role = role;
    const auto parsed = cli::Parse(s.tree, line, cli::RoleGate::AdminOnly);
    EXPECT_TRUE(parsed.has_value());
    std::ostringstream out;
    auto* old = std::cout.rdbuf(out.rdbuf());
    const auto rc = fw::RunLogCommand(s, *parsed, {.parse = cfg_.parse_time});
    std::cout.rdbuf(old);
    return rc;
  }
};

TEST_F(RunLog, APlainShowLogIsTheTransportsAndOthersPassBy) {
  confd_->Start();
  EXPECT_FALSE(Run({"show", "log", "fd"}, cli::RoleGate::AdminOnly));
  EXPECT_FALSE(Run({"show", "log", "nginx"}, cli::RoleGate::AdminOnly));
  EXPECT_FALSE(Run({"show", "status"}, cli::RoleGate::AdminOnly));
  EXPECT_TRUE(confd_->Ran().empty());
}

TEST_F(RunLog, AViewerMayNotFollow) {
  confd_->Start();
  EXPECT_EQ(Run({"show", "log", "follow"}, cli::RoleGate::AnyAuthenticated),
            std::optional<int>(1));
  EXPECT_TRUE(confd_->Ran().empty());
}

TEST_F(RunLog, ExploreWantsATerminal) {
  confd_->Start();
  // ctest runs with no terminal on stdin.
  if (::isatty(STDIN_FILENO) != 0) GTEST_SKIP() << "stdin is a terminal";
  EXPECT_EQ(Run({"log", "explore"}, cli::RoleGate::AdminOnly),
            std::optional<int>(1));
}

TEST(LogPipe, AFollowIsRefusedThroughAPipeAndThePlainIsNot) {
  cli::CommandTree tree;
  for (auto& c : fw::NewFwAdapter()->Commands()) {
    (void)cli::Register(tree, std::move(c));
  }
  auto parse = [&](std::vector<std::string> line) {
    return *cli::Parse(tree, line, cli::RoleGate::AdminOnly);
  };
  const auto why = fw::LogPipeRefusal(parse({"show", "log", "fd", "follow"}));
  ASSERT_TRUE(why.has_value());
  EXPECT_NE(why->find("grep <text>"), std::string::npos);
  EXPECT_FALSE(fw::LogPipeRefusal(parse({"show", "log", "fd"})));
  EXPECT_FALSE(fw::LogPipeRefusal(parse({"show", "status"})));
  EXPECT_TRUE(tree.by_path.at("log explore").interactive);
  EXPECT_FALSE(tree.by_path.at("show log").interactive);
}

TEST(LogCompletion, TabOffersUnitsKeywordsAndValues) {
  auto adapter = fw::NewFwAdapter();
  cli::CommandSpec show;
  cli::CommandSpec explore;
  for (const auto& c : adapter->Commands()) {
    if (c.path == "show log") show = c;
    if (c.path == "log explore") explore = c;
  }
  auto has = [](const std::vector<std::string>& v, const char* w) {
    return std::find(v.begin(), v.end(), w) != v.end();
  };
  auto v = adapter->CompleteArg(show, {}, "");
  EXPECT_TRUE(has(v, "fd") && has(v, "dnsmasq") && has(v, "priority") &&
              has(v, "follow"));
  v = adapter->CompleteArg(show, {"fd", "priority"}, "");
  EXPECT_EQ(v, (std::vector<std::string>{"emerg", "alert", "crit", "err",
                                         "warning", "notice", "info",
                                         "debug"}));
  v = adapter->CompleteArg(show, {"fd", "priority", "err"}, "");
  EXPECT_FALSE(has(v, "fd"));
  EXPECT_FALSE(has(v, "priority"));
  EXPECT_TRUE(has(v, "sshd") && has(v, "grep"));
  EXPECT_TRUE(has(adapter->CompleteArg(show, {"since"}, ""), "today"));
  EXPECT_TRUE(adapter->CompleteArg(show, {"grep"}, "").empty());
  EXPECT_FALSE(has(adapter->CompleteArg(explore, {}, ""), "follow"));
  // Through the framework, as Tab asks: filtered by what is typed.
  cli::CommandTree tree;
  for (auto& c : adapter->Commands()) (void)cli::Register(tree, std::move(c));
  const auto* a = adapter.get();
  const auto got = cli::ArgCompletions(
      tree, {"show", "log", "fd", "priority"}, "w",
      [a](const cli::CommandSpec& spec, const std::vector<std::string>& args,
          std::string_view word) { return a->CompleteArg(spec, args, word); });
  EXPECT_EQ(got, (std::vector<std::string>{"warning"}));
}

}  // namespace
