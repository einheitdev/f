/// @file test_fw_pipeline.cc
/// @brief The CLI's change pipeline end to end, without root: the real
/// transport, a fake fd that runs fd's own confirm-window state
/// machine on a real ZMQ socket, a stand-in compiler, and a real
/// f-confd runtime.
///
/// What must hold: nothing goes live without a window, the window
/// names its author, one change waits at a time whichever client made
/// it, every way a window ends leaves the files matching what is
/// loaded, and every refusal names the command that gets past it.

#include <gtest/gtest.h>

#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <zmq.hpp>

#include "adapters/fw/transport.h"
#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/confd/zmq_server.h"
#include "einheit/cli/protocol/envelope.h"
#include "f/confd/system_backend.h"
#include "f/confd/system_verbs.h"
#include "f/policy/files.h"
#include "f/policy_confirm.h"
#include "f/sysconfig/artifact.h"
#include "f/protocol.h"

namespace {

using std::chrono_literals::operator""s;
using json = nlohmann::json;
namespace fs = std::filesystem;
namespace cli = einheit::cli;
namespace cc = cli::confd;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;

constexpr const char* kPolicy =
    "zone lan = [lan0]\n"
    "\n"
    "@xdp(lan)\n"
    "\n"
    "allow if pkt.proto == icmp\n"
    "default drop\n";

constexpr const char* kSystem =
    "zones:\n"
    "  bench:\n"
    "interfaces:\n"
    "  lo:\n"
    "    mac: \"52:54:00:aa:bb:07\"\n"
    "    zone: bench\n";

/// The stand-in compiler. `check` refuses a file containing BROKEN,
/// with a line and column; `test` fails every .pkt containing FAIL.
/// A policy directory is assembled, and `split` is, by fwl's own
/// policydir (F_SOURCE_DIR is put in at run time).
constexpr const char* kFwl = R"py(#!/usr/bin/env python3
import json
import os
import sys

sys.path.insert(0, os.path.join("@F_SOURCE_DIR@", "fwl"))
from fwl import policydir  # noqa: E402

verb = sys.argv[1]
if verb == "split":
  print(json.dumps(policydir.split(open(sys.argv[2]).read())))
  sys.exit(0)
if verb == "check":
  path = sys.argv[2]
  text = (policydir.assemble_dir(__import__("pathlib").Path(path)).text
          if os.path.isdir(path) else open(path, encoding="utf-8").read())
  if "BROKEN" in text:
    print("error: 5:1: unexpected `BROKEN`; expected a rule")
    sys.exit(1)
  print("ok")
  sys.exit(0)
if verb == "test":
  tests = sys.argv[4]
  failed = 0
  names = sorted(n for n in os.listdir(tests) if n.endswith(".pkt"))
  for name in names:
    bad = "FAIL" in open(os.path.join(tests, name), encoding="utf-8").read()
    failed += 1 if bad else 0
    print(f"{'FAIL' if bad else 'PASS'}  {name}  (case)")
    print("      interpreter  "
          + ("fail  -- expected allow, got drop" if bad else "pass"))
  print(f"\n{len(names) - failed}/{len(names)} cases passed")
  sys.exit(1 if failed else 0)
sys.exit(2)
)py";

auto ReadText(const fs::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto WriteText(const fs::path& p, const std::string& text) -> void {
  fs::create_directories(p.parent_path());
  std::ofstream out(p);
  out << text;
}

/// fd, as far as the pipeline can tell: the real state machine, the
/// real file writes, and a "compiler" that refuses BROKEN.
class FakeFd {
 public:
  FakeFd(std::string endpoint, fs::path source)
      : endpoint_(std::move(endpoint)), source_(std::move(source)) {
    bundles_["v1"] = ReadText(source_);
    thread_ = std::thread([this] { Serve(); });
    while (!bound_.load() && !failed_.load()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  }
  ~FakeFd() {
    stop_.store(true);
    if (thread_.joinable()) thread_.join();
  }

  /// The text of the bundle in the packet path.
  auto Loaded() -> std::string {
    std::lock_guard<std::mutex> lk(mu_);
    return bundles_[current_];
  }
  auto Armed() -> bool {
    std::lock_guard<std::mutex> lk(mu_);
    return state_.armed;
  }
  auto State() -> f::PolicyConfirm {
    std::lock_guard<std::mutex> lk(mu_);
    return state_;
  }
  auto Compiles() -> int {
    std::lock_guard<std::mutex> lk(mu_);
    return compiles_;
  }
  auto Saw(uint8_t op) -> int {
    std::lock_guard<std::mutex> lk(mu_);
    int n = 0;
    for (auto c : seen_) n += c == op ? 1 : 0;
    return n;
  }
  /// Move the clock: the window's deadline is fd's.
  auto Advance(std::int64_t seconds) -> void {
    std::lock_guard<std::mutex> lk(mu_);
    now_ += seconds;
    f::ConfirmTick(&state_, &last_, Deps());
  }
  /// The tables fd says the running policy has, and what was asked
  /// of them.
  auto SetTables(json tables) -> void {
    std::lock_guard<std::mutex> lk(mu_);
    tables_ = std::move(tables);
  }
  /// One more packet the policy dropped.
  auto Drop(const std::string& zone, const std::string& src) -> void {
    std::lock_guard<std::mutex> lk(mu_);
    drops_.push_back({{"zone", zone}, {"src", src}, {"proto", "tcp"},
                      {"dst", "10.0.0.1"}, {"rule_index", -1},
                      {"time_ns", std::int64_t{0}}});
  }
  auto TableWrites() -> std::vector<std::pair<uint8_t, json>> {
    std::lock_guard<std::mutex> lk(mu_);
    return table_writes_;
  }
  /// What fd says of compiling the running bundle again
  /// (f/recompile.h).
  auto SetRecompile(json r) -> void {
    std::lock_guard<std::mutex> lk(mu_);
    recompile_ = std::move(r);
  }
  /// An fd from before the window named its author.
  auto MakeOld() -> void { old_.store(true); }
  /// Every compile from now on fails, as for a policy the kernel's
  /// compiler rejects.
  auto RefuseCompiles() -> void { refuse_.store(true); }
  /// A change somebody applied from the web console.
  auto ApplyFromConsole(const std::string& who, const std::string& text)
      -> json {
    std::lock_guard<std::mutex> lk(mu_);
    f::ConfirmRequest req;
    req.minutes = 5;
    req.who = who;
    req.from = "console 10.9.0.2";
    req.summary = "add to lan: allow tcp 8443";
    req.id = "ui-1";
    req.before = {{source_.string(), ReadText(source_)}};
    WriteText(source_, text);
    return f::ApplyConfirmed(&state_, &last_, Deps(), req);
  }

 private:
  auto Deps() -> f::ConfirmDeps {
    f::ConfirmDeps d;
    d.reload = [this]() -> std::expected<f::ConfirmReload, std::string> {
      // A policy directory is its files assembled, as fwl reads it.
      const auto text =
          fs::is_directory(source_)
              ? f::policy::PolicyText(*f::policy::ReadPolicyDir(source_))
              : ReadText(source_);
      if (refuse_.load() || text.find("BROKEN") != std::string::npos) {
        return std::unexpected(std::string(
            R"({"error":"error: 5:1: unexpected `BROKEN`","stage":)"
            R"("compile"})"));
      }
      ++compiles_;
      current_ = "v" + std::to_string(1 + compiles_);
      bundles_[current_] = text;
      return f::ConfirmReload{.version = current_,
                              .program_updated = true};
    };
    d.revert = [this](const std::string& v)
        -> std::expected<void, std::string> {
      if (!bundles_.contains(v)) return std::unexpected("no such bundle");
      current_ = v;
      return {};
    };
    d.current_version = [this] { return current_; };
    d.now_s = [this] { return now_; };
    d.source_root = source_.parent_path().string();
    d.source = source_.string();
    d.policy_dir = "policy";
    d.set_source = [this](const std::string& p) {
      source_ = p;
      return std::string();
    };
    d.read_file = f::ReadSourceFile;
    d.write_file = f::WriteSourceFile;
    d.remove_file = [root = d.source_root](const std::string& path) {
      return f::RemoveSourceFile(path, root);
    };
    d.source_changed = [] {};
    d.autoreload = [] { return false; };
    d.rules = [this] {
      return f::sysconfig::LoadChangeRules(RulesPath());
    };
    return d;
  }

  /// The rules file, beside the policy as on a box.
  auto RulesPath() const -> std::string {
    return (source_.parent_path() / "change-rules.yaml").string();
  }

  auto Handle(const std::string& body) -> std::string {
    std::lock_guard<std::mutex> lk(mu_);
    const auto op = static_cast<uint8_t>(body[0]);
    seen_.push_back(op);
    const auto payload = body.substr(1);
    if (op == 3) {
      json j = {{"fd_version", old_.load() ? "0.16.0" : "0.17.0"},
                {"autoreload", false}};
      f::ConfirmStatus(state_, last_, now_, &j);
      if (!old_.load()) j["control_protocol"] = f::kControlProtocol;
      if (!recompile_.is_null()) j["recompile"] = recompile_;
      return j.dump();
    }
    if (op == 22) return tables_.dump();
    if (op == 29) {
      // The events after `since`, as fd numbers them.
      const auto ask = json::parse(payload, nullptr, false);
      const auto since =
          ask.is_object() ? ask.value("since", std::uint64_t{0}) : 0;
      json out = {{"enabled", true}, {"events", json::array()},
                  {"next", drops_.size()},
                  {"stats", {{"recorded", drops_.size()}}}};
      for (std::size_t i = since; i < drops_.size(); ++i) {
        out["events"].push_back(drops_[i]);
      }
      return out.dump();
    }
    if (op == 19 || op == 20 || op == 31) {
      table_writes_.emplace_back(op, json::parse(payload));
      return R"({"ok":true,"changed":1})";
    }
    if (op == 34 && !old_.load()) {
      return f::sysconfig::ChangeRulesRequest(RulesPath(), payload).dump();
    }
    if (op == 4) {
      if (auto no = f::RulesRefusal(Deps(),
                                    f::ParsePlainRequest(payload))) {
        return no->dump();
      }
      auto r = Deps().reload();
      if (!r) return r.error();
      return json{{"status", "reloaded"}, {"version", r->version}}.dump();
    }
    if (op == 17) {
      auto req = f::ParseConfirmRequest(payload);
      if (!req) return json{{"error", req.error()}}.dump();
      return f::ApplyConfirmed(&state_, &last_, Deps(), *req).dump();
    }
    if (op == 18) {
      return f::ConfirmPolicy(&state_, &last_, Deps(),
                              f::ParseWho(payload))
          .dump();
    }
    if (op == 32 && !old_.load()) {
      return f::RevertNow(&state_, &last_, Deps(), f::ParseWho(payload))
          .dump();
    }
    if (op == 33 && !old_.load()) {
      auto req = f::ParseExtendRequest(payload);
      if (!req) return json{{"error", req.error()}}.dump();
      return f::ExtendConfirm(&state_, Deps(), req->first, req->second)
          .dump();
    }
    return R"({"error":"unknown command"})";
  }

  auto Serve() -> void {
    try {
      zmq::context_t ctx(1);
      zmq::socket_t sock(ctx, zmq::socket_type::rep);
      sock.set(zmq::sockopt::linger, 0);
      sock.set(zmq::sockopt::rcvtimeo, 20);
      sock.bind(endpoint_);
      bound_.store(true);
      while (!stop_.load()) {
        zmq::message_t req;
        if (!sock.recv(req, zmq::recv_flags::none)) continue;
        const std::string body(static_cast<char*>(req.data()), req.size());
        const auto reply =
            body.empty() ? std::string(R"({"error":"empty"})")
                         : Handle(body);
        zmq::message_t out(reply.size());
        std::memcpy(out.data(), reply.data(), reply.size());
        (void)sock.send(out, zmq::send_flags::none);
      }
    } catch (const zmq::error_t&) {
      failed_.store(true);
    }
  }

  std::string endpoint_;
  fs::path source_;
  std::mutex mu_;
  f::PolicyConfirm state_;
  f::ConfirmOutcome last_;
  std::map<std::string, std::string> bundles_;
  std::string current_ = "v1";
  int compiles_ = 0;
  std::int64_t now_ = 1'000'000;
  std::vector<uint8_t> seen_;
  std::atomic<bool> old_{false};
  std::atomic<bool> refuse_{false};
  json tables_ = {{"tables", json::array()}};
  json recompile_;
  std::vector<json> drops_;
  std::vector<std::pair<uint8_t, json>> table_writes_;
  std::thread thread_;
  std::atomic<bool> stop_{false};
  std::atomic<bool> bound_{false};
  std::atomic<bool> failed_{false};
};

/// A box in a temporary directory, with both daemons.
class Pipeline : public ::testing::Test {
 protected:
  void SetUp() override {
    // Short: a unix socket path is capped near 107 bytes.
    root_ = fs::path("/tmp") / ("f-pipe-" + std::to_string(::getpid()) +
                                "-" + std::to_string(++counter_));
    fs::remove_all(root_);
    fs::create_directories(root_ / "etc");
    WriteText(Source(), kPolicy);
    WriteText(System(), kSystem);
    {
      std::string fwl = kFwl;
      const std::string mark = "@F_SOURCE_DIR@";
      fwl.replace(fwl.find(mark), mark.size(), F_SOURCE_DIR);
      WriteText(root_ / "fwl", fwl);
    }
    ::chmod((root_ / "fwl").c_str(), 0755);
    WriteText(root_ / "units.json",
              "{\n  \"f-dnsmasq.service\": {\"active\": \"inactive\"}\n}\n");
    ::setenv("FAKE_SYSTEMCTL_STATE", (root_ / "units.json").c_str(), 1);
    fd_ = std::make_unique<FakeFd>("ipc://" + (root_ / "fd.sock").string(),
                                   Source());
  }
  void TearDown() override {
    tx_.clear();
    fd_.reset();
    confd_.reset();
    fs::remove_all(root_);
  }

  auto Source() const -> fs::path { return root_ / "etc" / "rules.fw"; }
  auto System() const -> fs::path { return root_ / "etc" / "system.yaml"; }
  auto Tests() const -> fs::path { return root_ / "etc" / "tests"; }
  auto RulesPath() const -> fs::path {
    return root_ / "etc" / "change-rules.yaml";
  }
  /// An admin sets one change rule, as `set change-rule` does.
  auto SetRule(const std::string& key, const std::string& value) -> void {
    auto& tx = Login();
    const auto r = Ask(tx, "root", "change_rule_set", {key, value});
    ASSERT_TRUE(Ok(r)) << Why(r);
  }

  auto Config() const -> fw::FLocalConfig {
    fw::FLocalConfig cfg;
    cfg.systemctl_path = F_FAKE_SYSTEMCTL;
    cfg.system_config = System().string();
    cfg.networkd_dir = (root_ / "network").string();
    cfg.sysctl_dir = (root_ / "sysctl.d").string();
    cfg.sysctl_proc_dir = (root_ / "proc-sys").string();
    cfg.dnsmasq_conf = (root_ / "dnsmasq.conf").string();
    cfg.confd_socket = "ipc://" + (root_ / "confd.sock").string();
    cfg.fd_socket = "ipc://" + (root_ / "fd.sock").string();
    cfg.fw_source = Source().string();
    cfg.policy_state_dir = (root_ / "state").string();
    cfg.fwl_path = (root_ / "fwl").string();
    cfg.editor_root = (root_ / "edroot").string();
    cfg.change_rules = RulesPath().string();
    return cfg;
  }

  /// f-confd, for the tests that change the system configuration.
  struct Confd {
    // As f-confd's own main builds it: the change rules are held here
    // too, from what a client says over the socket. A fixture without
    // the guard is how a codec that dropped every request's flags went
    // unseen: the CLI's own judgement passed, and nothing asked again.
    explicit Confd(const Pipeline& t)
        : backend(Options(t)),
          runtime(backend, Guarded(t)),
          server(runtime, Cfg(t)) {}
    static auto Guarded(const Pipeline& t) -> cc::RuntimeOptions {
      cc::RuntimeOptions o;
      const auto rules = t.RulesPath().string();
      const auto config = t.System().string();
      o.commit_guard = f::confd::SystemCommitGuard(
          [rules] { return f::sysconfig::LoadChangeRules(rules); },
          [config]() -> std::string {
            std::ifstream in(config, std::ios::binary);
            const std::string text((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
            return f::sysconfig::BodyDigest(text);
          });
      return o;
    }
    static auto Options(const Pipeline& t)
        -> f::confd::SystemBackendOptions {
      f::confd::SystemBackendOptions o;
      o.config_path = t.System().string();
      o.snapshot_dir = (t.root_ / "snapshots").string();
      o.networkd_dir = (t.root_ / "network").string();
      o.sysctl_dir = (t.root_ / "sysctl.d").string();
      o.sysctl_proc_dir = (t.root_ / "proc-sys").string();
      o.dnsmasq_conf = (t.root_ / "dnsmasq.conf").string();
      o.activate = f::confd::NullActivator();
      return o;
    }
    static auto Cfg(const Pipeline& t) -> cc::ZmqServerConfig {
      cc::ZmqServerConfig cfg;
      cfg.control_endpoint = "ipc://" + (t.root_ / "confd.sock").string();
      cfg.event_endpoint = "ipc://" + (t.root_ / "confd.pub").string();
      return cfg;
    }
    f::confd::SystemBackend backend;
    cc::Runtime runtime;
    cc::ZmqServer server;
  };
  /// f-confd with one revision already recorded, as on any box that
  /// has been configured: `rollback now` goes back to it.
  auto StartConfd() -> void {
    StartNewConfd();
    auto& tx = Login();
    const auto r = Ask(tx, "installer", "apply_system");
    EXPECT_TRUE(Ok(r)) << Why(r);
  }
  /// f-confd on a box nothing was ever applied to.
  auto StartNewConfd() -> void {
    confd_ = std::make_unique<Confd>(*this);
  }

  /// A login: one `einheit-f` process, with its own session state.
  auto Login() -> cli::transport::Transport& {
    auto tx = fw::NewFLocalTransport(Config());
    EXPECT_TRUE(tx.has_value());
    (*tx)->Connect();
    tx_.push_back(std::move(*tx));
    return *tx_.back();
  }

  static auto Ask(cli::transport::Transport& tx, const std::string& user,
                  const std::string& command,
                  std::vector<std::string> args = {}) -> proto::Response {
    proto::Request r;
    r.id = "t";
    r.user = user;
    r.role = "operator";
    r.command = command;
    r.args = std::move(args);
    auto resp = tx.SendRequest(r, 10s);
    EXPECT_TRUE(resp.has_value());
    return resp.value_or(proto::Response{});
  }

  static auto Body(const proto::Response& r) -> json {
    if (r.data.empty()) return json::object();
    return json::parse(std::string(r.data.begin(), r.data.end()), nullptr,
                       false);
  }
  static auto Why(const proto::Response& r) -> std::string {
    return r.error ? r.error->message + " | " + r.error->hint
                   : std::string(r.data.begin(), r.data.end());
  }
  static auto Ok(const proto::Response& r) -> bool {
    return r.status == proto::ResponseStatus::Ok;
  }

  fs::path root_;
  std::unique_ptr<FakeFd> fd_;
  std::unique_ptr<Confd> confd_;
  std::vector<std::unique_ptr<cli::transport::Transport>> tx_;
  static inline int counter_ = 0;
};

constexpr const char* kRule443 =
    "allow if pkt.proto == tcp and pkt.dst_port == 443";

// -- one edit, outside a session ---------------------------------------

TEST_F(Pipeline, ARuleSetOutsideASessionGoesLiveWithAWindow) {
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  const auto body = Body(r);
  // Live, and not confirmed, and the reply says which command confirms.
  EXPECT_TRUE(body.value("activated", false));
  EXPECT_TRUE(body.value("confirm_required", false));
  EXPECT_EQ(body.value("window_s", 0), 300);
  EXPECT_NE(body.value("headline", "").find("NOT CONFIRMED"),
            std::string::npos);
  ASSERT_TRUE(body["next"].is_array());
  EXPECT_NE(body["next"][0].get<std::string>().find("`confirm`"),
            std::string::npos);
  // fd wrote the file and loaded it, and knows whose change it is.
  EXPECT_NE(ReadText(Source()).find(kRule443), std::string::npos);
  EXPECT_NE(fd_->Loaded().find(kRule443), std::string::npos);
  const auto state = fd_->State();
  EXPECT_TRUE(state.armed);
  EXPECT_EQ(state.who, "ada");
  EXPECT_EQ(state.from, "cli");
  EXPECT_NE(state.summary.find(kRule443), std::string::npos);
  EXPECT_FALSE(state.restore.empty());
  // Never the unconfirmed reload it used to be.
  EXPECT_EQ(fd_->Saw(4), 0);
}

TEST_F(Pipeline, TheWindowRunningOutPutsTheFileBackToo) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  fd_->Advance(301);
  EXPECT_FALSE(fd_->Armed());
  EXPECT_EQ(fd_->Loaded(), kPolicy);
  // The CLI kept nothing and did nothing: fd put the text back.
  EXPECT_EQ(ReadText(Source()), kPolicy);
  const auto status = Body(Ask(tx, "ada", "show_status"));
  EXPECT_TRUE(status["pending_changes"].empty());
  EXPECT_EQ(status["policy_last_change"]["state"], "expired");
}

TEST_F(Pipeline, OneChangeWaitsAtATimeAndTheRefusalNamesIt) {
  auto& ada = Login();
  auto& bob = Login();
  ASSERT_TRUE(Ok(Ask(ada, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto before = ReadText(Source());
  for (const auto& [verb, args] :
       std::vector<std::pair<std::string, std::vector<std::string>>>{
           {"set_rule", {"lan", "allow", "udp", "53"}},
           {"no_rule", {"lan", "1"}},
           {"configure", {}},
           {"reload_firewall", {"confirmed", "5"}}}) {
    const auto r = Ask(bob, "bob", verb, args);
    ASSERT_FALSE(Ok(r)) << verb;
    EXPECT_EQ(r.error->code, "change_pending") << verb;
    EXPECT_NE(r.error->message.find("a policy change by ada (cli)"),
              std::string::npos)
        << r.error->message;
    EXPECT_NE(r.error->message.find("`confirm`"), std::string::npos);
    EXPECT_NE(r.error->message.find("`rollback now`"), std::string::npos);
    EXPECT_NE(r.error->hint.find("`configure`"), std::string::npos)
        << r.error->hint;
    EXPECT_EQ(ReadText(Source()), before) << verb;
  }
  EXPECT_EQ(fd_->Compiles(), 1);
}

TEST_F(Pipeline, AnotherLoginSeesItConfirmsItAndThenMayChange) {
  auto& ada = Login();
  auto& bob = Login();
  ASSERT_TRUE(Ok(Ask(ada, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto status = Body(Ask(bob, "bob", "show_status"));
  ASSERT_EQ(status["pending_changes"].size(), 1u);
  const auto text = status["pending_changes"][0]["text"].get<std::string>();
  EXPECT_NE(text.find("a policy change by ada (cli)"), std::string::npos);
  EXPECT_NE(text.find(kRule443), std::string::npos);
  EXPECT_NE(text.find("5 min left"), std::string::npos) << text;

  const auto confirmed = Ask(bob, "bob", "confirm");
  ASSERT_TRUE(Ok(confirmed)) << Why(confirmed);
  EXPECT_EQ(Body(confirmed)["changes"][0]["by"], "ada");
  EXPECT_FALSE(fd_->Armed());
  EXPECT_NE(ReadText(Source()).find(kRule443), std::string::npos);
  // And now there is room for the next one.
  ASSERT_TRUE(Ok(Ask(bob, "bob", "set_rule", {"lan", "allow", "udp", "53"})));
  EXPECT_EQ(fd_->State().who, "bob");
}

TEST_F(Pipeline, RollbackNowPutsThePolicyAndTheFileBack) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto r = Ask(tx, "ada", "rollback_now");
  ASSERT_TRUE(Ok(r)) << Why(r);
  const auto body = Body(r);
  EXPECT_EQ(body["status"], "reverted");
  EXPECT_EQ(body["changes"][0]["reverted_to"], "v1");
  EXPECT_EQ(body["changes"][0]["source_restored"].size(), 1u);
  EXPECT_EQ(ReadText(Source()), kPolicy);
  EXPECT_EQ(fd_->Loaded(), kPolicy);
  EXPECT_FALSE(fd_->Armed());
  EXPECT_EQ(fd_->Saw(32), 1);
}

TEST_F(Pipeline, ExtendMovesTheDeadlineAndLoadsNothing) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto r = Ask(tx, "ada", "extend_confirm", {"30"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(Body(r)["minutes"], 30);
  EXPECT_EQ(fd_->Compiles(), 1);
  fd_->Advance(301);
  EXPECT_TRUE(fd_->Armed());
  fd_->Advance(1500);
  EXPECT_FALSE(fd_->Armed());
  // A window that is not a window is refused here, by name.
  const auto bad = Ask(tx, "ada", "extend_confirm", {"0"});
  ASSERT_FALSE(Ok(bad));
  EXPECT_NE(bad.error->message.find("1 to 1440"), std::string::npos);
}

TEST_F(Pipeline, WithNothingWaitingEachVerbSaysSoAndWhereToLook) {
  auto& tx = Login();
  for (const char* verb : {"confirm", "rollback_now", "extend_confirm"}) {
    const auto r = Ask(tx, "ada", verb);
    ASSERT_FALSE(Ok(r)) << verb;
    EXPECT_EQ(r.error->code, "not_pending") << verb;
    EXPECT_NE(r.error->message.find("no change is waiting"),
              std::string::npos);
    EXPECT_FALSE(r.error->hint.empty()) << verb;
  }
  // The rollback that is NOT this one is named.
  EXPECT_NE(Ask(tx, "ada", "rollback_now").error->hint.find(
                "rollback system"),
            std::string::npos);
}

TEST_F(Pipeline, APolicyFdCannotCompileLeavesTheFileAlone) {
  // The CLI's own check passed (it checks one file, on a copy); fd's
  // compile of the real source is what refuses.
  fd_->RefuseCompiles();
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "policy_error");
  EXPECT_NE(r.error->message.find("5:1"), std::string::npos);
  EXPECT_NE(r.error->message.find("UNCHANGED"), std::string::npos);
  // fd wrote the file to compile it, and put it back.
  EXPECT_EQ(ReadText(Source()), kPolicy);
  EXPECT_FALSE(fd_->Armed());
  EXPECT_EQ(fd_->Loaded(), kPolicy);
}

TEST_F(Pipeline, AnEditThatFailsTheBoxsTestsIsRefusedBeforeFdIsAsked) {
  WriteText(Tests() / "ssh.pkt", "case ok\n");
  WriteText(Tests() / "web.pkt", "case FAIL\n");
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "tests_failed");
  EXPECT_NE(r.error->message.find("1 of 2 pass"), std::string::npos)
      << r.error->message;
  EXPECT_NE(r.error->message.find("web.pkt"), std::string::npos);
  EXPECT_NE(r.error->message.find("unchanged"), std::string::npos);
  // How to do it anyway is said, with the word spelled out.
  EXPECT_NE(r.error->hint.find("commit confirmed ignore-failing-tests"),
            std::string::npos)
      << r.error->hint;
  EXPECT_EQ(ReadText(Source()), kPolicy);
  EXPECT_EQ(fd_->Saw(17), 0);
}

TEST_F(Pipeline, AnFdFromBeforeTheWindowIsNamedAndNothingIsChanged) {
  fd_->MakeOld();
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "fd_too_old");
  EXPECT_NE(r.error->message.find("0.16.0"), std::string::npos);
  EXPECT_NE(r.error->message.find("systemctl restart fd"),
            std::string::npos);
  EXPECT_EQ(ReadText(Source()), kPolicy);
  EXPECT_EQ(fd_->Saw(17), 0);
}

// -- a session ---------------------------------------------------------

TEST_F(Pipeline, ASessionCollectsEditsAndAppliesThemWithOneWindow) {
  WriteText(Tests() / "ssh.pkt", "case ok\n");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  for (const auto& args : std::vector<std::vector<std::string>>{
           {"lan", "allow", "tcp", "443"}, {"lan", "allow", "udp", "53"}}) {
    const auto r = Ask(tx, "ada", "set_rule", args);
    ASSERT_TRUE(Ok(r)) << Why(r);
    EXPECT_FALSE(Body(r).value("activated", true));
  }
  // In the candidate, and nothing asked of fd yet.
  EXPECT_EQ(fd_->Saw(17) + fd_->Saw(4), 0);
  EXPECT_EQ(fd_->Loaded(), kPolicy);
  EXPECT_NE(Body(Ask(tx, "ada", "show_diff"))["diff"]
                .get<std::string>()
                .find("dst_port == 443"),
            std::string::npos);

  const auto check = Body(Ask(tx, "ada", "check_policy"));
  EXPECT_TRUE(check.value("ok", false));
  EXPECT_TRUE(check.value("candidate", false));
  const auto test = Body(Ask(tx, "ada", "test_policy"));
  EXPECT_EQ(test["state"], "pass");
  EXPECT_EQ(test["total"], 1);

  const auto r = Ask(tx, "ada", "commit_confirmed", {"7"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  const auto body = Body(r);
  EXPECT_EQ(body["window_s"], 420);
  EXPECT_EQ(body["test"]["state"], "pass");
  EXPECT_NE(body["summary"].get<std::string>().find("+1 more"),
            std::string::npos);
  // One compile, one window, both edits, and fd holds the way back.
  EXPECT_EQ(fd_->Compiles(), 1);
  const auto state = fd_->State();
  EXPECT_TRUE(state.armed);
  EXPECT_EQ(state.who, "ada");
  EXPECT_EQ(state.window_s, 420);
  ASSERT_EQ(state.restore.size(), 1u);
  EXPECT_EQ(state.restore[0].second.value_or(""), kPolicy);
  // The session is over: its lock is free for whoever comes next.
  const auto again = Ask(tx, "ada", "commit_confirmed");
  ASSERT_FALSE(Ok(again));
  EXPECT_EQ(again.error->code, "no_session");

  // Nobody confirms. Both edits go, from the files as well.
  fd_->Advance(421);
  EXPECT_EQ(ReadText(Source()), kPolicy);
  EXPECT_EQ(fd_->Loaded(), kPolicy);
}

TEST_F(Pipeline, ACommitIsRefusedWhileATestFailsUnlessTheWordIsGiven) {
  WriteText(Tests() / "web.pkt", "case FAIL\n");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto test = Body(Ask(tx, "ada", "test_policy"));
  EXPECT_EQ(test["state"], "fail");
  EXPECT_FALSE(test.value("ok", true));

  for (const char* verb : {"commit", "commit_confirmed"}) {
    const auto r = Ask(tx, "ada", verb);
    ASSERT_FALSE(Ok(r)) << verb;
    EXPECT_EQ(r.error->code, "tests_failed") << verb;
    EXPECT_NE(r.error->message.find("0 of 1 pass"), std::string::npos);
    EXPECT_NE(r.error->message.find("Nothing was applied"),
              std::string::npos);
    EXPECT_NE(r.error->hint.find("ignore-failing-tests"),
              std::string::npos);
  }
  EXPECT_EQ(fd_->Compiles(), 0);
  // A word that is nearly it does not do.
  EXPECT_FALSE(Ok(Ask(tx, "ada", "commit_confirmed", {"force"})));
  EXPECT_EQ(fd_->Compiles(), 0);

  const auto forced =
      Ask(tx, "ada", "commit_confirmed", {"ignore-failing-tests"});
  ASSERT_TRUE(Ok(forced)) << Why(forced);
  EXPECT_NE(Body(forced).value("tests_ignored", "").find("FAILING"),
            std::string::npos);
  EXPECT_TRUE(fd_->Armed());
}

TEST_F(Pipeline, ACandidateThatDoesNotCompileIsNeverForced) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  // An editor's save, in place.
  WriteText(Source(), std::string(kPolicy) + "BROKEN\n");
  const auto check = Body(Ask(tx, "ada", "check_policy"));
  EXPECT_FALSE(check.value("ok", true));
  EXPECT_EQ(check["files"][0]["diagnostics"][0]["line"], 5);
  const auto r =
      Ask(tx, "ada", "commit_confirmed", {"ignore-failing-tests"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "validation_failed");
  EXPECT_EQ(fd_->Saw(17), 0);
  // The session is still open, and its way back still works.
  const auto back = Ask(tx, "ada", "rollback");
  ASSERT_TRUE(Ok(back)) << Why(back);
  EXPECT_EQ(ReadText(Source()), kPolicy);
}

TEST_F(Pipeline, CheckSaysARunningBundleTheInstalledFwlCouldNotRemake) {
  auto& tx = Login();
  // Nothing to say: nothing said.
  fd_->SetRecompile({{"state", "current"}, {"attention", false}});
  EXPECT_FALSE(Body(Ask(tx, "ada", "check_policy")).contains("recompile"));
  fd_->SetRecompile({{"state", "failed"},
                     {"attention", true},
                     {"message", "v1 still runs: error: 3:1: x"}});
  const auto check = Body(Ask(tx, "ada", "check_policy"));
  EXPECT_TRUE(check.value("ok", false));
  ASSERT_TRUE(check.contains("recompile"));
  EXPECT_EQ(check["recompile"]["state"], "failed");
  EXPECT_EQ(check["recompile"]["message"], "v1 still runs: error: 3:1: x");
}

TEST_F(Pipeline, ASessionThatChangedNothingHasNothingToCommit) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "nothing_to_commit");
  EXPECT_EQ(fd_->Saw(17), 0);
}

TEST_F(Pipeline, APlainCommitHasNoWindowAndSaysSo) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto r = Ask(tx, "ada", "commit");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_FALSE(fd_->Armed());
  EXPECT_NE(Body(r).value("note", "").find("commit confirmed"),
            std::string::npos);
  EXPECT_NE(fd_->Loaded().find(kRule443), std::string::npos);
}

// -- the console's change, from the CLI --------------------------------

TEST_F(Pipeline, AChangeMadeInTheConsoleIsNamedAndConfirmedHere) {
  const auto edited = std::string(kPolicy) + "# from the console\n";
  ASSERT_FALSE(fd_->ApplyFromConsole("ada", edited).contains("error"));
  auto& tx = Login();
  const auto status = Body(Ask(tx, "kim", "show_status"));
  ASSERT_EQ(status["pending_changes"].size(), 1u);
  const auto text = status["pending_changes"][0]["text"].get<std::string>();
  EXPECT_NE(text.find("by ada (console 10.9.0.2)"), std::string::npos)
      << text;
  EXPECT_NE(text.find("add to lan: allow tcp 8443"), std::string::npos);
  // Nothing of the CLI's goes over it.
  EXPECT_FALSE(Ok(Ask(tx, "kim", "set_rule", {"lan", "allow", "udp", "53"})));
  const auto r = Ask(tx, "kim", "confirm");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_FALSE(fd_->Armed());
  EXPECT_EQ(ReadText(Source()), edited);
}

TEST_F(Pipeline, AChangeMadeInTheConsoleIsRevertedHereFilesAndAll) {
  ASSERT_FALSE(fd_->ApplyFromConsole("ada", std::string(kPolicy) + "# x\n")
                   .contains("error"));
  auto& tx = Login();
  const auto r = Ask(tx, "kim", "rollback_now");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(Body(r)["changes"][0]["by"], "ada");
  EXPECT_EQ(ReadText(Source()), kPolicy);
  EXPECT_EQ(fd_->Loaded(), kPolicy);
}

// -- the system configuration ------------------------------------------

TEST_F(Pipeline, ASystemSetOutsideASessionIsAppliedWithAWindow) {
  StartConfd();
  auto& ada = Login();
  auto& bob = Login();
  const auto r = Ask(ada, "ada", "iface_set_address", {"lo", "10.99.0.1/24"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  const auto body = Body(r);
  EXPECT_TRUE(body.value("confirm_required", false));
  EXPECT_EQ(body.value("window_s", 0), 300);
  EXPECT_NE(body.value("headline", "").find("NOT CONFIRMED"),
            std::string::npos);
  EXPECT_TRUE(confd_->runtime.PendingConfirmState().armed);

  // Named, with its author, to whoever looks.
  const auto status = Body(Ask(bob, "bob", "show_status"));
  ASSERT_EQ(status["pending_changes"].size(), 1u);
  EXPECT_NE(status["pending_changes"][0]["text"].get<std::string>().find(
                "a system change (revision 2) by ada"),
            std::string::npos)
      << status["pending_changes"].dump();

  // One change waits at a time, of either kind.
  const auto second =
      Ask(bob, "bob", "iface_set_address", {"lo", "10.99.0.2/24"});
  ASSERT_FALSE(Ok(second));
  EXPECT_EQ(second.error->code, "change_pending");
  const auto rule = Ask(bob, "bob", "set_rule", {"lan", "allow", "udp", "53"});
  ASSERT_FALSE(Ok(rule));
  EXPECT_NE(rule.error->message.find("a system change"), std::string::npos);
  // A system window cannot be extended, and the refusal says what can
  // be done instead.
  const auto ext = Ask(bob, "bob", "extend_confirm");
  ASSERT_FALSE(Ok(ext));
  EXPECT_EQ(ext.error->code, "not_extendable");
  EXPECT_NE(ext.error->hint.find("`rollback now`"), std::string::npos);

  const auto back = Ask(bob, "bob", "rollback_now");
  ASSERT_TRUE(Ok(back)) << Why(back);
  EXPECT_FALSE(confd_->runtime.PendingConfirmState().armed);
  EXPECT_EQ(ReadText(System()).find("10.99.0.1/24"), std::string::npos);
}

// f-confd's own gap, said as what it is: its timer goes back before
// its first revision and its `rollback previous` does not.
TEST_F(Pipeline, TheFirstRevisionOfABoxIsRevertedByHandToo) {
  // f-confd could not go back before the first revision it recorded
  // except by its deadline, so the one change nobody could take back
  // at once was the first one. `rollback previous` with a window open
  // now goes where the window goes.
  StartNewConfd();
  auto& tx = Login();
  ASSERT_TRUE(
      Ok(Ask(tx, "ada", "iface_set_address", {"lo", "10.99.0.1/24"})));
  ASSERT_TRUE(confd_->runtime.PendingConfirmState().armed);
  const auto r = Ask(tx, "ada", "rollback_now");
  ASSERT_TRUE(Ok(r)) << (r.error ? r.error->message : "");
  EXPECT_FALSE(confd_->runtime.PendingConfirmState().armed);
}

// f-confd keeps a candidate it refused to apply, and it does not exit:
// the one this client opened for a refused `set` held f-confd's edit
// lock from then on, and every later system change was told "configure
// mode is held by root (session confd-..., alive)".
TEST_F(Pipeline, ARefusedApplyDoesNotWedgeTheNextOne) {
  StartConfd();
  auto& tx = Login();
  // A generated unit somebody edited by hand: f-confd refuses to
  // overwrite it.
  fs::path unit;
  for (const auto& e : fs::directory_iterator(root_ / "network")) {
    unit = e.path();
  }
  ASSERT_FALSE(unit.empty()) << "the first apply wrote no unit";
  const auto generated = ReadText(unit);
  WriteText(unit, generated + "# edited by hand\n");
  const auto before = ReadText(System());
  const auto refused =
      Ask(tx, "ada", "iface_set_address", {"lo", "10.99.0.1/24"});
  ASSERT_FALSE(Ok(refused)) << Why(refused);
  // Nothing applied, the file as it was, and no window.
  EXPECT_EQ(ReadText(System()), before);
  EXPECT_FALSE(confd_->runtime.PendingConfirmState().armed);
  // The cause is fixed, and the same command now works.
  WriteText(unit, generated);
  const auto again =
      Ask(tx, "ada", "iface_set_address", {"lo", "10.99.0.1/24"});
  ASSERT_TRUE(Ok(again)) << Why(again);
  EXPECT_TRUE(confd_->runtime.PendingConfirmState().armed);
}

TEST_F(Pipeline, SystemEditsInASessionAreStagedAndGetOneWindow) {
  StartConfd();
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto first =
      Ask(tx, "ada", "iface_set_address", {"lo", "10.99.0.1/24"});
  ASSERT_TRUE(Ok(first)) << Why(first);
  EXPECT_TRUE(Body(first).value("staged", false));
  EXPECT_FALSE(Body(first).value("applied", true));
  const auto second = Ask(tx, "ada", "hostname_set", {"box7"});
  ASSERT_TRUE(Ok(second)) << Why(second);
  EXPECT_EQ(Body(second)["staged_edits"].size(), 2u);
  // Nothing on the box yet, and nothing asked of f-confd.
  EXPECT_EQ(ReadText(System()), kSystem);
  EXPECT_FALSE(confd_->runtime.PendingConfirmState().armed);

  const auto diff = Body(Ask(tx, "ada", "show_diff_system"));
  EXPECT_NE(diff["diff"].get<std::string>().find("10.99.0.1/24"),
            std::string::npos);
  EXPECT_NE(diff["diff"].get<std::string>().find("box7"),
            std::string::npos);
  EXPECT_EQ(diff["edits"].size(), 2u);

  // Only the system configuration changed, so the commit is its apply.
  const auto r = Ask(tx, "ada", "commit_confirmed", {"9"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_TRUE(Body(r).value("confirm_required", false));
  EXPECT_TRUE(confd_->runtime.PendingConfirmState().armed);
  const auto doc = ReadText(System());
  EXPECT_NE(doc.find("10.99.0.1/24"), std::string::npos);
  EXPECT_NE(doc.find("box7"), std::string::npos);
  // One revision for both edits (after the box's first), and the
  // policy was not touched.
  EXPECT_EQ(Body(Ask(tx, "ada", "show_commits"))["commits"].size(), 2u);
  EXPECT_EQ(fd_->Saw(17), 0);

  const auto back = Ask(tx, "ada", "rollback_now");
  ASSERT_TRUE(Ok(back)) << Why(back);
  EXPECT_EQ(ReadText(System()).find("box7"), std::string::npos);
}

TEST_F(Pipeline, StagedSystemEditsAreDroppedWithTheCandidateOrByName) {
  StartConfd();
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "hostname_set", {"box7"})));
  const auto dropped = Ask(tx, "ada", "discard_system");
  ASSERT_TRUE(Ok(dropped)) << Why(dropped);
  EXPECT_EQ(Body(dropped)["system_edits_dropped"], 1);
  EXPECT_EQ(Body(Ask(tx, "ada", "show_diff_system"))["diff"], "");
  ASSERT_TRUE(Ok(Ask(tx, "ada", "hostname_set", {"box8"})));
  const auto back = Ask(tx, "ada", "rollback");
  ASSERT_TRUE(Ok(back)) << Why(back);
  EXPECT_EQ(Body(back)["system_edits_dropped"], 1);
  EXPECT_EQ(ReadText(System()), kSystem);
}

TEST_F(Pipeline, BothDocumentsInOneSessionAreAppliedOneAtATime) {
  StartConfd();
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "hostname_set", {"box7"})));
  const auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "two_documents");
  EXPECT_NE(r.error->hint.find("apply system confirmed"),
            std::string::npos);
  // Nothing was applied, and the order it names works.
  EXPECT_EQ(fd_->Saw(17), 0);
  const auto sys = Ask(tx, "ada", "apply_system_confirmed");
  ASSERT_TRUE(Ok(sys)) << Why(sys);
  EXPECT_NE(ReadText(System()).find("box7"), std::string::npos);
  // The policy waits its turn behind the system window.
  EXPECT_EQ(Ask(tx, "ada", "commit_confirmed").error->code,
            "change_pending");
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));
  const auto pol = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(pol)) << Why(pol);
  EXPECT_TRUE(fd_->Armed());
}

TEST_F(Pipeline, AStagedEditIsNotAppliedOverSomebodyElsesChange) {
  StartConfd();
  auto& ada = Login();
  auto& bob = Login();
  ASSERT_TRUE(Ok(Ask(ada, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(ada, "ada", "hostname_set", {"box7"})));
  // Meanwhile bob changes the box and confirms it.
  ASSERT_TRUE(
      Ok(Ask(bob, "bob", "iface_set_address", {"lo", "10.99.0.1/24"})));
  ASSERT_TRUE(Ok(Ask(bob, "bob", "confirm")));
  const auto r = Ask(ada, "ada", "apply_system_confirmed");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "stale_candidate");
  EXPECT_NE(r.error->hint.find("discard system"), std::string::npos);
  // Bob's change is still there and ada's is not.
  const auto doc = ReadText(System());
  EXPECT_NE(doc.find("10.99.0.1/24"), std::string::npos);
  EXPECT_EQ(doc.find("box7"), std::string::npos);
}

// -- the policy's side of a zone ---------------------------------------

TEST_F(Pipeline, ANewPolicyZoneFromARangeGoesLiveWithAWindow) {
  auto& tx = Login();
  const auto r =
      Ask(tx, "ada", "zone_set", {"dmz", "interfaces", "eth1-eth3"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_TRUE(Body(r).value("confirm_required", false));
  const auto doc = ReadText(Source());
  EXPECT_NE(doc.find("zone dmz = [eth1, eth2, eth3]"), std::string::npos)
      << doc;
  // It filters from its first packet.
  EXPECT_NE(doc.find("@xdp(dmz)\ndefault drop"), std::string::npos) << doc;
  const auto state = fd_->State();
  EXPECT_TRUE(state.armed);
  EXPECT_NE(state.summary.find("new zone dmz"), std::string::npos)
      << state.summary;
  // The system configuration was not touched: that is `set zone dmz`.
  EXPECT_EQ(ReadText(System()), kSystem);
}

TEST_F(Pipeline, ZoneEditsInASessionJoinTheCandidate) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  for (const auto& args : std::vector<std::vector<std::string>>{
           {"lan", "interfaces", "lan1", "lan2"},
           {"lan", "drop-events", "on"},
           {"lan", "stats", "on"}}) {
    const auto r = Ask(tx, "ada", "zone_set", args);
    ASSERT_TRUE(Ok(r)) << args[1] << ": " << Why(r);
    EXPECT_FALSE(Body(r).value("activated", true));
  }
  EXPECT_NE(ReadText(Source()).find(
                "zone lan = [lan0, lan1, lan2] { drop_events = on  "
                "stats = on }"),
            std::string::npos)
      << ReadText(Source());
  ASSERT_TRUE(Ok(Ask(tx, "ada", "zone_set", {"lan", "stats", "off"})));
  ASSERT_TRUE(
      Ok(Ask(tx, "ada", "zone_delete", {"lan", "interfaces", "lan2"})));
  EXPECT_NE(ReadText(Source()).find(
                "zone lan = [lan0, lan1] { drop_events = on }"),
            std::string::npos)
      << ReadText(Source());
  EXPECT_EQ(fd_->Saw(17) + fd_->Saw(4), 0);
  // One window for all of it.
  const auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(fd_->Compiles(), 1);
  EXPECT_NE(Body(r)["summary"].get<std::string>().find("+4 more"),
            std::string::npos)
      << Body(r)["summary"];
}

TEST_F(Pipeline, ZoneEditsThatCannotBeAreRefusedInWords) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto before = ReadText(Source());
  // FWL has no empty zone.
  const auto empty =
      Ask(tx, "ada", "zone_delete", {"lan", "interfaces", "lan0"});
  ASSERT_FALSE(Ok(empty));
  EXPECT_NE(empty.error->message.find("no interface"), std::string::npos)
      << empty.error->message;
  // A port named under the wrong zone is not quietly taken out of
  // another.
  const auto wrong =
      Ask(tx, "ada", "zone_delete", {"lan", "interfaces", "eth9"});
  ASSERT_FALSE(Ok(wrong));
  EXPECT_NE(wrong.error->message.find("eth9 is not in zone lan"),
            std::string::npos);
  const auto range =
      Ask(tx, "ada", "zone_set", {"lan", "interfaces", "eth9-eth2"});
  ASSERT_FALSE(Ok(range));
  EXPECT_NE(range.error->message.find("eth2-eth9"), std::string::npos);
  const auto twice = Ask(tx, "ada", "zone_set", {"lan", "stats", "off"});
  ASSERT_FALSE(Ok(twice));
  EXPECT_NE(twice.error->message.find("off already"), std::string::npos);
  const auto same =
      Ask(tx, "ada", "zone_set", {"lan", "interfaces", "lan0"});
  ASSERT_FALSE(Ok(same));
  EXPECT_EQ(same.error->code, "no_change");
  const auto word = Ask(tx, "ada", "zone_set", {"lan", "stats", "maybe"});
  ASSERT_FALSE(Ok(word));
  EXPECT_NE(word.error->hint.find("set zone lan stats on|off"),
            std::string::npos);
  const auto none = Ask(tx, "ada", "zone_set", {"nope", "stats", "on"});
  ASSERT_FALSE(Ok(none));
  EXPECT_EQ(none.error->code, "no_such_zone");
  EXPECT_EQ(ReadText(Source()), before);
}

TEST_F(Pipeline, APolicyZoneIsDeletedWithItsBlock) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(
      Ok(Ask(tx, "ada", "zone_set", {"dmz", "interfaces", "eth1"})));
  ASSERT_NE(ReadText(Source()).find("@xdp(dmz)"), std::string::npos);
  const auto r = Ask(tx, "ada", "zone_delete", {"dmz", "policy"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(ReadText(Source()).find("dmz"), std::string::npos)
      << ReadText(Source());
  // The plain form is still the system configuration's.
  const auto sys = Ask(tx, "ada", "zone_delete", {"dmz"});
  ASSERT_FALSE(Ok(sys));
}

// -- tables, the wider rule, ban ---------------------------------------

TEST_F(Pipeline, ATableAndTheRuleThatReadsItAreOneChange) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto table = Ask(
      tx, "ada", "set_table",
      {"blocked", "kind", "cidr4", "max", "4096", "source",
       "/etc/f/tables/blocked.txt", "writable", "on"});
  ASSERT_TRUE(Ok(table)) << Why(table);
  const auto rule = Ask(tx, "ada", "set_rule",
                        {"lan", "drop", "from", "table", "blocked", "at",
                         "1"});
  ASSERT_TRUE(Ok(rule)) << Why(rule);
  const auto doc = ReadText(Source());
  // Declared before the first zone, as the compiler wants it.
  EXPECT_LT(doc.find("table blocked {"), doc.find("zone lan"));
  EXPECT_NE(doc.find("  writable = true"), std::string::npos) << doc;
  // The rule is first in the block: above the allow it has to beat.
  EXPECT_LT(doc.find("drop if pkt.src_ip in blocked"),
            doc.find("allow if pkt.proto == icmp"))
      << doc;
  EXPECT_EQ(fd_->Saw(17), 0);
  const auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(fd_->Compiles(), 1);
}

TEST_F(Pipeline, TheBuildersVocabularyIsWrittenAndReordered) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto ports = Ask(tx, "ada", "set_rule",
                         {"lan", "allow", "tcp", "80,443", "limit", "50"});
  ASSERT_TRUE(Ok(ports)) << Why(ports);
  EXPECT_NE(ReadText(Source()).find("pkt.dst_port in [80, 443]"),
            std::string::npos)
      << ReadText(Source());
  EXPECT_NE(ReadText(Source()).find("rate_limit(50"), std::string::npos);
  const auto count =
      Ask(tx, "ada", "set_rule", {"lan", "count", "lan_seen", "at", "1"});
  ASSERT_TRUE(Ok(count)) << Why(count);
  auto doc = ReadText(Source());
  EXPECT_LT(doc.find("count lan_seen"), doc.find("allow if pkt.proto == "
                                                 "icmp"));
  // Position 1 goes to position 2: icmp is first again.
  const auto moved = Ask(tx, "ada", "move_rule", {"lan", "1", "2"});
  ASSERT_TRUE(Ok(moved)) << Why(moved);
  doc = ReadText(Source());
  EXPECT_LT(doc.find("allow if pkt.proto == icmp"),
            doc.find("count lan_seen"));
  // Replace the counter by a drop, in its place.
  const auto replaced = Ask(tx, "ada", "set_rule",
                            {"lan", "drop", "udp", "53", "111", "replace",
                             "2"});
  ASSERT_TRUE(Ok(replaced)) << Why(replaced);
  doc = ReadText(Source());
  EXPECT_EQ(doc.find("lan_seen"), std::string::npos) << doc;
  EXPECT_NE(doc.find("drop if pkt.proto == udp and pkt.dst_port in [53, "
                     "111]"),
            std::string::npos)
      << doc;
  // The default stays last whatever was asked.
  EXPECT_GT(doc.find("default drop"), doc.find("dst_port in [53, 111]"));
  const auto same = Ask(tx, "ada", "move_rule", {"lan", "2", "2"});
  ASSERT_FALSE(Ok(same));
  EXPECT_EQ(same.error->code, "no_change");
  const auto bad = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp",
                                               "80-90"});
  ASSERT_FALSE(Ok(bad));
  EXPECT_NE(bad.error->message.find("port range"), std::string::npos);
  EXPECT_NE(bad.error->hint.find("from table <t>"), std::string::npos);
}

TEST_F(Pipeline, ATableARuleStillReadsIsNotDeleted) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_table",
                     {"banned", "kind", "ipv4", "max", "1024", "ttl",
                      "600"})));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule",
                     {"lan", "drop", "from", "table", "banned", "at",
                      "1"})));
  const auto refused = Ask(tx, "ada", "no_table", {"banned"});
  ASSERT_FALSE(Ok(refused));
  EXPECT_NE(refused.error->message.find("banned"), std::string::npos);
  EXPECT_NE(refused.error->hint.find("no rule"), std::string::npos);
  // A change keeps what it does not name.
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_table", {"banned", "ttl", "60"})));
  auto doc = ReadText(Source());
  EXPECT_NE(doc.find("ttl = 60"), std::string::npos) << doc;
  EXPECT_NE(doc.find("kind = ipv4"), std::string::npos) << doc;
  ASSERT_TRUE(Ok(Ask(tx, "ada", "no_rule", {"lan", "1"})));
  const auto gone = Ask(tx, "ada", "no_table", {"banned"});
  ASSERT_TRUE(Ok(gone)) << Why(gone);
  EXPECT_EQ(ReadText(Source()).find("banned"), std::string::npos);
  const auto none = Ask(tx, "ada", "no_table", {"banned"});
  ASSERT_FALSE(Ok(none));
  EXPECT_EQ(none.error->code, "no_such_table");
}

TEST_F(Pipeline, AnUpstreamAndAProxyRuleAreWrittenAndAnUsedOneKept) {
  // `proxy to` (LAYER7_REDESIGN.md § 7): `set upstream`, then `set
  // rule <zone> proxy to <upstream> <port>`.
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto up = Ask(tx, "ada", "set_upstream",
                      {"squid", "address", "10.0.2.5", "port", "3128"});
  ASSERT_TRUE(Ok(up)) << Why(up);
  const auto rule = Ask(tx, "ada", "set_rule",
                        {"lan", "proxy", "to", "squid", "80", "at", "1"});
  ASSERT_TRUE(Ok(rule)) << Why(rule);
  auto doc = ReadText(Source());
  EXPECT_LT(doc.find("upstream squid { address = 10.0.2.5 port = 3128 }"),
            doc.find("zone lan"))
      << doc;
  EXPECT_NE(doc.find("proxy to squid if pkt.proto == tcp and "
                     "pkt.dst_port == 80"),
            std::string::npos)
      << doc;
  const auto refused = Ask(tx, "ada", "no_upstream", {"squid"});
  ASSERT_FALSE(Ok(refused));
  EXPECT_NE(refused.error->message.find("proxy to squid"),
            std::string::npos);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_upstream",
                     {"squid", "address", "10.0.2.6", "port", "3128"})));
  EXPECT_NE(ReadText(Source()).find("address = 10.0.2.6"),
            std::string::npos);
  const auto bad = Ask(tx, "ada", "set_upstream",
                       {"squid", "address", "proxy.example", "port", "1"});
  ASSERT_FALSE(Ok(bad));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "no_rule", {"lan", "1"})));
  const auto gone = Ask(tx, "ada", "no_upstream", {"squid"});
  ASSERT_TRUE(Ok(gone)) << Why(gone);
  EXPECT_EQ(ReadText(Source()).find("upstream squid"), std::string::npos);
  const auto none = Ask(tx, "ada", "no_upstream", {"squid"});
  ASSERT_FALSE(Ok(none));
  EXPECT_EQ(none.error->code, "no_such_upstream");
}

TEST_F(Pipeline, ABanOnAFreshBoxSaysHowToMakeATable) {
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "ban", {"203.0.113.7"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "no_table");
  EXPECT_NE(r.error->message.find("Nothing was banned"),
            std::string::npos);
  EXPECT_NE(r.error->hint.find("set table blocked kind cidr4"),
            std::string::npos);
  EXPECT_TRUE(fd_->TableWrites().empty());
}

TEST_F(Pipeline, ABanIsAnEntryNowAndNoPolicyChange) {
  fd_->SetTables(
      {{"tables",
        {{{"name", "blocked"}, {"kind", "cidr4"}, {"writable", true},
          {"lifetime", "fed"}},
         {{"name", "banned"}, {"kind", "ipv4"}, {"writable", false},
          {"lifetime", "learned"}}}}});
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "ban", {"203.0.113.0/24"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(Body(r)["table"], "blocked");
  auto writes = fd_->TableWrites();
  ASSERT_EQ(writes.size(), 1u);
  EXPECT_EQ(writes[0].first, 19);
  EXPECT_EQ(writes[0].second["table"], "blocked");
  EXPECT_EQ(writes[0].second["entries"][0], "203.0.113.0/24");
  // No window was opened and none is needed.
  EXPECT_FALSE(fd_->Armed());
  EXPECT_FALSE(Body(r).contains("confirm_required"));
  // What a rule banned is forgotten; what a person banned is deleted.
  ASSERT_TRUE(Ok(Ask(tx, "ada", "unban", {"198.51.100.9", "banned"})));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "unban", {"203.0.113.0/24", "blocked"})));
  writes = fd_->TableWrites();
  ASSERT_EQ(writes.size(), 3u);
  EXPECT_EQ(writes[1].first, 31);
  EXPECT_EQ(writes[2].first, 20);
  // With two tables it could be in, an unban has to say which.
  const auto which = Ask(tx, "ada", "unban", {"203.0.113.0/24"});
  ASSERT_FALSE(Ok(which));
  EXPECT_NE(which.error->message.find("blocked, banned"),
            std::string::npos);
}

TEST_F(Pipeline, AVlanIsRemovedThroughTheSystemCandidate) {
  StartConfd();
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto made =
      Ask(tx, "ada", "vlan_set", {"v30", "parent", "lo", "id", "30"});
  ASSERT_TRUE(Ok(made)) << Why(made);
  EXPECT_NE(Body(Ask(tx, "ada", "show_diff_system"))["diff"]
                .get<std::string>()
                .find("v30"),
            std::string::npos);
  const auto port = Ask(tx, "ada", "vlan_delete", {"lo"});
  ASSERT_FALSE(Ok(port));
  EXPECT_NE(port.error->message.find("is a port, not a VLAN"),
            std::string::npos);
  const auto gone = Ask(tx, "ada", "vlan_delete", {"v30"});
  ASSERT_TRUE(Ok(gone)) << Why(gone);
  EXPECT_TRUE(Body(gone).value("staged", false));
  // Made and removed: the candidate is the box again.
  EXPECT_EQ(Body(Ask(tx, "ada", "show_diff_system"))["diff"], "no changes");
  EXPECT_EQ(ReadText(System()), kSystem);
}

// -- looking: drops filtered and followed ------------------------------

TEST_F(Pipeline, ShowDropsKeepsWhatTheFilterAsksFor) {
  fd_->Drop("wan", "203.0.113.7");
  fd_->Drop("lan", "10.9.0.2");
  fd_->Drop("wan", "198.51.100.4");
  auto& tx = Login();
  EXPECT_EQ(Body(Ask(tx, "ada", "show_drops"))["events"].size(), 3u);
  const auto wan = Body(Ask(tx, "ada", "show_drops", {"zone", "wan"}));
  EXPECT_EQ(wan["events"].size(), 2u);
  EXPECT_EQ(wan["filter"]["held"], 3);
  const auto one = Body(Ask(tx, "ada", "show_drops",
                            {"zone", "wan", "source", "203.0.113.0/24"}));
  ASSERT_EQ(one["events"].size(), 1u);
  EXPECT_EQ(one["events"][0]["src"], "203.0.113.7");
  const auto bad = Ask(tx, "ada", "show_drops", {"port", "22"});
  ASSERT_FALSE(Ok(bad));
  EXPECT_NE(bad.error->hint.find("since <n>s|m|h"), std::string::npos);
  // Following is the shell's watch, and the refusal says so.
  const auto follow = Ask(tx, "ada", "show_drops", {"--follow"});
  ASSERT_FALSE(Ok(follow));
  EXPECT_NE(follow.error->hint.find("watch show drops"), std::string::npos);
}

TEST_F(Pipeline, WatchingDropsDeliversWhatIsHeldThenOnlyWhatIsNew) {
  fd_->Drop("wan", "203.0.113.7");
  auto& tx = Login();
  std::mutex mu;
  std::vector<json> seen;
  auto sub = tx.Subscribe("drops", [&](const proto::Event& ev) {
    std::lock_guard<std::mutex> lk(mu);
    seen.push_back(json::parse(ev.data.begin(), ev.data.end()));
  });
  ASSERT_TRUE(sub.has_value()) << sub.error().message;
  auto wait_for = [&](std::size_t n) {
    for (int i = 0; i < 80; ++i) {
      {
        std::lock_guard<std::mutex> lk(mu);
        if (seen.size() >= n) return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return false;
  };
  ASSERT_TRUE(wait_for(1));
  fd_->Drop("lan", "10.9.0.2");
  ASSERT_TRUE(wait_for(2));
  (void)tx.Unsubscribe("drops");
  std::lock_guard<std::mutex> lk(mu);
  EXPECT_TRUE(seen[0].value("first", false));
  ASSERT_EQ(seen[0]["events"].size(), 1u);
  EXPECT_EQ(seen[0]["events"][0]["src"], "203.0.113.7");
  // The second batch is the new drop and not the old one again.
  ASSERT_EQ(seen[1]["events"].size(), 1u);
  EXPECT_EQ(seen[1]["events"][0]["src"], "10.9.0.2");
  // A quiet second published nothing.
  EXPECT_EQ(seen.size(), 2u);
}

TEST_F(Pipeline, ServingTimeIsAWordThatHasToBeTyped) {
  StartConfd();
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  const auto plain = Ask(tx, "ada", "ntp_set", {"bench", "0.pool.ntp.org"});
  ASSERT_TRUE(Ok(plain)) << Why(plain);
  EXPECT_FALSE(Body(plain).value("serve", true));
  auto diff = Body(Ask(tx, "ada", "show_diff_system"))["diff"]
                  .get<std::string>();
  EXPECT_NE(diff.find("0.pool.ntp.org"), std::string::npos) << diff;
  EXPECT_EQ(diff.find("serve: true"), std::string::npos) << diff;
  // A server needs an address to answer from (SC043), so the port
  // gets one in the same candidate.
  ASSERT_TRUE(
      Ok(Ask(tx, "ada", "iface_set_address", {"lo", "10.99.0.1/24"})));
  const auto serve =
      Ask(tx, "ada", "ntp_set", {"bench", "serve", "0.pool.ntp.org"});
  ASSERT_TRUE(Ok(serve)) << Why(serve);
  ASSERT_TRUE(Body(serve).value("staged", false)) << Body(serve).dump();
  EXPECT_TRUE(Body(serve).value("serve", false));
  diff = Body(Ask(tx, "ada", "show_diff_system"))["diff"]
             .get<std::string>();
  EXPECT_NE(diff.find("serve: true"), std::string::npos) << diff;
  // The word is not taken for an upstream.
  EXPECT_EQ(diff.find("- serve"), std::string::npos) << diff;
}

// -- the box's change rules ---------------------------------------------

TEST_F(Pipeline, AnAdminSetsAChangeRuleAndItIsShown) {
  auto& tx = Login();
  auto shown = Body(Ask(tx, "ada", "show_change_rules"));
  EXPECT_TRUE(shown.value("ok", false));
  EXPECT_EQ(shown["rules"]["confirm-required"], "off");
  EXPECT_EQ(shown["source"], "");
  EXPECT_EQ(shown["rows"].size(), 7u);

  const auto set =
      Ask(tx, "root", "change_rule_set", {"confirm-required", "on"});
  ASSERT_TRUE(Ok(set)) << Why(set);
  EXPECT_EQ(Body(set)["changed"]["to"], "on");
  EXPECT_EQ(fd_->Saw(34), 1);
  shown = Body(Ask(tx, "ada", "show_change_rules"));
  EXPECT_EQ(shown["rules"]["confirm-required"], "on");
  EXPECT_EQ(shown["source"], RulesPath().string());

  // A word the rule does not take never reaches fd.
  const auto bad = Ask(tx, "root", "change_rule_set", {"tests", "maybe"});
  ASSERT_FALSE(Ok(bad));
  EXPECT_EQ(bad.error->code, "bad_argument");
  const auto none = Ask(tx, "root", "change_rule_set", {"review"});
  ASSERT_FALSE(Ok(none));
  EXPECT_NE(none.error->message.find("confirm-required"),
            std::string::npos);
  EXPECT_EQ(fd_->Saw(34), 1);
}

TEST_F(Pipeline, APlainCommitIsRefusedWhenAWindowIsRequired) {
  SetRule("confirm-required", "on");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto r = Ask(tx, "ada", "commit");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->message.find("change rule `confirm-required: on`"),
            std::string::npos)
      << r.error->message;
  EXPECT_NE(r.error->message.find("set change-rule confirm-required"),
            std::string::npos);
  EXPECT_NE(r.error->message.find(RulesPath().string()), std::string::npos);
  EXPECT_NE(r.error->hint.find("commit confirmed"), std::string::npos);
  // Nothing was compiled, and fd was not asked to load anything.
  EXPECT_EQ(fd_->Compiles(), 0);
  EXPECT_EQ(fd_->Saw(4), 0);
  EXPECT_EQ(fd_->Loaded(), kPolicy);
  // `reload firewall` is an apply with no window too.
  const auto reload = Ask(tx, "ada", "reload_firewall");
  ASSERT_FALSE(Ok(reload));
  EXPECT_EQ(reload.error->code, "change_rule");
  // The session is still open and the confirmed commit goes through.
  const auto ok = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(ok)) << Why(ok);
  EXPECT_TRUE(fd_->Armed());
}

TEST_F(Pipeline, TheWindowIsHeldToTheRangeAndTheDefaultIsTheBoxs) {
  SetRule("confirm-max", "30");
  SetRule("confirm-default", "12");
  SetRule("confirm-min", "3");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  for (const auto& [minutes, rule] :
       std::vector<std::pair<std::string, std::string>>{
           {"2", "confirm-min"}, {"45", "confirm-max"}}) {
    const auto r = Ask(tx, "ada", "commit_confirmed", {minutes});
    ASSERT_FALSE(Ok(r)) << minutes;
    EXPECT_EQ(r.error->code, "change_rule");
    EXPECT_NE(r.error->message.find("change rule `" + rule),
              std::string::npos)
        << r.error->message;
    EXPECT_NE(r.error->hint.find("3 to 30"), std::string::npos);
  }
  EXPECT_EQ(fd_->Saw(17), 0);
  const auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(Body(r)["window_s"], 12 * 60);
  // `extend` is held to it as well, by fd.
  const auto far = Ask(tx, "ada", "extend_confirm", {"60"});
  ASSERT_FALSE(Ok(far));
  EXPECT_EQ(far.error->code, "change_rule");
  EXPECT_EQ(fd_->State().window_s, 12 * 60);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "extend_confirm")));
  EXPECT_EQ(fd_->State().window_s, 12 * 60);
}

TEST_F(Pipeline, ReviewWantsShowDiffAfterTheLastEdit) {
  SetRule("review", "on");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->message.find("change rule `review: on`"),
            std::string::npos);
  EXPECT_NE(r.error->hint.find("show diff"), std::string::npos);

  ASSERT_TRUE(Ok(Ask(tx, "ada", "show_diff")));
  // An edit after the diff was shown: it has to be shown again.
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "udp", "53"})));
  r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_EQ(fd_->Compiles(), 0);

  ASSERT_TRUE(Ok(Ask(tx, "ada", "show_diff")));
  r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_TRUE(fd_->Armed());
}

TEST_F(Pipeline, ReviewRefusesAnEditOutsideASession) {
  SetRule("review", "on");
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->hint.find("configure"), std::string::npos);
  EXPECT_EQ(ReadText(Source()), kPolicy);
  EXPECT_EQ(fd_->Saw(17), 0);
}

TEST_F(Pipeline, ACommitSaysWhatItIsForWhenTheRuleAsks) {
  SetRule("comment", "on");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  auto r = Ask(tx, "ada", "commit_confirmed", {"7"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->message.find("change rule `comment: on`"),
            std::string::npos);
  EXPECT_NE(r.error->hint.find("comment <text>"), std::string::npos);
  EXPECT_EQ(fd_->Compiles(), 0);

  r = Ask(tx, "ada", "commit_confirmed",
          {"7", "comment", "443", "for", "the", "proxy"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  const auto state = fd_->State();
  EXPECT_EQ(state.comment, "443 for the proxy");
  EXPECT_EQ(state.window_s, 420);
}

TEST_F(Pipeline, MustPassTakesTheWordAway) {
  SetRule("tests", "must-pass");
  WriteText(Tests() / "web.pkt", "case FAIL\n");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto r =
      Ask(tx, "ada", "commit_confirmed", {"ignore-failing-tests"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->message.find("change rule `tests: must-pass`"),
            std::string::npos);
  EXPECT_EQ(fd_->Compiles(), 0);
  // `reload firewall confirmed` runs no tests, so it may not apply.
  const auto reload = Ask(tx, "ada", "reload_firewall", {"confirmed", "5"});
  ASSERT_FALSE(Ok(reload));
  EXPECT_EQ(reload.error->code, "change_rule");
  EXPECT_NE(reload.error->message.find("were not run"), std::string::npos);
}

TEST_F(Pipeline, AnOverrideCarriesItsReasonToFd) {
  SetRule("tests", "override-reason");
  WriteText(Tests() / "web.pkt", "case FAIL\n");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  auto r = Ask(tx, "ada", "commit_confirmed", {"ignore-failing-tests"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->message.find("without a reason"), std::string::npos);
  r = Ask(tx, "ada", "commit_confirmed",
          {"ignore-failing-tests", "reason", "web.pkt", "is", "stale"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(fd_->State().override_reason, "web.pkt is stale");
}

TEST_F(Pipeline, WithTestsOffTheyAreNotRunAndTheReplySaysSo) {
  SetRule("tests", "off");
  WriteText(Tests() / "web.pkt", "case FAIL\n");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  const auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_EQ(Body(r)["test"]["state"], "skipped");
  EXPECT_NE(Body(r).value("tests_skipped", "").find("tests: off"),
            std::string::npos);
  EXPECT_TRUE(fd_->Armed());
}

TEST_F(Pipeline, TheRulesBindTheSystemConfigurationToo) {
  StartConfd();
  SetRule("confirm-required", "on");
  SetRule("comment", "on");
  auto& tx = Login();
  // The file as it is, with no window.
  auto r = Ask(tx, "ada", "apply_system");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->hint.find("apply system confirmed"), std::string::npos);
  // With a window and no comment.
  r = Ask(tx, "ada", "apply_system_confirmed", {"5"});
  ASSERT_FALSE(Ok(r));
  EXPECT_NE(r.error->message.find("change rule `comment: on`"),
            std::string::npos);
  // One `set` outside a session carries no comment either, and the
  // file is not touched.
  r = Ask(tx, "ada", "hostname_set", {"box7"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_EQ(ReadText(System()), kSystem);
  EXPECT_FALSE(confd_->runtime.PendingConfirmState().armed);

  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "hostname_set", {"box7"})));
  r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  r = Ask(tx, "ada", "commit_confirmed", {"comment", "rename", "the", "box"});
  ASSERT_TRUE(Ok(r)) << Why(r);
  EXPECT_TRUE(confd_->runtime.PendingConfirmState().armed);
  EXPECT_NE(ReadText(System()).find("box7"), std::string::npos);
}

TEST_F(Pipeline, AStagedSystemEditIsReviewedWithShowDiffSystem) {
  StartConfd();
  SetRule("review", "on");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "hostname_set", {"box7"})));
  auto r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_FALSE(Ok(r));
  EXPECT_NE(r.error->hint.find("show diff system"), std::string::npos);
  EXPECT_EQ(ReadText(System()), kSystem);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "show_diff_system")));
  r = Ask(tx, "ada", "commit_confirmed");
  ASSERT_TRUE(Ok(r)) << Why(r);
}

TEST_F(Pipeline, ARulesFileInErrorRefusesAppliesAndNotTheWayOut) {
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"})));
  ASSERT_TRUE(fd_->Armed());
  WriteText(RulesPath(), "review: maybe\n");
  const auto shown = Body(Ask(tx, "ada", "show_change_rules"));
  EXPECT_FALSE(shown.value("ok", true));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "rollback_now")));
  EXPECT_FALSE(fd_->Armed());
  const auto r = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_FALSE(Ok(r));
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_NE(r.error->message.find("cannot be read"), std::string::npos);
}

// ---- a policy in several files ---------------------------------------------

constexpr const char* kTwoZones =
    "zone wan = [eth0]\n"
    "zone lan = [lan0]\n"
    "\n"
    "@xdp(wan)\n"
    "allow if pkt.proto == icmp\n"
    "default drop\n"
    "\n"
    "# the inside\n"
    "@xdp(lan)\n"
    "allow if pkt.proto == icmp\n"
    "default drop\n";

// What `policy split` writes as main.fw for kTwoZones: everything above
// the first block's comments, and the zone files' import lines.
constexpr const char* kTwoZonesMain =
    "zone wan = [eth0]\n"
    "zone lan = [lan0]\n"
    "\n"
    "import \"zones/wan.fw\"\n"
    "import \"zones/lan.fw\"\n";

// `policy split` through fd's real window: the directory written, the
// one file gone, the source switched; a rule then lands in its zone's
// file alone; the deadline puts the file and the source back.
TEST_F(Pipeline, ASplitAndAZonesRuleThroughTheWindow) {
  WriteText(Source(), kTwoZones);
  auto& tx = Login();
  const auto split = Ask(tx, "ada", "policy_split");
  ASSERT_TRUE(Ok(split)) << Why(split);
  const auto dir = root_ / "etc" / "policy";
  EXPECT_FALSE(fs::exists(Source()));
  EXPECT_EQ(ReadText(dir / "main.fw"), kTwoZonesMain);
  EXPECT_EQ(ReadText(dir / "zones" / "lan.fw"),
            "# the inside\n@xdp(lan)\nallow if pkt.proto == icmp\n"
            "default drop\n");
  // The same text: the same program.
  EXPECT_EQ(fd_->Loaded(), kTwoZones);
  EXPECT_EQ(fd_->State().restore_source, Source().string());
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));
  // From now on the CLI works on the directory.
  const auto files = Body(Ask(tx, "ada", "show_files"));
  ASSERT_TRUE(files.contains("files")) << files.dump();
  EXPECT_EQ(files["files"][0]["name"], "main.fw");
  EXPECT_EQ(files["files"][2]["name"], "zones/lan.fw");
  const auto wan_before = ReadText(dir / "zones" / "wan.fw");
  const auto rule = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_TRUE(Ok(rule)) << Why(rule);
  EXPECT_NE(ReadText(dir / "zones" / "lan.fw").find("dst_port == 443"),
            std::string::npos);
  EXPECT_EQ(ReadText(dir / "zones" / "wan.fw"), wan_before);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "rollback_now")));
  EXPECT_EQ(ReadText(dir / "zones" / "lan.fw").find("443"), std::string::npos);
  // And back to one file, left to its deadline: the directory again.
  const auto join = Ask(tx, "ada", "policy_join");
  ASSERT_TRUE(Ok(join)) << Why(join);
  EXPECT_EQ(ReadText(root_ / "etc" / "rules.fw"), kTwoZones);
  EXPECT_FALSE(fs::exists(dir / "main.fw"));
  fd_->Advance(3600);
  EXPECT_FALSE(fs::exists(root_ / "etc" / "rules.fw"));
  EXPECT_EQ(ReadText(dir / "main.fw"), kTwoZonesMain);
}

// The files named as the owner likes, through fd's real window: a
// rename takes main.fw's import line with it, a zone's rule lands in
// whatever file holds its block, an added file is imported and a
// removed one is not, and main.fw stays.
TEST_F(Pipeline, PolicyFilesOfAnyNameThroughTheWindow) {
  WriteText(Source(), kTwoZones);
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "policy_split")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));
  const auto dir = root_ / "etc" / "policy";
  const auto lan_text = ReadText(dir / "zones" / "lan.fw");

  const auto renamed = Ask(tx, "ada", "policy_file_rename",
                           {"zones/lan.fw", "servers/web.fw"});
  ASSERT_TRUE(Ok(renamed)) << Why(renamed);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));
  EXPECT_FALSE(fs::exists(dir / "zones" / "lan.fw"));
  EXPECT_EQ(ReadText(dir / "servers" / "web.fw"), lan_text);
  EXPECT_EQ(ReadText(dir / "main.fw"),
            "zone wan = [eth0]\nzone lan = [lan0]\n\n"
            "import \"zones/wan.fw\"\nimport \"servers/web.fw\"\n");
  // The same text: the same program.
  EXPECT_EQ(fd_->Loaded(), kTwoZones);

  const auto rule = Ask(tx, "ada", "set_rule", {"lan", "allow", "tcp", "443"});
  ASSERT_TRUE(Ok(rule)) << Why(rule);
  EXPECT_NE(ReadText(dir / "servers" / "web.fw").find("dst_port == 443"),
            std::string::npos);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));

  const auto added = Ask(tx, "ada", "policy_file_add", {"notes/later.fw"});
  ASSERT_TRUE(Ok(added)) << Why(added);
  EXPECT_TRUE(fs::exists(dir / "notes" / "later.fw"));
  EXPECT_TRUE(ReadText(dir / "main.fw").ends_with(
      "import \"notes/later.fw\"\n"));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));
  const auto files = Body(Ask(tx, "ada", "show_files"));
  ASSERT_EQ(files["files"].size(), 4u) << files.dump();
  EXPECT_EQ(files["files"][2]["name"], "servers/web.fw");
  EXPECT_EQ(files["files"][3]["name"], "notes/later.fw");

  // main.fw is not taken away, nor a file named over another.
  EXPECT_FALSE(Ok(Ask(tx, "ada", "policy_file_remove", {"main.fw"})));
  EXPECT_FALSE(Ok(Ask(tx, "ada", "policy_file_rename",
                      {"zones/wan.fw", "servers/web.fw"})));
  EXPECT_TRUE(fs::exists(dir / "zones" / "wan.fw"));
  // An empty one is, with its line, and the directory it was in.
  const auto removed = Ask(tx, "ada", "policy_file_remove",
                           {"notes/later.fw"});
  ASSERT_TRUE(Ok(removed)) << Why(removed);
  EXPECT_FALSE(fs::exists(dir / "notes"));
  EXPECT_EQ(ReadText(dir / "main.fw").find("later"), std::string::npos);
  // And the deadline puts it back.
  fd_->Advance(3600);
  EXPECT_TRUE(fs::exists(dir / "notes" / "later.fw"));

  // What is not a policy file's path is refused before anything.
  for (const char* bad : {"../x.fw", "/etc/x.fw", "x.txt", ".x.fw"}) {
    const auto r = Ask(tx, "ada", "policy_file_add", {bad});
    EXPECT_FALSE(Ok(r)) << bad;
  }
  EXPECT_FALSE(fs::exists(root_ / "etc" / "x.fw"));
}

// In a configure session: `edit <zone>` opens the file that holds the
// zone's block, whatever its name; `edit <file>.fw` of a new file and
// `new file` import it in main.fw in the candidate, `rename file` and
// `delete file` keep the line in step, and a rollback puts all of it
// back.
TEST_F(Pipeline, ASessionKeepsMainsImportsInStep) {
  WriteText(Source(), kTwoZones);
  // An editor that marks what it was given.
  WriteText(root_ / "ed", "#!/bin/sh\necho '# edited' >> \"$1\"\n");
  ::chmod((root_ / "ed").c_str(), 0755);
  // The configured editor, `nano`, is that script.
  fs::create_directories(root_ / "edroot" / "usr" / "bin");
  fs::create_symlink(root_ / "ed", root_ / "edroot" / "usr" / "bin" / "nano");
  WriteText(System(), ReadText(System()) + "editor: nano\n");
  auto& tx = Login();
  ASSERT_TRUE(Ok(Ask(tx, "ada", "policy_split")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "policy_file_rename",
                     {"zones/lan.fw", "servers/web.fw"})));
  ASSERT_TRUE(Ok(Ask(tx, "ada", "confirm")));
  const auto dir = root_ / "etc" / "policy";
  const auto main_before = ReadText(dir / "main.fw");
  const auto web_before = ReadText(dir / "servers" / "web.fw");
  ASSERT_TRUE(Ok(Ask(tx, "ada", "configure")));

  const auto lan = Ask(tx, "ada", "edit", {"lan"});
  ASSERT_TRUE(Ok(lan)) << Why(lan);
  EXPECT_EQ(Body(lan)["file"], (dir / "servers" / "web.fw").string());
  EXPECT_EQ(ReadText(dir / "servers" / "web.fw"), web_before + "# edited\n");

  const auto office = Ask(tx, "ada", "edit", {"office.fw"});
  ASSERT_TRUE(Ok(office)) << Why(office);
  EXPECT_EQ(ReadText(dir / "office.fw"), "# office.fw\n# edited\n");
  EXPECT_EQ(ReadText(dir / "main.fw"), main_before + "import \"office.fw\"\n");

  ASSERT_TRUE(Ok(Ask(tx, "ada", "new_file", {"notes/a"})));
  EXPECT_TRUE(fs::exists(dir / "notes" / "a.fw"));
  EXPECT_NE(ReadText(dir / "main.fw").find("import \"notes/a.fw\"\n"),
            std::string::npos);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "rename_file", {"notes/a.fw", "notes/b"})));
  EXPECT_FALSE(fs::exists(dir / "notes" / "a.fw"));
  EXPECT_NE(ReadText(dir / "main.fw").find("import \"notes/b.fw\"\n"),
            std::string::npos);
  ASSERT_TRUE(Ok(Ask(tx, "ada", "delete_file", {"notes/b.fw"})));
  EXPECT_EQ(ReadText(dir / "main.fw").find("notes/"), std::string::npos);
  EXPECT_FALSE(Ok(Ask(tx, "ada", "delete_file", {"main.fw"})));

  ASSERT_TRUE(Ok(Ask(tx, "ada", "rollback")));
  EXPECT_EQ(ReadText(dir / "main.fw"), main_before);
  EXPECT_EQ(ReadText(dir / "servers" / "web.fw"), web_before);
  EXPECT_FALSE(fs::exists(dir / "office.fw"));
}

// A split refuses what it cannot keep, and nothing is changed.
TEST_F(Pipeline, ASplitThatCannotKeepTheOrderChangesNothing) {
  const std::string swapped =
      "zone wan = [eth0]\nzone lan = [lan0]\n@xdp(lan)\ndefault drop\n"
      "@xdp(wan)\ndefault drop\n";
  WriteText(Source(), swapped);
  auto& tx = Login();
  const auto r = Ask(tx, "ada", "policy_split");
  ASSERT_FALSE(Ok(r));
  EXPECT_NE(r.error->message.find("order"), std::string::npos)
      << r.error->message;
  EXPECT_EQ(ReadText(Source()), swapped);
  EXPECT_FALSE(fs::exists(root_ / "etc" / "policy"));
  EXPECT_EQ(fd_->Compiles(), 0);
}

}  // namespace
