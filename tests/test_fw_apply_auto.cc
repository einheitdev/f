/// @file test_fw_apply_auto.cc
/// @brief `apply system auto` from the CLI's side of the wire.
///
/// The probe tests prove each decision table. These prove the operator
/// can reach them: that the verb routes through f-confd, that the check
/// runs INSIDE f-confd (the process that owns the revert timer, and the
/// only place a check can run and still confirm a commit that severed
/// management), that a healthy verdict keeps the configuration, that
/// anything else lets the box come back on its own, and that `show
/// system` tells a reconnecting operator what is watching the window
/// and what it last saw.
///
/// Every case asserts the CHECK — that it ran, and what it returned.
/// A test that only asserts "the configuration survived" passes
/// identically on a build where nothing ever evaluated anything.

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "adapters/fw/transport.h"
#include "einheit/cli/confd/health.h"
#include "einheit/cli/confd/runtime.h"
#include "einheit/cli/confd/zmq_server.h"
#include "einheit/cli/protocol/envelope.h"
#include "f/confd/system_backend.h"
#include "f/counters.h"
#include "f/health_probes.h"

namespace {

using std::chrono_literals::operator""s;
using std::chrono_literals::operator""ms;
using json = nlohmann::json;
namespace cli = einheit::cli;
namespace cc = cli::confd;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;

auto ConfigWithAddress(const std::string& addr) -> std::string {
  std::ostringstream o;
  o << "zones:\n"
    << "  lan:\n"
    << "interfaces:\n"
    << "  lan0:\n"
    << "    mac: \"52:54:00:aa:bb:02\"\n"
    << "    address: " << addr << "\n"
    << "    zone: lan\n";
  return o.str();
}

auto ReadFileText(const std::filesystem::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto WriteFileText(const std::filesystem::path& p,
                   const std::string& text) -> void {
  std::filesystem::create_directories(p.parent_path());
  std::ofstream out(p);
  out << text;
}

class Box {
 public:
  Box() {
    root_ = std::filesystem::temp_directory_path() /
            ("f_apply_auto_" + std::to_string(::getpid()) + "_" +
             std::to_string(++counter_));
    std::filesystem::remove_all(root_);
    std::filesystem::create_directories(root_);
    WriteFileText(config(), ConfigWithAddress("10.10.0.1/24"));
    WriteFileText(units(),
                  "{\n"
                  "  \"f-dnsmasq.service\": {\"active\": \"inactive\"}\n"
                  "}\n");
    ::setenv("FAKE_SYSTEMCTL_STATE", units().c_str(), 1);
  }

  ~Box() {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  auto config() const -> std::filesystem::path {
    return root_ / "system.yaml";
  }
  auto endpoint() const -> std::string {
    return "ipc://" + (root_ / "confd.sock").string();
  }
  auto events() const -> std::string {
    return "ipc://" + (root_ / "confd.pub").string();
  }
  auto units() const -> std::filesystem::path {
    return root_ / "units.json";
  }

  auto TransportConfig() const -> fw::FLocalConfig {
    fw::FLocalConfig cfg;
    cfg.systemctl_path = F_FAKE_SYSTEMCTL;
    cfg.system_config = config().string();
    cfg.dnsmasq_conf = (root_ / "dnsmasq.conf").string();
    cfg.confd_socket = endpoint();
    cfg.fd_socket = "ipc://" + (root_ / "fd.sock").string();
    cfg.fw_source = (root_ / "rules").string();
    cfg.policy_state_dir = (root_ / "state").string();
    cfg.editor_pref_path = (root_ / "editor.yaml").string();
    cfg.fwl_path = "/bin/true";
    cfg.networkd_dir = (root_ / "network").string();
    cfg.sysctl_dir = (root_ / "sysctl.d").string();
    cfg.sysctl_proc_dir = (root_ / "proc-sys").string();
    return cfg;
  }

  auto BackendOptions() const -> f::confd::SystemBackendOptions {
    f::confd::SystemBackendOptions o;
    o.config_path = config().string();
    o.snapshot_dir = (root_ / "snapshots").string();
    o.networkd_dir = (root_ / "network").string();
    o.sysctl_dir = (root_ / "sysctl.d").string();
    o.sysctl_proc_dir = (root_ / "proc-sys").string();
    o.dnsmasq_conf = (root_ / "dnsmasq.conf").string();
    o.activate = f::confd::NullActivator();
    return o;
  }

 private:
  std::filesystem::path root_;
  static inline int counter_ = 0;
};

/// What the probes this box registers will see, and a tally of how
/// often they were asked. The tally is the anti-vacuity instrument:
/// it is how a test says "the check RAN" rather than "the commit
/// survived".
struct FakeBox {
  std::atomic<int> link_reads{0};
  std::atomic<int> counter_reads{0};
  std::atomic<bool> link_up{true};
  /// Counter value served on each read. Bump it to make the counter
  /// move.
  std::atomic<std::uint64_t> packets{7};
  /// False to make fd unaskable.
  std::atomic<bool> fd_answers{true};
};

auto ProbeDeps(FakeBox* box) -> f::HealthProbeDeps {
  f::HealthProbeDeps d;
  d.link = [box](const std::string&) {
    ++box->link_reads;
    f::LinkObservation o;
    o.present = true;
    o.operstate = box->link_up.load() ? "up" : "down";
    return o;
  };
  d.counters =
      [box]() -> std::optional<std::vector<f::ZoneCounters>> {
    ++box->counter_reads;
    if (!box->fd_answers.load()) return std::nullopt;
    f::ZoneCounters z;
    z.zone = "lan";
    z.availability = f::CounterAvailability::kRead;
    f::CounterReading c;
    c.name = "lan_total";
    c.read = true;
    c.packets = box->packets.load();
    z.counters = {c};
    return std::vector<f::ZoneCounters>{z};
  };
  d.unit = [](const std::string&) {
    f::UnitObservation o;
    o.asked = true;
    o.active_state = "active";
    o.load_state = "loaded";
    o.result = "success";
    return o;
  };
  return d;
}

/// f-confd, in process, with f's real health registry over the fake
/// box.
class Confd {
 public:
  Confd(const Box& box, FakeBox* fake)
      : backend_(box.BackendOptions()),
        health_(std::make_shared<cc::HealthRegistry>()),
        runtime_(backend_, MakeOpts(health_, fake)),
        server_(runtime_, MakeCfg(box)) {}

  auto runtime() -> cc::Runtime& {
    return runtime_;
  }

 private:
  static auto MakeOpts(std::shared_ptr<cc::HealthRegistry> reg,
                       FakeBox* fake) -> cc::RuntimeOptions {
    f::RegisterHealthProbes(reg.get(), ProbeDeps(fake));
    cc::RuntimeOptions o;
    o.health = reg;
    o.health_interval = 50ms;
    o.health_timeout = 2s;
    return o;
  }
  static auto MakeCfg(const Box& box) -> cc::ZmqServerConfig {
    cc::ZmqServerConfig cfg;
    cfg.control_endpoint = box.endpoint();
    cfg.event_endpoint = box.events();
    return cfg;
  }

  f::confd::SystemBackend backend_;
  std::shared_ptr<cc::HealthRegistry> health_;
  cc::Runtime runtime_;
  cc::ZmqServer server_;
};

auto Req(const std::string& command,
         std::vector<std::string> args = {}) -> proto::Request {
  proto::Request r;
  r.id = "t";
  r.user = "operator";
  r.role = "admin";
  r.command = command;
  r.args = std::move(args);
  return r;
}

auto Body(const proto::Response& r) -> json {
  if (r.data.empty()) return json::object();
  try {
    return json::parse(std::string(r.data.begin(), r.data.end()));
  } catch (const std::exception&) {
    return json::object();
  }
}

template <class F>
auto WaitUntil(F pred, std::chrono::milliseconds timeout) -> bool {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) return true;
    std::this_thread::sleep_for(20ms);
  }
  return pred();
}

auto MakeTransport(const Box& box)
    -> std::unique_ptr<cli::transport::Transport> {
  auto tx = fw::NewFLocalTransport(box.TransportConfig());
  EXPECT_TRUE(tx.has_value());
  (*tx)->Connect();
  return std::move(*tx);
}

// ---------------------------------------------------------------------

TEST(ApplySystemAuto, RefusedWhenConfdIsNotRunning) {
  Box box;
  auto tx = MakeTransport(box);
  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));

  auto resp = tx->SendRequest(
      Req("apply_system_auto", {"1", "link", "lan0", "up"}), 10s);
  ASSERT_TRUE(resp.has_value());
  EXPECT_EQ(resp->status, proto::ResponseStatus::Error);
  ASSERT_TRUE(resp->error.has_value());
  EXPECT_EQ(resp->error->code, "no_confd");
  // The refusal names both halves that are missing, not just the timer.
  EXPECT_NE(resp->error->message.find("health check"),
            std::string::npos)
      << resp->error->message;
  EXPECT_FALSE(Body(*resp).value("applied", false));
}

TEST(ApplySystemAuto, AnUnknownCheckIsRefusedAndNothingIsApplied) {
  Box box;
  FakeBox fake;
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);
  const auto before = ReadFileText(box.config());

  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));
  auto resp = tx->SendRequest(
      Req("apply_system_auto", {"5", "vibes", "good"}), 10s);
  ASSERT_TRUE(resp.has_value());
  EXPECT_EQ(resp->status, proto::ResponseStatus::Error);
  ASSERT_TRUE(resp->error.has_value());
  EXPECT_EQ(resp->error->code, "bad_check");
  // The refusal lists the vocabulary this box actually has.
  EXPECT_NE(resp->error->message.find("counter <name> increasing"),
            std::string::npos)
      << resp->error->message;
  EXPECT_FALSE(confd.runtime().PendingConfirmState().armed);
  // And nothing ran, so nothing could have applied it either.
  EXPECT_EQ(fake.link_reads.load(), 0);
  EXPECT_EQ(fake.counter_reads.load(), 0);
  (void)before;
}

TEST(ApplySystemAuto, AHealthyCheckKeepsTheConfigurationAndItDemonstrablyRan) {
  Box box;
  FakeBox fake;
  fake.link_up.store(true);
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);

  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));
  auto resp = tx->SendRequest(
      Req("apply_system_auto", {"0.05", "link", "lan0", "up"}), 10s);
  ASSERT_TRUE(resp.has_value());
  ASSERT_EQ(resp->status, proto::ResponseStatus::Ok)
      << (resp->error ? resp->error->message : "");
  auto body = Body(*resp);
  EXPECT_TRUE(body.value("applied", false));
  EXPECT_TRUE(body.value("confirm_required", false));
  // The reply carries the check back, whole — three words, not one.
  EXPECT_EQ(body.value("check", ""), "link lan0 up");
  EXPECT_EQ(body.value("check_repeats", ""), "yes");

  ASSERT_TRUE(WaitUntil(
      [&] { return !confd.runtime().PendingConfirmState().armed; }, 5s));
  // The configuration survived...
  EXPECT_NE(ReadFileText(box.config()).find("192.168.5.1/24"),
            std::string::npos);
  // ...and it survived because a probe ran ON THE BOX and said so.
  EXPECT_GE(fake.link_reads.load(), 1);

  // Nothing reverts it afterwards either.
  std::this_thread::sleep_for(3s);
  EXPECT_NE(ReadFileText(box.config()).find("192.168.5.1/24"),
            std::string::npos)
      << "a confirmed window reverted anyway";
}

TEST(ApplySystemAuto, AFailingCheckLetsTheBoxComeBackOnItsOwn) {
  Box box;
  FakeBox fake;
  fake.link_up.store(false);
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);

  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));
  ASSERT_EQ(tx->SendRequest(
                  Req("apply_system_auto", {"0.02", "link", "lan0", "up"}),
                  10s)
                ->status,
            proto::ResponseStatus::Ok);

  // The evidence is the file on disk, not the reply: the box is
  // running the previous configuration again.
  EXPECT_TRUE(WaitUntil(
      [&] {
        return ReadFileText(box.config()).find("10.10.0.1/24") !=
               std::string::npos;
      },
      6s));
  EXPECT_FALSE(confd.runtime().PendingConfirmState().armed);
  // And it rolled back because the check said no, not because nothing
  // looked.
  EXPECT_GE(fake.link_reads.load(), 1);
}

TEST(ApplySystemAuto, AQuietCounterDoesNotConfirmAndSaysWhyWhileItWaits) {
  Box box;
  FakeBox fake;
  fake.packets.store(7);  // never moves
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);

  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));
  ASSERT_EQ(tx->SendRequest(
                  Req("apply_system_auto",
                      {"5", "counter", "lan_total", "increasing"}),
                  10s)
                ->status,
            proto::ResponseStatus::Ok);

  ASSERT_TRUE(WaitUntil([&] { return fake.counter_reads.load() >= 2; },
                        4s));
  auto fresh = MakeTransport(box);
  auto shown = fresh->SendRequest(Req("show_system"), 5s);
  ASSERT_TRUE(shown.has_value());
  auto confirm = Body(*shown).value("confirm", json::object());
  EXPECT_TRUE(confirm.value("pending", false)) << Body(*shown).dump();
  EXPECT_EQ(confirm.value("check", ""), "counter lan_total increasing");
  // Not a failure. The operator reading this is told the box has
  // nothing to say yet — and that a quiet link is not a failed one —
  // rather than being shown a verdict nobody earned.
  EXPECT_EQ(confirm.value("check_state", ""), "no_evidence");
  EXPECT_NE(confirm.value("check_detail", "").find("quiet link"),
            std::string::npos)
      << confirm.value("check_detail", "");

  ASSERT_EQ(tx->SendRequest(Req("confirm_system"), 5s)->status,
            proto::ResponseStatus::Ok);
}

TEST(ApplySystemAuto, ACounterThatStartsMovingConfirmsTheWindow) {
  Box box;
  FakeBox fake;
  fake.packets.store(7);
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);

  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));
  ASSERT_EQ(tx->SendRequest(
                  Req("apply_system_auto",
                      {"5", "counter", "lan_total", "increasing"}),
                  10s)
                ->status,
            proto::ResponseStatus::Ok);
  // Idle at first — and still armed, which is the point: it did not
  // give up on the first reading.
  ASSERT_TRUE(WaitUntil([&] { return fake.counter_reads.load() >= 3; },
                        4s));
  EXPECT_TRUE(confd.runtime().PendingConfirmState().armed);

  // Then a packet crosses the box.
  fake.packets.store(8);
  ASSERT_TRUE(WaitUntil(
      [&] { return !confd.runtime().PendingConfirmState().armed; }, 5s));
  EXPECT_NE(ReadFileText(box.config()).find("192.168.5.1/24"),
            std::string::npos);
}

TEST(ApplySystemAuto, AnFdThatCannotBeAskedIsReportedAsSuchAndRollsBack) {
  Box box;
  FakeBox fake;
  fake.fd_answers.store(false);
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);

  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));
  ASSERT_EQ(tx->SendRequest(
                  Req("apply_system_auto",
                      {"0.05", "counter", "lan_total", "increasing"}),
                  10s)
                ->status,
            proto::ResponseStatus::Ok);

  // "could not ask" is its own word, and it is not "unhealthy".
  ASSERT_TRUE(WaitUntil(
      [&] {
        return confd.runtime().PendingConfirmState().check_state ==
               "could_not_run";
      },
      4s));
  // Fail-closed all the same: an unaskable box is not a healthy box.
  EXPECT_TRUE(WaitUntil(
      [&] {
        return ReadFileText(box.config()).find("10.10.0.1/24") !=
               std::string::npos;
      },
      6s));
}

TEST(ApplySystemAuto, RollbackSystemAbortsTheWindowNow) {
  Box box;
  FakeBox fake;
  fake.packets.store(7);
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);

  // A revision to go back TO. `rollback system` restores a recorded
  // one, and the first commit on a fresh box has no predecessor.
  ASSERT_EQ(tx->SendRequest(Req("apply_system"), 10s)->status,
            proto::ResponseStatus::Ok);

  WriteFileText(box.config(), ConfigWithAddress("192.168.5.1/24"));
  ASSERT_EQ(tx->SendRequest(
                  Req("apply_system_auto",
                      {"5", "counter", "lan_total", "increasing"}),
                  10s)
                ->status,
            proto::ResponseStatus::Ok);
  ASSERT_TRUE(WaitUntil([&] { return fake.counter_reads.load() >= 1; },
                        4s));

  auto rolled = tx->SendRequest(Req("rollback_system"), 10s);
  ASSERT_TRUE(rolled.has_value());
  ASSERT_EQ(rolled->status, proto::ResponseStatus::Ok)
      << (rolled->error ? rolled->error->message : "");
  EXPECT_NE(ReadFileText(box.config()).find("10.10.0.1/24"),
            std::string::npos);
  EXPECT_FALSE(confd.runtime().PendingConfirmState().armed);

  // And a check that turns healthy afterwards confirms nothing: the
  // operator already resolved this window.
  fake.packets.store(99);
  std::this_thread::sleep_for(500ms);
  EXPECT_NE(ReadFileText(box.config()).find("10.10.0.1/24"),
            std::string::npos);
  EXPECT_FALSE(confd.runtime().PendingConfirmState().armed);
}

TEST(ApplySystemAuto, TheVerbIsRefusedWithoutACheck) {
  Box box;
  FakeBox fake;
  Confd confd(box, &fake);
  auto tx = MakeTransport(box);

  auto resp =
      tx->SendRequest(Req("apply_system_auto", {"5"}), 10s);
  ASSERT_TRUE(resp.has_value());
  EXPECT_EQ(resp->status, proto::ResponseStatus::Error);
  ASSERT_TRUE(resp->error.has_value());
  EXPECT_EQ(resp->error->code, "missing_args");
  EXPECT_FALSE(confd.runtime().PendingConfirmState().armed);
}

}  // namespace
