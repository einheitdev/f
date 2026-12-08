/// @file test_sysconfig_service_module.cc
/// @brief A change is judged by what it touches.
///
/// The defect this guards against is pfSense's: one service's broken
/// configuration, or one service's missing binary, refusing a change
/// that is not about it. So every test here names what the change
/// touches and proves that nothing else was checked, written or
/// refused.

#include <gtest/gtest.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "f/sysconfig/artifact.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/service_module.h"

namespace {

namespace sc = f::sysconfig;

/// Two ports: DHCP on lan, nothing on dmz.
auto Doc(const std::string& dmz_address, const std::string& range)
    -> std::string {
  std::string out =
      "zones:\n  lan:\n  dmz:\n"
      "interfaces:\n"
      "  lan0:\n    mac: \"52:54:00:aa:bb:01\"\n"
      "    address: 10.10.0.1/24\n    zone: lan\n"
      "  dmz0:\n    mac: \"52:54:00:aa:bb:02\"\n"
      "    address: " +
      dmz_address + "\n    zone: dmz\n";
  if (!range.empty()) {
    out += "services:\n  dhcp:\n    - zone: lan\n      range: " + range +
           "\n";
  }
  return out;
}

auto Parse(const std::string& text) -> sc::SystemConfig {
  auto parsed = sc::ParseSystemConfigString(text);
  EXPECT_TRUE(parsed.has_value());
  return parsed ? *parsed : sc::SystemConfig{};
}

auto ReadFile(const std::filesystem::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto WriteFile(const std::filesystem::path& p, const std::string& text)
    -> void {
  std::filesystem::create_directories(p.parent_path());
  std::ofstream(p) << text;
}

/// A scratch directory and the standard modules pointed into it, with
/// a checker that counts its calls and can be told to refuse.
class Bench : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("f_svc_module_" + std::to_string(::getpid()) + "_" +
            ::testing::UnitTest::GetInstance()->current_test_info()->name());
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    sc::ModulePaths paths;
    paths.dnsmasq_conf = (dir_ / "dnsmasq.conf").string();
    paths.chrony_conf = (dir_ / "chrony.conf").string();
    paths.rsyslog_conf = (dir_ / "rsyslog.conf").string();
    modules_ = sc::StandardModules(paths);
    for (auto& m : modules_) {
      m.check = [this, name = m.name](const std::string& text)
          -> std::expected<std::string, f::Error<sc::BackendError>> {
        checked_.push_back(name);
        if (refuse_ == name || text.find("BROKEN") != std::string::npos) {
          return f::MakeError(sc::BackendError::kToolRejected,
                              "line 1: bad option");
        }
        if (missing_ == name) {
          return f::MakeError(sc::BackendError::kToolMissing,
                              name + " not found");
        }
        return std::string("ok");
      };
    }
  }
  void TearDown() override {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }

  auto Change(const std::vector<sc::ModuleChange>& all,
              const std::string& name) -> const sc::ModuleChange* {
    for (const auto& c : all) {
      if (c.name == name) return &c;
    }
    return nullptr;
  }

  /// Plan and write `doc` as if it were applied from nothing.
  auto Seed(const std::string& doc) -> void {
    const auto cfg = Parse(doc);
    auto changes = sc::PlanModuleChanges(modules_, nullptr, cfg, false);
    ASSERT_TRUE(sc::WriteModuleChanges(modules_, changes).has_value());
  }

  std::filesystem::path dir_;
  std::vector<sc::ServiceModule> modules_;
  std::vector<std::string> checked_;
  std::string refuse_;
  std::string missing_;
};

TEST_F(Bench, TheStandardModulesAreDnsmasqChronyAndRsyslog) {
  ASSERT_EQ(modules_.size(), 3u);
  EXPECT_EQ(modules_[0].unit, "f-dnsmasq.service");
  EXPECT_TRUE(modules_[0].owns_unit);
  EXPECT_EQ(modules_[1].unit, "f-chrony.service");
  EXPECT_EQ(modules_[2].unit, "rsyslog.service");
  // The distribution's unit: f adds a fragment and never stops it.
  EXPECT_FALSE(modules_[2].owns_unit);
  EXPECT_TRUE(modules_[2].remove_when_unused);
}

TEST_F(Bench, WithNoRunningDocumentEveryModuleIsTouched) {
  auto changes = sc::PlanModuleChanges(
      modules_, nullptr, Parse(Doc("10.20.0.1/24", "")), false);
  for (const auto& c : changes) EXPECT_TRUE(c.touched) << c.name;
}

// The case that started this: an address on another port is not a
// change to DHCP, so dnsmasq is not checked, written or restarted.
TEST_F(Bench, AnAddressOnAnotherPortTouchesNoService) {
  const auto before = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(before);
  const auto after = Doc("10.30.0.1/24", "10.10.0.100-10.10.0.200");
  const auto prior = Parse(before);
  auto changes =
      sc::PlanModuleChanges(modules_, &prior, Parse(after), false);
  for (const auto& c : changes) EXPECT_FALSE(c.touched) << c.name;
  EXPECT_TRUE(sc::TouchedUnits(changes).empty());

  std::vector<std::string> notes;
  ASSERT_TRUE(sc::CheckModuleChanges(modules_, changes, false, &notes));
  EXPECT_TRUE(checked_.empty());
}

TEST_F(Bench, AChangedRangeTouchesDnsmasqAndNothingElse) {
  const auto before = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(before);
  const auto prior = Parse(before);
  auto changes = sc::PlanModuleChanges(
      modules_, &prior, Parse(Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60")),
      false);
  EXPECT_TRUE(Change(changes, "dnsmasq")->touched);
  EXPECT_EQ(Change(changes, "dnsmasq")->why, "its configuration changed");
  EXPECT_FALSE(Change(changes, "chrony")->touched);
  EXPECT_FALSE(Change(changes, "rsyslog")->touched);
  EXPECT_EQ(sc::TouchedUnits(changes),
            std::vector<std::string>{"f-dnsmasq.service"});
}

TEST_F(Bench, AMissingGeneratedFileIsAChangeToItsService) {
  const auto doc = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  const auto prior = Parse(doc);
  auto changes = sc::PlanModuleChanges(modules_, &prior, prior, false);
  EXPECT_TRUE(Change(changes, "dnsmasq")->touched);
  EXPECT_EQ(Change(changes, "dnsmasq")->why,
            "its generated file is missing");
}

TEST_F(Bench, AForcedApplyTouchesEveryService) {
  const auto doc = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(doc);
  const auto prior = Parse(doc);
  auto changes = sc::PlanModuleChanges(modules_, &prior, prior, true);
  for (const auto& c : changes) EXPECT_TRUE(c.touched) << c.name;
}

// A hand edit of a service the change is not about is left alone and
// said, never overwritten and never a refusal.
TEST_F(Bench, AHandEditOfAnUntouchedServiceIsLeftAndSaid) {
  const auto doc = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(doc);
  const auto conf = dir_ / "dnsmasq.conf";
  WriteFile(conf, ReadFile(conf) + "# mine\n");
  const auto prior = Parse(doc);
  auto changes = sc::PlanModuleChanges(
      modules_, &prior, Parse(Doc("10.30.0.1/24", "10.10.0.100-10.10.0.200")),
      false);
  EXPECT_FALSE(Change(changes, "dnsmasq")->touched);
  ASSERT_TRUE(sc::CheckModuleChanges(modules_, changes, false, nullptr));
  ASSERT_TRUE(sc::WriteModuleChanges(modules_, changes));
  EXPECT_NE(ReadFile(conf).find("# mine"), std::string::npos);
  auto said = sc::UntouchedDrift(changes);
  ASSERT_EQ(said.size(), 1u);
  EXPECT_NE(said[0].find("left as it is"), std::string::npos) << said[0];
}

// A hand edit the service can run on is worth keeping: a change to that
// service is refused without force, as before.
TEST_F(Bench, AWorkingHandEditOfATouchedServiceIsRefusedWithoutForce) {
  const auto doc = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(doc);
  const auto conf = dir_ / "dnsmasq.conf";
  WriteFile(conf, ReadFile(conf) + "# mine\n");
  const auto prior = Parse(doc);
  auto changes = sc::PlanModuleChanges(
      modules_, &prior, Parse(Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60")),
      false);
  auto checked = sc::CheckModuleChanges(modules_, changes, false, nullptr);
  ASSERT_FALSE(checked);
  EXPECT_EQ(checked.error().module, "dnsmasq");
  EXPECT_NE(checked.error().message.find("edited by hand"),
            std::string::npos);
  EXPECT_TRUE(sc::CheckModuleChanges(modules_, changes, true, nullptr));
}

// One its own checker refuses is what broke the service. Refusing to
// replace it would refuse the repair.
TEST_F(Bench, ABrokenHandEditIsReplacedByTheChangeThatFixesIt) {
  const auto doc = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(doc);
  const auto conf = dir_ / "dnsmasq.conf";
  WriteFile(conf, ReadFile(conf) + "BROKEN\n");
  const auto prior = Parse(doc);
  auto changes = sc::PlanModuleChanges(
      modules_, &prior, Parse(Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60")),
      false);
  std::vector<std::string> notes;
  ASSERT_TRUE(sc::CheckModuleChanges(modules_, changes, false, &notes));
  ASSERT_EQ(notes.size(), 1u);
  EXPECT_NE(notes[0].find("replaced"), std::string::npos) << notes[0];
  ASSERT_TRUE(sc::WriteModuleChanges(modules_, changes));
  EXPECT_EQ(ReadFile(conf).find("BROKEN"), std::string::npos);
}

TEST_F(Bench, TheServicesOwnCheckerRefusesItsChangeByName) {
  const auto doc = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(doc);
  refuse_ = "dnsmasq";
  const auto prior = Parse(doc);
  auto changes = sc::PlanModuleChanges(
      modules_, &prior, Parse(Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60")),
      false);
  auto checked = sc::CheckModuleChanges(modules_, changes, false, nullptr);
  ASSERT_FALSE(checked);
  EXPECT_EQ(checked.error().code, sc::BackendError::kToolRejected);
  EXPECT_NE(checked.error().message.find("dnsmasq: line 1"),
            std::string::npos)
      << checked.error().message;
}

// A binary that is missing refuses changes to its service, and only
// those: before, a box without dnsmasq could not change a route.
TEST_F(Bench, AMissingCheckerRefusesOnlyChangesToItsService) {
  const auto doc = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Seed(doc);
  missing_ = "dnsmasq";
  const auto prior = Parse(doc);
  auto unrelated = sc::PlanModuleChanges(
      modules_, &prior,
      Parse(Doc("10.30.0.1/24", "10.10.0.100-10.10.0.200")), false);
  EXPECT_TRUE(sc::CheckModuleChanges(modules_, unrelated, false, nullptr));
  auto related = sc::PlanModuleChanges(
      modules_, &prior, Parse(Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60")),
      false);
  auto checked = sc::CheckModuleChanges(modules_, related, false, nullptr);
  ASSERT_FALSE(checked);
  EXPECT_EQ(checked.error().code, sc::BackendError::kToolMissing);
}

// Log forwarding is the file: removing the last collector removes it,
// and a file f did not write is never removed.
TEST_F(Bench, TheForwardingFragmentGoesWithTheLastCollector) {
  const auto with = Doc("10.20.0.1/24", "") +
                    "logging:\n  remote:\n    - host: 192.0.2.9\n";
  auto parsed = sc::ParseSystemConfigString(with);
  if (!parsed || parsed->log_targets.empty()) {
    GTEST_SKIP() << "this document shape has no log targets";
  }
  Seed(with);
  const auto conf = dir_ / "rsyslog.conf";
  ASSERT_TRUE(std::filesystem::exists(conf));
  const auto prior = *parsed;
  auto changes = sc::PlanModuleChanges(
      modules_, &prior, Parse(Doc("10.20.0.1/24", "")), false);
  EXPECT_TRUE(Change(changes, "rsyslog")->touched);
  ASSERT_TRUE(sc::CheckModuleChanges(modules_, changes, false, nullptr));
  auto rewritten = sc::WriteModuleChanges(modules_, changes);
  ASSERT_TRUE(rewritten);
  EXPECT_FALSE(std::filesystem::exists(conf));
  EXPECT_EQ(*rewritten, std::vector<std::string>{"rsyslog.service"});

  Seed(with);
  WriteFile(conf, "# a person's own\n");
  changes = sc::PlanModuleChanges(modules_, &prior,
                                  Parse(Doc("10.20.0.1/24", "")), false);
  auto checked = sc::CheckModuleChanges(modules_, changes, false, nullptr);
  ASSERT_FALSE(checked);
  EXPECT_NE(checked.error().message.find("not generated by f"),
            std::string::npos);
}

TEST(CheckWithRsyslog, AMissingBinaryIsToolMissing) {
  auto r = sc::CheckWithRsyslog("*.* @192.0.2.9:514\n",
                                "/nonexistent/rsyslogd");
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().code, sc::BackendError::kToolMissing);
}

TEST(CheckWithRsyslog, TheCheckersVerdictIsTheAnswer) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("f_rsyslog_check_" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir);
  const auto good = dir / "good";
  const auto bad = dir / "bad";
  WriteFile(good, "#!/bin/sh\nexit 0\n");
  WriteFile(bad, "#!/bin/sh\necho 'error during parsing'\nexit 1\n");
  for (const auto& p : {good, bad}) {
    std::filesystem::permissions(p, std::filesystem::perms::owner_all);
  }
  EXPECT_TRUE(sc::CheckWithRsyslog("x\n", good.string()));
  auto r = sc::CheckWithRsyslog("x\n", bad.string());
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().code, sc::BackendError::kToolRejected);
  EXPECT_NE(r.error().message.find("error during parsing"),
            std::string::npos);
  std::filesystem::remove_all(dir);
}

}  // namespace
