/// @file test_confd_isolation.cc
/// @brief `apply system` is judged by what it touches, and is applied
///     whole or not at all.
///
/// docs/architecture.md, "System services are islands". Each test is a
/// box with a service in some state of failure and a change that is,
/// or is not, about that service. The real activator runs against the
/// unit-table systemctl (tests/support/fake_systemctl.py), and PATH
/// holds only recording stand-ins for networkctl, hostnamectl and
/// timedatectl, so nothing on the machine running the test is touched.

#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdlib>
#include <expected>
#include <filesystem>
#include <optional>
#include <fstream>
#include <sstream>
#include <string>

#include "einheit/cli/confd/config_backend.h"
#include "f/confd/system_backend.h"

namespace {

namespace cc = einheit::cli::confd;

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

auto Executable(const std::filesystem::path& p, const std::string& text)
    -> void {
  WriteFile(p, text);
  std::filesystem::permissions(p, std::filesystem::perms::owner_all);
}

/// A scratch appliance whose host tools are stand-ins.
class Box : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = std::filesystem::temp_directory_path() /
            ("f_confd_iso_" + std::to_string(::getpid()) + "_" +
             ::testing::UnitTest::GetInstance()
                 ->current_test_info()
                 ->name());
    std::filesystem::remove_all(root_);
    std::filesystem::create_directories(root_ / "bin");
    for (const char* tool : {"networkctl", "hostnamectl", "timedatectl"}) {
      Executable(root_ / "bin" / tool,
                 "#!/bin/sh\necho \"$0 $*\" >> " +
                     (root_ / "calls.log").string() + "\n");
    }
    // dnsmasq's own check, as the stand-in for dnsmasq --test: it
    // refuses a file that says BROKEN. Shell builtins only: PATH holds
    // nothing but this directory.
    Executable(root_ / "bin" / "dnsmasq",
               "#!/bin/sh\nfor a in \"$@\"; do case $a in "
               "--conf-file=*) f=${a#--conf-file=};; esac; done\n"
               "while read -r line; do case $line in *BROKEN*) "
               "echo 'bad option at line 1'; exit 1;; esac; "
               "done < \"$f\"\nexit 0\n");
    std::error_code ec;
    std::filesystem::create_symlink("/usr/bin/python3",
                                    root_ / "bin" / "python3", ec);
    if (const char* old = ::getenv("PATH")) path_ = old;
    ::setenv("PATH", (root_ / "bin").c_str(), 1);
    ::setenv("FAKE_SYSTEMCTL_STATE", (root_ / "units.json").c_str(), 1);
  }

  void TearDown() override {
    ::setenv("PATH", path_.c_str(), 1);
    ::unsetenv("FAKE_SYSTEMCTL_STATE");
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  auto Options() -> f::confd::SystemBackendOptions {
    f::confd::SystemBackendOptions o;
    o.config_path = (root_ / "system.yaml").string();
    o.snapshot_dir = (root_ / "snapshots").string();
    o.networkd_dir = (root_ / "network").string();
    o.sysctl_dir = (root_ / "sysctl.d").string();
    o.sysctl_proc_dir = (root_ / "proc-sys").string();
    o.dnsmasq_conf = (root_ / "dnsmasq.conf").string();
    o.dnsmasq_path = (root_ / "bin" / "dnsmasq").string();
    o.chrony_conf = (root_ / "chrony.conf").string();
    o.rsyslog_conf = (root_ / "rsyslog.conf").string();
    o.systemctl_path = F_FAKE_SYSTEMCTL;
    o.settle = std::chrono::milliseconds(0);
    o.sshd_conf = (root_ / "sshd_config.d" / "10-f.conf").string();
    o.ssh_authorized_dir = (root_ / "authorized_keys").string();
    o.sshd_check = [this]() -> std::pair<int, std::string> {
      ++sshd_checks_;
      return {0, ""};
    };
    o.ssh_any_key = [] { return true; };
    o.ssh_sync = [this]() -> std::optional<std::string> {
      ++ssh_syncs_;
      return std::nullopt;
    };
    return o;
  }

  auto Units(const std::string& json) -> void {
    WriteFile(root_ / "units.json", json);
  }
  auto UnitsText() -> std::string { return ReadFile(root_ / "units.json"); }

  /// The box running `doc`, with its artifacts written by an apply.
  auto Running(f::confd::SystemBackend& backend, const std::string& doc)
      -> void {
    WriteFile(root_ / "system.yaml", doc);
    auto r = ApplyText(backend, doc);
    ASSERT_TRUE(r.has_value()) << r.error().message;
  }

  auto ApplyText(f::confd::SystemBackend& backend, const std::string& text)
      -> std::expected<cc::CommitId, einheit::cli::Error<cc::ApplyError>> {
    auto digest = backend.Snapshot(text);
    EXPECT_TRUE(digest.has_value());
    cc::Candidate c;
    c.values[f::confd::kConfigKey] = digest.value_or("");
    return backend.Apply(c);
  }

  std::filesystem::path root_;
  std::string path_;
  int sshd_checks_ = 0;
  int ssh_syncs_ = 0;
};

constexpr const char* kDnsmasqUp =
    R"({"f-dnsmasq.service": {"active": "active", "sub": "running",
                              "enabled": "enabled"}})";
constexpr const char* kDnsmasqGivenUp =
    R"({"f-dnsmasq.service": {"active": "failed", "sub": "failed",
                              "result": "start-limit-hit",
                              "enabled": "enabled", "restarts": 5,
                              "limit": true}})";

// The pfSense failure, ruled out end to end. dnsmasq has failed and
// systemd has given up on it; an address on a port with no service is
// applied, dnsmasq is not touched, and the report says it is failing.
TEST_F(Box, AFailingServiceDoesNotBlockAChangeItIsNotPartOf) {
  Units(kDnsmasqUp);
  f::confd::SystemBackend backend(Options());
  const auto before = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Running(backend, before);

  Units(kDnsmasqGivenUp);
  const auto after = Doc("10.30.0.1/24", "10.10.0.100-10.10.0.200");
  auto r = ApplyText(backend, after);
  ASSERT_TRUE(r.has_value()) << r.error().message;
  EXPECT_EQ(ReadFile(root_ / "system.yaml"), after);
  // Nothing was run on it: not a start, not a restart, not a reset.
  EXPECT_EQ(UnitsText().find("\"calls\""), std::string::npos)
      << UnitsText();
  EXPECT_NE(backend.LastReport().find("not part of this change"),
            std::string::npos)
      << backend.LastReport();
}

// A missing dnsmasq refuses a change to DHCP, and nothing else.
TEST_F(Box, AMissingServiceBinaryRefusesOnlyItsOwnChanges) {
  Units(kDnsmasqUp);
  auto opts = Options();
  f::confd::SystemBackend seed(opts);
  Running(seed, Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200"));

  opts.dnsmasq_path = (root_ / "nowhere" / "dnsmasq").string();
  f::confd::SystemBackend backend(opts);
  auto unrelated =
      ApplyText(backend, Doc("10.30.0.1/24", "10.10.0.100-10.10.0.200"));
  EXPECT_TRUE(unrelated.has_value()) << unrelated.error().message;
  auto related =
      ApplyText(backend, Doc("10.30.0.1/24", "10.10.0.50-10.10.0.60"));
  ASSERT_FALSE(related.has_value());
  EXPECT_EQ(related.error().code, cc::ApplyError::Unavailable);
  EXPECT_NE(related.error().message.find("dnsmasq"), std::string::npos);
}

// A change that fixes a broken service is applicable: the unit systemd
// gave up on is cleared, started, and judged on the result.
TEST_F(Box, TheChangeThatFixesABrokenServiceApplies) {
  Units(kDnsmasqUp);
  f::confd::SystemBackend backend(Options());
  Running(backend, Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200"));

  Units(kDnsmasqGivenUp);
  auto r = ApplyText(backend, Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60"));
  ASSERT_TRUE(r.has_value()) << r.error().message;
  const auto units = UnitsText();
  EXPECT_NE(units.find("reset-failed"), std::string::npos) << units;
  EXPECT_NE(units.find("\"active\": \"active\""), std::string::npos)
      << units;
}

// A hand edit that broke dnsmasq is no reason to refuse the change
// that repairs it.
TEST_F(Box, AHandEditThatBrokeTheServiceIsReplacedByItsRepair) {
  Units(kDnsmasqUp);
  f::confd::SystemBackend backend(Options());
  Running(backend, Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200"));
  const auto conf = root_ / "dnsmasq.conf";
  WriteFile(conf, ReadFile(conf) + "BROKEN\n");

  auto r = ApplyText(backend, Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60"));
  ASSERT_TRUE(r.has_value()) << r.error().message;
  EXPECT_EQ(ReadFile(conf).find("BROKEN"), std::string::npos);
  EXPECT_NE(backend.LastReport().find("replaced"), std::string::npos)
      << backend.LastReport();
}

// Atomic for what was submitted together: an address and a DHCP range
// in one change, and dnsmasq will not run on the new range. The whole
// change is taken back: the document, the networkd unit of the address
// and dnsmasq's file are what they were, and the refusal says so.
TEST_F(Box, AServiceThatFailsOnItsChangeTakesTheWholeChangeBack) {
  Units(kDnsmasqUp);
  f::confd::SystemBackend backend(Options());
  const auto before = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Running(backend, before);
  const auto dmz_unit = root_ / "network" / "10-f-dmz0.network";
  const auto dmz_before = ReadFile(dmz_unit);
  const auto conf_before = ReadFile(root_ / "dnsmasq.conf");
  ASSERT_NE(dmz_before.find("10.20.0.1/24"), std::string::npos);

  Units(R"({"f-dnsmasq.service": {"active": "active", "sub": "running",
                                  "enabled": "enabled",
                                  "on_start": "fail"}})");
  auto r = ApplyText(backend, Doc("10.30.0.1/24", "10.10.0.50-10.10.0.60"));
  ASSERT_FALSE(r.has_value());
  EXPECT_EQ(r.error().code, cc::ApplyError::HardwareRejected);
  EXPECT_NE(r.error().message.find("NOT applied"), std::string::npos)
      << r.error().message;
  EXPECT_NE(r.error().message.find("f-dnsmasq.service"), std::string::npos)
      << r.error().message;
  EXPECT_NE(r.error().message.find("still is"), std::string::npos)
      << r.error().message;
  EXPECT_EQ(ReadFile(root_ / "system.yaml"), before);
  EXPECT_EQ(ReadFile(dmz_unit), dmz_before);
  EXPECT_EQ(ReadFile(root_ / "dnsmasq.conf"), conf_before);
}

// A checker's refusal comes before anything is written.
TEST_F(Box, ARefusedServiceConfigWritesNothing) {
  Units(kDnsmasqUp);
  f::confd::SystemBackend backend(Options());
  const auto before = Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200");
  Running(backend, before);
  const auto dmz_unit = root_ / "network" / "10-f-dmz0.network";
  const auto dmz_before = ReadFile(dmz_unit);
  // The stand-in refuses any file naming BROKEN, and a DHCP domain is
  // written into the file as given.
  const auto broken = Doc("10.30.0.1/24", "10.10.0.100-10.10.0.200") +
                      "      domain: BROKEN.example\n";
  auto r = ApplyText(backend, broken);
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().message.find("dnsmasq"), std::string::npos)
      << r.error().message;
  EXPECT_EQ(ReadFile(root_ / "system.yaml"), before);
  EXPECT_EQ(ReadFile(dmz_unit), dmz_before);
}

// The CLI writes system.yaml before it hands the change to f-confd. A
// change measured against that file would touch nothing; it is measured
// against what f-confd last made live.
TEST_F(Box, AChangeIsMeasuredAgainstWhatWasAppliedNotTheFile) {
  Units(kDnsmasqUp);
  f::confd::SystemBackend backend(Options());
  Running(backend, Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200"));
  const auto next = Doc("10.20.0.1/24", "10.10.0.50-10.10.0.60");
  WriteFile(root_ / "system.yaml", next);

  auto r = ApplyText(backend, next);
  ASSERT_TRUE(r.has_value()) << r.error().message;
  EXPECT_NE(ReadFile(root_ / "dnsmasq.conf").find("10.10.0.50"),
            std::string::npos);
  EXPECT_NE(UnitsText().find("restart"), std::string::npos) << UnitsText();
}

// sshd is a module like the others: with `ssh:` in the document and
// sshd down, an address on another port is applied, sshd is neither
// checked nor started, and the accounts are not synced.
TEST_F(Box, AnSshdThatIsDownDoesNotBlockAChangeItIsNotPartOf) {
  Units(R"({"f-dnsmasq.service": {"active": "active", "sub": "running",
                                  "enabled": "enabled"},
            "ssh.service": {"active": "active", "sub": "running",
                            "enabled": "enabled"}})");
  f::confd::SystemBackend backend(Options());
  const auto ssh = std::string("ssh:\n  password: off\n");
  Running(backend, Doc("10.20.0.1/24", "10.10.0.100-10.10.0.200") + ssh);
  ASSERT_GT(sshd_checks_, 0);
  const int checks = sshd_checks_;
  const int syncs = ssh_syncs_;

  Units(R"({"f-dnsmasq.service": {"active": "active", "sub": "running",
                                  "enabled": "enabled"},
            "ssh.service": {"active": "failed", "sub": "failed",
                            "result": "exit-code", "enabled": "enabled",
                            "on_start": "fail"}})");
  auto r = ApplyText(
      backend, Doc("10.30.0.1/24", "10.10.0.100-10.10.0.200") + ssh);
  ASSERT_TRUE(r.has_value()) << r.error().message;
  EXPECT_EQ(sshd_checks_, checks);
  EXPECT_EQ(ssh_syncs_, syncs);
  EXPECT_EQ(UnitsText().find("\"calls\""), std::string::npos)
      << UnitsText();
}

// And the change that is about sshd gives one systemd gave up on its
// chance, and is judged on whether it runs.
TEST_F(Box, AChangeToSshFixesAnSshdThatWasDown) {
  Units(R"({"ssh.service": {"active": "active", "sub": "running",
                            "enabled": "enabled"}})");
  f::confd::SystemBackend backend(Options());
  Running(backend, Doc("10.20.0.1/24", "") + "ssh:\n  password: off\n");

  Units(R"({"ssh.service": {"active": "failed", "sub": "failed",
                            "result": "start-limit-hit",
                            "enabled": "enabled", "limit": true}})");
  auto r = ApplyText(backend, Doc("10.20.0.1/24", "") +
                                  "ssh:\n  password: off\n  port: 2222\n");
  ASSERT_TRUE(r.has_value()) << r.error().message;
  const auto units = UnitsText();
  EXPECT_NE(units.find("reset-failed"), std::string::npos) << units;
  EXPECT_NE(units.find("\"active\": \"active\""), std::string::npos)
      << units;
}

// f-metrics is an island like the modules: the change that turns it on
// starts it, and a change about something else does not touch it.
TEST_F(Box, TheMetricsEndpointIsActedOnOnlyByItsOwnChange) {
  Units(R"({"f-metrics.service": {"active": "inactive", "sub": "dead",
                                  "enabled": "disabled"}})");
  auto opts = Options();
  opts.metrics_conf = (root_ / "metrics.conf").string();
  f::confd::SystemBackend backend(opts);
  Running(backend, Doc("10.20.0.1/24", ""));

  const auto on = Doc("10.20.0.1/24", "") + "metrics:\n  enabled: on\n";
  auto r = ApplyText(backend, on);
  ASSERT_TRUE(r.has_value()) << r.error().message;
  auto units = UnitsText();
  EXPECT_NE(units.find("\"active\": \"active\""), std::string::npos)
      << units;
  EXPECT_NE(ReadFile(root_ / "metrics.conf").find("enabled"),
            std::string::npos);

  // Somebody else stopped it; an address change leaves it alone.
  Units(R"({"f-metrics.service": {"active": "failed", "sub": "failed",
                                  "enabled": "enabled"}})");
  r = ApplyText(backend, Doc("10.30.0.1/24", "") +
                             "metrics:\n  enabled: on\n");
  ASSERT_TRUE(r.has_value()) << r.error().message;
  units = UnitsText();
  EXPECT_EQ(units.find("\"calls\""), std::string::npos) << units;
}

}  // namespace
