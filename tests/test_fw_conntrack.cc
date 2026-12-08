/// @file test_fw_conntrack.cc
/// @brief `set conntrack` and `clear conntrack`: what the CLI refuses
/// before it asks fd anything.
///
/// Which words are kinds of flow is fd's to say (it has the list), and
/// tests/test_conntrack.cc holds that. What is held here is the half
/// that needs no daemon: a command that is not one is refused with its
/// usage, and an address that is not one never reaches the socket.

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "adapters/fw/transport.h"
#include "einheit/cli/protocol/envelope.h"

namespace {

using std::chrono_literals::operator""s;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;

class ConntrackVerbs : public ::testing::Test {
 protected:
  ConntrackVerbs() {
    root_ = std::filesystem::temp_directory_path() /
            ("f_ct_verbs_" + std::to_string(::getpid()));
    std::filesystem::create_directories(root_);
    fw::FLocalConfig cfg;
    cfg.system_config = (root_ / "system.yaml").string();
    cfg.confd_socket = "ipc://" + (root_ / "confd.sock").string();
    // Nothing listens here: a request that reaches fd fails as one.
    cfg.fd_socket = "ipc://" + (root_ / "fd.sock").string();
    cfg.fw_source = (root_ / "rules").string();
    cfg.policy_state_dir = (root_ / "state").string();
    cfg.editor_pref_path = (root_ / "editor.yaml").string();
    cfg.fwl_path = "/bin/true";
    auto tx = fw::NewFLocalTransport(cfg);
    EXPECT_TRUE(tx.has_value());
    tx_ = std::move(*tx);
    tx_->Connect();
  }

  ~ConntrackVerbs() override {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  auto Ask(const std::string& command, std::vector<std::string> args)
      -> proto::Response {
    proto::Request r;
    r.id = "t";
    r.user = "operator";
    r.role = "admin";
    r.command = command;
    r.args = std::move(args);
    auto resp = tx_->SendRequest(r, 5s);
    EXPECT_TRUE(resp.has_value());
    return resp ? *resp : proto::Response{};
  }

  /// The error's code, message and hint as one text.
  static auto Said(const proto::Response& r) -> std::string {
    if (!r.error) return "";
    return r.error->code + ": " + r.error->message + " / " +
           r.error->hint;
  }

  std::filesystem::path root_;
  std::unique_ptr<cli::transport::Transport> tx_;
};

TEST_F(ConntrackVerbs, SetWithoutAValueIsRefusedWithTheKinds) {
  const auto r = Ask("conntrack_set", {"tcp-established"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_NE(Said(r).find("missing_args"), std::string::npos) << Said(r);
  EXPECT_NE(Said(r).find("udp-stream"), std::string::npos) << Said(r);
  EXPECT_NE(Said(r).find("show conntrack settings"), std::string::npos);
}

TEST_F(ConntrackVerbs, SecondsThatAreNotANumberNeverReachFd) {
  for (const char* bad : {"soon", "5m", "-1", "1.5", "", "9999999999"}) {
    const auto r = Ask("conntrack_set", {"udp", bad});
    ASSERT_EQ(r.status, proto::ResponseStatus::Error) << bad;
    EXPECT_NE(Said(r).find("bad_argument"), std::string::npos)
        << bad << ": " << Said(r);
    EXPECT_NE(Said(r).find("whole number of seconds"), std::string::npos)
        << bad << ": " << Said(r);
  }
}

TEST_F(ConntrackVerbs, AFieldThatIsNoWordNeverReachesFd) {
  for (const char* bad : {"udp:1", "tcp established", "UDP", "7"}) {
    const auto r = Ask("conntrack_set", {bad, "60"});
    ASSERT_EQ(r.status, proto::ResponseStatus::Error) << bad;
    EXPECT_NE(Said(r).find("is not a conntrack setting"),
              std::string::npos)
        << bad << ": " << Said(r);
  }
}

TEST_F(ConntrackVerbs, AWellFormedSetIsFdsToJudge) {
  // No fd here, so it fails there and not before: the kind's name was
  // let through with its hyphen.
  const auto r = Ask("conntrack_set", {"udp-stream", "120"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(Said(r).find("bad_argument"), std::string::npos) << Said(r);
  EXPECT_EQ(Said(r).find("missing_args"), std::string::npos) << Said(r);
}

TEST_F(ConntrackVerbs, ClearNeedsAllOrAFlow) {
  for (const auto& args : std::vector<std::vector<std::string>>{
           {},
           {"everything"},
           {"flow"},
           {"flow", "tcp", "10.0.0.1:1"},
           {"all", "now"},
           {"flow", "tcp", "10.0.0.1:1", "10.0.0.2:2", "extra"}}) {
    const auto r = Ask("conntrack_clear", args);
    ASSERT_EQ(r.status, proto::ResponseStatus::Error);
    EXPECT_NE(Said(r).find("missing_args"), std::string::npos) << Said(r);
    EXPECT_NE(Said(r).find("clear conntrack all"), std::string::npos);
  }
}

TEST_F(ConntrackVerbs, AnEndpointThatIsNotOneNeverReachesFd) {
  for (const char* bad :
       {"10.0.0.1:port", "10.0.0.1:70000", "[fd00::1", "[fd00::1]80",
        ":80", "10.0.0.1:123456"}) {
    const auto r =
        Ask("conntrack_clear", {"flow", "tcp", bad, "10.0.0.2:80"});
    ASSERT_EQ(r.status, proto::ResponseStatus::Error) << bad;
    EXPECT_NE(Said(r).find("bad_argument"), std::string::npos)
        << bad << ": " << Said(r);
    EXPECT_NE(Said(r).find(bad), std::string::npos) << Said(r);
  }
}

TEST_F(ConntrackVerbs, EndpointsAsShowConntrackPrintsThemAreLetThrough) {
  // With and without a port, both families: refused only by the fd
  // that is not there.
  for (const auto& pair : std::vector<std::pair<std::string, std::string>>{
           {"10.0.0.1:40000", "203.0.113.10:22"},
           {"10.0.0.1", "10.0.0.2"},
           {"[fd00::1]:40000", "[fd00::2]:22"},
           {"fd00::1", "fd00::2"}}) {
    const auto r =
        Ask("conntrack_clear", {"flow", "tcp", pair.first, pair.second});
    ASSERT_EQ(r.status, proto::ResponseStatus::Error);
    EXPECT_EQ(Said(r).find("bad_argument"), std::string::npos)
        << pair.first << ": " << Said(r);
    EXPECT_EQ(Said(r).find("missing_args"), std::string::npos);
  }
}

}  // namespace
