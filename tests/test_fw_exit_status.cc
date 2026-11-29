/// @file test_fw_exit_status.cc
/// @brief Which responses the one-shot CLI must exit non-zero on.
///
/// RELEASE_GAP_MAP.md II-A4. `einheit-f check system` on a broken
/// config printed "refused" and exited 0, as did `set` commands that
/// changed nothing: the refusal rode in an Ok envelope as
/// `"ok": false`, and the exit path looked only at the envelope.

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include "adapters/fw/transport.h"
#include "einheit/cli/protocol/envelope.h"

namespace {

using std::chrono_literals::operator""s;
using json = nlohmann::json;
namespace proto = einheit::cli::protocol;
namespace fw = einheit::adapters::fw;

auto Ok(const json& body) -> proto::Response {
  const auto s = body.dump();
  proto::Response r;
  r.status = proto::ResponseStatus::Ok;
  r.data = {s.begin(), s.end()};
  return r;
}

TEST(IsRefusal, AnErrorEnvelopeIsARefusal) {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{"no_daemon", "fd is not running", ""};
  EXPECT_TRUE(fw::IsRefusal(r));
}

TEST(IsRefusal, OkFalseInsideAnOkEnvelopeIsARefusal) {
  EXPECT_TRUE(fw::IsRefusal(Ok({{"ok", false}, {"diagnostics", {}}})));
}

TEST(IsRefusal, AppliedFalseIsARefusal) {
  // `set mtu` whose `ip link` failed, `apply system` on a config that
  // does not validate.
  EXPECT_TRUE(fw::IsRefusal(Ok({{"applied", false}})));
}

TEST(IsRefusal, SuccessAndPlainShowsAreNot) {
  EXPECT_FALSE(fw::IsRefusal(Ok({{"ok", true}})));
  EXPECT_FALSE(fw::IsRefusal(Ok({{"applied", true}})));
  // A `show` carries no verdict field, and absence is not refusal.
  EXPECT_FALSE(fw::IsRefusal(Ok({{"interfaces", json::array()}})));
  EXPECT_FALSE(fw::IsRefusal(Ok(json::array())));
  proto::Response empty;
  EXPECT_FALSE(fw::IsRefusal(empty));
}

TEST(IsRefusal, OnlyABooleanFalseCounts) {
  // A field that happens to be named "ok" but is not the verdict.
  EXPECT_FALSE(fw::IsRefusal(Ok({{"ok", "false"}})));
  EXPECT_FALSE(fw::IsRefusal(Ok({{"ok", 0}})));
}

TEST(IsRefusal, CheckSystemOnABrokenConfigIsARefusalEndToEnd) {
  // The real path the audit saw exit 0, not a hand-built payload.
  const auto root = std::filesystem::temp_directory_path() /
                    ("f_exit_status_" + std::to_string(::getpid()));
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  {
    // An interface in a zone the document never declares.
    std::ofstream(root / "system.yaml")
        << "zones:\n  bench:\n"
        << "interfaces:\n  lo:\n    mac: \"52:54:00:aa:bb:07\"\n"
        << "    zone: nowhere\n";
  }
  fw::FLocalConfig cfg;
  cfg.system_config = (root / "system.yaml").string();
  cfg.networkd_dir = (root / "network").string();
  cfg.confd_socket = "ipc://" + (root / "confd.sock").string();
  cfg.fd_socket = "ipc://" + (root / "fd.sock").string();
  auto tx = fw::NewFLocalTransport(cfg);
  ASSERT_TRUE(tx.has_value());
  (*tx)->Connect();

  proto::Request req;
  req.id = "t";
  req.user = "operator";
  req.role = "admin";
  req.command = "check_system";
  auto resp = (*tx)->SendRequest(req, 10s);
  ASSERT_TRUE(resp.has_value());
  EXPECT_TRUE(fw::IsRefusal(*resp))
      << std::string(resp->data.begin(), resp->data.end());
  std::filesystem::remove_all(root);
}

}  // namespace
