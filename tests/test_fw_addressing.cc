/// @file test_fw_addressing.cc
/// @brief `show system` and `apply system` say who owns addressing,
/// and the CLI cannot put an address on a port the host owns.
///
/// Someone who installs f on a server that already has a network reads
/// these two commands to find out what f just did to it. The answer
/// has to be in the reply, in words, not inferred from an empty list
/// of written files.

#include <gtest/gtest.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>

#include <nlohmann/json.hpp>

#include "adapters/fw/transport.h"
#include "einheit/cli/protocol/envelope.h"

namespace {

using std::chrono_literals::operator""s;
using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;

// `lo` exists on every host, so presence can be observed for real; no
// path in this file touches the host's networking.
constexpr const char* kExternalDoc =
    "addressing: external\n"
    "zones:\n"
    "  wan:\n"
    "interfaces:\n"
    "  # the host's own port\n"
    "  lo:\n"
    "    zone: wan\n";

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

/// A scratch box with no f-confd, so every apply is the direct one.
class Box {
 public:
  Box() {
    root_ = std::filesystem::temp_directory_path() /
            ("f_addressing_" + std::to_string(::getpid()) + "_" +
             std::to_string(++counter_));
    std::filesystem::remove_all(root_);
    std::filesystem::create_directories(root_ / "network");
    WriteFileText(config(), kExternalDoc);
    WriteFileText(units(), "{}\n");
    ::setenv("FAKE_SYSTEMCTL_STATE", units().c_str(), 1);
  }

  ~Box() {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  auto config() const -> std::filesystem::path {
    return root_ / "system.yaml";
  }
  auto networkd() const -> std::filesystem::path {
    return root_ / "network";
  }
  auto units() const -> std::filesystem::path {
    return root_ / "units.json";
  }

  auto TransportConfig() const -> fw::FLocalConfig {
    fw::FLocalConfig cfg;
    cfg.systemctl_path = F_FAKE_SYSTEMCTL;
    cfg.system_config = config().string();
    cfg.networkd_dir = networkd().string();
    cfg.sysctl_dir = (root_ / "sysctl.d").string();
    cfg.sysctl_proc_dir = (root_ / "proc-sys").string();
    cfg.dnsmasq_conf = (root_ / "dnsmasq.conf").string();
    // Nothing listens here, so the CLI applies directly.
    cfg.confd_socket = "ipc://" + (root_ / "confd.sock").string();
    cfg.fd_socket = "ipc://" + (root_ / "fd.sock").string();
    cfg.fw_source = (root_ / "rules").string();
    cfg.policy_state_dir = (root_ / "state").string();
    cfg.editor_pref_path = (root_ / "editor.yaml").string();
    cfg.fwl_path = "/bin/true";
    return cfg;
  }

 private:
  std::filesystem::path root_;
  static inline int counter_ = 0;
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

auto MakeTransport(const Box& box)
    -> std::unique_ptr<cli::transport::Transport> {
  auto tx = fw::NewFLocalTransport(box.TransportConfig());
  EXPECT_TRUE(tx.has_value());
  (*tx)->Connect();
  return std::move(*tx);
}

TEST(AddressingCli, ShowSystemSaysTheHostOwnsIt) {
  Box box;
  auto tx = MakeTransport(box);
  auto resp = tx->SendRequest(Req("show_system"), 10s);
  ASSERT_TRUE(resp.has_value());
  ASSERT_EQ(resp->status, proto::ResponseStatus::Ok);
  auto body = Body(*resp);
  ASSERT_TRUE(body.value("ok", false)) << body.dump(2);
  auto a = body["addressing"];
  EXPECT_EQ(a.value("mode", ""), "external");
  EXPECT_TRUE(a.value("stated", false));
  EXPECT_NE(a.value("host_owns", "").find("EXTERNAL on lo"),
            std::string::npos)
      << a.dump(2);
  EXPECT_NE(a.value("f_owns", "").find("firewall"), std::string::npos);
  ASSERT_EQ(body["interfaces"].size(), 1u);
  const auto& lo = body["interfaces"][0];
  EXPECT_EQ(lo.value("addressing", ""), "external");
  // Found by the name the host gave it.
  EXPECT_EQ(lo.value("presence", ""), "yes") << lo.dump(2);
}

TEST(AddressingCli, ApplySystemWritesNoUnitAndSaysWhy) {
  Box box;
  auto tx = MakeTransport(box);
  auto resp = tx->SendRequest(Req("apply_system"), 10s);
  ASSERT_TRUE(resp.has_value());
  ASSERT_EQ(resp->status, proto::ResponseStatus::Ok)
      << (resp->error ? resp->error->message : "");
  auto body = Body(*resp);
  EXPECT_TRUE(body.value("applied", false)) << body.dump(2);
  EXPECT_EQ(body.value("via", ""), "direct");
  EXPECT_EQ(body["addressing"].value("mode", ""), "external");
  for (const auto& p : body["written"]) {
    EXPECT_EQ(p.get<std::string>().find(box.networkd().string()),
              std::string::npos)
        << "wrote a networkd unit: " << p;
  }
  EXPECT_TRUE(std::filesystem::is_empty(box.networkd()));
  // No advice to reload networkd when f wrote nothing for it to load.
  EXPECT_EQ(body.value("note", "").find("networkctl"), std::string::npos)
      << body.value("note", "");
}

TEST(AddressingCli, SetAddressOnAnExternalPortIsRefused) {
  Box box;
  auto tx = MakeTransport(box);
  auto resp =
      tx->SendRequest(Req("iface_set_address", {"lo", "10.99.0.1/24"}),
                      10s);
  ASSERT_TRUE(resp.has_value());
  const auto said = std::string(resp->data.begin(), resp->data.end()) +
                    (resp->error ? resp->error->message : "");
  EXPECT_NE(said.find("SC081"), std::string::npos) << said;
  // The document is what it was, comment and all.
  EXPECT_EQ(ReadFileText(box.config()), kExternalDoc);
  EXPECT_TRUE(std::filesystem::is_empty(box.networkd()));
}

}  // namespace
