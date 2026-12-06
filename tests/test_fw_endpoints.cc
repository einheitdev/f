/// @file test_fw_endpoints.cc
/// @brief `einheit-f endpoint attach|detach` and `show endpoints`
/// (IV-A4): what is sent to fd, what a refusal does to the exit status,
/// and what is printed.
///
/// The transport is driven against a fake fd on a real ZMQ socket, so
/// the assertions are about the request fd would receive and the
/// envelope the shell would exit on, not about a stub's opinion.

#include <gtest/gtest.h>

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>
#include <zmq.hpp>

#include "adapters/fw/adapter.h"
#include "adapters/fw/transport.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/protocol/envelope.h"
#include "einheit/cli/render/table.h"
#include "einheit/cli/render/terminal_caps.h"
#include "support/command_spec.h"

namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace render = cli::render;
namespace fw = einheit::adapters::fw;
namespace fs = std::filesystem;

/// fd's control socket, answering every request with `reply` and
/// keeping the last request it saw.
class FakeFd {
 public:
  FakeFd(std::string endpoint, std::string reply)
      : endpoint_(std::move(endpoint)), reply_(std::move(reply)) {
    thread_ = std::thread([this] { Serve(); });
    while (!bound_.load()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  }
  ~FakeFd() {
    stop_.store(true);
    thread_.join();
  }
  auto Last() -> std::string {
    std::lock_guard<std::mutex> lock(mu_);
    return last_;
  }
  auto Count() -> int { return count_.load(); }

 private:
  auto Serve() -> void {
    zmq::context_t ctx(1);
    zmq::socket_t sock(ctx, zmq::socket_type::rep);
    sock.set(zmq::sockopt::linger, 0);
    sock.set(zmq::sockopt::rcvtimeo, 50);
    sock.bind(endpoint_);
    bound_.store(true);
    while (!stop_.load()) {
      zmq::message_t req;
      if (!sock.recv(req, zmq::recv_flags::none)) continue;
      {
        std::lock_guard<std::mutex> lock(mu_);
        last_.assign(static_cast<char*>(req.data()), req.size());
      }
      count_++;
      zmq::message_t out(reply_.size());
      std::memcpy(out.data(), reply_.data(), reply_.size());
      (void)sock.send(out, zmq::send_flags::none);
    }
  }
  std::string endpoint_;
  std::string reply_;
  std::thread thread_;
  std::atomic<bool> stop_{false};
  std::atomic<bool> bound_{false};
  std::atomic<int> count_{0};
  std::mutex mu_;
  std::string last_;
};

class EndpointCliTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_fw_endpoints_" + std::to_string(::getpid()) + "_" +
            ::testing::UnitTest::GetInstance()
                ->current_test_info()
                ->name());
    fs::remove_all(dir_);
    fs::create_directories(dir_);
    adapter_ = fw::NewFwAdapter();
    commands_ = adapter_->Commands();
  }
  void TearDown() override { fs::remove_all(dir_); }

  auto Socket() -> std::string {
    return "ipc://" + (dir_ / "fd.sock").string();
  }

  auto Transport() -> std::unique_ptr<cli::transport::Transport> {
    fw::FLocalConfig cfg;
    cfg.fd_socket = Socket();
    cfg.fw_source = (dir_ / "rules.fw").string();
    cfg.fwl_path = "/bin/true";
    cfg.pin_path = (dir_ / "pin").string();
    cfg.policy_state_dir = (dir_ / "state").string();
    cfg.editor_pref_path = (dir_ / "editor.yaml").string();
    auto tx = fw::NewFLocalTransport(cfg);
    EXPECT_TRUE(tx.has_value());
    (*tx)->Connect();
    return std::move(*tx);
  }

  auto Send(cli::transport::Transport& tx, const std::string& command,
            std::vector<std::string> args) -> proto::Response {
    proto::Request r;
    r.id = "t";
    r.user = "operator";
    r.role = "operator";
    r.command = command;
    r.args = std::move(args);
    auto resp = tx.SendRequest(r, std::chrono::seconds(5));
    EXPECT_TRUE(resp.has_value());
    return *resp;
  }

  auto Spec(const std::string& path) -> const cli::CommandSpec* {
    return f::test::FindSpec(commands_, path);
  }

  auto Render(const std::string& path, const json& data,
              render::OutputFormat format = render::OutputFormat::Table)
      -> std::string {
    const auto* spec = Spec(path);
    EXPECT_NE(spec, nullptr) << path;
    if (spec == nullptr) return {};
    auto s = data.dump();
    proto::Response resp{
        .id = "t",
        .status = proto::ResponseStatus::Ok,
        .data = {s.begin(), s.end()},
    };
    std::ostringstream out;
    render::TerminalCaps caps{};
    caps.colors = render::ColorDepth::None;
    caps.width = 200;
    caps.height = 60;
    caps.unicode = false;
    render::Renderer r(out, caps, format);
    adapter_->RenderResponse(*spec, resp, r);
    return out.str();
  }

  static auto Has(const std::string& hay, const std::string& needle)
      -> bool {
    return hay.find(needle) != std::string::npos;
  }

  fs::path dir_;
  std::unique_ptr<cli::ProductAdapter> adapter_;
  // Commands() returns by value; FindSpec points into this copy.
  std::vector<cli::CommandSpec> commands_;
};

TEST_F(EndpointCliTest, TheVerbsExistWithTheRolesTheyNeed) {
  for (const auto* path : {"endpoint attach", "endpoint detach"}) {
    const auto* s = Spec(path);
    ASSERT_NE(s, nullptr) << path;
    EXPECT_EQ(s->role, cli::RoleGate::OperatorOrAdmin) << path;
    EXPECT_FALSE(s->help.empty()) << path;
  }
  ASSERT_NE(Spec("show endpoints"), nullptr);
  EXPECT_EQ(Spec("show endpoints")->role, cli::RoleGate::AnyAuthenticated);
  EXPECT_TRUE(Spec("endpoint attach")->args[1].required);
  EXPECT_FALSE(Spec("endpoint attach")->args[2].required);
}

TEST_F(EndpointCliTest, TheBodyCarriesInterfaceIdentityAndZone) {
  auto body = fw::EndpointRequestBody({"vapi", "2000", "pods"});
  ASSERT_TRUE(body.has_value()) << body.error();
  EXPECT_EQ((*body)["ifname"], "vapi");
  EXPECT_EQ((*body)["ident"], 2000);
  EXPECT_EQ((*body)["zone"], "pods");
  EXPECT_FALSE(fw::EndpointRequestBody({"vapi", "2000"})->contains("zone"));
  EXPECT_FALSE(fw::EndpointRequestBody({"vapi"}).has_value());
  EXPECT_FALSE(fw::EndpointRequestBody({"vapi", "frontend"}).has_value());
  EXPECT_FALSE(fw::EndpointRequestBody({"vapi", "-1"}).has_value());
  EXPECT_FALSE(
      fw::EndpointRequestBody({"vapi", "123456789012"}).has_value());
}

TEST_F(EndpointCliTest, TheBodyCarriesAddressesAndTheMac) {
  // IV-A3: `ip` once per family and `mac`, after the optional zone.
  auto body = fw::EndpointRequestBody(
      {"vapi", "2000", "pods", "ip", "10.244.0.20", "ip", "fd00::20",
       "mac", "02:00:00:00:02:02"});
  ASSERT_TRUE(body.has_value()) << body.error();
  EXPECT_EQ((*body)["zone"], "pods");
  EXPECT_EQ((*body)["addrs"],
            nlohmann::json::array({"10.244.0.20", "fd00::20"}));
  EXPECT_EQ((*body)["mac"], "02:00:00:00:02:02");
  auto no_zone = fw::EndpointRequestBody(
      {"vapi", "2000", "ip", "10.244.0.20", "mac", "02:00:00:00:02:02"});
  ASSERT_TRUE(no_zone.has_value());
  EXPECT_FALSE(no_zone->contains("zone"));
  // Without addresses the body has none: a relabel keeps them.
  EXPECT_FALSE(fw::EndpointRequestBody({"vapi", "2000"})->contains("addrs"));
  EXPECT_FALSE(fw::EndpointRequestBody({"vapi", "2000", "ip"}).has_value());
  EXPECT_FALSE(fw::EndpointRequestBody(
                   {"vapi", "2000", "pods", "extra"}).has_value());
  EXPECT_FALSE(fw::EndpointRequestBody(
                   {"vapi", "2000", "mac", "a", "mac", "b"}).has_value());
}

TEST_F(EndpointCliTest, AttachSendsTheEndpointOpcodeWithJson) {
  FakeFd fd(Socket(), R"({"ok":true,"endpoint":"vapi","attached":true})");
  auto tx = Transport();
  auto resp = Send(*tx, "endpoint_attach", {"vapi", "2000"});
  EXPECT_FALSE(fw::IsRefusal(resp));
  const auto last = fd.Last();
  ASSERT_FALSE(last.empty());
  EXPECT_EQ(static_cast<uint8_t>(last[0]), 25);
  auto sent = json::parse(last.substr(1));
  EXPECT_EQ(sent["ifname"], "vapi");
  EXPECT_EQ(sent["ident"], 2000);
}

TEST_F(EndpointCliTest, DetachAndListSendTheirOpcodes) {
  FakeFd fd(Socket(), R"({"ok":true,"detached":true,"endpoints":[]})");
  auto tx = Transport();
  Send(*tx, "endpoint_detach", {"vapi"});
  EXPECT_EQ(static_cast<uint8_t>(fd.Last()[0]), 26);
  EXPECT_EQ(json::parse(fd.Last().substr(1))["ifname"], "vapi");
  Send(*tx, "show_endpoints", {});
  EXPECT_EQ(fd.Last(), std::string(1, '\x1b'));
}

TEST_F(EndpointCliTest, AFdRefusalIsANonZeroExit) {
  FakeFd fd(Socket(),
            R"({"error":"vfx (ifindex 7) already runs tc program id 9 'theirs'"})");
  auto tx = Transport();
  auto resp = Send(*tx, "endpoint_attach", {"vfx", "4242"});
  EXPECT_TRUE(fw::IsRefusal(resp));
  ASSERT_TRUE(resp.error.has_value());
  EXPECT_TRUE(Has(resp.error->message, "theirs"));
}

TEST_F(EndpointCliTest, ABadIdentityIsRefusedWithoutAskingFd) {
  FakeFd fd(Socket(), R"({"ok":true})");
  auto tx = Transport();
  auto resp = Send(*tx, "endpoint_attach", {"vapi", "api"});
  EXPECT_TRUE(fw::IsRefusal(resp));
  EXPECT_EQ(fd.Count(), 0);
}

TEST_F(EndpointCliTest, WritesSayWhatHappened) {
  EXPECT_TRUE(Has(Render("endpoint attach",
                         {{"ok", true}, {"endpoint", "vapi"},
                          {"ifindex", 12}, {"zone", "pods"},
                          {"ident", 2000}, {"attached", true},
                          {"mode", "tcx"}}),
                  "attached vapi (ifindex 12) to zone pods as identity "
                  "2000, via tcx"));
  EXPECT_TRUE(Has(Render("endpoint attach",
                         {{"ok", true}, {"endpoint", "vapi"},
                          {"ident", 2001}, {"previous_ident", 2000},
                          {"relabelled", true}, {"attached", false}}),
                  "identity 2000 -> 2001"));
  EXPECT_TRUE(Has(Render("endpoint detach",
                         {{"ok", true}, {"endpoint", "vapi"},
                          {"detached", false}}),
                  "was not attached"));
}

TEST_F(EndpointCliTest, ShowEndpointsSaysWhichHooksHoldThePolicy) {
  auto out = Render(
      "show endpoints",
      {{"zones", {"pods"}},
       {"endpoints",
        {{{"endpoint", "vapi"}, {"ident", 2000}, {"zone", "pods"},
          {"mode", "tcx"}, {"present", true},
          {"hooks",
           {{"tc_ingress", {{"attached", true}}},
            {"tc_egress", {{"attached", false}}}}}}}}});
  EXPECT_TRUE(Has(out, "vapi")) << out;
  EXPECT_TRUE(Has(out, "NOT attached")) << out;
  EXPECT_TRUE(Has(Render("show endpoints",
                         {{"zones", json::array()},
                          {"endpoints", json::array()}}),
                  "declares no endpoints zone"));
}

TEST_F(EndpointCliTest, TheSourceCheckIsSaidOnAttachAndInTheList) {
  // A source-checked attach names the addresses the pod may send from,
  // and fd's warning for one with none reaches the operator.
  auto addressed = Render(
      "endpoint attach",
      {{"ok", true}, {"endpoint", "vapi"}, {"ifindex", 12},
       {"zone", "pods"}, {"ident", 2000}, {"attached", true},
       {"mode", "tcx"}, {"addrs", {"10.244.0.20"}},
       {"mac", "02:00:00:00:02:02"}, {"deliverable", false},
       {"source_check", true}});
  EXPECT_TRUE(Has(addressed, "sends only from 10.244.0.20")) << addressed;
  auto bare = Render(
      "endpoint attach",
      {{"ok", true}, {"endpoint", "vapi"}, {"ifindex", 12},
       {"zone", "pods"}, {"ident", 2000}, {"attached", true},
       {"mode", "tcx"}, {"source_check", true},
       {"warning", "every IP packet it sends is dropped"}});
  EXPECT_TRUE(Has(bare, "warning: every IP packet")) << bare;
  auto list = Render("show endpoints",
                     {{"zones", {"pods"}},
                      {"endpoints", json::array()},
                      {"source_check", {"pods"}},
                      {"spoofed", {{"src4", 7}, {"src6", 1}, {"arp", 2},
                                   {"l2", 0}}}});
  EXPECT_TRUE(Has(list, "dropped as forged: 7 IPv4, 1 IPv6, 2 ARP"))
      << list;
}

TEST_F(EndpointCliTest, ShowEndpointsSaysWhatACountingZoneLetThrough) {
  // `stats = on` on an endpoints zone: each hook's own line, and none
  // for a zone that does not count.
  const json row = {{"enabled", true},
                    {"allowed", {{"packets", 120}, {"bytes", 96000}}},
                    {"dropped", {{"packets", 7}, {"bytes", 420}}}};
  auto counted = Render(
      "show endpoints",
      {{"zones", {"pods"}},
       {"endpoints", json::array()},
       {"verdicts", {{"pods", {{"tc_ingress", row}}}}}});
  EXPECT_TRUE(Has(counted, "zone pods tc_ingress: allowed 120 (96.0KB), "
                           "dropped 7 (420B)")) << counted;
  auto plain = Render("show endpoints",
                      {{"zones", {"pods"}}, {"endpoints", json::array()}});
  EXPECT_FALSE(Has(plain, "allowed")) << plain;
}

TEST_F(EndpointCliTest, ShowEndpointsSaysWhetherTheNodesSocketsAreServed) {
  auto on = Render("show endpoints",
                   {{"zones", {"pods"}},
                    {"endpoints", json::array()},
                    {"sockets", {{"declared", true}, {"attached", true},
                                 {"zone", "pods"},
                                 {"cgroup", "/host/sys/fs/cgroup"}}}});
  EXPECT_TRUE(Has(on, "the node's own sockets: the Services of zone pods "
                      "are translated as they connect (cgroup "
                      "/host/sys/fs/cgroup)")) << on;
  auto off = Render(
      "show endpoints",
      {{"zones", {"pods"}},
       {"endpoints", json::array()},
       {"sockets", {{"declared", true}, {"attached", false},
                    {"zone", "pods"}, {"cgroup", "/sys/fs/cgroup"},
                    {"hooks", {{"connect4", true}, {"sendmsg4", false},
                               {"recvmsg4", true},
                               {"getpeername4", true}}}}}});
  EXPECT_TRUE(Has(off, "NOT translated: sendmsg4 not on cgroup "
                       "/sys/fs/cgroup")) << off;
  auto none = Render("show endpoints",
                     {{"zones", {"pods"}},
                      {"endpoints", json::array()},
                      {"sockets", {{"declared", false}}}});
  EXPECT_FALSE(Has(none, "own sockets")) << none;
}

TEST_F(EndpointCliTest, ShowEndpointsSaysWhatEachZoneMasqueradesAs) {
  auto list = Render("show endpoints",
                     {{"zones", {"pods", "uplink"}},
                      {"endpoints", json::array()},
                      {"zone_addresses", {{"uplink", "172.18.0.3"}}}});
  EXPECT_TRUE(Has(list, "zone uplink masquerades as 172.18.0.3")) << list;
  auto none = Render("show endpoints",
                     {{"zones", {"pods", "uplink"}},
                      {"endpoints", json::array()},
                      {"zone_addresses", {{"uplink", ""}}}});
  EXPECT_TRUE(Has(none, "zone uplink translates sources and has no "
                        "address")) << none;
}

}  // namespace
