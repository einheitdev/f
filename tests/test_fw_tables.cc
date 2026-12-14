/// @file test_fw_tables.cc
/// @brief `einheit-f table ...` and `show tables`: what is sent to fd,
/// what a refusal does to the exit status, and what is printed.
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

class TableCliTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_fw_tables_" + std::to_string(::getpid()) + "_" +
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

TEST_F(TableCliTest, TheVerbsExistWithTheRolesTheyNeed) {
  for (const auto* path : {"table add", "table del", "table replace"}) {
    const auto* s = Spec(path);
    ASSERT_NE(s, nullptr) << path;
    EXPECT_EQ(s->role, cli::RoleGate::OperatorOrAdmin) << path;
    EXPECT_TRUE(s->variadic) << path;
    EXPECT_FALSE(s->help.empty()) << path;
  }
  ASSERT_NE(Spec("table reload"), nullptr);
  ASSERT_NE(Spec("show tables"), nullptr);
  ASSERT_NE(Spec("show table"), nullptr);
  ASSERT_NE(Spec("table list"), nullptr);
  EXPECT_EQ(Spec("show tables")->role, cli::RoleGate::AnyAuthenticated);
  EXPECT_EQ(Spec("table add")->wire_command, "table_add");
  EXPECT_TRUE(Spec("table add")->args[1].required);
  // A replace with nothing is a request to empty the table, which fd
  // refuses without --force; the CLI must still be able to send it.
  EXPECT_FALSE(Spec("table replace")->args[1].required);
}

TEST_F(TableCliTest, TheBodyCarriesEntriesFilesAndForce) {
  std::ofstream(dir_ / "list.txt")
      << "# today's list\n10.0.0.0/8\n\n  192.0.2.1  # one host\n";
  auto body = fw::TableRequestBody(
      {"badhosts", "203.0.113.7", "@" + (dir_ / "list.txt").string(),
       "--force"},
      false);
  ASSERT_TRUE(body.has_value()) << body.error();
  EXPECT_EQ((*body)["table"], "badhosts");
  EXPECT_EQ((*body)["entries"],
            json::array({"203.0.113.7", "10.0.0.0/8", "192.0.2.1"}));
  EXPECT_EQ((*body)["force"], true);
}

TEST_F(TableCliTest, AValueFilesLinesAreCarriedWhole) {
  // A line of an ipcache's own file is `<key> <identity>`; fd parses
  // it, so the CLI must carry it as one entry and not split it.
  std::ofstream(dir_ / "cache.txt") << "10.0.1.5/32 1234\n10.0.1.6 7\n";
  auto body = fw::TableRequestBody(
      {"ipcache", "10.0.1.7=8", "@" + (dir_ / "cache.txt").string()},
      false);
  ASSERT_TRUE(body.has_value()) << body.error();
  EXPECT_EQ((*body)["entries"],
            json::array({"10.0.1.7=8", "10.0.1.5/32 1234", "10.0.1.6 7"}));
}

TEST_F(TableCliTest, AnUnreadableFileIsRefusedHere) {
  auto body = fw::TableRequestBody({"t", "@/definitely/not/here"}, false);
  ASSERT_FALSE(body.has_value());
  EXPECT_TRUE(Has(body.error(), "/definitely/not/here"));
}

TEST_F(TableCliTest, ReloadTakesOnlyANameAndForce) {
  auto ok = fw::TableRequestBody({"t", "--force"}, true);
  ASSERT_TRUE(ok.has_value());
  EXPECT_FALSE(ok->contains("entries"));
  EXPECT_TRUE(fw::TableRequestBody({"t", "10.0.0.1"}, true)
                  .error()
                  .find("reload") != std::string::npos);
}

TEST_F(TableCliTest, AddSendsTheTableOpcodeWithJson) {
  FakeFd fd(Socket(), R"({"ok":true,"op":"add","table":"badhosts",)"
                      R"("added":1,"removed":0,"unchanged":0,)"
                      R"("count":1,"max":4})");
  auto tx = Transport();
  auto resp = Send(*tx, "table_add", {"badhosts", "203.0.113.7"});
  EXPECT_FALSE(fw::IsRefusal(resp));
  const auto last = fd.Last();
  ASSERT_FALSE(last.empty());
  EXPECT_EQ(static_cast<uint8_t>(last[0]), 19);
  auto sent = json::parse(last.substr(1));
  EXPECT_EQ(sent["table"], "badhosts");
  EXPECT_EQ(sent["entries"], json::array({"203.0.113.7"}));
}

TEST_F(TableCliTest, AFdRefusalIsANonZeroExit) {
  FakeFd fd(Socket(),
            R"({"error":"table 'nosuch' is not declared","refused":true})");
  auto tx = Transport();
  auto resp = Send(*tx, "table_add", {"nosuch", "203.0.113.7"});
  EXPECT_TRUE(fw::IsRefusal(resp));
  ASSERT_TRUE(resp.error.has_value());
  EXPECT_TRUE(Has(resp.error->message, "nosuch"));
}

TEST_F(TableCliTest, AnAddWithNoEntryIsRefusedWithoutAskingFd) {
  FakeFd fd(Socket(), R"({"ok":true})");
  auto tx = Transport();
  auto resp = Send(*tx, "table_add", {"badhosts"});
  EXPECT_TRUE(fw::IsRefusal(resp));
  EXPECT_EQ(fd.Count(), 0);
}

TEST_F(TableCliTest, ForgetSendsItsOwnOpcode) {
  ASSERT_NE(Spec("table forget"), nullptr);
  EXPECT_EQ(Spec("table forget")->role, cli::RoleGate::OperatorOrAdmin);
  EXPECT_EQ(Spec("table forget")->wire_command, "table_forget");
  FakeFd fd(Socket(), R"({"ok":true,"op":"forget","table":"banned",)"
                      R"("added":0,"removed":1,"unchanged":0,"max":64})");
  auto tx = Transport();
  auto resp = Send(*tx, "table_forget", {"banned", "203.0.113.7"});
  EXPECT_FALSE(fw::IsRefusal(resp));
  const auto last = fd.Last();
  ASSERT_FALSE(last.empty());
  EXPECT_EQ(static_cast<uint8_t>(last[0]), 31);
  auto sent = json::parse(last.substr(1));
  EXPECT_EQ(sent["table"], "banned");
  EXPECT_EQ(sent["entries"], json::array({"203.0.113.7"}));
  // Nothing to forget is refused here, as an empty add is.
  EXPECT_TRUE(fw::IsRefusal(Send(*tx, "table_forget", {"banned"})));
}

TEST_F(TableCliTest, ALearnedTableShowsEachEntrysAge) {
  auto out = Render("show table",
                    {{"name", "banned"}, {"kind", "ipv4"},
                     {"lifetime", "learned"}, {"ttl_s", 60},
                     {"loaded", true}, {"max", 64}, {"live", 1},
                     {"expired", 2},
                     {"entries", json::array({"10.244.1.5"})},
                     {"remembered",
                      json::array({{{"entry", "10.244.1.5"},
                                    {"age_s", 12},
                                    {"expires_in_s", 48}}})}});
  EXPECT_TRUE(Has(out, "written by rules, ttl 60s")) << out;
  EXPECT_TRUE(Has(out, "1 live, 2 expired")) << out;
  EXPECT_TRUE(Has(out, "10.244.1.5")) << out;
  EXPECT_TRUE(Has(out, "12s ago")) << out;
  EXPECT_TRUE(Has(out, "48s")) << out;
}

TEST_F(TableCliTest, ADnsTableShowsEachAnswersTimeLeft) {
  auto out = Render("show table",
                    {{"name", "resolved"}, {"kind", "dns"},
                     {"lifetime", "learned"}, {"ttl_s", 300},
                     {"loaded", true}, {"max", 1024}, {"live", 1},
                     {"expired", 3}, {"key", "client"},
                     {"entries",
                      json::array({"192.168.1.20 203.0.113.10=1"})},
                     {"remembered",
                      json::array({{{"entry", "192.168.1.20 203.0.113.10=1"},
                                    {"class", 1},
                                    {"expires_in_s", 41}}})}});
  EXPECT_TRUE(Has(out, "192.168.1.20 203.0.113.10=1")) << out;
  EXPECT_TRUE(Has(out, "41s")) << out;
  EXPECT_TRUE(Has(out, "1 live, 3 expired")) << out;
  EXPECT_TRUE(Has(out, "of 1024 answers")) << out;
  EXPECT_TRUE(Has(out, "keyed by client")) << out;
  // No age, and no `table forget`: a DNS table takes no writes.
  EXPECT_FALSE(Has(out, "ago")) << out;
  EXPECT_FALSE(Has(out, "table forget")) << out;
}

TEST_F(TableCliTest, ShowTableAsksForOneTable) {
  FakeFd fd(Socket(), R"({"name":"badhosts","entries":[]})");
  auto tx = Transport();
  Send(*tx, "show_tables", {"badhosts"});
  const auto last = fd.Last();
  EXPECT_EQ(static_cast<uint8_t>(last[0]), 22);
  EXPECT_EQ(json::parse(last.substr(1))["table"], "badhosts");
  Send(*tx, "show_tables", {});
  EXPECT_EQ(fd.Last().size(), 1u) << "an empty payload lists them all";
}

TEST_F(TableCliTest, AWriteSaysWhatChangedAndWhereItIsWritten) {
  auto out = Render("table add",
                    {{"ok", true}, {"op", "add"}, {"table", "badhosts"},
                     {"added", 1}, {"removed", 0}, {"unchanged", 0},
                     {"count", 3}, {"max", 4},
                     {"source", "/var/lib/f/tables/badhosts.txt"},
                     {"elapsed_us", 6100}, {"persist_us", 6000},
                     {"added_entries", {"203.0.113.7/32"}}});
  EXPECT_TRUE(Has(out, "3 of 4")) << out;
  EXPECT_TRUE(Has(out, "+ 203.0.113.7/32")) << out;
  EXPECT_TRUE(Has(out, "/var/lib/f/tables/badhosts.txt")) << out;
  EXPECT_TRUE(Has(out, "6.1 ms")) << out;
}

TEST_F(TableCliTest, ARelabelledIdentityIsShownAsAnUpdate) {
  auto out = Render("table add",
                    {{"ok", true}, {"op", "add"}, {"table", "ipcache"},
                     {"added", 0}, {"updated", 1}, {"removed", 0},
                     {"unchanged", 0}, {"count", 3}, {"max", 64},
                     {"source", "/var/lib/f/tables/ipcache.txt"},
                     {"updated_entries", {"10.0.1.5/32=999 (was 1234)"}}});
  EXPECT_TRUE(Has(out, "updated")) << out;
  EXPECT_TRUE(Has(out, "~ 10.0.1.5/32=999 (was 1234)")) << out;
  EXPECT_TRUE(Has(out, "/var/lib/f/tables/ipcache.txt")) << out;
  EXPECT_FALSE(Has(out, "nothing to change")) << out;
}

TEST_F(TableCliTest, AWriteThatChangedNothingSaysSo) {
  auto out = Render("table add",
                    {{"ok", true}, {"op", "add"}, {"table", "badhosts"},
                     {"added", 0}, {"removed", 0}, {"unchanged", 1},
                     {"count", 3}, {"max", 4}});
  EXPECT_TRUE(Has(out, "nothing to change")) << out;
}

TEST_F(TableCliTest, ShowTablesSaysWhichAreWritableAndWhichChanged) {
  json data = {{"tables", json::array({
      {{"name", "badhosts"}, {"kind", "cidr4"}, {"loaded", true},
       {"count", 3}, {"max", 4}, {"writable", true},
       {"writes_since_load", 2}, {"source", "/b.txt"},
       {"map", "fwl_tbl_0"}, {"lifetime", "external"},
       {"aliases", {"blocklist"}}},
      {{"name", "corp"}, {"kind", "cidr4"}, {"loaded", true},
       {"count", 9}, {"max", 100}, {"writable", false},
       {"writes_since_load", 0}, {"source", "/c.txt"},
       {"map", "fwl_tbl_1"}, {"lifetime", "external"},
       {"aliases", json::array()}},
      {{"name", "seen"}, {"kind", "ipv4"}, {"loaded", true},
       {"count", 5}, {"max", 64}, {"writable", false},
       {"writes_since_load", 0}, {"ttl_s", 60}, {"map", "fwl_lrn_x"},
       {"lifetime", "learned"}, {"aliases", json::array()}},
  })}};
  auto out = Render("show tables", data);
  EXPECT_TRUE(Has(out, "badhosts (= blocklist)")) << out;
  EXPECT_TRUE(Has(out, "3/4")) << out;
  EXPECT_TRUE(Has(out, "2 write(s) since load")) << out;
  EXPECT_TRUE(Has(out, "written by rules, ttl 60s")) << out;
  auto as_json = Render("show tables", data, render::OutputFormat::Json);
  EXPECT_NO_THROW((void)json::parse(as_json)) << as_json;
}

TEST_F(TableCliTest, ShowTableListsTheEntries) {
  auto out = Render("show table",
                    {{"name", "badhosts"}, {"kind", "cidr4"},
                     {"loaded", true}, {"count", 2}, {"max", 4},
                     {"writable", true}, {"source", "/b.txt"},
                     {"writes_since_load", 1}, {"last_op", "add"},
                     {"entries", {"10.0.0.0/8", "203.0.113.7/32"}}});
  EXPECT_TRUE(Has(out, "10.0.0.0/8")) << out;
  EXPECT_TRUE(Has(out, "2 of 4 entries")) << out;
  EXPECT_TRUE(Has(out, "1 runtime write(s)")) << out;
}

}  // namespace
