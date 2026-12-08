/// @file test_fw_service_faults.cc
/// @brief A failing service is shown as that service, and the firewall
///     as what it is.
///
/// `show status` names every service that is down against its own
/// name and says the datapath does not depend on it; `show services`
/// lists f's own units apart from the services. Payloads in, text out:
/// no daemon is asked.

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "adapters/fw/adapter.h"
#include "einheit/cli/command_tree.h"
#include "einheit/cli/protocol/envelope.h"
#include "einheit/cli/render/terminal_caps.h"
#include "support/command_spec.h"

namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace render = cli::render;

class ServiceFaultsView : public ::testing::Test {
 protected:
  void SetUp() override {
    adapter_ = einheit::adapters::fw::NewFwAdapter();
    commands_ = adapter_->Commands();
  }

  auto Render(const std::string& path, const json& data) -> std::string {
    const auto* spec = f::test::FindSpec(commands_, path);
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
    render::Renderer r(out, caps);
    adapter_->RenderResponse(*spec, resp, r);
    return out.str();
  }

  std::unique_ptr<cli::ProductAdapter> adapter_;
  std::vector<cli::CommandSpec> commands_;
};

TEST_F(ServiceFaultsView, StatusNamesTheServiceThatIsDown) {
  const auto down = Render(
      "show status",
      {{"pid", 42},
       {"service_faults",
        json::array({"dhcp (dnsmasq) (f-dnsmasq.service): FAILED: "
                     "failed to bind DHCP server socket"})}});
  EXPECT_NE(down.find("SERVICE DOWN"), std::string::npos) << down;
  EXPECT_NE(down.find("f-dnsmasq.service"), std::string::npos) << down;
  EXPECT_NE(down.find("does not depend on it"), std::string::npos)
      << down;

  const auto healthy =
      Render("show status", {{"pid", 42}, {"service_faults", json::array()}});
  EXPECT_EQ(healthy.find("SERVICE DOWN"), std::string::npos) << healthy;
}

TEST_F(ServiceFaultsView, ServicesListsFsOwnUnitsApart) {
  const auto out = Render(
      "show services",
      {{"services",
        json::array({{{"name", "log forwarding (rsyslog)"},
                      {"unit", "rsyslog.service"},
                      {"state", "running"},
                      {"expected", true},
                      {"healthy", true},
                      {"serves_clients", false},
                      {"zones", json::array()},
                      {"bound_to", json::array()},
                      {"answers_known", false},
                      {"observed", "not observed"}}})},
       {"appliance",
        json::array({{{"name", "datapath (fd)"},
                      {"unit", "fd.service"},
                      {"state", "running"},
                      {"healthy", true}},
                     {{"name", "web console"},
                      {"unit", "einheit-f-ui.service"},
                      {"state", "FAILED"},
                      {"healthy", false}}})},
       {"drift", "none"}});
  EXPECT_NE(out.find("F UNIT"), std::string::npos) << out;
  EXPECT_NE(out.find("einheit-f-ui.service"), std::string::npos) << out;
  EXPECT_NE(out.find("FAILED"), std::string::npos) << out;
  // A forwarder answers nobody: no "? (not observed)", no "nothing".
  EXPECT_EQ(out.find("not observed"), std::string::npos) << out;
}

}  // namespace
