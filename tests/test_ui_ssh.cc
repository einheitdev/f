/// @file test_ui_ssh.cc
/// @brief Settings: My account, SSH keys and Settings, SSH
/// (adapters/fw/ssh_page.h), the view and the two templates.

#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/ssh_page.h"
#include "adapters/fw/system_change.h"
#include "einheit/ui/render/template_engine.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

constexpr const char* kSystem =
    "zones:\n"
    "  lan:\n"
    "interfaces:\n"
    "  lan0:\n"
    "    mac: \"52:54:00:aa:bb:02\"\n"
    "    address: 10.10.0.1/24\n"
    "    zone: lan\n";

constexpr const char* kPolicy =
    "zone wan = [eth0]\n"
    "zone lan = [lan0]\n"
    "@xdp(lan)\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "redirect to wan\n"
    "@xdp(wan)\n"
    "default drop\n";

auto Keys() -> json {
  auto key = [](const char* fp, const char* comment) {
    return json{{"type", "ssh-ed25519"},
                {"key", "AAAA"},
                {"comment", comment},
                {"fingerprint", fp},
                {"bits", 256},
                {"added", "2026-12-08T10:00:00Z"},
                {"added_by", "karl"}};
  };
  return {
      {"managed", true},
      {"users",
       {{"karl", {{"role", "admin"}, {"keys", json::array({key(
                                         "SHA256:karl", "karl@desk")})}}},
        {"ana",
         {{"role", "operator"},
          {"keys", json::array({key("SHA256:ana", "<b>ana</b>")})}}}}},
      {"root", json::array({key("SHA256:root", "offline@safe")})},
      {"root_file_keys", 1},
      {"root_file", "/root/.ssh/authorized_keys"},
      {"accounts",
       json::array({{{"name", "karl"}, {"state", "active"}},
                    {{"name", "ana"}, {"state", "active"}}})},
      {"sync_errors", json::array()},
      {"password_effective", false}};
}

auto Input(const std::string& role, const std::string& user) -> SshViewInput {
  SshViewInput in;
  in.user = user;
  in.role = role;
  in.running = std::string(kSystem) + "ssh:\n";
  in.candidate = in.running;
  in.policy = kPolicy;
  in.keys = Keys();
  in.host_keys = json::array(
      {{{"family", "ED25519"}, {"fingerprint", "SHA256:hostkey"}}});
  in.service = "active";
  return in;
}

auto Render(const std::string& page, const json& ssh) -> std::string {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  ui::render::TemplateEngine eng(std::move(cfg));
  auto r = eng.Render(page, json{{"ssh", ssh}});
  EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message);
  return r.value_or("");
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

TEST(SshView, AViewerSeesNoSshAndTheFeatureOffHidesIt) {
  EXPECT_FALSE(SshView(Input("viewer", "vic"))["shown"].get<bool>());
  auto in = Input("admin", "karl");
  in.feature = false;
  EXPECT_FALSE(SshView(in)["shown"].get<bool>());
  EXPECT_TRUE(Render("fw/settings_account", SshView(Input("viewer", "vic")))
                  .find("ssh-keys") == std::string::npos);
  EXPECT_TRUE(Render("fw/settings_ssh", SshView(Input("viewer", "vic")))
                  .find("ssh-service") == std::string::npos);
}

TEST(SshView, AnOperatorManagesTheirOwnKeysAndReadsTheServer) {
  const auto v = SshView(Input("operator", "ana"));
  EXPECT_FALSE(v["may_set"].get<bool>());
  EXPECT_FALSE(v.contains("everyone"));
  EXPECT_FALSE(v.contains("root"));
  ASSERT_EQ(v["account"]["keys"].size(), 1u);
  EXPECT_EQ(v["account"]["status"]["state"], "active");
  const auto account = Render("fw/settings_account", v);
  EXPECT_TRUE(Has(account, "id=\"ssh-key-form\""));
  EXPECT_TRUE(Has(account, "data-w=\"ssh-pubkey\""));
  EXPECT_TRUE(Has(account, "SHA256:ana"));
  // A comment is the key owner's text: escaped, never markup.
  EXPECT_FALSE(Has(account, "<b>ana</b>"));
  EXPECT_TRUE(Has(account, "&lt;b&gt;ana&lt;/b&gt;"));
  const auto ssh = Render("fw/settings_ssh", v);
  EXPECT_TRUE(Has(ssh, "id=\"ssh-service\""));
  EXPECT_TRUE(Has(ssh, "read only"));
  EXPECT_FALSE(Has(ssh, "id=\"ssh-form\""));
  EXPECT_FALSE(Has(ssh, "id=\"ssh-everyone\""));
  EXPECT_FALSE(Has(ssh, "id=\"ssh-root\""));
  EXPECT_TRUE(Has(ssh, "SHA256:hostkey"));
}

TEST(SshView, AnAdminSeesEverybodyAndRootsListAndChangesTheServer) {
  const auto v = SshView(Input("admin", "karl"));
  EXPECT_TRUE(v["may_set"].get<bool>());
  EXPECT_EQ(v["everyone"].size(), 2u);
  EXPECT_EQ(v["root"].size(), 1u);
  const auto ssh = Render("fw/settings_ssh", v);
  EXPECT_TRUE(Has(ssh, "id=\"ssh-form\""));
  EXPECT_TRUE(Has(ssh, "id=\"ssh-everyone\""));
  EXPECT_TRUE(Has(ssh, "SHA256:ana"));
  EXPECT_TRUE(Has(ssh, "id=\"ssh-root\""));
  EXPECT_TRUE(Has(ssh, "break-glass"));
  EXPECT_TRUE(Has(ssh, "SHA256:root"));
}

TEST(SshView, SaysWhereThePolicyAdmitsThePortAndOffersTheRuleOnlyInside) {
  const auto v = SshView(Input("admin", "karl"));
  ASSERT_EQ(v["zones"].size(), 2u);
  EXPECT_TRUE(v["admitted"].get<bool>());
  const auto ssh = Render("fw/settings_ssh", v);
  // lan admits 22; wan does not, and is the uplink: no Admit for it.
  EXPECT_TRUE(Has(ssh, "data-ssh-zone=\"lan\""));
  EXPECT_FALSE(Has(ssh, "Admit TCP 22 on wan"));
  auto in = Input("admin", "karl");
  in.policy = "zone lan = [lan0]\nzone dmz = [dmz0]\n@xdp(lan)\n"
              "default drop\n@xdp(dmz)\ndefault drop\n";
  const auto none = Render("fw/settings_ssh", SshView(in));
  EXPECT_TRUE(Has(none, "Admit TCP 22 on lan"));
  EXPECT_TRUE(Has(none, "reached from nowhere"));
}

TEST(SshView, AStagedChangeIsSaidAndTheFormShowsIt) {
  auto in = Input("admin", "karl");
  in.candidate = std::string(kSystem) + "ssh:\n  port: 2222\n";
  const auto v = SshView(in);
  EXPECT_TRUE(v["service"]["staged"].get<bool>());
  EXPECT_EQ(v["service"]["port"], 22);
  EXPECT_EQ(v["service"]["form"]["port"], 2222);
  EXPECT_TRUE(Has(Render("fw/settings_ssh", v), "id=\"ssh-staged\""));
}

TEST(SshView, BeforeFRunsSshdKeysAreKeptAndSaidToBe) {
  auto in = Input("operator", "ana");
  in.running = kSystem;
  in.candidate = kSystem;
  const auto v = SshView(in);
  EXPECT_FALSE(v["managed"].get<bool>());
  EXPECT_EQ(v["account"]["status"]["state"], "unmanaged");
}

TEST(SshEditOf, ChangesOnlyWhatDiffersAndNeverAPortNobodyReaches) {
  const std::string managed = std::string(kSystem) + "ssh:\n";
  auto op = SshEditOf({{"enabled", "on"}, {"port", "22"},
                       {"password", "off"}, {"root_login", "keys"}},
                      managed, kPolicy);
  ASSERT_TRUE(op.has_value()) << op.error();
  EXPECT_EQ(*op, (json{{"op", "ssh"}, {"password", "off"}}));
  op = SshEditOf({{"port", "2222"}}, managed, kPolicy);
  ASSERT_FALSE(op.has_value());
  EXPECT_NE(op.error().find("admits TCP 2222 on no zone"), std::string::npos);
  // Turning it off needs no admission.
  op = SshEditOf({{"enabled", "off"}, {"port", "2222"}}, managed, kPolicy);
  ASSERT_TRUE(op.has_value()) << op.error();
  EXPECT_EQ((*op)["enabled"], "off");
  EXPECT_FALSE(SshEditOf({{"port", "70000"}}, managed, kPolicy).has_value());
  EXPECT_FALSE(SshEditOf({{"port", "22"}}, managed, kPolicy).has_value());
  // Unmanaged: the first form hands sshd to f.
  op = SshEditOf({{"port", "22"}}, kSystem, kPolicy);
  ASSERT_TRUE(op.has_value()) << op.error();
  EXPECT_EQ((*op)["port"], "22");
  EXPECT_EQ(*SshEditOf({{"op", "release"}}, managed, kPolicy),
            (json{{"op", "ssh_release"}}));
}

TEST(SshEditSystem, IsTheSameEditAsTheCli) {
  const auto edit =
      EditSystem(kSystem, {{"op", "ssh"}, {"port", "22"}, {"password", "off"}},
                 nullptr);
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_NE(edit->document.find("ssh:\n  port: 22\n  password: off"),
            std::string::npos)
      << edit->document;
  EXPECT_EQ(edit->cli, (std::vector<std::string>{
                           "einheit-f set ssh port 22",
                           "einheit-f set ssh password off"}));
  const auto back = EditSystem(edit->document,
                               {{"op", "ssh"}, {"password", "default"}},
                               nullptr);
  ASSERT_TRUE(back.has_value());
  EXPECT_EQ(back->document.find("password"), std::string::npos);
  const auto gone =
      EditSystem(edit->document, {{"op", "ssh_release"}}, nullptr);
  ASSERT_TRUE(gone.has_value());
  EXPECT_EQ(gone->document.find("ssh:"), std::string::npos);
}

}  // namespace
}  // namespace einheit::adapters::fw
