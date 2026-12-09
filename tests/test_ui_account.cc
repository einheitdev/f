/// @file test_ui_account.cc
/// @brief My account and Settings, Access (adapters/fw/account_page.h):
/// what is the signed-in user's own apart from what is the box's, the
/// console's accounts judged before f-confd is asked, and the old
/// addresses sent on to where their content is now.

#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/account_page.h"
#include "adapters/fw/ssh_page.h"
#include "einheit/ui/render/template_engine.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Render(const std::string& page, json data) -> std::string {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  ui::render::TemplateEngine eng(std::move(cfg));
  auto r = eng.Render(page, data);
  EXPECT_TRUE(r.has_value()) << page << ": " << (r ? "" : r.error().message);
  return r.value_or("");
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

constexpr const char* kSystem =
    "zones:\n  lan:\ninterfaces:\n  lan0:\n    mac: \"00:00:00:00:00:01\"\n"
    "    zone: lan\n";
constexpr const char* kPolicy =
    "zone lan = [lan0]\nzone wan = [wan0]\n"
    "@xdp(lan)\nallow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "redirect to wan\ndefault drop\n@xdp(wan)\ndefault drop\n";

// SshView for `user` in `role`, f running sshd, one key of their own.
auto Ssh(const std::string& role, const std::string& user,
         bool managed = true) -> json {
  SshViewInput in;
  in.user = user;
  in.role = role;
  in.running = std::string(kSystem) + (managed ? "ssh:\n" : "");
  in.candidate = in.running;
  in.policy = kPolicy;
  in.keys = {{"users",
              {{user,
                {{"role", role},
                 {"keys", json::array({{{"fingerprint", "SHA256:mine"},
                                        {"type", "ed25519"},
                                        {"bits", 256},
                                        {"comment", "me@laptop"},
                                        {"added", "2026-12-01T10:00:00Z"},
                                        {"added_by", user}}})}}},
               {"olga",
                {{"role", "operator"},
                 {"keys", json::array({{{"fingerprint", "SHA256:olga"},
                                        {"type", "ed25519"},
                                        {"bits", 256},
                                        {"comment", ""},
                                        {"added", "2026-12-01T10:00:00Z"},
                                        {"added_by", "olga"}}})}}}}},
             {"root", json::array()},
             {"accounts", json::array({{{"name", user},
                                        {"state", "active"}}})},
             {"sync_errors", json::array()}};
  in.service = "active";
  return SshView(in);
}

auto Account(const std::string& role, const std::string& user = "karl")
    -> AccountInput {
  AccountInput in;
  in.user = user;
  in.role = role;
  in.ssh = Ssh(role, user);
  in.terminals = role != "viewer";
  in.now_s = 1'800'000'600;
  if (in.terminals) {
    in.terminal_list = json::array(
        {{{"id", "0123456789abcdef"}, {"started", 1'800'000'000},
          {"open", true}, {"attached", 1}, {"idle_s", 75}, {"why", ""}},
         {{"id", "fedcba9876543210"}, {"started", 1'799'999'000},
          {"open", false}, {"attached", 0}, {"idle_s", 900},
          {"why", "idle"}}});
  }
  return in;
}

auto AccountPage(const AccountInput& in) -> json {
  auto data = AccountView(in);
  data["groups"] = json::array();
  return data;
}

auto Users() -> json {
  return {{"users",
           json::array({{{"user", "karl"}, {"role", "admin"}},
                        {{"user", "olga"}, {"role", "operator"}},
                        {{"user", "vic"}, {"role", "viewer"}}})}};
}

auto Access(const std::string& role) -> json {
  AccessInput in;
  in.user = "karl";
  in.role = role;
  if (role == "admin") in.users = Users();
  in.listen = {.address = "10.10.0.1",
               .port = 443,
               .how = "management",
               .zone = "lan",
               .interface = "lan0",
               .why = "lan admits tcp 443 and no zone leaves through it",
               .tls = true};
  auto data = AccessView(in);
  data["host"] = "fw-edge-01";
  data["user"] = "karl";
  data["role"] = role;
  data["cert"] = {{"shown", true},          {"may_set", role == "admin"},
                  {"self_signed", true},    {"fingerprint", "AB:CD:EF"},
                  {"until", "2036-12-01"}};
  data["ssh"] = Ssh(role, "karl");
  return data;
}

// -- My account ------------------------------------------------------------

TEST(AccountView, SaysWhoTheUserIsAndWhatTheirRoleMayDo) {
  for (const auto& [role, may] :
       std::vector<std::pair<std::string, std::string>>{
           {"admin", "everything"},
           {"operator", "the policy and the system"},
           {"viewer", "nothing"}}) {
    const auto v = AccountView(Account(role));
    ASSERT_EQ(v["who"].size(), 3U) << role;
    EXPECT_EQ(v["who"][0]["v"], "karl");
    EXPECT_EQ(v["who"][1]["word"], role);
    EXPECT_EQ(v["who"][2]["v"], may) << role;
    EXPECT_TRUE(v["password"]["shown"].get<bool>());
    EXPECT_EQ(v["password"]["min"], 10);
  }
}

TEST(AccountView, TheKeysSayWhereTheyReachAndNothingThereIsSet) {
  const auto v = AccountView(Account("operator", "ana"));
  const auto& reach = v["ssh"]["reach"];
  EXPECT_TRUE(reach["shown"].get<bool>());
  EXPECT_EQ(reach["port"], 22);
  EXPECT_EQ(reach["zones"], json::array({"lan"}));
  EXPECT_EQ(reach["text"], "TCP 22 from lan.");
  const auto html = Render("fw/account", AccountPage(Account("operator")));
  for (const char* want :
       {"id=\"my-ssh\"", "id=\"ssh-key-form\"", "SHA256:mine",
        "id=\"ssh-reach\"", "<dt>Sign in as</dt><dd><code>karl</code>",
        "TCP 22 from lan."}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // The server's form, everybody's keys and root's are the box's:
  // Settings, Access. Somebody else's key is not on anyone's account.
  for (const char* gone :
       {"id=\"ssh-form\"", "id=\"ssh-everyone\"", "id=\"ssh-root\"",
        "id=\"ssh-service\"", "SHA256:olga", "data-rule=\""}) {
    EXPECT_FALSE(Has(html, gone)) << gone;
  }
}

TEST(AccountView, KeysKeptBeforeFRunsSshdSaySo) {
  auto in = Account("operator");
  in.ssh = Ssh("operator", "karl", false);
  const auto v = AccountView(in);
  EXPECT_FALSE(v["ssh"]["reach"]["managed"].get<bool>());
  EXPECT_TRUE(Has(v["ssh"]["reach"]["text"].get<std::string>(),
                  "does not run SSH with f"));
}

TEST(AccountView, AViewerHasNoKeysButEverythingElse) {
  auto in = Account("viewer");
  const auto html = Render("fw/account", AccountPage(in));
  EXPECT_FALSE(Has(html, "id=\"my-ssh\""));
  EXPECT_FALSE(Has(html, "id=\"ssh-key-form\""));
  EXPECT_FALSE(Has(html, "id=\"session-terminals\""));
  for (const char* want :
       {"id=\"who-you-are\"", "id=\"password-form\"",
        "id=\"my-preferences\"", "id=\"my-sessions\"",
        "id=\"session-browser\"", ">viewer</span>"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
}

TEST(AccountView, ThePasswordFormIsThereOnlyWithConsoleAccountsOn) {
  auto in = Account("admin");
  in.password = false;
  const auto html = Render("fw/account", AccountPage(in));
  EXPECT_FALSE(Has(html, "id=\"password-form\""));
  EXPECT_FALSE(Has(html, "a new password ends every browser"));
  const auto with = Render("fw/account", AccountPage(Account("admin")));
  for (const char* want :
       {"data-post=\"/account/password\"", "name=\"current\"",
        "autocomplete=\"current-password\"", "name=\"again\"",
        "minlength=\"10\"", "data-confirm=\"Change your password?\""}) {
    EXPECT_TRUE(Has(with, want)) << want;
  }
}

TEST(AccountView, TerminalsAreListedAndAnOpenOneCanBeEnded) {
  const auto v = AccountView(Account("admin"));
  ASSERT_EQ(v["terminals"]["rows"].size(), 2U);
  EXPECT_EQ(v["terminals"]["rows"][0]["short"], "01234567");
  EXPECT_EQ(v["terminals"]["rows"][0]["age"], "10m");
  EXPECT_EQ(v["terminals"]["rows"][0]["idle"], "1m 15s");
  const auto html = Render("fw/account", AccountPage(Account("admin")));
  EXPECT_TRUE(Has(html, "data-terminal=\"0123456789abcdef\""));
  EXPECT_TRUE(Has(html, "data-post=\"/account/terminals/close\" "
                        "data-body=\"{&quot;id&quot;: &quot;"
                        "0123456789abcdef&quot;}\""));
  // An ended one says why and offers nothing.
  EXPECT_TRUE(Has(html, ">ended</span> <span class=\"c-sub\">idle</span>"));
  EXPECT_FALSE(Has(html, "&quot;fedcba9876543210&quot;"));
}

TEST(AccountView, TheSessionLimitsAreTheConsolesOwn) {
  auto in = Account("viewer");
  in.session_idle_min = 30;
  in.session_max_h = 8;
  const auto html = Render("fw/account", AccountPage(in));
  EXPECT_TRUE(Has(html, "<dt>Idle limit</dt><dd>30 min</dd>"));
  EXPECT_TRUE(Has(html, "<dt>Longest</dt><dd>8 h</dd>"));
}

// -- Settings, Access ---------------------------------------------------

TEST(AccessView, AnAdminSeesTheAccountsAndChangesThem) {
  const auto data = Access("admin");
  ASSERT_EQ(data["users"]["rows"].size(), 3U);
  EXPECT_TRUE(data["users"]["rows"][0]["you"].get<bool>());
  EXPECT_TRUE(data["users"]["rows"][0]["last_admin"].get<bool>());
  EXPECT_FALSE(data["users"]["rows"][1]["last_admin"].get<bool>());
  const auto html = Render("fw/access", data);
  for (const char* want :
       {"id=\"console-users\"", "data-user=\"olga\" data-role=\"operator\"",
        "id=\"user-add-form\"", "id=\"user-password-form\"",
        "aria-label=\"Remove olga\"", "<option value=\"operator\" selected>",
        // The admin's own row: no role to change, no remove.
        "<td>karl <span class=\"c-word\" data-state=\"info\">you</span>",
        // The certificate, where the console listens, the server.
        "id=\"console-certificate\"", "id=\"cert-form\"",
        "id=\"console-listen\"", "https://10.10.0.1/", "id=\"ssh-form\"",
        "id=\"ssh-everyone\"", "SHA256:olga", "id=\"ssh-root\""}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  EXPECT_FALSE(Has(html, "aria-label=\"Remove karl\""));
  EXPECT_FALSE(Has(html, "<option value=\"karl\">"));
  // Nothing of the admin's own preferences or key form.
  EXPECT_FALSE(Has(html, "data-pref=\""));
  EXPECT_FALSE(Has(html, "id=\"ssh-key-form\""));
}

TEST(AccessView, AnOperatorReadsTheServerAndNoAccounts) {
  const auto html = Render("fw/access", Access("operator"));
  EXPECT_FALSE(Has(html, "id=\"console-users\""));
  EXPECT_FALSE(Has(html, "id=\"user-add-form\""));
  EXPECT_FALSE(Has(html, "id=\"cert-form\""));
  EXPECT_FALSE(Has(html, "id=\"ssh-form\""));
  EXPECT_FALSE(Has(html, "id=\"ssh-everyone\""));
  EXPECT_TRUE(Has(html, "id=\"ssh-service\""));
  EXPECT_TRUE(Has(html, "an admin replaces it"));
}

TEST(AccessView, AViewerReadsTheConsoleOnly) {
  auto data = Access("viewer");
  data["ssh"] = json{{"shown", false}};
  const auto html = Render("fw/access", data);
  EXPECT_FALSE(Has(html, "id=\"console-users\""));
  EXPECT_FALSE(Has(html, "id=\"ssh\""));
  EXPECT_FALSE(Has(html, "data-post=\""));
  EXPECT_TRUE(Has(html, "id=\"console-certificate\""));
  EXPECT_TRUE(Has(html, "id=\"access-read-only\""));
}

TEST(AccessView, WithConsoleAccountsOffThereIsNoUsersSection) {
  AccessInput in;
  in.user = "karl";
  in.role = "admin";
  in.users_feature = false;
  in.users = Users();
  EXPECT_FALSE(AccessView(in)["users"]["shown"].get<bool>());
}

TEST(AccessView, WhereTheConsoleListensIsAnAddressABrowserTakes) {
  AccessInput in;
  in.listen = {.address = "127.0.0.1", .port = 7542, .how = "fixed",
               .why = "the address --bind names", .tls = false};
  auto l = AccessView(in)["listen"];
  EXPECT_EQ(l["url"], "http://127.0.0.1:7542/");
  EXPECT_TRUE(l["loopback"].get<bool>());
  EXPECT_EQ(l["why"], "The address --bind names.");
  in.listen = {.address = "fd00::1", .port = 443, .tls = true};
  EXPECT_EQ(AccessView(in)["listen"]["url"], "https://[fd00::1]/");
  in.listen = {};
  EXPECT_FALSE(AccessView(in)["listen"]["shown"].get<bool>());
}

TEST(AccessView, NoCopyCarriesAnEmDash) {
  for (const char* role : {"admin", "operator", "viewer"}) {
    const auto html = Render("fw/access", Access(role));
    EXPECT_FALSE(Has(html, "—")) << role;
    const auto mine = Render("fw/account", AccountPage(Account(role)));
    EXPECT_FALSE(Has(mine, "—")) << role;
  }
}

// -- the accounts, judged before f-confd is asked -------------------------

TEST(ConsoleUserEdit, AnAccountIsMadeWithANameARoleAndAPasswordTwice) {
  const auto ok = ConsoleUserEditOf(
      {{"op", "add"}, {"name", " ada "}, {"role", "operator"},
       {"password", "long enough!"}, {"again", "long enough!"}},
      "karl", Users());
  ASSERT_TRUE(ok.has_value()) << ok.error();
  EXPECT_EQ(ok->verb, "ui_account_set");
  EXPECT_EQ(ok->name, "ada");
  EXPECT_EQ(ok->role, "operator");
  EXPECT_EQ(ok->password, "long enough!");
  for (const auto& [form, why] : std::vector<std::pair<json, std::string>>{
           {{{"op", "add"}, {"name", "Ada Lovelace"}, {"role", "viewer"},
             {"password", "long enough!"}, {"again", "long enough!"}},
            "a name is"},
           {{{"op", "add"}, {"name", "olga"}, {"role", "viewer"},
             {"password", "long enough!"}, {"again", "long enough!"}},
            "already"},
           {{{"op", "add"}, {"name", "ada"}, {"role", "root"},
             {"password", "long enough!"}, {"again", "long enough!"}},
            "a role is"},
           {{{"op", "add"}, {"name", "ada"}, {"role", "viewer"},
             {"password", "short"}, {"again", "short"}},
            "10 characters"},
           {{{"op", "add"}, {"name", "ada"}, {"role", "viewer"},
             {"password", "long enough!"}, {"again", "long enough?"}},
            "not the same"},
           {{{"op", "promote"}, {"name", "ada"}}, "add an account"},
           {{{"op", "delete"}}, "name the account"}}) {
    const auto no = ConsoleUserEditOf(form, "karl", Users());
    ASSERT_FALSE(no.has_value()) << form.dump();
    EXPECT_NE(no.error().find(why), std::string::npos) << no.error();
  }
}

TEST(ConsoleUserEdit, ARoleChangeKeepsThePassword) {
  const auto ok = ConsoleUserEditOf(
      {{"op", "role"}, {"name", "olga"}, {"role", "admin"}}, "karl",
      Users());
  ASSERT_TRUE(ok.has_value()) << ok.error();
  EXPECT_EQ(ok->verb, "ui_account_set");
  EXPECT_EQ(ok->role, "admin");
  EXPECT_TRUE(ok->password.empty());
  const auto same = ConsoleUserEditOf(
      {{"op", "role"}, {"name", "olga"}, {"role", "operator"}}, "karl",
      Users());
  ASSERT_FALSE(same.has_value());
  EXPECT_NE(same.error().find("already"), std::string::npos);
}

TEST(ConsoleUserEdit, TheAdminsOwnAccountIsNotChangedHere) {
  for (const char* op : {"role", "password", "delete"}) {
    const auto no = ConsoleUserEditOf(
        {{"op", op}, {"name", "karl"}, {"role", "viewer"},
         {"password", "long enough!"}, {"again", "long enough!"}},
        "karl", Users());
    ASSERT_FALSE(no.has_value()) << op;
  }
  const auto gone = ConsoleUserEditOf({{"op", "delete"}, {"name", "nobody"}},
                                      "karl", Users());
  ASSERT_FALSE(gone.has_value());
  EXPECT_NE(gone.error().find("no account"), std::string::npos);
  const auto del =
      ConsoleUserEditOf({{"op", "delete"}, {"name", "vic"}}, "karl", Users());
  ASSERT_TRUE(del.has_value());
  EXPECT_EQ(del->verb, "ui_account_delete");
  const auto pw = ConsoleUserEditOf(
      {{"op", "password"}, {"name", "vic"}, {"password", "long enough!"},
       {"again", "long enough!"}},
      "karl", Users());
  ASSERT_TRUE(pw.has_value());
  EXPECT_EQ(pw->verb, "ui_password");
}

TEST(PasswordForm, IsRefusedBeforeAnythingIsChecked) {
  EXPECT_FALSE(PasswordFormRefusal({{"current", "the old one!"},
                                    {"password", "a new one, long"},
                                    {"again", "a new one, long"}})
                   .has_value());
  EXPECT_TRUE(PasswordFormRefusal({{"password", "a new one, long"},
                                   {"again", "a new one, long"}})
                  .has_value());
  EXPECT_TRUE(PasswordFormRefusal({{"current", "x"},
                                   {"password", "short"},
                                   {"again", "short"}})
                  .has_value());
  EXPECT_TRUE(PasswordFormRefusal({{"current", "x"},
                                   {"password", "a new one, long"},
                                   {"again", "a new one, lonG"}})
                  .has_value());
  EXPECT_TRUE(PasswordFormRefusal({{"current", "the same, long"},
                                   {"password", "the same, long"},
                                   {"again", "the same, long"}})
                  .has_value());
}

// -- the old addresses ----------------------------------------------------

TEST(Moved, TheOldSettingsAddressesLeadToTheirNewPlaces) {
  EXPECT_EQ(MovedTo("/settings/prefs"), "/account#my-preferences");
  EXPECT_EQ(MovedTo("/settings/prefs/"), "/account#my-preferences");
  EXPECT_EQ(MovedTo("/settings/ssh/keys"), "/account#my-ssh");
  EXPECT_EQ(MovedTo("/settings/ssh"), "/settings/access#ssh");
  EXPECT_EQ(MovedTo("/settings/certificate"),
            "/settings/access#console-certificate");
  EXPECT_EQ(MovedTo("/settings/account"), "/account");
  EXPECT_FALSE(MovedTo("/settings").has_value());
  EXPECT_FALSE(MovedTo("/settings/backup").has_value());
}

TEST(Moved, EveryOldAnchorLeadsToAnAnchorTheNewPagesHave) {
  const auto& anchors = MovedAnchors();
  for (const char* old :
       {"my-preferences", "my-account", "ssh-keys", "ssh",
        "console-certificate", "ssh-everyone", "ssh-root"}) {
    EXPECT_TRUE(anchors.contains(old)) << old;
  }
  EXPECT_TRUE(anchors.contains("prefs-*"));
  // Every place named is on the page it names.
  const auto account = Render("fw/account", AccountPage(Account("admin")));
  const auto access = Render("fw/access", Access("admin"));
  for (const auto& [from, to] : anchors.items()) {
    const auto where = to.get<std::string>();
    const auto hash = where.find('#');
    ASSERT_NE(hash, std::string::npos) << from;
    const auto id = "id=\"" + where.substr(hash + 1) + "\"";
    const auto& page =
        where.starts_with("/account#") ? account : access;
    EXPECT_TRUE(Has(page, id)) << from << " -> " << where;
  }
  // The ones the server sees too.
  for (const char* path : {"/settings/prefs", "/settings/ssh/keys",
                           "/settings/ssh", "/settings/certificate",
                           "/settings/users", "/account/password"}) {
    const auto where = *MovedTo(path);
    const auto id = "id=\"" + where.substr(where.find('#') + 1) + "\"";
    const auto& page =
        where.starts_with("/account#") ? account : access;
    EXPECT_TRUE(Has(page, id)) << path << " -> " << where;
  }
}

}  // namespace
}  // namespace einheit::adapters::fw
