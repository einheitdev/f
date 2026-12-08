/// @file test_ui_config_history.cc
/// @brief Settings, History: f-history's status, log and one commit made
/// into the pages, rendered from the real templates for an admin and a
/// viewer.

#include <cstdint>
#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/config_history_page.h"
#include "adapters/fw/views.h"
#include "einheit/ui/render/template_engine.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

constexpr std::int64_t kNow = 1796760000;

auto Status() -> json {
  return {{"ok", true}, {"feature", true}, {"feature_off", ""},
          {"repository", "/var/lib/f/config.git"},
          {"head", "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"},
          {"commits", 2}, {"remote", "git@git.lan:ops/fw.git"},
          {"branch", "gw1"},
          {"public_key", "ssh-ed25519 AAAAC3Nz f-history@gw1"},
          {"host_keys", json::array({"256 SHA256:abc git.lan (ED25519)"})},
          {"push", {{"ok", false}, {"attempts", 2},
                    {"error", "Connection refused"},
                    {"next_s", kNow + 90}, {"pushed_s", kNow - 600}}},
          {"behind", true}};
}

auto Log() -> json {
  return json::parse(R"js({"ok": true, "commits": [
    {"sha": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
     "short": "a1b2c3d4e5", "author": "alice", "email": "alice@gw1",
     "at_s": 1796759000, "subject": "ssh for the backup host",
     "trailers": {"Change-Kind": "policy", "Change-Id": "c-17",
                  "Confirm-Window": "confirmed (5 min)",
                  "Box-Version": "0.17.0"},
     "files": ["policy/rules.fw"]},
    {"sha": "ffff00000000ffff00000000ffff00000000ffff",
     "short": "ffff000000", "author": "the box", "email": "f@gw1",
     "at_s": 1796700000, "subject": "Import the configuration as it is",
     "trailers": {"Change-Kind": "import"},
     "files": ["system.yaml", "policy/rules.fw"]}]})js");
}

auto Engine() -> ui::render::TemplateEngine {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  return ui::render::TemplateEngine(std::move(cfg));
}

auto Render(const std::string& page, json data) -> std::string {
  data["allow"] = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  auto eng = Engine();
  auto r = eng.Render(page, data);
  EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message);
  return r.value_or("");
}

auto Page(const std::string& role) -> std::string {
  return Render("fw/config_history",
                {{"hist", ConfigHistoryView(Status(), Log(), role, kNow)},
                 {"hist_error", ""},
                 {"hist_repo", "/var/lib/f/config.git"},
                 {"role", role}});
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

TEST(ConfigHistoryView, ThePushIsSaidAsAWord) {
  const auto v = ConfigHistoryView(Status(), Log(), "admin", kNow);
  EXPECT_EQ(v["push"]["state"], "bad");
  EXPECT_EQ(v["push"]["words"], "failed");
  EXPECT_EQ(v["push"]["retry_in_s"], 90);
  EXPECT_EQ(v["commits"][0]["kind"], "policy");
  EXPECT_EQ(v["commits"][0]["window_state"], "good");
  EXPECT_EQ(v["commits"][1]["window"], "");
  auto fine = Status();
  fine["push"] = {{"pushed_s", kNow - 5}};
  fine["behind"] = false;
  EXPECT_EQ(ConfigHistoryView(fine, Log(), "admin", kNow)["push"]["words"],
            "up to date");
  fine["remote"] = "";
  EXPECT_EQ(ConfigHistoryView(fine, Log(), "admin", kNow)["push"]["words"],
            "no remote");
  const auto none = ConfigHistoryView(json(nullptr), json(), "admin", kNow);
  EXPECT_FALSE(none["may_admin"].get<bool>());
}

TEST(ConfigHistoryPage, AnAdminSeesCommitsRemoteKeysAndRestore) {
  const auto html = Page("admin");
  for (const char* want :
       {"<table class=\"c-table\" id=\"hist-table\"",
        "<th>When</th><th>Who</th><th>Change</th><th>Kind</th>"
        "<th>Window</th><th>Commit</th>",
        "<td title=\"alice@gw1\">alice</td>",
        "href=\"/settings/history/a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2\"",
        "data-post=\"/settings/history/"
        "ffff00000000ffff00000000ffff00000000ffff/restore\"",
        "id=\"hist-push\" data-post=\"/settings/history/push\"",
        "ssh-ed25519 AAAAC3Nz f-history@gw1",
        "256 SHA256:abc git.lan (ED25519)",
        "<span class=\"c-word\" data-state=\"bad\">failed</span>",
        "Connection refused Tried 2 times; again in 90 s.",
        "id=\"hist-url\" name=\"url\"",
        "id=\"hist-remote-clear\"",
        "not the console's accounts, their password hashes"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  // The newest is what runs: it has no restore of its own.
  EXPECT_FALSE(Has(html, "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2/restore"));
}

TEST(ConfigHistoryPage, AViewerReadsAndChangesNothing) {
  const auto html = Page("viewer");
  EXPECT_TRUE(Has(html, "id=\"hist-table\""));
  EXPECT_FALSE(Has(html, "data-post="));
  EXPECT_FALSE(Has(html, "id=\"hist-remote-form\""));
  EXPECT_TRUE(Has(html, "An admin sets the remote."));
}

TEST(ConfigCommitPage, TheDiffOfEachFile) {
  auto show = Log()["commits"][0];
  show["body"] = "ssh for the backup host\n\nChange-Kind: policy\n";
  show["parent"] = "ffff00000000ffff00000000ffff00000000ffff";
  show["changes"] = json::array(
      {{{"path", "policy/rules.fw"}, {"status", "M"},
        {"before", "default drop\n"},
        {"after", "default drop\nallow tcp 22\n"}}});
  const auto v = ConfigCommitView(show, "admin");
  EXPECT_EQ(v["changes"][0]["added"], 1);
  const auto html = Render("fw/config_commit", {{"commit", v}});
  for (const char* want :
       {"<span class=\"c-mono\">policy/rules.fw</span>",
        "data-kind=\"add\"", "allow tcp 22",
        "id=\"commit-restore\" data-post=\"/settings/history/"
        "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2/restore\"",
        "<dt>Window</dt><dd><span class=\"c-word\" data-state=\"good\">"
        "confirmed (5 min)</span>"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
  const auto viewer = Render("fw/config_commit",
                             {{"commit", ConfigCommitView(show, "viewer")}});
  EXPECT_FALSE(Has(viewer, "commit-restore"));
}

}  // namespace
}  // namespace einheit::adapters::fw
