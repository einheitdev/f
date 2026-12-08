/// @file test_ui_backups.cc
/// @brief Settings, Backup: the backups the box keeps by itself, as
/// f-backup's status is made into the page, and the page rendered from
/// its real templates for an admin, an operator and a viewer.

#include <cstdint>
#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/backup_page.h"
#include "adapters/fw/services_page.h"
#include "adapters/fw/views.h"
#include "einheit/ui/render/template_engine.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

auto Status() -> json {
  return json::parse(R"({
    "ok": true, "feature": true, "feature_off": "", "config_error": "",
    "config": {"schedule": "weekly", "at": "03:30", "day": "sun",
               "keep_last": 14, "keep_days": 30},
    "next_s": 1765685400, "store": "/var/lib/f/backups",
    "total_bytes": 15000,
    "backups": [
      {"id": "20261208T033000Z-1a2b", "at_s": 1765164600,
       "trigger": "schedule", "by": "", "size": 7500,
       "digest": "9f2c41d0aa", "version": "0.17.0-1"},
      {"id": "20261207T120000Z-3c4d", "at_s": 1765108800,
       "trigger": "manual", "by": "alice", "size": 7500,
       "digest": "0011223344", "version": "0.17.0-1"}]})");
}

auto Engine() -> ui::render::TemplateEngine {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  return ui::render::TemplateEngine(std::move(cfg));
}

auto Render(const json& status, const std::string& role) -> std::string {
  json data = {{"role", role},
               {"may_download", role != "viewer"},
               {"may_restore", role == "admin"},
               {"most_bytes", kBackupMostBytes},
               {"most_words", "1 MiB"},
               {"policy_file", "rules.fw"},
               {"fd_file", "/etc/f/fd.yaml"},
               {"system_file", "/etc/f/system.yaml"},
               {"candidate", {{"exists", false}, {"dirty", false}}},
               {"sys_candidate", {{"exists", false}, {"dirty", false}}}};
  data["stored"] = BackupsView(status, role);
  data["stored"]["error"] = "";
  data["allow"] = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  auto eng = Engine();
  auto r = eng.Render("fw/backup", data);
  EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message);
  return r.value_or("");
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

TEST(BackupsView, TheScheduleAndTheRows) {
  const auto v = BackupsView(Status(), "admin");
  EXPECT_TRUE(v["may_take"].get<bool>());
  EXPECT_TRUE(v["may_admin"].get<bool>());
  EXPECT_EQ(v["schedule"]["words"], "weekly on Sunday at 03:30");
  EXPECT_EQ(v["schedule"]["next_s"], 1765685400);
  EXPECT_TRUE(v["schedule"]["timed"].get<bool>());
  ASSERT_EQ(v["rows"].size(), 2u);
  EXPECT_EQ(v["rows"][0]["trigger_label"], "scheduled");
  EXPECT_EQ(v["rows"][0]["icon"], "clock");
  EXPECT_EQ(v["rows"][0]["size"], "7 kB");
  EXPECT_EQ(v["rows"][0]["digest_short"], "9f2c41d0");
  EXPECT_EQ(v["rows"][1]["trigger_label"], "by hand");
  EXPECT_EQ(v["rows"][1]["by"], "alice");
  EXPECT_EQ(v["count"], 2);
  EXPECT_EQ(v["total"], "15 kB");
  // The mode that is chosen is pressed, and only that one.
  int on = 0;
  for (const auto& m : v["modes"]) on += m["on"].get<bool>() ? 1 : 0;
  EXPECT_EQ(on, 1);
}

TEST(BackupsView, WhoMayWhat) {
  const auto op = BackupsView(Status(), "operator");
  EXPECT_TRUE(op["may_take"].get<bool>());
  EXPECT_FALSE(op["may_admin"].get<bool>());
  EXPECT_FALSE(op["may_restore"].get<bool>());
  const auto viewer = BackupsView(Status(), "viewer");
  EXPECT_FALSE(viewer["may_take"].get<bool>());
  EXPECT_FALSE(viewer["may_admin"].get<bool>());
  // f-confd did not answer: nothing is offered.
  const auto none = BackupsView(json(nullptr), "admin");
  EXPECT_FALSE(none["answered"].get<bool>());
  EXPECT_FALSE(none["may_take"].get<bool>());
  EXPECT_EQ(none["count"], 0);
}

TEST(BackupsView, ScheduleWordsAndTriggers) {
  EXPECT_EQ(ScheduleWords({{"schedule", "daily"}, {"at", "01:00"}}),
            "daily at 01:00");
  EXPECT_EQ(ScheduleWords({{"schedule", "change"}}),
            "after every applied change");
  EXPECT_EQ(ScheduleWords({{"schedule", "off"}}), "off");
  EXPECT_EQ(ScheduleWords(json::object()), "off");
  EXPECT_EQ(TriggerLabel("change").first, "after a change");
  EXPECT_EQ(TriggerLabel("anything").second, "user");
}

TEST(BackupPage, AnAdminSchedulesRestoresAndDeletes) {
  const auto html = Render(Status(), "admin");
  for (const char* want :
       {"id=\"backup-now\" data-post=\"/settings/backup/now\"",
        "<table class=\"c-table\" id=\"backup-table\"",
        "<th>When</th><th>Trigger</th><th>Size</th><th>Version</th>"
        "<th>Digest</th>",
        "<tr data-backup=\"20261208T033000Z-1a2b\"><td><time "
        "data-ts=\"1765164600\">",
        "href=\"/settings/backup/stored/20261208T033000Z-1a2b/download\" "
        "download",
        "data-restore=\"20261208T033000Z-1a2b\"",
        "data-post=\"/settings/backup/stored/20261208T033000Z-1a2b/"
        "delete\" data-confirm=\"Delete this backup?\"",
        "data-choice=\"backup-mode\" id=\"backup-mode\" "
        "data-chosen=\"weekly\"",
        "id=\"backup-at\" name=\"at\" type=\"time\"",
        "<option value=\"sun\" selected>Sunday</option>",
        "id=\"backup-keep-last\" name=\"keep_last\" data-w=\"int\" "
        "data-w-min=\"0\" data-w-max=\"1000\" value=\"14\"",
        "id=\"backup-keep-days\" name=\"keep_days\" data-w=\"int\"",
        "next <time data-ts=\"1765685400\">",
        // What a backup holds, and what it does not, said plainly.
        "None holds the console's accounts, their password hashes or the "
        "certificate's private key. They are not encrypted.",
        "/var/lib/f/backups, which only root reads",
        "2 on this box &#183; 15 kB"}) {
    EXPECT_TRUE(Has(html, want)) << want;
  }
}

TEST(BackupPage, AnOperatorTakesAndDownloadsAndNothingMore) {
  const auto html = Render(Status(), "operator");
  EXPECT_TRUE(Has(html, "id=\"backup-now\""));
  EXPECT_TRUE(Has(html, "/settings/backup/stored/20261208T033000Z-1a2b/"
                        "download"));
  EXPECT_FALSE(Has(html, "data-restore="));
  EXPECT_FALSE(Has(html, "/delete\""));
  EXPECT_FALSE(Has(html, "id=\"backup-schedule\""));
  EXPECT_TRUE(Has(html, "<dd id=\"backup-when\">weekly on Sunday at "
                        "03:30</dd>"));
  EXPECT_TRUE(Has(html, "An admin sets the schedule."));
}

TEST(BackupPage, AViewerSeesTheListAndNothingToDo) {
  const auto html = Render(Status(), "viewer");
  EXPECT_TRUE(Has(html, "id=\"backup-table\""));
  EXPECT_FALSE(Has(html, "id=\"backup-now\""));
  EXPECT_FALSE(Has(html, "/download\""));
  EXPECT_FALSE(Has(html, "data-post="));
  EXPECT_FALSE(Has(html, "<input"));
}

TEST(BackupPage, AnEmptyStoreAndAFeatureTurnedOff) {
  auto empty = Status();
  empty["backups"] = json::array();
  const auto html = Render(empty, "admin");
  EXPECT_TRUE(Has(html, "No backup on this box yet"));
  EXPECT_FALSE(Has(html, "id=\"backup-table\""));
  auto off = Status();
  off["feature"] = false;
  off["feature_off"] = "scheduled backups are turned off on this box";
  const auto o = Render(off, "admin");
  EXPECT_TRUE(Has(o, "id=\"backup-off\""));
  EXPECT_FALSE(Has(o, "id=\"backup-stored\""));
  EXPECT_FALSE(Has(o, "id=\"backup-now\""));
  // The download and the restore of a file stay.
  EXPECT_TRUE(Has(o, "id=\"backup-download\""));
  EXPECT_TRUE(Has(o, "id=\"restore-file\""));
}

}  // namespace
}  // namespace einheit::adapters::fw
