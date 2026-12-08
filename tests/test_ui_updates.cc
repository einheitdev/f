/// @file test_ui_updates.cc
/// @brief Settings, Updates: f-update's status made into the page, and
/// the page rendered from its real templates in each state an admin
/// and a viewer meet: nothing checked, an update available, one in
/// hand, one waiting to be confirmed, one rolled back.

#include <cstdint>
#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/updates_page.h"
#include "adapters/fw/views.h"
#include "einheit/ui/render/template_engine.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

constexpr std::int64_t kNow = 1765200000;

auto Idle() -> json {
  return {{"feature", true}, {"feature_off", ""},
          {"installed", "0.17.0-1"}, {"channel", "stable"},
          {"repository", "https://einheit.dev/repo"},
          {"key", "/usr/share/keyrings/einheit-archive-keyring.asc"},
          {"key_present", true}, {"phase", "idle"}, {"step", ""},
          {"window_min", 10}, {"history", json::array()},
          {"available", nullptr}, {"pending", nullptr},
          {"last", nullptr}, {"last_check", nullptr},
          {"security", nullptr}};
}

auto Available() -> json {
  auto s = Idle();
  s["last_check"] = {{"at_s", kNow - 60}, {"ok", true}, {"error", ""}};
  s["available"] = {{"version", "0.17.1-1"}, {"size", 22334455},
                    {"changes", "### Fixed\n\n- the thing"}};
  s["security"] = {{"unattended_installed", false},
                   {"automatic", false}, {"pending", 3},
                   {"last_run", ""}, {"f_excluded", true}};
  s["history"] = json::array(
      {{{"at_s", kNow - 60}, {"verb", "check"}, {"outcome", "ok"},
        {"by", "alice"}, {"message", "0.17.1-1 is available"}}});
  return s;
}

auto Engine() -> ui::render::TemplateEngine {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  return ui::render::TemplateEngine(std::move(cfg));
}

auto Render(const json& status, const std::string& role,
            const std::string& page = "fw/updates") -> std::string {
  auto data = UpdatesView(status, role, kNow);
  data["confd_error"] = "";
  data["allow"] = ConsoleAllowJson(::f::sysconfig::FeatureSet());
  auto eng = Engine();
  auto r = eng.Render(page, data);
  EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message);
  return r.value_or("");
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

TEST(UpdatesView, TheStepsFollowTheApply) {
  auto s = Available();
  s["phase"] = "applying";
  s["step"] = "installing 0.17.1-1";
  const auto v = UpdatesView(s, "admin", kNow);
  ASSERT_EQ(v["steps"].size(), 6u);
  EXPECT_EQ(v["steps"][0]["state"], "done");
  EXPECT_EQ(v["steps"][1]["state"], "done");
  EXPECT_EQ(v["steps"][2]["state"], "wait");
  EXPECT_EQ(v["steps"][2]["title"], "Install");
  EXPECT_EQ(v["steps"][2]["note"], "installing 0.17.1-1");
  EXPECT_EQ(v["steps"][3]["state"], "todo");
  EXPECT_TRUE(v["busy"]);
  EXPECT_TRUE(v["live"]);
}

TEST(UpdatesView, TheWindowCountsDown) {
  auto s = Available();
  s["phase"] = "confirming";
  s["pending"] = {{"from", "0.17.0-1"}, {"to", "0.17.1-1"},
                  {"by", "alice"}, {"deadline_s", kNow + 252},
                  {"window_s", 600}};
  const auto v = UpdatesView(s, "admin", kNow);
  EXPECT_TRUE(v["has_pending"]);
  EXPECT_EQ(v["pending"]["left"], "4:12");
  EXPECT_FALSE(v["busy"]);
  EXPECT_TRUE(v["live"]);
  EXPECT_EQ(UpdatePendingLine(s, kNow),
            "0.17.1-1 is installed and goes back to 0.17.0-1 in 4:12 "
            "unless confirmed");
  // Past the deadline it says 0:00, not a negative clock.
  EXPECT_EQ(UpdatesView(s, "admin", kNow + 999)["pending"]["left"], "0:00");
  EXPECT_EQ(UpdatePendingLine(Available(), kNow), "");
}

TEST(UpdatesView, OnlyAnAdminChangesAnythingAndOnlyWithTheFeature) {
  EXPECT_TRUE(UpdatesView(Idle(), "admin", kNow)["may_change"]);
  EXPECT_FALSE(UpdatesView(Idle(), "operator", kNow)["may_change"]);
  EXPECT_FALSE(UpdatesView(Idle(), "viewer", kNow)["may_change"]);
  auto off = Idle();
  off["feature"] = false;
  off["feature_off"] = "updates are turned off on this box";
  EXPECT_FALSE(UpdatesView(off, "admin", kNow)["may_change"]);
}

TEST(UpdatesView, ChangesAreShownWithoutTheirMarkdown) {
  EXPECT_EQ(PlainChanges("### Added\n\n- **Settings, Updates** ([docs]"
                         "(docs/x.md#y)): `update check`\n"),
            "Added\n\n\u2022 Settings, Updates (docs): update check\n");
}

TEST(UpdatesView, OutcomesHaveTheirColour) {
  auto s = Idle();
  s["last"] = {{"verb", "rollback"}, {"outcome", "rolled-back"},
               {"message", "nobody confirmed it"}, {"at_s", kNow}};
  EXPECT_EQ(UpdatesView(s, "admin", kNow)["last"]["state"], "warn");
  s["last"]["outcome"] = "rollback-failed";
  EXPECT_EQ(UpdatesView(s, "admin", kNow)["last"]["state"], "bad");
  s["last"]["outcome"] = "confirmed";
  EXPECT_EQ(UpdatesView(s, "admin", kNow)["last"]["state"], "good");
  EXPECT_EQ(HumanBytes(22334455), "21.3 MB");
  EXPECT_EQ(HumanBytes(0), "");
}

TEST(UpdatesPage, IdleSaysNothingIsCheckedAndOffersTheCheck) {
  const auto html = Render(Idle(), "admin");
  EXPECT_TRUE(Has(html, "id=\"upd-none\">Not checked yet."));
  EXPECT_TRUE(Has(html, "id=\"upd-check\" data-post=\"/settings/updates/"
                        "check\" data-stay>"));
  EXPECT_TRUE(Has(html, "data-choice=\"channel\""));
  EXPECT_TRUE(Has(html, "src=\"/brand/updates.js\"") ||
              !Has(html, "<html"));
  EXPECT_FALSE(Has(html, "id=\"upd-confirm\""));
  EXPECT_FALSE(Has(html, "—"));
}

TEST(UpdatesPage, AnAvailableVersionWithItsChangesAndTheInstall) {
  const auto html = Render(Available(), "admin");
  EXPECT_TRUE(Has(html, "0.17.1-1 &#183; 21.3 MB"));
  EXPECT_TRUE(Has(html, "id=\"upd-changes\">Fixed\n\n\u2022 the thing"));
  EXPECT_TRUE(Has(html, "id=\"upd-install\" data-post=\"/settings/"
                        "updates/apply\""));
  EXPECT_TRUE(Has(html, "data-w=\"int\" data-w-min=\"2\" "
                        "data-w-max=\"60\" value=\"10\""));
  EXPECT_TRUE(Has(html, "id=\"upd-sec-pending\">3<"));
  EXPECT_TRUE(Has(html, "not automatic: unattended-upgrades is not "
                        "installed"));
  // A viewer reads it all and is offered nothing.
  const auto viewer = Render(Available(), "viewer");
  EXPECT_TRUE(Has(viewer, "id=\"upd-changes\""));
  EXPECT_FALSE(Has(viewer, "data-post="));
  EXPECT_FALSE(Has(viewer, "data-choice=\"channel\""));
}

TEST(UpdatesPage, InProgressShowsTheStepsAndNoButtons) {
  auto s = Available();
  s["phase"] = "applying";
  s["step"] = "checking the box";
  const auto html = Render(s, "admin", "fw/updates_live");
  EXPECT_TRUE(Has(html, "data-live=\"true\""));
  EXPECT_TRUE(Has(html, "class=\"c-steps\""));
  EXPECT_TRUE(Has(html, "data-step=\"Check\""));
  EXPECT_TRUE(Has(html, "id=\"upd-install\" data-post=\"/settings/updates/"
                        "apply\" data-stay disabled"));
  EXPECT_TRUE(Has(html, "id=\"upd-check\" data-post=\"/settings/updates/"
                        "check\" data-stay disabled"));
}

TEST(UpdatesPage, TheConfirmBannerWithItsCountdown) {
  auto s = Available();
  s["phase"] = "confirming";
  s["pending"] = {{"from", "0.17.0-1"}, {"to", "0.17.1-1"},
                  {"by", "alice"}, {"deadline_s", kNow + 300},
                  {"window_s", 600}};
  const auto html = Render(s, "admin");
  EXPECT_TRUE(Has(html, "id=\"upd-confirm\""));
  EXPECT_TRUE(Has(html, "data-countdown=\"" + std::to_string(kNow + 300) +
                            "\">5:00</span> left to confirm 0.17.1-1"));
  EXPECT_TRUE(Has(html, "data-post=\"/settings/updates/confirm\""));
  EXPECT_TRUE(Has(html, "data-post=\"/settings/updates/rollback\""));
  // No other install while one waits.
  EXPECT_FALSE(Has(html, "id=\"upd-install\""));
  const auto viewer = Render(s, "viewer");
  EXPECT_TRUE(Has(viewer, "id=\"upd-confirm\""));
  EXPECT_FALSE(Has(viewer, "upd-confirm-btn"));
}

TEST(UpdatesPage, ARollbackIsSaid) {
  auto s = Idle();
  s["last"] = {{"verb", "rollback"}, {"outcome", "rolled-back"},
               {"by", ""},
               {"message", "0.17.1-1 was rolled back to 0.17.0-1 (nobody "
                           "confirmed it within 10 minutes)"},
               {"at_s", kNow}};
  const auto html = Render(s, "admin");
  EXPECT_TRUE(Has(html, "id=\"upd-last\" data-state=\"warn\" "
                        "data-outcome=\"rolled-back\""));
  EXPECT_TRUE(Has(html, "nobody confirmed it within 10 minutes"));
}

TEST(UpdatesPage, AMissingKeyIsSaidAndTheCheckIsNotOffered) {
  auto s = Idle();
  s["key_present"] = false;
  const auto html = Render(s, "admin");
  EXPECT_TRUE(Has(html, "this build carries no repository key"));
  EXPECT_TRUE(Has(html, "check\" data-stay disabled"));
}

}  // namespace
}  // namespace einheit::adapters::fw
