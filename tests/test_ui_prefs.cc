/// @file test_ui_prefs.cc
/// @brief What each console user chose: the values a preference takes,
/// the file per user, and the settings page's view model.

#include <gtest/gtest.h>

#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/prefs.h"

namespace {

namespace fw = einheit::adapters::fw;
namespace fs = std::filesystem;
using json = nlohmann::json;

const std::vector<fw::StartPage> kStarts = {
    {"/", "Overview"},
    {"/traffic/drops", "Traffic, Drops"},
    {"/policy/rules", "Policy, Rules"}};

class Store : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f-prefs-" + std::to_string(::getpid()) + "-" +
            std::to_string(++counter_));
    fs::remove_all(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  fs::path dir_;
  static inline int counter_ = 0;
};

auto ReadAll(const std::string& path) -> std::string {
  std::ifstream in(path);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

// -- the values --------------------------------------------------------

TEST(Prefs, TheDefaultsAreTheConsoleAsItWas) {
  const fw::UserPrefs p;
  EXPECT_EQ(p.theme, "dark");
  EXPECT_EQ(p.density, "comfortable");
  EXPECT_EQ(p.time_style, "absolute");
  EXPECT_EQ(p.time_zone, "browser");
  EXPECT_EQ(p.start, "/");
  EXPECT_EQ(p.editor_theme, "console");
  EXPECT_FALSE(p.editor_vim);
  EXPECT_FALSE(p.editor_wrap);
  EXPECT_EQ(p.editor_font, 14);
  EXPECT_EQ(p.editor_tab, 2);
  EXPECT_TRUE(p.editor_spell);
  EXPECT_EQ(p.terminal_height, 320);
  EXPECT_FALSE(p.terminal_open);
}

TEST(Prefs, EveryPreferenceOfTheTableCanBeSetToEachOfItsOptions) {
  const auto table = fw::PrefTable(kStarts);
  std::set<std::string> keys;
  for (const auto& info : table) {
    keys.insert(info.key);
    EXPECT_FALSE(info.label.empty()) << info.key;
    EXPECT_FALSE(info.about.empty()) << info.key;
    EXPECT_FALSE(info.icon.empty()) << info.key;
    // A label is a few words; the sentence is behind the i.
    EXPECT_LE(info.label.size(), 14U) << info.label;
    EXPECT_EQ(info.about.find("\xE2\x80\x94"), std::string::npos);
    fw::UserPrefs p;
    for (const auto& o : info.options) {
      ASSERT_TRUE(fw::SetPref(&p, info.key, o.value, kStarts).has_value())
          << info.key << "=" << o.value;
      EXPECT_EQ(fw::PrefValue(p, info.key), o.value) << info.key;
    }
    if (info.kind == "number") {
      for (const int n : {info.min, info.max}) {
        ASSERT_TRUE(
            fw::SetPref(&p, info.key, std::to_string(n), kStarts)
                .has_value());
        EXPECT_EQ(fw::PrefValue(p, info.key), std::to_string(n));
      }
    }
  }
  EXPECT_EQ(keys, (std::set<std::string>{
                      "theme", "density", "start", "time_style",
                      "time_zone", "num_style", "num_group", "num_bytes",
                      "editor_theme", "editor_vim", "editor_font",
                      "editor_wrap", "editor_tab", "editor_spell",
                      "terminal_height", "terminal_open"}));
}

TEST(Prefs, AWordAPreferenceDoesNotTakeIsRefusedAndSaysWhatItTakes) {
  fw::UserPrefs p;
  struct Case {
    const char* key;
    const char* value;
    const char* says;
  };
  for (const auto& c :
       {Case{"theme", "blue", "dark, light, system"},
        Case{"density", "", "comfortable, compact"},
        Case{"time_zone", "CET", "browser, utc"},
        Case{"editor_vim", "yes", "on or off"},
        Case{"editor_font", "10", "11 to 22 px"},
        Case{"editor_font", "23", "11 to 22 px"},
        Case{"editor_font", "big", "11 to 22 px"},
        Case{"editor_tab", "3", "2, 4, 8"},
        Case{"editor_theme", "solarized", "console, dark, light"},
        Case{"start", "/system-of-somebody-else", "not a page"},
        Case{"start", "//evil.example", "not a page"},
        Case{"colour", "red", "not a preference"}}) {
    const auto set = fw::SetPref(&p, c.key, c.value, kStarts);
    ASSERT_FALSE(set.has_value()) << c.key << "=" << c.value;
    EXPECT_NE(set.error().find(c.says), std::string::npos)
        << set.error();
  }
  EXPECT_EQ(p, fw::UserPrefs{});
}

TEST(Prefs, AFileCanOnlyHoldWhatThePageCanShow) {
  // A hand, or another version, wrote this one.
  const json file = {{"theme", "light"},
                     {"density", "tiny"},
                     {"time_style", 7},
                     {"editor_vim", true},
                     {"editor_font", 400},
                     {"editor_tab", 4},
                     {"editor_wrap", "on"},
                     {"start", "/policy/rules"},
                     {"something_new", {{"a", 1}}}};
  const auto p = fw::PrefsFromJson(file);
  EXPECT_EQ(p.theme, "light");
  EXPECT_EQ(p.density, "comfortable");
  EXPECT_EQ(p.time_style, "absolute");
  EXPECT_TRUE(p.editor_vim);
  EXPECT_EQ(p.editor_font, 14);
  EXPECT_EQ(p.editor_tab, 4);
  EXPECT_TRUE(p.editor_wrap);
  EXPECT_EQ(p.start, "/policy/rules");
  // What is no object is the defaults.
  EXPECT_EQ(fw::PrefsFromJson(json::array()), fw::UserPrefs{});
  EXPECT_EQ(fw::PrefsFromJson(json("x")), fw::UserPrefs{});
  // A start page off this site is never kept.
  EXPECT_EQ(fw::PrefsFromJson({{"start", "//evil.example"}}).start, "/");
  EXPECT_EQ(fw::PrefsFromJson({{"start", "https://evil.example"}}).start,
            "/");
  // And what is written is read back the same.
  EXPECT_EQ(fw::PrefsFromJson(fw::PrefsToJson(p)), p);
}

TEST(Prefs, AStartPageTheUserCanNoLongerOpenIsTheOverview) {
  fw::UserPrefs p;
  p.start = "/policy/rules";
  EXPECT_EQ(fw::Reachable(p, kStarts).start, "/policy/rules");
  // The feature was turned off, or the role no longer reaches it.
  EXPECT_EQ(fw::Reachable(p, {{"/", "Overview"}}).start, "/");
  EXPECT_EQ(fw::Reachable(p, {}).start, "/");
}

TEST(Prefs, TheTerminalDrawerIsKeptForItsUserWithinItsBounds) {
  fw::UserPrefs p;
  ASSERT_TRUE(fw::SetPref(&p, "terminal_height", "480", kStarts));
  ASSERT_TRUE(fw::SetPref(&p, "terminal_open", "on", kStarts));
  EXPECT_EQ(p.terminal_height, 480);
  EXPECT_TRUE(p.terminal_open);
  // Too small to type in, too tall for any screen, or not a number.
  for (const auto* bad : {"139", "2001", "-5", "tall", "320px", ""}) {
    EXPECT_FALSE(fw::SetPref(&p, "terminal_height", bad, kStarts))
        << bad;
  }
  EXPECT_FALSE(fw::SetPref(&p, "terminal_open", "yes", kStarts));
  EXPECT_EQ(p.terminal_height, 480);
  // The file round-trips, and a bad value in it is the default.
  EXPECT_EQ(fw::PrefsFromJson(fw::PrefsToJson(p)), p);
  const auto bad = fw::PrefsFromJson(
      json{{"terminal_height", 99999}, {"terminal_open", "maybe"}});
  EXPECT_EQ(bad.terminal_height, 320);
  EXPECT_FALSE(bad.terminal_open);
  // The page gets both; the Settings page shows neither.
  const auto all = json::parse(
      fw::LayoutPrefs(p, "/settings/prefs")["json"].get<std::string>());
  EXPECT_EQ(all["terminal"]["height"], 480);
  EXPECT_TRUE(all["terminal"]["open"].get<bool>());
  const auto view = fw::SettingsView({.prefs = p, .starts = kStarts,
                                      .policy_changes = true});
  for (const auto& g : view["groups"]) {
    EXPECT_NE(g["key"], "terminal");
    for (const auto& i : g["items"]) {
      EXPECT_FALSE(i["key"].get<std::string>().starts_with("terminal"));
    }
  }
}

TEST(Prefs, SpellingInCommentsIsOnUntilTurnedOffAndOnlyInTheEditor) {
  fw::UserPrefs p;
  // On for whoever never chose, and for a file from before the choice.
  EXPECT_TRUE(fw::PrefsFromJson(json{{"theme", "light"}}).editor_spell);
  auto all = json::parse(
      fw::LayoutPrefs(p, "/settings/prefs")["json"].get<std::string>());
  EXPECT_TRUE(all["editor"]["spell"].get<bool>());
  ASSERT_TRUE(fw::SetPref(&p, "editor_spell", "off", kStarts));
  EXPECT_FALSE(p.editor_spell);
  EXPECT_EQ(fw::PrefValue(p, "editor_spell"), "off");
  const auto refused = fw::SetPref(&p, "editor_spell", "comments", kStarts);
  ASSERT_FALSE(refused.has_value());
  EXPECT_NE(refused.error().find("Spelling is on or off"),
            std::string::npos)
      << refused.error();
  EXPECT_FALSE(p.editor_spell);
  // Kept as a boolean, read back the same; a word that is none is on.
  const auto file = fw::PrefsToJson(p);
  EXPECT_FALSE(file["editor_spell"].get<bool>());
  EXPECT_EQ(fw::PrefsFromJson(file), p);
  EXPECT_TRUE(
      fw::PrefsFromJson(json{{"editor_spell", "sometimes"}}).editor_spell);
  all = json::parse(
      fw::LayoutPrefs(p, "/settings/prefs")["json"].get<std::string>());
  EXPECT_FALSE(all["editor"]["spell"].get<bool>());
  // A switch under Editor, after the tab width; gone where the policy
  // is not edited from the console.
  const auto view = fw::SettingsView({.prefs = p, .starts = kStarts,
                                      .policy_changes = true});
  std::vector<std::string> keys;
  for (const auto& g : view["groups"]) {
    if (g["key"] != "editor") continue;
    for (const auto& i : g["items"]) {
      keys.push_back(i["key"].get<std::string>());
      if (i["key"] != "editor_spell") continue;
      EXPECT_EQ(i["kind"], "switch");
      EXPECT_EQ(i["value"], "off");
      EXPECT_NE(i["about"].get<std::string>().find("comments"),
                std::string::npos);
    }
  }
  ASSERT_FALSE(keys.empty());
  EXPECT_EQ(keys.back(), "editor_spell");
  EXPECT_EQ(keys[keys.size() - 2], "editor_tab");
  const auto no_policy = fw::SettingsView(
      {.prefs = p, .starts = kStarts, .policy_changes = false});
  for (const auto& g : no_policy["groups"]) EXPECT_NE(g["key"], "editor");
}

TEST(Prefs, TheLayoutGetsThemeAndDensityAndTheRestAsText) {
  fw::UserPrefs p;
  p.theme = "system";
  p.density = "compact";
  p.time_style = "relative";
  p.time_zone = "utc";
  p.editor_vim = true;
  p.editor_font = 16;
  const auto meta = fw::LayoutPrefs(p, "/settings/prefs");
  EXPECT_EQ(meta["theme"], "system");
  EXPECT_EQ(meta["density"], "compact");
  const auto all = json::parse(meta["json"].get<std::string>());
  EXPECT_EQ(all["theme"], "system");
  EXPECT_EQ(all["time"]["style"], "relative");
  EXPECT_EQ(all["time"]["zone"], "utc");
  EXPECT_TRUE(all["editor"]["vim"].get<bool>());
  EXPECT_EQ(all["editor"]["font"], 16);
  EXPECT_EQ(all["editor"]["tab"], 2);
  EXPECT_EQ(all["editor"]["theme"], "console");
  EXPECT_EQ(all["save_url"], "/settings/prefs");
  EXPECT_FALSE(all["fresh"].get<bool>());
  // Nothing kept yet: the layout may carry a browser's old theme over.
  const auto fresh = json::parse(
      fw::LayoutPrefs(p, "/settings/prefs", true)["json"]
          .get<std::string>());
  EXPECT_TRUE(fresh["fresh"].get<bool>());
}

TEST(Prefs, NumbersAreGroupedTheBrowsersWayUntilChosenOtherwise) {
  fw::UserPrefs p;
  // As the console wrote them before there was a choice, with the
  // separator of the browser's language.
  auto f = fw::NumberFormatOf(p, ".");
  EXPECT_EQ(f.style, "grouped");
  EXPECT_EQ(f.group, ".");
  EXPECT_EQ(f.bytes, "binary");
  ASSERT_TRUE(fw::SetPref(&p, "num_style", "compact", kStarts));
  ASSERT_TRUE(fw::SetPref(&p, "num_group", "space", kStarts));
  ASSERT_TRUE(fw::SetPref(&p, "num_bytes", "decimal", kStarts));
  EXPECT_FALSE(fw::SetPref(&p, "num_group", "semicolon", kStarts));
  f = fw::NumberFormatOf(p, ".");
  EXPECT_EQ(f.style, "compact");
  EXPECT_EQ(f.group, "\u202f");
  EXPECT_EQ(f.bytes, "decimal");
  // The page's scripts get the separator itself, and what the browser
  // would give, for a choice made on the page.
  const auto all = json::parse(
      fw::LayoutPrefs(p, "/settings/prefs", false, "'")["json"]
          .get<std::string>());
  EXPECT_EQ(all["numbers"]["style"], "compact");
  EXPECT_EQ(all["numbers"]["group"], "\u202f");
  EXPECT_EQ(all["numbers"]["group_pref"], "space");
  EXPECT_EQ(all["numbers"]["browser_group"], "'");
  EXPECT_EQ(all["numbers"]["bytes"], "decimal");
  // A file holds them, and an old file without them is the defaults.
  EXPECT_EQ(fw::PrefsFromJson(fw::PrefsToJson(p)), p);
  EXPECT_EQ(fw::PrefsFromJson(json::parse(R"({"theme": "light"})"))
                .num_group,
            "browser");
}

// -- the store ---------------------------------------------------------

TEST_F(Store, AUserWithNoFileHasTheDefaultsAndNothingIsWritten) {
  const fw::PrefsStore store(dir_.string());
  EXPECT_EQ(store.Get("ada"), fw::UserPrefs{});
  EXPECT_EQ(store.Get(""), fw::UserPrefs{});
  EXPECT_FALSE(store.Has("ada"));
  EXPECT_FALSE(store.Has(""));
  EXPECT_FALSE(fs::exists(dir_));
}

TEST_F(Store, WhatOneUserSetsIsTheirsAndIsStillThereForANewStore) {
  {
    fw::PrefsStore store(dir_.string());
    const auto now = store.Set("ada", "theme", "light", kStarts);
    ASSERT_TRUE(now.has_value()) << now.error();
    EXPECT_EQ(now->theme, "light");
    EXPECT_TRUE(store.Has("ada"));
    EXPECT_FALSE(store.Has("ole"));
    ASSERT_TRUE(store.Set("ada", "editor_vim", "on", kStarts).has_value());
    ASSERT_TRUE(store.Set("ole", "density", "compact", kStarts).has_value());
  }
  // The console restarted, or another browser asks.
  const fw::PrefsStore store(dir_.string());
  const auto ada = store.Get("ada");
  EXPECT_EQ(ada.theme, "light");
  EXPECT_TRUE(ada.editor_vim);
  EXPECT_EQ(ada.density, "comfortable");
  const auto ole = store.Get("ole");
  EXPECT_EQ(ole.theme, "dark");
  EXPECT_EQ(ole.density, "compact");
  // The file is JSON a person can read.
  const auto file = json::parse(ReadAll(store.PathOf("ada")));
  EXPECT_EQ(file["theme"], "light");
  EXPECT_TRUE(file["editor_vim"].get<bool>());
}

TEST_F(Store, ARefusedValueChangesNothingOnDisk) {
  fw::PrefsStore store(dir_.string());
  ASSERT_TRUE(store.Set("ada", "theme", "light", kStarts).has_value());
  const auto before = ReadAll(store.PathOf("ada"));
  const auto bad = store.Set("ada", "theme", "blue", kStarts);
  ASSERT_FALSE(bad.has_value());
  EXPECT_EQ(ReadAll(store.PathOf("ada")), before);
  // Nobody signed in has nowhere to keep one.
  EXPECT_FALSE(store.Set("", "theme", "light", kStarts).has_value());
}

TEST_F(Store, NoNameLeavesTheDirectoryAndNoTwoNamesShareAFile) {
  const fw::PrefsStore store(dir_.string());
  std::set<std::string> paths;
  for (const char* name :
       {"ada", "Ada", "a/b", "a_b", "a_2fb", "..", "../../etc/passwd",
        "a b", "ada.json", "\xC3\xA4" "da"}) {
    const fs::path p = store.PathOf(name);
    EXPECT_EQ(p.parent_path(), dir_) << name;
    EXPECT_EQ(p.extension(), ".json") << name;
    EXPECT_EQ(p.filename().string().find('/'), std::string::npos);
    EXPECT_NE(p.filename().string(), "..json") << name;
    paths.insert(p.string());
  }
  // `a_b` and `a_2fb` would collide with `a/b` if `_` were kept as is.
  EXPECT_EQ(paths.size(), 10U);
}

TEST_F(Store, AFileThatCannotBeWrittenIsSaid) {
  // The directory's place is taken by a file.
  { std::ofstream(dir_.string()) << "x"; }
  fw::PrefsStore store(dir_.string());
  const auto set = store.Set("ada", "theme", "light", kStarts);
  ASSERT_FALSE(set.has_value());
  EXPECT_NE(set.error().find("could not be kept"), std::string::npos);
  fs::remove(dir_);
}

// -- the settings page's model -------------------------------------------

auto Item(const json& view, const std::string& key) -> json {
  for (const auto& g : view["groups"]) {
    for (const auto& i : g["items"]) {
      if (i["key"] == key) return i;
    }
  }
  for (const auto& i : view["rules"]["items"]) {
    if (i["key"] == key) return i;
  }
  return nullptr;
}

TEST(SettingsView, GroupsThePreferencesAndMarksWhatIsChosen) {
  fw::SettingsInput in;
  in.starts = kStarts;
  in.prefs.theme = "system";
  in.prefs.start = "/traffic/drops";
  in.role = "viewer";
  const auto view = fw::SettingsView(in);
  std::vector<std::string> groups;
  for (const auto& g : view["groups"]) groups.push_back(g["key"]);
  EXPECT_EQ(groups, (std::vector<std::string>{"look", "time", "editor"}));
  // How numbers are written is chosen beside how times are.
  EXPECT_EQ(view["groups"][1]["title"], "Formats");
  std::vector<std::string> formats;
  for (const auto& i : view["groups"][1]["items"]) {
    formats.push_back(i["key"]);
  }
  EXPECT_EQ(formats, (std::vector<std::string>{"time_style", "time_zone",
                                               "num_style", "num_group",
                                               "num_bytes"}));
  const auto style = Item(view, "num_style");
  ASSERT_TRUE(style.is_object());
  EXPECT_EQ(style["value"], "grouped");
  EXPECT_EQ(Item(view, "num_group")["kind"], "select");
  EXPECT_EQ(Item(view, "num_bytes")["value"], "binary");
  const auto theme = Item(view, "theme");
  ASSERT_TRUE(theme.is_object());
  for (const auto& o : theme["options"]) {
    EXPECT_EQ(o["on"].get<bool>(), o["value"] == "system");
  }
  const auto start = Item(view, "start");
  EXPECT_EQ(start["options"].size(), kStarts.size());
  EXPECT_EQ(start["value"], "/traffic/drops");
  // A stored start page this user cannot open is shown as the Overview.
  in.prefs.start = "/network/review";
  EXPECT_EQ(Item(fw::SettingsView(in), "start")["value"], "/");
}

TEST(SettingsView, TheRulesAreShownToAllAndSetByAnAdmin) {
  fw::SettingsInput in;
  in.starts = kStarts;
  in.rules = f::sysconfig::ParseChangeRules(
      "tests: override-reason\nconfirm-max: 60\n",
      "/etc/f/change-rules.yaml");
  for (const char* role : {"viewer", "operator", "admin"}) {
    in.role = role;
    const auto view = fw::SettingsView(in);
    EXPECT_TRUE(view["rules"]["shown"].get<bool>());
    EXPECT_EQ(view["rules"]["may_set"].get<bool>(),
              std::string(role) == "admin");
    EXPECT_EQ(view["rules"]["items"].size(), 7U);
    const auto tests = Item(view, "tests");
    EXPECT_EQ(tests["value"], "override-reason");
    EXPECT_EQ(tests["shown"], "Override with a reason");
    EXPECT_EQ(tests["default"], "override");
    EXPECT_TRUE(tests["changed"].get<bool>());
    EXPECT_FALSE(Item(view, "review")["changed"].get<bool>());
    EXPECT_EQ(Item(view, "confirm-max")["shown"], "60 min");
    EXPECT_EQ(view["rules"]["source"], "/etc/f/change-rules.yaml");
    EXPECT_TRUE(view["rules"]["from_file"].get<bool>());
  }
  // Every rule has a label, a sentence and a control.
  in.role = "admin";
  for (const auto& i : fw::SettingsView(in)["rules"]["items"]) {
    EXPECT_FALSE(i["label"].get<std::string>().empty()) << i["key"];
    EXPECT_FALSE(i["about"].get<std::string>().empty()) << i["key"];
    EXPECT_FALSE(i["kind"].get<std::string>().empty()) << i["key"];
    EXPECT_EQ(i["about"].get<std::string>().find("\xE2\x80\x94"),
              std::string::npos);
  }
}

TEST(SettingsView, WithNoFileTheRulesAreTheirDefaultsAndSayWhereTheyWouldBe) {
  fw::SettingsInput in;
  in.role = "admin";
  const auto view = fw::SettingsView(in);
  EXPECT_FALSE(view["rules"]["from_file"].get<bool>());
  EXPECT_EQ(view["rules"]["source"], "/etc/f/change-rules.yaml");
  for (const auto& i : view["rules"]["items"]) {
    EXPECT_FALSE(i["changed"].get<bool>()) << i["key"];
  }
}

TEST(SettingsView, AFeatureThatIsOffTakesItsRulesAndPreferencesWithIt) {
  fw::SettingsInput in;
  in.role = "admin";
  in.policy_changes = false;
  auto view = fw::SettingsView(in);
  EXPECT_TRUE(Item(view, "tests").is_null());
  EXPECT_TRUE(Item(view, "editor_vim").is_null());
  EXPECT_TRUE(Item(view, "review").is_object());
  EXPECT_TRUE(view["rules"]["shown"].get<bool>());
  in.system_changes = false;
  view = fw::SettingsView(in);
  EXPECT_FALSE(view["rules"]["shown"].get<bool>());
  // The policy is edited, the system is not: every rule is there.
  in.policy_changes = true;
  view = fw::SettingsView(in);
  EXPECT_TRUE(Item(view, "tests").is_object());
  EXPECT_TRUE(view["rules"]["shown"].get<bool>());
}

TEST(WindowOptions, OfferTheRangeItsEndsAndTheDefault) {
  // No rules set: what the page always offered.
  auto options = fw::WindowOptions(f::sysconfig::ChangeRules{});
  std::vector<int> minutes;
  for (const auto& o : options) minutes.push_back(o["minutes"]);
  EXPECT_EQ(minutes, (std::vector<int>{1, 2, 5, 10, 30, 1440}));
  for (const auto& o : options) {
    EXPECT_EQ(o["selected"].get<bool>(), o["minutes"] == 5);
  }
  EXPECT_EQ(options[0]["label"], "1 minute");
  EXPECT_EQ(options[5]["label"], "24 hours");

  f::sysconfig::ChangeRules rules;
  rules.confirm_min = 3;
  rules.confirm_default = 7;
  rules.confirm_max = 45;
  options = fw::WindowOptions(rules);
  minutes.clear();
  for (const auto& o : options) minutes.push_back(o["minutes"]);
  EXPECT_EQ(minutes, (std::vector<int>{3, 5, 7, 10, 30, 45}));
  for (const auto& o : options) {
    EXPECT_EQ(o["selected"].get<bool>(), o["minutes"] == 7);
  }
  // One window only: one option.
  rules.confirm_min = rules.confirm_default = rules.confirm_max = 15;
  EXPECT_EQ(fw::WindowOptions(rules).size(), 1U);
}

}  // namespace
