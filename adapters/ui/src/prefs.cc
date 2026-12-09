/// @file prefs.cc
/// @brief Per-user console preferences, their store, and the settings
/// page's view model.

#include "adapters/fw/prefs.h"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>
#include <utility>


namespace einheit::adapters::fw {

namespace {

using nlohmann::json;
namespace fs = std::filesystem;
namespace sc = ::f::sysconfig;

auto OnOff(bool on) -> std::string { return on ? "on" : "off"; }

auto ParseInt(std::string_view word) -> std::optional<int> {
  if (word.empty() || word.size() > 6) return std::nullopt;
  int v = 0;
  const auto* end = word.data() + word.size();
  const auto got = std::from_chars(word.data(), end, v);
  if (got.ec != std::errc() || got.ptr != end) return std::nullopt;
  return v;
}

auto Has(const std::vector<PrefOption>& options, std::string_view value)
    -> bool {
  return std::any_of(options.begin(), options.end(),
                     [&](const PrefOption& o) { return o.value == value; });
}

auto Words(const std::vector<PrefOption>& options) -> std::string {
  std::string out;
  for (const auto& o : options) {
    if (!out.empty()) out += ", ";
    out += o.value;
  }
  return out;
}

// The string field of `prefs` a key names, or null.
auto Field(UserPrefs* p, std::string_view key) -> std::string* {
  if (key == "theme") return &p->theme;
  if (key == "density") return &p->density;
  if (key == "time_style") return &p->time_style;
  if (key == "time_zone") return &p->time_zone;
  if (key == "num_style") return &p->num_style;
  if (key == "num_group") return &p->num_group;
  if (key == "num_bytes") return &p->num_bytes;
  if (key == "start") return &p->start;
  if (key == "editor_theme") return &p->editor_theme;
  return nullptr;
}

auto Flag(UserPrefs* p, std::string_view key) -> bool* {
  if (key == "editor_vim") return &p->editor_vim;
  if (key == "editor_wrap") return &p->editor_wrap;
  if (key == "editor_spell") return &p->editor_spell;
  if (key == "terminal_open") return &p->terminal_open;
  return nullptr;
}

auto Number(UserPrefs* p, std::string_view key) -> int* {
  if (key == "editor_font") return &p->editor_font;
  if (key == "editor_tab") return &p->editor_tab;
  if (key == "terminal_height") return &p->terminal_height;
  return nullptr;
}

auto ItemJson(const PrefInfo& info, const std::string& value) -> json {
  json options = json::array();
  for (const auto& o : info.options) {
    options.push_back(
        {{"value", o.value}, {"label", o.label}, {"on", o.value == value}});
  }
  return {{"key", info.key},
          {"kind", info.kind},
          {"label", info.label},
          {"about", info.about},
          {"icon", info.icon},
          {"value", value},
          {"on", value == "on"},
          {"options", std::move(options)},
          {"min", info.min},
          {"max", info.max},
          {"unit", info.unit}};
}

// A change rule as a row of the page: what it is called there, the
// sentence behind its i, and its control.
auto RuleInfo(std::string_view key) -> PrefInfo {
  PrefInfo i;
  i.key = std::string(key);
  const std::vector<PrefOption> on_off = {{"off", "Off"}, {"on", "On"}};
  if (key == "review") {
    i.kind = "switch";
    i.label = "Review before apply";
    i.icon = "search";
    i.about =
        "On: a change is applied only by someone who was shown its diff "
        "after its last edit. In the console that is the box ticked "
        "under the diff on the review page; at the CLI it is `show "
        "diff` in the session before `commit`. A single `set` outside "
        "`configure` is then refused.";
  } else if (key == "tests") {
    i.kind = "choice";
    i.label = "Failing tests";
    i.icon = "play";
    i.options = {{"must-pass", "Must pass"},
                 {"override-reason", "Override with a reason"},
                 {"override", "Override"},
                 {"off", "Not run"}};
    i.about =
        "What a policy that fails its tests means for an apply. Must "
        "pass: it is never applied. Override with a reason: it is "
        "applied by someone who says why, here on the review page or "
        "with `ignore-failing-tests reason <why>` at the CLI, and the "
        "reason is kept with the change. Override: the CLI's word "
        "`ignore-failing-tests` is enough and the console applies no "
        "failing policy, which is what this box did before the rules "
        "existed. Not run: the tests are skipped for an apply.";
  } else if (key == "comment") {
    i.kind = "switch";
    i.label = "Comment required";
    i.icon = "edit";
    i.about =
        "On: an apply must say what the change is for. The comment is "
        "kept with the change and shown while it waits to be "
        "confirmed. At the CLI: `commit confirmed comment <text>`.";
  } else if (key == "confirm-default") {
    i.kind = "number";
    i.label = "Confirm window";
    i.icon = "clock";
    i.unit = "min";
    i.min = sc::kWindowFloor;
    i.max = sc::kWindowCeiling;
    i.about =
        "How long a change waits to be confirmed when nobody names a "
        "window: what the review page selects and what `commit "
        "confirmed` opens. It has to lie between the shortest and the "
        "longest window.";
  } else if (key == "confirm-min") {
    i.kind = "number";
    i.label = "Shortest window";
    i.icon = "clock";
    i.unit = "min";
    i.min = sc::kWindowFloor;
    i.max = sc::kWindowCeiling;
    i.about =
        "The shortest confirm window anybody may ask for. A window "
        "nobody can react in protects nothing.";
  } else if (key == "confirm-max") {
    i.kind = "number";
    i.label = "Longest window";
    i.icon = "clock";
    i.unit = "min";
    i.min = sc::kWindowFloor;
    i.max = sc::kWindowCeiling;
    i.about =
        "The longest confirm window anybody may ask for, and the "
        "longest `extend` may set. An unconfirmed change blocks every "
        "other change while it waits.";
  } else if (key == "confirm-required") {
    i.kind = "switch";
    i.label = "Window required";
    i.icon = "revert";
    i.about =
        "On: nothing is applied without a confirm window. The CLI's "
        "plain `commit`, `apply system` and `reload firewall` are "
        "refused and their `confirmed` forms are the way. The console "
        "always applies with a window.";
  }
  if (i.kind == "switch") i.options = on_off;
  return i;
}

}  // namespace

auto PrefTable(const std::vector<StartPage>& starts) -> std::vector<PrefInfo> {
  std::vector<PrefOption> pages;
  for (const auto& s : starts) pages.push_back({s.href, s.label});
  if (pages.empty()) pages.push_back({"/", "Overview"});
  const std::vector<PrefOption> on_off = {{"off", "Off"}, {"on", "On"}};
  return {
      {.key = "theme",
       .kind = "choice",
       .group = "look",
       .label = "Theme",
       .about = "Dark, light, or whichever of the two this browser's "
                "system is set to. It follows you to every browser you "
                "sign in from.",
       .icon = "sun",
       .options = {{"dark", "Dark"}, {"light", "Light"},
                   {"system", "System"}}},
      {.key = "density",
       .kind = "choice",
       .group = "look",
       .label = "Rows",
       .about = "Comfortable is the console as it comes. Compact makes "
                "rows, text and spacing smaller, for more on one "
                "screen.",
       .icon = "list",
       .options = {{"comfortable", "Comfortable"}, {"compact", "Compact"}}},
      {.key = "start",
       .kind = "select",
       .group = "look",
       .label = "Start page",
       .about = "Where the console opens after you sign in. A link to "
                "a page still opens that page.",
       .icon = "overview",
       .options = pages},
      {.key = "time_style",
       .kind = "choice",
       .group = "time",
       .label = "Times",
       .about = "Absolute writes the date and a 24 hour clock. "
                "Relative writes how long ago; the exact moment is in "
                "the tip.",
       .icon = "clock",
       .options = {{"absolute", "Absolute"}, {"relative", "Relative"}}},
      {.key = "time_zone",
       .kind = "choice",
       .group = "time",
       .label = "Time zone",
       .about = "The zone absolute times and the clock in the status "
                "bar are written in: this browser's, or UTC, which is "
                "marked as such.",
       .icon = "clock",
       .options = {{"browser", "Browser"}, {"utc", "UTC"}}},
      {.key = "num_style",
       .kind = "choice",
       .group = "time",
       .label = "Numbers",
       .about = "Grouped writes the whole number, its thousands apart: "
                "100,000. Compact writes it short: 100.0k, 1.2M, 3.4G. "
                "The exact number is always in the tip of a short one, "
                "and a copy gives it.",
       .icon = "hash",
       .options = {{"grouped", "Grouped"}, {"compact", "Compact"}}},
      {.key = "num_group",
       .kind = "select",
       .group = "time",
       .label = "Separator",
       .about = "What stands between the thousands. Browser is what "
                "this browser's language writes. Where it is a dot, "
                "the decimal mark is a comma: 1.234,5.",
       .icon = "hash",
       .options = {{"browser", "Browser"},
                   {"dot", "1.000"},
                   {"comma", "1,000"},
                   {"space", "1\u202f000"},
                   {"none", "1000"}}},
      {.key = "num_bytes",
       .kind = "choice",
       .group = "time",
       .label = "Bytes",
       .about = "Binary counts in 1024s (KiB, MiB), decimal in 1000s "
                "(kB, MB).",
       .icon = "hash",
       .options = {{"binary", "KiB"}, {"decimal", "kB"}}},
      {.key = "editor_theme",
       .kind = "choice",
       .group = "editor",
       .label = "Editor theme",
       .about = "The policy editor's colours: the console's own theme, "
                "or always dark, always light, or high contrast.",
       .icon = "code",
       .options = {{"console", "Console"}, {"dark", "Dark"},
                   {"light", "Light"}, {"contrast", "Contrast"}}},
      {.key = "editor_vim",
       .kind = "switch",
       .group = "editor",
       .label = "Vim keys",
       .about = "Modal editing in the policy editor: normal, insert "
                "and visual mode, motions, `:w` to save into your "
                "candidate. Esc leaves insert mode; the mode is shown "
                "under the text.",
       .icon = "code",
       .options = on_off},
      {.key = "editor_font",
       .kind = "number",
       .group = "editor",
       .label = "Font size",
       .about = "The size of the editor's text, in pixels.",
       .icon = "code",
       .min = kEditorFontMin,
       .max = kEditorFontMax,
       .unit = "px"},
      {.key = "editor_wrap",
       .kind = "switch",
       .group = "editor",
       .label = "Wrap lines",
       .about = "On: a long line continues on the next row. Off: it "
                "scrolls sideways.",
       .icon = "code",
       .options = on_off},
      {.key = "editor_tab",
       .kind = "choice",
       .group = "editor",
       .label = "Tab width",
       .about = "How many columns a tab is drawn as, and how many "
                "spaces the Tab key indents by.",
       .icon = "code",
       .options = {{"2", "2"}, {"4", "4"}, {"8", "8"}}},
      {.key = "editor_spell",
       .kind = "switch",
       .group = "editor",
       .label = "Spelling",
       .about = "On: the browser's own spellcheck underlines misspelt "
                "words in FWL comments, and only there. Off: nothing in "
                "the editor is spellchecked. Code is never checked, and "
                "grammar extensions such as LanguageTool and Grammarly "
                "are kept out of the editor either way.",
       .icon = "code",
       .options = on_off},
      // The terminal drawer's own: set by the drawer, not shown on
      // the Settings page (it lists its groups by name).
      {.key = "terminal_height",
       .kind = "number",
       .group = "terminal",
       .label = "Drawer height",
       .about = "The terminal drawer's height, in pixels.",
       .icon = "terminal",
       .min = kTerminalHeightMin,
       .max = kTerminalHeightMax,
       .unit = "px"},
      {.key = "terminal_open",
       .kind = "switch",
       .group = "terminal",
       .label = "Drawer open",
       .about = "Whether the terminal drawer opens on the next page.",
       .icon = "terminal",
       .options = on_off},
  };
}

auto PrefValue(const UserPrefs& prefs, std::string_view key) -> std::string {
  auto copy = prefs;
  if (const auto* s = Field(&copy, key)) return *s;
  if (const auto* b = Flag(&copy, key)) return OnOff(*b);
  if (const auto* n = Number(&copy, key)) return std::to_string(*n);
  return "";
}

auto SetPref(UserPrefs* prefs, std::string_view key, std::string_view value,
             const std::vector<StartPage>& starts)
    -> std::expected<void, std::string> {
  const auto table = PrefTable(starts);
  const auto it =
      std::find_if(table.begin(), table.end(),
                   [&](const PrefInfo& i) { return i.key == key; });
  if (it == table.end()) {
    return std::unexpected(std::format("'{}' is not a preference", key));
  }
  if (auto* flag = Flag(prefs, key)) {
    if (value != "on" && value != "off") {
      return std::unexpected(
          std::format("{} is on or off, not '{}'", it->label, value));
    }
    *flag = value == "on";
    return {};
  }
  if (auto* number = Number(prefs, key)) {
    const auto n = ParseInt(value);
    const bool listed = it->options.empty() ? true : Has(it->options, value);
    if (!n || !listed ||
        (it->options.empty() && (*n < it->min || *n > it->max))) {
      return std::unexpected(
          it->options.empty()
              ? std::format("{} is {} to {} {}, not '{}'", it->label,
                            it->min, it->max, it->unit, value)
              : std::format("{} is one of {}, not '{}'", it->label,
                            Words(it->options), value));
    }
    *number = *n;
    return {};
  }
  auto* field = Field(prefs, key);
  if (!Has(it->options, value)) {
    return std::unexpected(
        key == "start"
            ? std::format("'{}' is not a page you can start on", value)
            : std::format("{} is one of {}, not '{}'", it->label,
                          Words(it->options), value));
  }
  *field = std::string(value);
  return {};
}

auto PrefsFromJson(const json& j) -> UserPrefs {
  UserPrefs prefs;
  if (!j.is_object()) return prefs;
  // Every page is a start page here: whether this user can open it is
  // asked when it is used (`Reachable`), not when the file is read.
  for (const auto& [key, value] : j.items()) {
    std::string word;
    if (value.is_string()) {
      word = value.get<std::string>();
    } else if (value.is_boolean()) {
      word = OnOff(value.get<bool>());
    } else if (value.is_number_integer()) {
      word = std::to_string(value.get<long long>());
    } else {
      continue;
    }
    if (key == "start") {
      if (word.starts_with("/") && !word.starts_with("//") &&
          word.size() < 200) {
        prefs.start = word;
      }
      continue;
    }
    (void)SetPref(&prefs, key, word, {});
  }
  return prefs;
}

auto PrefsToJson(const UserPrefs& prefs) -> json {
  return {{"theme", prefs.theme},
          {"density", prefs.density},
          {"time_style", prefs.time_style},
          {"time_zone", prefs.time_zone},
          {"num_style", prefs.num_style},
          {"num_group", prefs.num_group},
          {"num_bytes", prefs.num_bytes},
          {"start", prefs.start},
          {"editor_theme", prefs.editor_theme},
          {"editor_vim", prefs.editor_vim},
          {"editor_font", prefs.editor_font},
          {"editor_wrap", prefs.editor_wrap},
          {"editor_tab", prefs.editor_tab},
          {"editor_spell", prefs.editor_spell},
          {"terminal_height", prefs.terminal_height},
          {"terminal_open", prefs.terminal_open}};
}

auto Reachable(UserPrefs prefs, const std::vector<StartPage>& starts)
    -> UserPrefs {
  const bool there =
      std::any_of(starts.begin(), starts.end(), [&](const StartPage& s) {
        return s.href == prefs.start;
      });
  if (!there) prefs.start = "/";
  return prefs;
}

auto NumberFormatOf(const UserPrefs& prefs, std::string_view browser_group)
    -> ui::numbers::NumberFormat {
  return {.style = prefs.num_style,
          .group = ui::numbers::GroupOf(prefs.num_group, browser_group),
          .bytes = prefs.num_bytes};
}

auto LayoutPrefs(const UserPrefs& prefs, std::string_view save_url,
                 bool fresh, std::string_view browser_group) -> json {
  const auto numbers = NumberFormatOf(prefs, browser_group);
  const json all = {{"theme", prefs.theme},
                    {"density", prefs.density},
                    {"time",
                     {{"style", prefs.time_style},
                      {"zone", prefs.time_zone}}},
                    {"numbers",
                     {{"style", numbers.style},
                      {"group", numbers.group},
                      {"group_pref", prefs.num_group},
                      {"browser_group", std::string(browser_group)},
                      {"bytes", numbers.bytes}}},
                    {"start", prefs.start},
                    {"editor",
                     {{"theme", prefs.editor_theme},
                      {"vim", prefs.editor_vim},
                      {"font", prefs.editor_font},
                      {"wrap", prefs.editor_wrap},
                      {"tab", prefs.editor_tab},
                      {"spell", prefs.editor_spell}}},
                    {"terminal",
                     {{"height", prefs.terminal_height},
                      {"open", prefs.terminal_open}}},
                    {"save_url", std::string(save_url)},
                    {"fresh", fresh}};
  return {{"theme", prefs.theme},
          {"density", prefs.density},
          {"json", all.dump()}};
}

PrefsStore::PrefsStore(std::string dir) : dir_(std::move(dir)) {}

auto PrefsStore::PathOf(std::string_view user) const -> std::string {
  // What a file name may hold stays; everything else is its bytes in
  // hex, so `a/b` and `a_b` are two files and `..` is none.
  std::string name;
  for (const unsigned char c : user) {
    if (std::isalnum(c) || c == '-') {
      name += static_cast<char>(c);
    } else {
      name += std::format("_{:02x}", c);
    }
  }
  return (fs::path(dir_) / (name + ".json")).string();
}

auto PrefsStore::Has(std::string_view user) const -> bool {
  if (user.empty()) return false;
  std::error_code ec;
  return fs::exists(PathOf(user), ec);
}

auto PrefsStore::Get(std::string_view user) const -> UserPrefs {
  if (user.empty()) return {};
  std::lock_guard<std::mutex> lk(mu_);
  std::ifstream in(PathOf(user), std::ios::binary);
  if (!in) return {};
  std::ostringstream ss;
  ss << in.rdbuf();
  return PrefsFromJson(json::parse(ss.str(), nullptr, false));
}

auto PrefsStore::Set(std::string_view user, std::string_view key,
                     std::string_view value,
                     const std::vector<StartPage>& starts)
    -> std::expected<UserPrefs, std::string> {
  if (user.empty()) {
    return std::unexpected("nobody is signed in, so there is nobody to "
                           "keep a preference for");
  }
  auto prefs = Get(user);
  if (auto set = SetPref(&prefs, key, value, starts); !set) {
    return std::unexpected(set.error());
  }
  std::lock_guard<std::mutex> lk(mu_);
  std::error_code ec;
  fs::create_directories(dir_, ec);
  const auto path = PathOf(user);
  const auto tmp = path + ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out << PrefsToJson(prefs).dump(2) << "\n";
    out.flush();
    if (!out) {
      ::unlink(tmp.c_str());
      return std::unexpected(std::format(
          "the preference could not be kept: {} cannot be written", path));
    }
  }
  if (std::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return std::unexpected(std::format(
        "the preference could not be kept: {} cannot be written", path));
  }
  return prefs;
}

auto SettingsView(const SettingsInput& in) -> json {
  const auto prefs = Reachable(in.prefs, in.starts);
  const std::vector<std::pair<std::string, std::pair<std::string,
                                                       std::string>>>
      groups = {{"look", {"Look", "sun"}},
                {"time", {"Formats", "clock"}},
                {"editor", {"Editor", "code"}}};
  json out_groups = json::array();
  const auto table = PrefTable(in.starts);
  for (const auto& [key, title] : groups) {
    // The editor's preferences are of no use where the policy is not
    // edited from this console.
    if (key == "editor" && !in.policy_changes) continue;
    json items = json::array();
    for (const auto& info : table) {
      if (info.group != key) continue;
      items.push_back(ItemJson(info, PrefValue(prefs, info.key)));
    }
    out_groups.push_back({{"key", key},
                          {"title", title.first},
                          {"icon", title.second},
                          {"items", std::move(items)}});
  }

  json rules = {{"shown", in.policy_changes || in.system_changes},
                {"may_set", in.role == "admin"},
                {"ok", in.rules.Ok()},
                {"errors", in.rules.errors},
                {"source", in.rules.source.empty()
                               ? std::string(sc::kChangeRulesPath)
                               : in.rules.source},
                {"from_file", !in.rules.source.empty()},
                {"items", json::array()}};
  const sc::ChangeRules defaults;
  for (const auto& row : sc::ChangeRuleTable()) {
    // The tests are the policy's: no such rule where it is not edited.
    if (row.policy_only && !in.policy_changes) continue;
    const auto value = sc::ChangeRuleValue(in.rules.rules, row.key);
    auto item = ItemJson(RuleInfo(row.key), value);
    item["default"] = sc::ChangeRuleValue(defaults, row.key);
    item["changed"] = item["default"] != value;
    // What is shown to whoever may not set it.
    std::string shown = value;
    for (const auto& o : item["options"]) {
      if (o.value("on", false)) shown = o.value("label", value);
    }
    if (item.value("kind", "") == "number") shown = value + " min";
    item["shown"] = shown;
    rules["items"].push_back(std::move(item));
  }
  return {{"groups", std::move(out_groups)}, {"rules", std::move(rules)}};
}

auto WindowOptions(const sc::ChangeRules& rules) -> json {
  std::set<int> minutes = {rules.confirm_min, rules.confirm_default,
                           rules.confirm_max};
  for (const int m : {1, 2, 5, 10, 30, 60, 120, 240, 720, 1440}) {
    if (m >= rules.confirm_min && m <= rules.confirm_max) minutes.insert(m);
  }
  // A list somebody reads: the ends and the default stay, and of the
  // rest only what is not far past the default.
  json out = json::array();
  for (const int m : minutes) {
    const bool keep = m == rules.confirm_min || m == rules.confirm_max ||
                      m == rules.confirm_default ||
                      m <= std::max(30, rules.confirm_default * 6);
    if (!keep) continue;
    out.push_back({{"minutes", m},
                   {"label", m == 1 ? std::string("1 minute")
                             : m % 60 == 0 && m >= 120
                                 ? std::format("{} hours", m / 60)
                                 : std::format("{} minutes", m)},
                   {"selected", m == rules.confirm_default}});
  }
  return out;
}

}  // namespace einheit::adapters::fw
