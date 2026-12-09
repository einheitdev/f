/// @file prefs.h
/// @brief What each console user chose: theme, density, how a moment
/// is written, where the console starts, and how the editor behaves.
///
/// Kept on the box with the user and not in the browser, so the same
/// person gets the same console from another machine, and the server
/// can write the theme into the first byte of the page (nothing is
/// repainted when a script has run). One small JSON file per user in
/// the console's own state directory; a user changes their own, and
/// nobody needs to be an admin for it.
///
/// A preference that is not in the file has its default, and every
/// default is how the console looked before there were preferences.
/// A value the file holds that is not one the preference takes (an
/// older or newer console wrote it, or a hand did) is the default
/// too: a file can never put the console in a state its own page
/// cannot show or undo.
#ifndef INCLUDE_ADAPTERS_FW_PREFS_H_
#define INCLUDE_ADAPTERS_FW_PREFS_H_

#include <expected>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "einheit/ui/numbers.h"
#include "f/sysconfig/change_rules.h"

namespace einheit::adapters::fw {

/// One user's preferences.
struct UserPrefs {
  /// `dark`, `light` or `system` (the browser's own).
  std::string theme = "dark";
  /// `comfortable` or `compact`.
  std::string density = "comfortable";
  /// `absolute` (a date and a 24 hour clock) or `relative` ("5 min
  /// ago").
  std::string time_style = "absolute";
  /// `browser` (the zone of whoever is looking) or `utc`.
  std::string time_zone = "browser";
  /// `grouped` (100,000: the whole value) or `compact` (100.0k).
  std::string num_style = "grouped";
  /// The thousands separator: `browser` (what the browser's language
  /// writes), `dot`, `comma`, `space` or `none`.
  std::string num_group = "browser";
  /// `binary` (KiB, MiB) or `decimal` (kB, MB).
  std::string num_bytes = "binary";
  /// The path a login lands on.
  std::string start = "/";
  /// `console` (the console's own theme), `dark`, `light` or
  /// `contrast`.
  std::string editor_theme = "console";
  bool editor_vim = false;
  /// Pixels.
  int editor_font = 14;
  bool editor_wrap = false;
  /// Columns a tab is, and spaces an indent is.
  int editor_tab = 2;
  /// The browser's own spellcheck in the comments of FWL, and nowhere
  /// else. Off: no spellcheck in the editor at all.
  bool editor_spell = true;
  /// The terminal drawer's height, pixels, and whether it is open: kept
  /// here so that it follows its user from browser to browser. Not on
  /// the Settings page: the drawer itself sets them.
  int terminal_height = 320;
  bool terminal_open = false;

  auto operator==(const UserPrefs&) const -> bool = default;
};

/// The terminal drawer's lowest and highest height, in pixels.
inline constexpr int kTerminalHeightMin = 140;
inline constexpr int kTerminalHeightMax = 2000;

/// The smallest and largest editor text, in pixels.
inline constexpr int kEditorFontMin = 11;
inline constexpr int kEditorFontMax = 22;

/// A page a console may start on.
struct StartPage {
  std::string href;
  std::string label;
};

/// One option of a preference.
struct PrefOption {
  std::string value;
  std::string label;
};

/// One preference, for the settings page and for `SetPref`.
struct PrefInfo {
  /// Its name in the file and in a request: `theme`, `editor_vim`.
  std::string key;
  /// `choice` (a few options), `select` (many), `switch` or `number`.
  std::string kind;
  /// "My preferences" groups them: `look`, `time` (times and
  /// numbers, under "Formats"), `editor`.
  std::string group;
  /// Two or three words.
  std::string label;
  /// The sentence behind the i.
  std::string about;
  /// The icon beside the label.
  std::string icon;
  std::vector<PrefOption> options;
  int min = 0;
  int max = 0;
  std::string unit;
};

/// Every preference, in the order the page shows them. `start` has
/// the pages of `starts` as its options.
auto PrefTable(const std::vector<StartPage>& starts) -> std::vector<PrefInfo>;

/// `key`'s value in `prefs` as a request and the file write it: a
/// switch is "on" or "off", a number its digits. Empty for a key that
/// is no preference.
auto PrefValue(const UserPrefs& prefs, std::string_view key) -> std::string;

/// Set one preference from its word. The error says what it may be.
/// @param starts The pages this user may start on: a start page that
///   is not one of them is refused.
auto SetPref(UserPrefs* prefs, std::string_view key, std::string_view value,
             const std::vector<StartPage>& starts)
    -> std::expected<void, std::string>;

/// The preferences a file's JSON holds. What is missing, of the wrong
/// type or not a value the preference takes has its default.
auto PrefsFromJson(const nlohmann::json& j) -> UserPrefs;

/// The file's JSON for `prefs`.
auto PrefsToJson(const UserPrefs& prefs) -> nlohmann::json;

/// `prefs` with a start page this user cannot open (the page's feature
/// was turned off, or the role no longer reaches it) put back to `/`.
auto Reachable(UserPrefs prefs, const std::vector<StartPage>& starts)
    -> UserPrefs;

/// What the console layout takes as `meta.console.prefs`: `theme` and
/// `density` for the server to write on `<html>`, and `json`, the
/// whole set as text for the page's scripts: `{theme, density, time:
/// {style, zone}, numbers: {style, group, group_pref, browser_group,
/// bytes}, start, editor: {theme, vim, font, wrap, tab}, save_url,
/// fresh}`. `numbers.group` is the separator itself.
/// @param fresh Nothing is kept for this user yet: the layout then
///   carries a theme the browser remembers from before over, once.
/// @param browser_group The separator the browser's language writes
///   (einheit-ui's numbers::GroupForLanguages).
auto LayoutPrefs(const UserPrefs& prefs, std::string_view save_url,
                 bool fresh = false, std::string_view browser_group = ",")
    -> nlohmann::json;

/// How `prefs` reads numbers, for einheit-ui's formatter.
/// @param browser_group The separator the browser's language writes.
auto NumberFormatOf(const UserPrefs& prefs, std::string_view browser_group)
    -> ::einheit::ui::numbers::NumberFormat;

/// The store: one file per user under `dir`. Thread-safe.
class PrefsStore {
 public:
  explicit PrefsStore(std::string dir);

  /// `user`'s preferences; the defaults for a user with no file, and
  /// for the empty name (nobody is signed in).
  auto Get(std::string_view user) const -> UserPrefs;

  /// Whether anything is kept for `user`.
  auto Has(std::string_view user) const -> bool;

  /// Set one preference of `user` and write the file. Returns what
  /// the user's preferences now are, or why not: the word is not one
  /// the preference takes, or the file could not be written.
  auto Set(std::string_view user, std::string_view key,
           std::string_view value, const std::vector<StartPage>& starts)
      -> std::expected<UserPrefs, std::string>;

  /// The file a user's preferences are in. A name is made safe for a
  /// path: two users never share a file and no name leaves `dir`.
  auto PathOf(std::string_view user) const -> std::string;

 private:
  std::string dir_;
  mutable std::mutex mu_;
};

/// What the settings page shows.
struct SettingsInput {
  UserPrefs prefs;
  std::vector<StartPage> starts;
  /// The box's change rules, as read.
  ::f::sysconfig::ChangeRulesDoc rules;
  /// `viewer`, `operator` or `admin`.
  std::string role;
  /// Whether this box's console changes the policy, and the system
  /// configuration, at all (the feature switches). A rule about
  /// something this box does not do is not shown.
  bool policy_changes = true;
  bool system_changes = true;
};

/// The settings page's data: `{groups: [{key, title, icon, items:
/// [{key, kind, label, about, icon, value, options: [{value, label,
/// on}], min, max, unit}]}], rules: {shown, may_set, ok, errors,
/// source, items: [...same shape, with default and changed...]}}`.
auto SettingsView(const SettingsInput& in) -> nlohmann::json;

/// The windows a review page offers: a few round numbers inside the
/// rules' range, the range's ends, and the default, in order, each
/// `{minutes, label, selected}`.
auto WindowOptions(const ::f::sysconfig::ChangeRules& rules)
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_PREFS_H_
