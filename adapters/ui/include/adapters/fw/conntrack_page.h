/// @file conntrack_page.h
/// @brief Traffic, Connections: the idle timeout of each kind of flow,
/// how full the table is, and what a request to change a timeout or to
/// forget flows has to say before fd is asked.
///
/// What `einheit-f show conntrack settings`, `set conntrack` and
/// `clear conntrack` do, for the console. fd holds the settings and
/// applies them at once (opcode 16, written to fd.yaml) and forgets
/// flows at once (opcode 35): neither is a change that waits for a
/// confirmation, and the page says so before it asks.
///
/// Everything here is a function of its inputs: the adapter asks fd,
/// and a test hands in what fd would have said.

#ifndef INCLUDE_ADAPTERS_FW_CONNTRACK_PAGE_H_
#define INCLUDE_ADAPTERS_FW_CONNTRACK_PAGE_H_

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace einheit::adapters::fw {

/// One kind of flow, as fd names it.
struct ConnKindInfo {
  /// fd's and fd.yaml's name: `tcp_established`.
  const char* key;
  /// The CLI's: `tcp-established`.
  const char* name;
  /// What a flow of this kind is, in a few words.
  const char* what;
};

/// The eight kinds, in the order `show conntrack settings` lists them.
auto ConnKinds() -> const std::vector<ConnKindInfo>&;

/// The longest idle timeout fd takes, in seconds (thirty days).
inline constexpr std::int64_t kConnTimeoutMostS = 2592000;

/// A kind as the CLI writes it: `tcp_established` is `tcp-established`.
auto ConnKindWord(std::string kind) -> std::string;

/// Seconds in the largest unit that says them exactly: `1d`, `90s`,
/// `2h`, as `show conntrack settings` prints a timeout.
auto IdleSpanWords(std::int64_t seconds) -> std::string;

/// The settings and the table's fill level, from the `conntrack`
/// section of fd's status.
///
///     {"known": true, "enabled": true, "marks": true,
///      "gc_interval_s": 10,
///      "kinds": [{"key": "tcp_established", "name": "tcp-established",
///                 "what": "...", "set_s": 86400, "set": "1d",
///                 "now_s": 86400, "now": "1d", "shortened": false}],
///      "fill": {"entries": 131, "capacity": 65536, "percent": "0.20",
///               "state": "good", "words": "131 of 65,536 flows (0.20%)",
///               "pressure": "", "v6": ""}}
///
/// `known` is false when fd's status has no such section (fd is not
/// answering, or is older than the kinds); nothing else is then set.
///
/// @param conntrack fd's `GetStatus().conntrack`.
auto ConntrackSettingsView(const nlohmann::json& conntrack)
    -> nlohmann::json;

/// One timeout a settings form changes.
struct ConnTimeoutEdit {
  std::string key;
  std::string name;
  std::int64_t seconds = 0;
  std::int64_t was = 0;
};

/// What a settings form asks for: every kind whose field differs from
/// what fd has now. A field is seconds, by the kind's `key`; one that
/// is absent or empty is left alone.
///
/// Refused, with nothing to apply, when a field is not a whole number
/// of seconds from 1 to thirty days, when the form names something
/// that is not a kind, or when nothing differs.
///
/// @param conntrack fd's `GetStatus().conntrack`.
/// @param form The posted fields.
auto ConntrackEdits(const nlohmann::json& conntrack,
                    const nlohmann::json& form)
    -> std::expected<std::vector<ConnTimeoutEdit>, std::string>;

/// The typed word that confirms forgetting every flow.
inline constexpr const char* kForgetAllWord = "forget all";

/// What a request to forget flows asks fd for (opcode 35's payload),
/// or why it is refused before fd is asked.
///
/// One flow is `{"proto", "src", "src_port", "dst", "dst_port"}` as a
/// row of the list carries them: a protocol name, two addresses and
/// two ports (0 where the protocol has none). Every flow is `{"all":
/// true, "confirm": "forget all"}`: the word has to have been typed,
/// and the server checks it, not only the page.
///
/// @param body The posted request.
auto ForgetRequest(const nlohmann::json& body)
    -> std::expected<nlohmann::json, std::string>;

/// The words that say which flow a forget request named, for the
/// change log: `tcp 10.9.0.2:40000 203.0.113.10:22`, or `every flow`.
auto ForgetWords(const nlohmann::json& request) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_CONNTRACK_PAGE_H_
