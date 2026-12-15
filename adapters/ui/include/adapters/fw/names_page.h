/// @file names_page.h
/// @brief Policy, Names: filtering by name, as the console shows it
/// (LAYER7_REDESIGN.md § 7, LAYER7_PHASE1.md milestone 8).
///
/// The status panel says whether filtering by name is on, whether f-l7
/// (the small daemon that reads a connection's name) is up and how old
/// its heartbeat is, what each zone holds for it and what happens while
/// it is gone, and its counters by reason; under it, the connections
/// held or decided by name, with their names where they are kept. All
/// of it is fd's answer to `kGetL7` (f/l7_status.h), judged here so a
/// test can reach every word: off, idle, up, waiting and stale are five
/// different facts with five different remedies, and the page must not
/// draw two of them alike.
///
/// The drop inspector's words for a drop f-l7 decided are here too.

#ifndef INCLUDE_ADAPTERS_FW_NAMES_PAGE_H_
#define INCLUDE_ADAPTERS_FW_NAMES_PAGE_H_

#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/views.h"

namespace einheit::adapters::fw {

/// The page: `{state, word, tone, headline, text, enabled, can_toggle,
/// facts: [{k, v, state}], zones: [{zone, held, fail, fail_text,
/// names_text}], resets: [{k, v}], drops: [{k, v}], flows: [{state,
/// tone, src, via, dst, name, rule, idle, client}], flows_title, flows_text,
/// flows_foot, pattern}`. `status` is fd's answer to `kGetL7`, `flows`
/// its answer to `{"flows": true}` (either may have failed); `admin`
/// whether the reader may turn it on or off.
auto NamesView(const FdAnswer& status, const FdAnswer& flows, bool admin,
               std::string_view pattern) -> nlohmann::json;

/// The page's question, "what decides this connection", as the words
/// `show verdict` takes (`ParseVerdictWords`): the form's `from`, `to`
/// (`<address>:<port>`), `proto` (`tcp` or `udp`), `kind` (`sni`,
/// `host`, or none) with `name`, and `zone` (empty: the box finds it).
auto NamesAskWords(const nlohmann::json& form) -> std::vector<std::string>;

/// What the page shows of a verdict (`ParseVerdict`'s, with the `zone`,
/// `zone_found_by`, `packet`, `tables` and `dns_answers` `show verdict`
/// adds): `{action, tone, packet, zone, found_by, decided, where, l7:
/// VerdictL7Lines, notes: [...]}`.
auto NamesAnswer(const nlohmann::json& verdict) -> nlohmann::json;

/// The sidebar's word for Names, from `GetStatus`'s `l7`: `off`, `on`,
/// `up` or `down`; empty when fd says nothing of it.
auto NamesNavWord(const nlohmann::json& l7) -> std::string;

/// Whether `name` is an Encrypted Client Hello provider's outer name,
/// which hides the real one (LAYER7_REDESIGN.md § 5).
auto IsEchPublicName(std::string_view name) -> bool;

/// What the drop inspector says of a drop f-l7 decided (`hook` `l7`):
/// `{headline, prose, name_fact}`. `rule` and `line` as the event
/// names them; `refused` for a cap or a zone without rules.
auto L7DropWords(std::string_view zone, std::string_view rule, int line,
                 std::string_view file, std::string_view name,
                 bool refused) -> nlohmann::json;

/// A rule's "by name" condition in words, for its row: `TLS name ends
/// with .tiktok.com`; empty for a rule without one. `rule` is the
/// form's fields (`FormFields`).
auto NameCondition(const nlohmann::json& rule) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_NAMES_PAGE_H_
