/// @file tool_parsers.h
/// @brief Network, Diagnostics: what each tool's output means, read
/// line by line as it arrives (tool_runs.h's ToolParser).
///
/// The events are what the page draws its live view from; the lines
/// stay what the program printed and are always one click away. A
/// parser that does not recognise a line makes no event of it: the
/// raw output is the record, and a view that is missing something is
/// visibly so next to it.
///
/// | tool  | reads                    | events                       |
/// |-------|--------------------------|------------------------------|
/// | ping  | iputils ping, `-O`       | reply, lost, error, stats,   |
/// |       |                          | target, summary              |
/// | trace | mtr `--raw` (f-probe),   | hop, summary                 |
/// |       | tracepath                |                              |
/// | dns   | dig's default output     | dns (one per server), summary|
/// | scan  | nmap `-oX -` with        | progress, host, done, summary|
/// |       | `--stats-every`          |                              |
/// | http  | curl `-w '%{json}'`      | http, summary                |

#ifndef INCLUDE_ADAPTERS_FW_TOOL_PARSERS_H_
#define INCLUDE_ADAPTERS_FW_TOOL_PARSERS_H_

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/tool_runs.h"

namespace einheit::adapters::fw {

/// The parser for a plan, by its tool; null for a tool with none.
/// @param plan The run.
/// @param now Wall clock in seconds, for a certificate's days left.
auto MakeToolParser(const ToolPlan& plan,
                    std::function<std::int64_t()> now = {})
    -> std::unique_ptr<ToolParser>;

/// A ping's reply line, `64 bytes from 192.0.2.1: icmp_seq=3 ttl=64
/// time=0.045 ms`, as `{seq, ttl, rtt, from, bytes}`; null otherwise.
auto ParsePingReply(std::string_view line) -> nlohmann::json;

/// dig's default output for one query, read whole, as `{rcode, flags,
/// ad, answer: [{name, ttl, class, type, data}], authority,
/// additional, query_ms, server, error}`.
auto ParseDigOutput(const std::vector<std::string>& lines)
    -> nlohmann::json;

/// One of nmap's XML elements, its attributes as an object: `<port
/// protocol="tcp" portid="22">` gives `{"protocol": "tcp", "portid":
/// "22"}`. Entities are decoded.
auto XmlAttributes(std::string_view element) -> nlohmann::json;

/// An nmap `<host>` element, all its lines, as `{addr, names, state,
/// reason, ports: [{port, proto, state, reason, service, product,
/// version}], closed}`.
auto ParseNmapHost(const std::vector<std::string>& lines)
    -> nlohmann::json;

/// curl's `%{json}` line as `{code, version, remote, scheme, exit,
/// error, timing: {dns, connect, tls, wait, transfer, total} (ms),
/// verify: {code, ok, text}, certs: [{subject, issuer, start,
/// expire, days_left, names}]}`.
/// @param line The line.
/// @param now_s Wall clock, seconds since the epoch.
auto ParseCurlJson(std::string_view line, std::int64_t now_s)
    -> nlohmann::json;

/// What OpenSSL's verification result number means, in words.
auto VerifyText(int code) -> std::string;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_TOOL_PARSERS_H_
