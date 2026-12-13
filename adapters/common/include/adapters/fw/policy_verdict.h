/// @file policy_verdict.h
/// @brief "What happens to this packet, and which rule decides": a
/// packet described in words, as the `.pkt` case `fwl interpret`
/// runs, and the interpreter's answer read back.
///
/// The console explains a drop that happened, from the rule the
/// datapath recorded. This explains a packet that has not been sent:
/// the policy's own interpreter is run on the policy text with the
/// tables as the box holds them now. It lives beside the builder so
/// that either client can ask; nothing here runs a program.

#ifndef INCLUDE_ADAPTERS_FW_POLICY_VERDICT_H_
#define INCLUDE_ADAPTERS_FW_POLICY_VERDICT_H_

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/policy/files.h"

namespace einheit::adapters::fw {

/// A packet, as a person describes one.
struct VerdictQuery {
  /// The zone it arrives in.
  std::string zone;
  /// `tcp`, `udp` or `icmp`.
  std::string proto;
  std::string src;
  std::string dst;
  /// 0 when not named: an ephemeral source port, and for the
  /// destination no port at all (refused for tcp and udp).
  int src_port = 0;
  int dst_port = 0;
  /// The server name of the client's TLS ClientHello (`sni <name>`),
  /// or the Host of its first HTTP request (`host <name>`): what f-l7
  /// decides a held connection by. Empty for none.
  std::string sni;
  std::string host;
};

/// `<zone> tcp|udp|icmp from <address>[:<port>] to <address>[:<port>]
/// [sni <name> | host <name>]`. An IPv6 address with a port is written
/// `[2001:db8::1]:443`; `--sni` and `--host` are taken as `sni` and
/// `host`.
auto ParseVerdictWords(const std::vector<std::string>& words)
    -> std::expected<VerdictQuery, std::string>;

/// The usage line, for a refusal's hint.
auto VerdictUsage() -> std::string;

/// The arguments `fwl interpret` takes after the case for `query`'s
/// name: `--sni <name>`, `--host <name>`, or none.
auto VerdictNameArgs(const VerdictQuery& query) -> std::vector<std::string>;

/// The `.pkt` case for `query`: one packet, the first of a new
/// connection, with `tables` (`{<name>: [<entry>, ...]}`) as the
/// contents of the policy's tables.
auto VerdictCase(const VerdictQuery& query, const nlohmann::json& tables)
    -> std::string;

/// `fwl interpret`'s line (`drop (zone wan, rule 3 at line 12: drop)`)
/// against the policy text it ran on: `{ok, action (allow or drop, or
/// the interpreter's word for anything else), datapath (its own word,
/// `XDP_DROP`), decided_by: rule |
/// default | fallthrough | other, line, statement, text}`. `ok` false
/// when the output is not a verdict, with the output as `text`. A
/// policy directory's verdict names the file (`at line 2 of
/// zones/wan.fw`): `file` is it, `line` the line in it, and `segments`
/// say where it is in `source`, the files assembled. A second line
/// `l7: {...}` (a connection its block holds for f-l7) is `l7`, as
/// `fwl interpret` wrote it; absent when there is none.
auto ParseVerdict(std::string_view output, std::string_view source,
                  const std::vector<::f::policy::Segment>& segments = {})
    -> nlohmann::json;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_POLICY_VERDICT_H_
