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

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/policy/files.h"

namespace einheit::adapters::fw {

/// The endpoint a packet comes from, when its source is one of an
/// endpoints zone's (`show endpoints`, fd's endpoint list): what the
/// zone's `@tc_ingress` program runs for.
struct VerdictEndpoint {
  std::string ifname;
  std::string zone;
  int ifindex = 0;
  /// The identity fd holds for it (`pkt.endpoint`), if any.
  std::optional<uint64_t> ident;
  /// The addresses fd recorded for it, which the zone's source check
  /// holds a packet's source to.
  std::vector<std::string> addrs;
};

/// A packet, as a person describes one.
struct VerdictQuery {
  /// The zone it arrives in; empty when the words did not say one, for
  /// the caller to find (`ZoneOfInterface`).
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
  /// The endpoint the source is (`VerdictEndpointOf`), set by the
  /// caller: the case is then the zone's `@tc_ingress` program's, run
  /// for that endpoint. Not from the words.
  std::optional<VerdictEndpoint> endpoint;
};

/// `<zone> tcp|udp|icmp from <address>[:<port>] to <address>[:<port>]
/// [sni <name> | host <name>]`. An IPv6 address with a port is written
/// `[2001:db8::1]:443`; `--sni`, `--host`, `--from` and `--to` are taken
/// as the words without dashes. As `explain` asks it, the zone may be
/// left out (the caller finds it) and the protocol given with the port,
/// `to 203.0.113.9:443/tcp`.
auto ParseVerdictWords(const std::vector<std::string>& words)
    -> std::expected<VerdictQuery, std::string>;

/// The usage line, for a refusal's hint.
auto VerdictUsage() -> std::string;

/// The arguments `fwl interpret` takes after the case for `query`'s
/// name: `--sni <name>`, `--host <name>`, or none.
auto VerdictNameArgs(const VerdictQuery& query) -> std::vector<std::string>;

/// The `.pkt` case for `query`: one packet, the first of a new
/// connection, with `tables` (`{<name>: [<entry>, ...]}`) as the
/// contents of the policy's tables, and `answers` (`{<name>:
/// ["<client> <address>=<class>", ...]}`) as what its DNS-observed
/// tables hold (`state.dns`), as `show table` lists them; an
/// endpoint-keyed table's as `"<address>=<class>"`, the answers of the
/// query's endpoint (`EndpointVerdictAnswers`). A query with an
/// endpoint is a case of its zone's `@tc_ingress` (`hook`), run for
/// that endpoint (`endpoint_addrs`, `endpoint_ident`). `box` is the
/// box's own addresses (`box_addresses`), what `pkt.to_box` asks
/// about, as fwd writes them: `KernelBoxAddresses`.
auto VerdictCase(const VerdictQuery& query, const nlohmann::json& tables,
                 const nlohmann::json& answers = nlohmann::json::object(),
                 const std::vector<std::string>& box = {}) -> std::string;

/// Every address the kernel lists on any of the box's interfaces, IPv4
/// and IPv6, as text: what fwd writes for `pkt.to_box`
/// (`f::KernelLocalAddressOps`), for a verdict asked on the box.
auto KernelBoxAddresses() -> std::vector<std::string>;

/// What a verdict says of a connection its zone holds for f-l7 (the
/// `l7` of `ParseVerdict`), in the words both clients print: `[{text,
/// item}]`, a paragraph each, `item` true for a line of a list (a rule
/// the name decides between). Whether it is held, terminated for `proxy
/// to` and handed to which proxy, allowed, connected onward or denied
/// by which statement, the rules its name decides between when none was
/// given, and the Encrypted Client Hello caveat. Empty for no `l7`.
auto VerdictL7Lines(const nlohmann::json& l7) -> nlohmann::json;

/// The tables as fd holds them now, for `VerdictCase`: `ask(payload)`
/// is fd's table listing (`kTableList`) for `payload` (empty: every
/// table; `{"table": <name>}`: one), its body or nullopt. Returns
/// `{<name>: [<key>, ...]}`; a table fd would not list goes into
/// `missed`, a client-keyed DNS-observed table's answers (`<client>
/// <address>=<class>`) into `answers` instead, and an endpoint-keyed
/// one's (`<ifindex>/<address>=<class>`, every endpoint's) into
/// `endpoint_answers`, for `EndpointVerdictAnswers` to pick one
/// endpoint's from.
auto LiveVerdictTables(
    const std::function<std::optional<nlohmann::json>(
        const std::string& payload)>& ask,
    std::vector<std::string>* missed, nlohmann::json* answers,
    nlohmann::json* endpoint_answers = nullptr) -> nlohmann::json;

/// One endpoint's answers of `endpoint_answers` (`LiveVerdictTables`'):
/// `{<name>: ["<address>=<class>", ...]}` for the entries under
/// `ifindex`, as `state.dns` takes an endpoint-keyed table's. A table
/// with none for it is left out.
auto EndpointVerdictAnswers(const nlohmann::json& endpoint_answers,
                            int ifindex) -> nlohmann::json;

/// The endpoint of fd's endpoint list (`kEndpointList`'s body,
/// `{"endpoints": [{endpoint, ifindex, ident, zone, addrs}]}`) that
/// `src` is: the one whose recorded addresses hold it, else the one
/// named `dev` (the interface the box routes `src` by; empty for not
/// known). nullopt for none.
auto VerdictEndpointOf(const nlohmann::json& endpoint_list,
                       const std::string& src, const std::string& dev)
    -> std::optional<VerdictEndpoint>;

/// The zone of `document` whose `zone <name> = [...]` lists `iface` (or
/// the VLAN's parent of `iface.N` when only that is listed), or empty.
auto ZoneOfInterface(std::string_view document, const std::string& iface)
    -> std::string;

/// Whether `document` declares `endpoints <zone>`: the zone's rules are
/// its `@tc_ingress` and `@tc_egress` blocks, which no `@xdp` names.
auto DeclaresEndpointsZone(std::string_view document, const std::string& zone)
    -> bool;

/// The interface `ip -j route get <address>` names (`dev`), or empty;
/// `local` when the address is this box's own.
auto RouteDevice(std::string_view ip_json) -> std::string;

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
