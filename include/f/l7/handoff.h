/// @file handoff.h
/// @brief What `fwd` hands f-l7, and how (LAYER7_REDESIGN.md § 10;
/// LAYER7_PHASE1.md milestone 4).
///
/// f-l7 runs with no capability at all: `fwd` opens the copy rings,
/// `conntrack`, `conntrack6`, `fwl_l7_cfg` and `fwl_l7_stats`, makes the
/// IPv4 and IPv6 raw sockets with `SO_MARK` set, and a datagram socket
/// pair for the drop events, and passes the descriptors over a Unix
/// stream socket with `SCM_RIGHTS`, beside a JSON document with the
/// bundle's ruleset (`l7.json`), its tables' entries and the mark.
/// `fwd` listens; f-l7 connects at its start, and again whenever the
/// connection drops (fwd restarted). `fwd` sends a handoff when f-l7
/// connects and after every load of a bundle that holds flows.
///
/// A handoff on the wire: a header of three u32 in host order (magic,
/// version, the document's length), the descriptors attached to it,
/// then the document. The document's `fds` names the descriptors in
/// the order they were attached.
///
/// The drop events f-l7 sends back are `fwl_drop_events` records
/// (`fwl/fwl/drop_abi.py`, include/f/drop_events.h) with the hook
/// `l7`, followed by the name the flow was refused by: one length byte
/// and at most 253 bytes.

#ifndef INCLUDE_F_L7_HANDOFF_H_
#define INCLUDE_F_L7_HANDOFF_H_

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/l7/daemon.h"

namespace f::l7 {

/// "FL7H".
inline constexpr uint32_t kHandoffMagic = 0x464C3748u;
inline constexpr uint32_t kHandoffVersion = 1;
/// The document's largest size: a ruleset and every table's entries.
inline constexpr size_t kHandoffMax = size_t{64} << 20;
/// Descriptors in one handoff, at most: a gateway update's listeners
/// (`kGatewayListenersMax`, f/l7/gateway.h) and its broker fit.
inline constexpr size_t kHandoffFdsMax = 96;

/// Where fwd listens, unless fd.yaml says otherwise.
inline constexpr std::string_view kHandoffSocket = "/run/f/l7.sock";

/// The names of the descriptors a handoff carries.
inline constexpr std::string_view kFdConntrack = "conntrack";
inline constexpr std::string_view kFdConntrack6 = "conntrack6";
/// The relabel program of each conntrack map (fwl/fwl/l7_relabel.py),
/// which f-l7 runs to relabel a decided flow's entry in place.
inline constexpr std::string_view kFdRelabel4 = "relabel4";
inline constexpr std::string_view kFdRelabel6 = "relabel6";
inline constexpr std::string_view kFdCfg = "cfg";
inline constexpr std::string_view kFdStats = "stats";
inline constexpr std::string_view kFdRaw4 = "raw4";
inline constexpr std::string_view kFdRaw6 = "raw6";
/// The packet socket, and `fwl_l7_hop`: handed together, or neither.
inline constexpr std::string_view kFdLink = "link";
inline constexpr std::string_view kFdHop = "hop";
inline constexpr std::string_view kFdDrops = "drops";
/// `proxy to` (f/l7/terminate.h, f/l7/broker.h): f-l7's listeners, by
/// family and worker (`listen4.0`, `listen6.0`, `listen4.1`, ...; a
/// worker may have one family alone), and its end of the broker pair.
inline constexpr std::string_view kFdListen4 = "listen4.";
inline constexpr std::string_view kFdListen6 = "listen6.";
inline constexpr std::string_view kFdBroker = "broker";
/// Gateway API passthrough (f/l7/gateway.h): the listener of each node
/// port (`gw.<port>`), and f-l7's end of the gateway's broker pair.
inline constexpr std::string_view kFdGateway = "gw.";
inline constexpr std::string_view kFdGatewayBroker = "gwbroker";

/// A descriptor and its name. Who owns it is the caller's business:
/// `SendHandoff` only lends them to the kernel, `RecvHandoff` returns
/// descriptors the receiver owns.
struct NamedFd {
  std::string name;
  int fd = -1;
};

struct Handoff {
  /// The document, `fds` included.
  nlohmann::json doc;
  std::vector<NamedFd> fds;

  /// The descriptor named `name`, or -1.
  [[nodiscard]] auto Fd(std::string_view name) const -> int;
  /// Closes every descriptor it holds.
  void CloseAll();
};

/// Sends `doc` (its `fds` set here) and `fds` on stream socket `sock`.
auto SendHandoff(int sock, nlohmann::json doc, std::span<const NamedFd> fds)
    -> std::expected<void, std::string>;

/// Receives one handoff. An end of stream before the header is
/// "closed"; any other error closes whatever descriptors came.
auto RecvHandoff(int sock) -> std::expected<Handoff, std::string>;

/// A table update: a document with no descriptors that fwd sends
/// after a runtime write to a table the ruleset reads (`table add`,
/// `del`, `replace`, `reload`, `batch`: an operator, a feeder, f-agent's
/// FQDN writes), so f-l7 decides by what the datapath reads without
/// waiting for a reload. Mostly a table delta, the keys that changed
/// (f/l7/table_delta.h); whole, `{"update": "tables", "generation": G,
/// "tables": {<source>: <the file's text>}}`, each table as the handoff
/// gives it, where a delta will not do (f/l7_tables.h). A handoff
/// carries the table generation of the files it holds,
/// `table_generation`.
inline constexpr std::string_view kUpdateTables = "tables";

/// Whether `doc` is a table update rather than a handoff.
auto IsTableUpdate(const nlohmann::json& doc) -> bool;

/// A ruleset offered ahead of a reload: a document with no descriptors,
/// `{"update": "ruleset", "bundle": <dir>, "ruleset": <l7.json's text>,
/// "tables": {<source>: <the file's text>}}`, the ruleset and tables a
/// handoff would carry (`L7RulesetOffer`, f/l7_host.h). fwd attaches a
/// reload's programs hook by hook and hands f-l7 the new ruleset only
/// after; it sends this first, so f-l7 has the ruleset the new programs
/// stamp their copies with before the first of them comes, and keeps it
/// beside the one in force (`Shared::Prepare`) until the handoff. Sent
/// only to an f-l7 that said it reads it (`kRulesetOfferVersion` in
/// its "FL7T", f/l7/report.h); an older f-l7 waits for the handoff.
inline constexpr std::string_view kUpdateRuleset = "ruleset";
inline constexpr int kRulesetOfferVersion = 1;

/// Whether `doc` is a ruleset offered ahead of a reload.
auto IsRulesetOffer(const nlohmann::json& doc) -> bool;

/// A gateway update (f/l7_gateway_host.h): `{"update": "gateway",
/// "gateway": <the document, f/l7/gateway.h>}` with the listeners
/// (`kFdGateway` and the port) and `kFdGatewayBroker`. It replaces the
/// gateway f-l7 serves whole, whatever ruleset it holds, and needs no
/// handoff before it: a node may serve Gateways and hold no flow.
inline constexpr std::string_view kUpdateGateway = "gateway";

/// Whether `doc` is a gateway update.
auto IsGatewayUpdate(const nlohmann::json& doc) -> bool;

/// A gateway update's `adopt`: the fwd that sent it takes the Gateway
/// listeners back from an f-l7's hello (below), so f-l7 may hold them
/// across that fwd's restart. An fwd from before it binds new ones,
/// which a listener f-l7 still held would refuse.
inline constexpr std::string_view kGatewayAdopt = "adopt";
inline constexpr int kGatewayAdoptVersion = 1;

/// What f-l7 sends first on every connection to fwd, the only thing it
/// ever sends there: `{"hello": 1, "gateway": [<port>, ...]}` with the
/// Gateway listeners it held across fwd's restart (`kFdGateway` and
/// the port), none when it holds none. fwd takes them back as the
/// listeners of those ports (f/l7_gateway_host.h), so a connection
/// queued on one while fwd was away is served, not reset.
inline constexpr std::string_view kHello = "hello";
inline constexpr int kHelloVersion = 1;

/// Whether `doc` is f-l7's hello.
auto IsHello(const nlohmann::json& doc) -> bool;

/// `proxy to` across fwd's restart (f/l7/terminate.h's `Hold`): the
/// hello's `"proxy_hold": 1` says f-l7 holds the listeners of the
/// connections it terminates while fwd is away, and asks of the next
/// fwd's broker the legs that came due meanwhile. To such an f-l7 fwd
/// sends `{"update": "proxy_hold"}` with its sk_lookup link
/// (`kFdLookupLink`), whose descriptor keeps the program attached, and
/// so the kernel sending terminated SYNs to those listeners, while no
/// fwd runs; and the same with none once it terminates nothing. f-l7
/// holds only where it has the link of the fwd that went: an fwd from
/// before sends none, and an f-l7 from before says nothing and is sent
/// nothing, each going on as before.
inline constexpr std::string_view kHelloProxyHold = "proxy_hold";
inline constexpr int kProxyHoldVersion = 1;
inline constexpr std::string_view kUpdateProxyHold = "proxy_hold";
inline constexpr std::string_view kFdLookupLink = "lookup_link";

/// Whether `doc`, f-l7's hello, says it holds (above).
auto HelloHoldsProxy(const nlohmann::json& doc) -> bool;
/// Whether `doc` is a proxy-hold update (above).
auto IsProxyHoldUpdate(const nlohmann::json& doc) -> bool;

/// Whether a whole handoff, or something that is none, waits on stream
/// socket `sock`: false while only part of one has come (read it once
/// the rest has, never half of it from a socket that does not block).
auto HandoffWhole(int sock) -> bool;

/// `policy` with the tables a table update names read again from it:
/// every table of the ruleset whose `source` the update carries,
/// emptied and refilled. Tables it does not name keep their entries.
/// Refuses (and changes nothing) when a file's text is not entries of
/// its table.
auto ApplyTableUpdate(const Policy& policy, const nlohmann::json& doc)
    -> std::expected<Policy, std::string>;

/// The ruleset and tables a handoff's document holds, read: `l7.json`
/// by `LoadRuleset` and each table's entries by `LoadTables`, reading
/// the document's `tables` (the files' text, by path) for the files.
auto PolicyOf(const nlohmann::json& doc)
    -> std::expected<Policy, std::string>;

/// The drop-event hook of an f-l7 record, and the rule index of a flow
/// no rule refused (a cap, or a zone the ruleset lacks).
inline constexpr uint8_t kDropHookL7 = 4;
inline constexpr uint32_t kDropRuleRefused = 0xFFFFFFFEu;
inline constexpr uint32_t kDropRuleDefaultL7 = 0xFFFFFFFFu;
/// A drop-event record: the bytes before the name.
inline constexpr size_t kDropRecordSize = 72;

/// A notice as the datagram f-l7 sends `fwd`.
auto EncodeDropNotice(const DropNotice& notice) -> std::vector<uint8_t>;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_HANDOFF_H_
