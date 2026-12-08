/// @file probe.h
/// @brief f-probe: an mtr-style path probe that needs no privilege.
///
/// mtr's own prober, mtr-packet, opens raw sockets and is given
/// CAP_NET_RAW as a file capability. The console runs its tools with
/// NoNewPrivileges and an empty capability bounding set, where the
/// kernel refuses to execute such a file at all, so mtr cannot run
/// there. f-probe asks the same question with the kernel's
/// unprivileged ICMP sockets (`net.ipv4.ping_group_range`, which ping
/// uses too): one echo request per hop, sent with a TTL (hop limit) of
/// that hop, the router that dropped it read from the socket's error
/// queue (IP_RECVERR), the target's own reply read as a reply. Each
/// probe has a socket of its own, so whatever comes back is the
/// probe's without matching identifiers.
///
/// It prints mtr's `--raw` format, one line per fact, flushed as it is
/// learned, so a reader of mtr's raw output reads it unchanged:
///
///     x <hop> <seq>          a probe was sent (hop counts from 0)
///     h <hop> <address>      the hop's address, when first seen
///     d <hop> <name>         its reverse name (not with -n)
///     p <hop> <usec> <seq>   the probe's answer and its round trip
///
/// and one line mtr does not have, read by f's parser only:
///
///     e <hop> <seq> <what>   the answer was an error from that hop:
///                            `unreachable`, `prohibited`, `fragment`
///
/// Usage:
///     f-probe trace [-4|-6] [-n] [-c CYCLES] [-m HOPS] [-i MS]
///                   [-W MS] [-I ADDRESS] [--] TARGET

#ifndef INCLUDE_F_PROBE_H_
#define INCLUDE_F_PROBE_H_

#include <expected>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace f::probe {

/// What a trace was asked to do.
struct TraceOptions {
  /// 0 for either, 4 or 6.
  int family = 0;
  /// Look up each hop's name.
  bool names = true;
  /// Rounds over every hop.
  int cycles = 10;
  /// The farthest hop asked.
  int max_hops = 30;
  /// Between the starts of two rounds, milliseconds.
  int interval_ms = 1000;
  /// How long one round waits for its answers, milliseconds.
  int wait_ms = 1000;
  /// An address of the box to send from, or empty.
  std::string source;
  /// An address or a host name.
  std::string target;
};

/// Read the arguments after `trace`. Refused in plain words: an
/// unknown option, a number out of its range (cycles 1 to 100, hops 1
/// to 64, interval 200 to 10000, wait 100 to 5000), a source that is
/// not an address, a target that begins with `-`, or no target.
/// @param args The arguments, without the program and `trace`.
/// @returns The options, or why not.
auto ParseTraceArgs(const std::vector<std::string>& args)
    -> std::expected<TraceOptions, std::string>;

/// Run a trace, writing each line to `out` as it is learned.
/// @param opts What to do.
/// @param out Where each line goes, without its newline.
/// @returns 0, or why the trace could not run at all.
auto RunTrace(const TraceOptions& opts,
              const std::function<void(const std::string&)>& out)
    -> std::expected<void, std::string>;

}  // namespace f::probe

#endif  // INCLUDE_F_PROBE_H_
