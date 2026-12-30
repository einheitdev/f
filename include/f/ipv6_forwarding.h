/// @file ipv6_forwarding.h
/// @brief IPv6 forwarding closed while fd is not filtering, and given
/// back as it was.
///
/// `net.ipv4.ip_forward` is fd's outright (f/route_mgr.h): raised while
/// a bundle is in the packet path, lowered otherwise. IPv6's switch is
/// not: `f-sysconf` writes `net.ipv6.conf.all.forwarding` and each
/// port's own `forwarding` from the system configuration, so its value
/// is the configuration's, not a fact fd can derive. Until this, fd
/// left it alone, and a box stopped with `on_stop: detach` forwarded
/// IPv6 with nothing in the packet path: a WAN-to-LAN connection the
/// policy drops connected as soon as fd stopped (0.18.3).
///
/// So fd lowers it wherever it lowers `ip_forward` and gives it back
/// where it raises `ip_forward`, and keeps what it found in between in
/// a file under /run/f, so that a restart of fd (a new process) puts
/// back the value the stop took away.
///
/// ## Which knob, and why only that one
///
/// The kernel forwards IPv6 only while `all.forwarding` is set
/// (`ip6_forward`; the per-interface value does not gate it on the
/// kernels f supports). But writing `all` is not a write of one value:
/// the kernel copies it into `default` and into EVERY interface's own
/// `forwarding`, and that per-interface value is what makes a port a
/// router or a host: whether an RA is acted on where `accept_ra` is 1,
/// whether router solicitations are sent, the IsRouter flag in its
/// neighbour advertisements, and, while fd runs, whether
/// `bpf_fib_lookup` routes a frame arriving there at all. Lowering
/// `all` alone would turn every port into a host for as long as fd is
/// away, a WAN with `accept_ra=1` taking the provider's RA and its
/// default route; raising it again would set every port to 1, a port
/// the configuration keeps at 0 included.
///
/// So the one value fd changes is `all`, and it puts `default` and
/// each interface's own value back right after each write
/// (`SetAllForwardingKeepingEach`). The kernel stops forwarding, and
/// every port keeps the router or host behaviour it had. Only `all` is
/// saved: nothing else is left changed. What this does not undo: each
/// write of 1 (`all`, or a port's own value put back) makes the kernel
/// drop the default routes it learned from RAs on ports whose
/// `accept_ra` is not 2, as any write of the knob does, `f-sysconf
/// apply`'s included. A port that learns its default route from an RA
/// with forwarding off and `accept_ra=1` learns it again at the next
/// RA; `accept_ra=2` keeps it.

#ifndef INCLUDE_F_IPV6_FORWARDING_H_
#define INCLUDE_F_IPV6_FORWARDING_H_

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace f {

/// Where fd keeps the `all.forwarding` it lowered, for the next start.
/// Under /run/f, so a reboot forgets it: the boot-time value is the
/// sysctl drop-ins' again.
inline constexpr const char* kIpv6ForwardingSavedPath =
    "/run/f/ipv6-forwarding";

/// `net.ipv6.conf.<entry>.forwarding`, read and written. An interface
/// so a test can stand in for the kernel, including its copying of
/// `all` into every other entry.
class Ipv6ConfAccess {
 public:
  virtual ~Ipv6ConfAccess() = default;
  /// Every entry under net.ipv6.conf: "all", "default", each interface.
  virtual auto Entries() const -> std::vector<std::string> = 0;
  /// The entry's `forwarding`, trimmed; nullopt when there is none (no
  /// IPv6, or an interface that has gone).
  virtual auto Get(const std::string& entry) const
      -> std::optional<std::string> = 0;
  /// Write the entry's `forwarding`.
  virtual auto Set(const std::string& entry, const std::string& value)
      -> std::expected<void, std::string> = 0;
};

/// The real thing, under `proc_sys` (normally /proc/sys).
auto MakeProcIpv6Conf(std::string proc_sys)
    -> std::shared_ptr<Ipv6ConfAccess>;

/// Write `all.forwarding` = `value`, then put `default` and every
/// interface's own `forwarding` back to what they were just before.
/// Returns the writes that failed, each said in words.
auto SetAllForwardingKeepingEach(Ipv6ConfAccess& conf,
                                 const std::string& value)
    -> std::vector<std::string>;

/// IPv6 forwarding lowered and given back with `ip_forward`.
struct Ipv6Forwarding {
  /// The sysctls. Null: this does nothing (tests, and every caller
  /// that did not ask for it).
  std::shared_ptr<Ipv6ConfAccess> conf;
  /// Where the lowered value is kept. Empty: this does nothing.
  std::string saved_path;

  /// Lower `all.forwarding`, keeping what it was in `saved_path` first.
  /// A value already 0 is left, and so is a saved value from an earlier
  /// lowering: it is the one to give back.
  auto Lower(std::string_view why) -> void;

  /// Give back the saved value and forget it. Only while `all` is
  /// still 0: something else that raised it since has said what it
  /// wants, and fd does not undo that. A 0 written since cannot be
  /// told from fd's own lowering, so the configuration's value comes
  /// by the file: `f-sysconf apply` writes it there while the file is
  /// there (f/sysconfig/ipv6.h, `Ipv6Options::fwd_saved_path`), and a
  /// saved 0 gives back nothing.
  auto Restore(std::string_view why) -> void;

  /// The value kept in `saved_path`, if any.
  auto Saved() const -> std::optional<std::string>;

  /// `all.forwarding` now and the value kept, for `fctl status`.
  auto GetState() const -> nlohmann::json;
};

}  // namespace f

#endif  // INCLUDE_F_IPV6_FORWARDING_H_
