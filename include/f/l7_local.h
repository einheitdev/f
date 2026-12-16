/// @file l7_local.h
/// @brief The box's own addresses, for the Layer 7 park.
///
/// A rule by name is about connections the box forwards. A connection
/// to the box itself (its console on 443, SSH) has its answers sent by
/// the box's own stack, which no XDP program sees, so a park holding it
/// would never see the server acknowledge past the guard, and f-l7
/// would keep the decided bytes until its retain timeout. The park
/// therefore holds no flow to one of the box's addresses
/// (`fwl_l7_to_box`, fwl/fwl/l7park.py), and fwd keeps the list in the
/// two pinned maps it reads (`f::l7::kLocalMap4`, `kLocalMap6`): at
/// every load and once a second after it, from the kernel's address
/// list, so an address a DHCP client gains is there within a second.

#ifndef INCLUDE_F_L7_LOCAL_H_
#define INCLUDE_F_L7_LOCAL_H_

#include <array>
#include <compare>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "f/l7_abi.h"
#include "f/link_watch.h"

namespace f {

/// One address of the box: its family (4 or 6) and its bytes in
/// network order, IPv4 in the first four.
struct LocalAddress {
  int family = 4;
  std::array<uint8_t, 16> bytes{};

  auto operator<=>(const LocalAddress&) const = default;
};

/// The map's key for `a`: 4 bytes for IPv4, 16 for IPv6.
auto LocalAddressKey(const LocalAddress& a) -> std::vector<uint8_t>;

/// `a` as text, for the log.
auto LocalAddressText(const LocalAddress& a) -> std::string;

/// What the maps need for them to hold `want` and nothing else, given
/// that they hold `have`.
struct LocalAddressDelta {
  std::vector<LocalAddress> add;
  std::vector<LocalAddress> remove;
};

auto DiffLocalAddresses(const std::set<LocalAddress>& have,
                        const std::set<LocalAddress>& want)
    -> LocalAddressDelta;

/// The kernel behind `SyncLocalAddresses`, replaceable in tests.
struct LocalAddressOps {
  /// Every address of every interface into `out`; false when the
  /// kernel could not be asked.
  std::function<bool(std::set<LocalAddress>* out)> read_addresses;
  /// The addresses one map holds now (`family` 4 or 6).
  std::function<std::set<LocalAddress>(int fd, int family)> read_map;
  /// Write or delete one key; 0 or a negative errno.
  std::function<int(int fd, const LocalAddress&)> put;
  std::function<int(int fd, const LocalAddress&)> erase;
};

/// The kernel's own: getifaddrs and the bpf map calls.
auto KernelLocalAddressOps() -> LocalAddressOps;

/// What one sync did.
struct LocalAddressSync {
  /// The maps were read and written (or found right).
  bool ok = false;
  /// The maps changed.
  bool changed = false;
  std::vector<LocalAddress> added;
  std::vector<LocalAddress> removed;
  /// The first write that failed, for the log; "" when none did.
  std::string error;
};

/// Bring the maps `fd4` and `fd6` (-1: the bundle holds no flows) to
/// the box's addresses. `written` is what the last sync left there: a
/// sync that reads the same addresses touches no map, and one that
/// reads others reads the maps first, so an entry an earlier fwd left
/// in the pinned maps is taken out too. On success `written` is what
/// the maps hold.
auto SyncLocalAddresses(int fd4, int fd6, std::set<LocalAddress>* written,
                        const LocalAddressOps& ops) -> LocalAddressSync;

/// The ports into whose ingress a held flow's frame may be turned
/// (`f::l7::kInjectMap`): the zone ports, each with the mode its XDP
/// runs in (`l7::kInjectNative`, `l7::kInjectGeneric`). f-l7 sends the
/// bytes of a flow the datapath handed to the kernel's forwarding as a
/// frame on the port the flow came in by, and the link guard turns it
/// into that port's ingress, so the kernel forwards it as it forwarded
/// the flow's own segments (by its input interface, `ip rule iif`).
/// Native XDP does not run on such a frame. Generic XDP does, and its
/// park would hold it again, so into a generic port the guard sends it
/// with the seal (`EnsureInjectSeal`) after its IP packet, and the
/// zone's program lets a sealed frame by. fwd writes the map at every
/// load, after the XDP modes are settled.
struct InjectPortOps {
  /// The ports the map holds now, with their values.
  std::function<std::map<uint32_t, uint8_t>(int fd)> read_map;
  /// Write one key with its value, or delete one; 0 or a negative
  /// errno.
  std::function<int(int fd, uint32_t ifindex, uint8_t mode)> put;
  std::function<int(int fd, uint32_t ifindex)> erase;
};

/// The kernel's own: the bpf map calls.
auto KernelInjectPortOps() -> InjectPortOps;

/// Bring the map `fd` (-1: the bundle has none) to `want` and nothing
/// else: additions and changed modes first, then what an earlier load
/// left that is not wanted. "" on success, or the first write that
/// failed.
auto SyncInjectPorts(int fd, const std::map<uint32_t, uint8_t>& want,
                     const InjectPortOps& ops) -> std::string;

/// Take `ifindexes` out of the map `fd` (-1: none): ports whose XDP fwd
/// has just taken off. The map is pinned and the guard outlives fwd, so
/// a port left in it as generic would have f-l7's frames sealed into a
/// stack that has no program to cut the seal off (and as native, turned
/// into an ingress that no longer has the park's judgement behind it).
/// "" on success, or the first removal that failed.
auto ForgetInjectPorts(int fd, const std::vector<int>& ifindexes,
                       const InjectPortOps& ops) -> std::string;

/// Take out of the map `fd` (-1: none) the ports the link watch saw
/// deleted (`drain`'s RTM_DELLINK events), and where it lost events
/// (`drain.overflowed`) every port not among `present`, the interfaces
/// there are now (empty: not known, nothing more is taken out). A link
/// deleted under fwd takes its XDP with it but not its entry, and the
/// kernel gives its ifindex to a later link, which the guard would then
/// turn f-l7's frames into, sealed or not, with no park behind it. A
/// port taken out early only sends its flows by the raw socket until
/// the next load writes it again. "" on success, or the first removal
/// that failed.
auto ForgetDeletedInjectPorts(int fd, const LinkDrain& drain,
                              const std::vector<int>& present,
                              const InjectPortOps& ops) -> std::string;

/// The seal (`f::l7::kSealMap`): 16 random bytes, which the link guard
/// appends to a frame it turns into a generic-XDP port's ingress, and
/// by which the zone's program knows that frame from any a host could
/// send. Only fwd and the datapath read it: the map is not among what
/// f-l7 is handed, and its pin is root's. Two slots: the guard seals
/// with the current one (`l7::kSealCurrent`), and the zone's program
/// also takes the previous one (`l7::kSealPrevious`), which fwd keeps
/// for a moment after it draws a new one (`SealRotation`).
using Seal = std::array<uint8_t, l7::kSealSize>;

/// The map calls, and where the random bytes come from.
struct InjectSealOps {
  /// The bytes of slot `slot`, or nullopt where it cannot be read.
  std::function<std::optional<Seal>(int fd, uint32_t slot)> read;
  /// Write slot `slot`; 0 or a negative errno.
  std::function<int(int fd, uint32_t slot, const Seal& seal)> write;
  /// Fill `out` with random bytes (getrandom); false on failure.
  std::function<bool(Seal* out)> random;
};

/// The kernel's own: the bpf map calls and getrandom(2).
auto KernelInjectSealOps() -> InjectSealOps;

/// Write a seal into the map `fd`'s current slot (-1: the bundle has
/// none) where it holds none (all zero), and keep the one it holds
/// otherwise: the map is pinned and kept across reloads, and a frame
/// the guard sealed with it may be on its way. "" on success, or what
/// failed; nothing is written then, and the guard refuses every frame
/// into a generic port (`no_inject`), which f-l7 sends by the raw
/// socket.
auto EnsureInjectSeal(int fd, const InjectSealOps& ops) -> std::string;

/// Draw a new seal into the map `fd` (-1: none): the current one into
/// the previous slot first, so that a frame the guard sealed with it a
/// moment ago still goes up, then the new one into the current slot,
/// which the guard seals with from then on. Where the current slot
/// holds none, only the new one is written. "" on success, or what
/// failed (the slot written before it stays).
auto RotateInjectSeal(int fd, const InjectSealOps& ops) -> std::string;

/// Clear the map `fd`'s previous slot (-1: none): the seal it held is
/// worth nothing from then on. "" on success, or what failed.
auto ClearPreviousSeal(int fd, const InjectSealOps& ops) -> std::string;

/// When fwd draws a new seal, and when the one it replaced stops
/// counting. A seal is only as good as its secrecy: should one ever
/// leave the box (a sealed frame reaching a wire, as one did through a
/// port whose XDP was gone while fwd still marked it generic), a host
/// that has it can send frames the zone's rules never see. So fwd draws
/// a new one when it starts (the first turn of its loop that has the
/// map) and every `kEveryNs` after, and keeps the one it replaced for
/// `kGraceNs`: a frame sealed with it waits between the guard and the
/// port's generic XDP only in the receiving CPU's backlog, which the
/// kernel drains within a softirq round (at most `netdev_budget_usecs`,
/// 2 ms by default, before ksoftirqd takes over), so 2 s is three
/// orders more than any such wait and still short beside `kEveryNs`.
class SealRotation {
 public:
  static constexpr uint64_t kEveryNs = 600ULL * 1'000'000'000ULL;
  static constexpr uint64_t kGraceNs = 2ULL * 1'000'000'000ULL;

  /// One turn of fwd's loop at `now_ns` (CLOCK_MONOTONIC), with the
  /// running bundle's seal map `fd` (-1: none): draws, or clears the
  /// previous slot, when it is time. "" when nothing failed, or what
  /// did (it is not tried again before its next time).
  auto Tick(int fd, uint64_t now_ns, const InjectSealOps& ops)
      -> std::string;
  /// When the last seal was drawn; nothing before the first.
  [[nodiscard]] auto DrawnAt() const -> std::optional<uint64_t> {
    return drawn_ns_;
  }
  /// Whether the previous slot is still to be cleared.
  [[nodiscard]] auto KeepingPrevious() const -> bool { return keeping_; }

 private:
  std::optional<uint64_t> drawn_ns_;
  bool keeping_ = false;
};

}  // namespace f

#endif  // INCLUDE_F_L7_LOCAL_H_
