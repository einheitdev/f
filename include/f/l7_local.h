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
#include <set>
#include <string>
#include <vector>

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
/// (`f::l7::kInjectMap`): those running native XDP. f-l7 sends the
/// bytes of a flow the datapath handed to the kernel's forwarding as a
/// frame on the port the flow came in by, and the link guard turns it
/// into that port's ingress, so the kernel forwards it as it forwarded
/// the flow's own segments (by its input interface, `ip rule iif`).
/// Native XDP does not run on such a frame; generic XDP does, and the
/// park would hold it again, so a port running generic XDP is left
/// out, and a flow through it is sent by the raw socket. fwd writes the
/// map at every load, after the XDP modes are settled.
struct InjectPortOps {
  /// The ports the map holds now.
  std::function<std::set<uint32_t>(int fd)> read_map;
  /// Write or delete one key; 0 or a negative errno.
  std::function<int(int fd, uint32_t ifindex)> put;
  std::function<int(int fd, uint32_t ifindex)> erase;
};

/// The kernel's own: the bpf map calls.
auto KernelInjectPortOps() -> InjectPortOps;

/// Bring the map `fd` (-1: the bundle has none) to `want` and nothing
/// else: additions first, then what an earlier load left that is not
/// wanted. "" on success, or the first write that failed.
auto SyncInjectPorts(int fd, const std::set<uint32_t>& want,
                     const InjectPortOps& ops) -> std::string;

}  // namespace f

#endif  // INCLUDE_F_L7_LOCAL_H_
