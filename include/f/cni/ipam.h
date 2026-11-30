/// @file ipam.h
/// @brief host-local address allocation, in process.
///
/// f-cni hands out pod addresses from the node's podCIDR the way the
/// reference `host-local` IPAM plugin does, and keeps them in the same
/// place in the same form, so a node can be moved between the two and
/// an operator's `ls /var/lib/cni/networks/<name>` reads the same:
///
///   <dir>/<address>          one file per allocation, holding
///                            "<container id>\r\n<interface>"
///   <dir>/last_reserved_ip.0 the address handed out last; the next
///                            search starts after it, so an address
///                            just released is the last to be reused
///   <dir>/lock               flock(2)ed around every change
///
/// It is in process rather than an exec of the reference binary because
/// the spec makes the delegated plugin's presence the node's problem,
/// and a CNI whose ADD fails because `/opt/cni/bin/host-local` is
/// missing or a different version is a failure f cannot test. Allocation
/// is idempotent: an ADD retried for the same container and interface
/// gets the address it already has.
///
/// A dual-stack node has two range sets, IPv4 and IPv6: one store per
/// family over the same directory, each reading only its own family's
/// files and resuming from its own `last_reserved_ip.<set>`.

#ifndef INCLUDE_F_CNI_IPAM_H_
#define INCLUDE_F_CNI_IPAM_H_

#include <expected>
#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "f/cni/spec.h"

namespace f::cni {

/// IPv4 for the store: the range type, the address type, the address
/// file names and where the search resumes (`last_reserved_ip.0`, the
/// first range set's, as the reference plugin names it).
struct Ipv4Family {
  using Address = Ipv4;
  using RangeType = Range;
  static constexpr const char* kLastReserved = "last_reserved_ip.0";
  static auto Parse(std::string_view text) -> std::optional<Address>;
  static auto Format(const Address& a) -> std::string;
  static auto Next(const RangeType& r, const Address& a) -> Address;
  static auto Skipped(const RangeType& r, const Address& a) -> bool;
  static auto Describe(const RangeType& r) -> std::string;
};

/// IPv6, the second range set on a dual-stack node
/// (`last_reserved_ip.1`). Both families keep their files in one
/// directory under one lock, as host-local does with two range sets.
struct Ipv6Family {
  using Address = Ipv6;
  using RangeType = Range6;
  static constexpr const char* kLastReserved = "last_reserved_ip.1";
  static auto Parse(std::string_view text) -> std::optional<Address>;
  static auto Format(const Address& a) -> std::string;
  static auto Next(const RangeType& r, const Address& a) -> Address;
  static auto Skipped(const RangeType& r, const Address& a) -> bool;
  static auto Describe(const RangeType& r) -> std::string;
};

/// One network's allocations of one family.
template <typename Family>
class BasicHostLocalStore {
 public:
  using Address = typename Family::Address;
  using RangeType = typename Family::RangeType;

  /// `dir` is `<dataDir>/<network name>`; created on first use.
  BasicHostLocalStore(std::filesystem::path dir, RangeType range);

  /// The address of (`id`, `ifname`), allocating one if it has none.
  /// kIpamExhausted when every address of the range is taken.
  auto Allocate(const std::string& id, const std::string& ifname)
      -> std::expected<Address, CniError>;

  /// The address (`id`, `ifname`) holds, if any.
  auto Find(const std::string& id, const std::string& ifname) const
      -> std::optional<Address>;

  /// Free what (`id`, `ifname`) holds. Not an error when it holds
  /// nothing; the address freed, if there was one.
  auto Release(const std::string& id, const std::string& ifname)
      -> std::expected<std::optional<Address>, CniError>;

  /// GC: free every allocation not held by one of `keep`. The ones
  /// freed, as (id, ifname, address).
  struct Freed {
    std::string container_id;
    std::string ifname;
    Address address{};
  };
  auto ReleaseAllExcept(const std::set<Attachment>& keep)
      -> std::expected<std::vector<Freed>, CniError>;

  /// How many addresses of this family are allocated.
  auto Count() const -> size_t;

 private:
  struct Entry {
    Address address{};
    std::string container_id;
    std::string ifname;
  };
  auto Entries() const -> std::vector<Entry>;
  auto Lock() -> std::expected<int, CniError>;

  std::filesystem::path dir_;
  RangeType range_;
};

/// The IPv4 store, every node's.
using HostLocalStore = BasicHostLocalStore<Ipv4Family>;
/// The IPv6 store, a dual-stack node's.
using HostLocalStore6 = BasicHostLocalStore<Ipv6Family>;

extern template class BasicHostLocalStore<Ipv4Family>;
extern template class BasicHostLocalStore<Ipv6Family>;

}  // namespace f::cni

#endif  // INCLUDE_F_CNI_IPAM_H_
