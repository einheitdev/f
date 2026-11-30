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

#ifndef INCLUDE_F_CNI_IPAM_H_
#define INCLUDE_F_CNI_IPAM_H_

#include <expected>
#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "f/cni/spec.h"

namespace f::cni {

/// One network's allocations.
class HostLocalStore {
 public:
  /// `dir` is `<dataDir>/<network name>`; created on first use.
  HostLocalStore(std::filesystem::path dir, Range range);

  /// The address of (`id`, `ifname`), allocating one if it has none.
  /// kIpamExhausted when every address of the range is taken.
  auto Allocate(const std::string& id, const std::string& ifname)
      -> std::expected<Ipv4, CniError>;

  /// The address (`id`, `ifname`) holds, if any.
  auto Find(const std::string& id, const std::string& ifname) const
      -> std::optional<Ipv4>;

  /// Free what (`id`, `ifname`) holds. Not an error when it holds
  /// nothing; the address freed, if there was one.
  auto Release(const std::string& id, const std::string& ifname)
      -> std::expected<std::optional<Ipv4>, CniError>;

  /// GC: free every allocation not held by one of `keep`. The ones
  /// freed, as (id, ifname, address).
  struct Freed {
    std::string container_id;
    std::string ifname;
    Ipv4 address = 0;
  };
  auto ReleaseAllExcept(const std::set<Attachment>& keep)
      -> std::expected<std::vector<Freed>, CniError>;

  /// How many addresses are allocated.
  auto Count() const -> size_t;

 private:
  struct Entry {
    Ipv4 address = 0;
    std::string container_id;
    std::string ifname;
  };
  auto Entries() const -> std::vector<Entry>;
  auto Lock() -> std::expected<int, CniError>;

  std::filesystem::path dir_;
  Range range_;
};

}  // namespace f::cni

#endif  // INCLUDE_F_CNI_IPAM_H_
