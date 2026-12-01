/// @file services.h
/// @brief Kubernetes Services: the selection table fd derives per
/// service number (docs/FWL_V04_SPEC.md, "Services").
///
/// A Service frontend (`<vip>:<port>/<proto>`) is translated in a
/// pod's @tc_ingress program to one of its backends by a table of
/// `slots` backends per service number: the program hashes the flow to
/// a slot and the slot names the backend. The table is a function of
/// the backend set alone, and fd is the one that computes it -- at
/// every load from the backend table's file, and after every write to
/// the backend table -- so that an agent writes "service 7 has these
/// backends" and never a slot.
///
/// The fill is rendezvous hashing: every slot goes to the backend with
/// the highest `SvcScore(slot, backend)`, ties to the smaller (address,
/// port). Removing backend N therefore changes only the slots N held,
/// and adding one only the slots it wins, which is what makes "removing
/// backend N moves only N's flows" exact. `fwl/fwl/service_lb.py` is
/// the same definition in Python, which every oracle reads;
/// tests/test_services.cc holds the two to the same golden vectors.
///
/// IPv6 (`service6` / `backend6` tables) is the same definition with
/// each address fed to the hash chain as its four 32-bit words, most
/// significant first, where IPv4 feeds its one; its selection map has
/// 20-byte slots, `{__be32 ip[4]; __be16 port; __u16 pad}`.

#ifndef INCLUDE_F_SERVICES_H_
#define INCLUDE_F_SERVICES_H_

#include <array>
#include <compare>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "f/bpf_loader.h"

namespace f {

/// A frontend's value: the service number in the low 24 bits, ClientIP
/// session affinity in bit 31, and in bit 30 that its sources are
/// classified by the frontend table's origins (`+origins`).
inline constexpr uint32_t kSvcNumberMask = 0x00FFFFFFu;
inline constexpr uint32_t kSvcAffinity = 0x80000000u;
inline constexpr uint32_t kSvcOrigins = 0x40000000u;

/// The longest ClientIP affinity timeout an `affinity` table holds, in
/// seconds: Kubernetes refuses a `timeoutSeconds` above a day.
inline constexpr uint32_t kSvcAffinityMaxSeconds = 86400u;

/// One backend, host order.
struct SvcBackend {
  uint32_t ip = 0;
  uint16_t port = 0;
  auto operator<=>(const SvcBackend&) const = default;
};

/// One IPv6 backend: the address as four host-order words, the most
/// significant first, and the port.
struct SvcBackend6 {
  std::array<uint32_t, 4> ip{};
  uint16_t port = 0;
  auto operator<=>(const SvcBackend6&) const = default;
};

/// MurmurHash3's 32-bit finaliser.
auto SvcMix32(uint32_t h) -> uint32_t;

/// The rendezvous score of `backend` for `slot`.
auto SvcScore(uint32_t slot, const SvcBackend& backend) -> uint32_t;

/// The program's flow hash (fwl_svc_flow_hash). Affinity drops the
/// source port.
auto SvcFlowHash(uint32_t src, uint32_t dst, uint16_t sport,
                 uint16_t dport, uint8_t proto, bool affinity)
    -> uint32_t;

/// The rendezvous score of IPv6 `backend` for `slot`.
auto SvcScore6(uint32_t slot, const SvcBackend6& backend) -> uint32_t;

/// The IPv6 program's flow hash (fwl_svc6_flow_hash).
auto SvcFlowHash6(const std::array<uint32_t, 4>& src,
                  const std::array<uint32_t, 4>& dst, uint16_t sport,
                  uint16_t dport, uint8_t proto, bool affinity)
    -> uint32_t;

/// The selection table for `backends`: `slots` entries, each the
/// backend with the highest score for that slot. Empty for none.
auto SvcPopulation(std::vector<SvcBackend> backends, uint32_t slots)
    -> std::vector<SvcBackend>;

/// The IPv6 selection table for `backends`, as SvcPopulation.
auto SvcPopulation6(std::vector<SvcBackend6> backends, uint32_t slots)
    -> std::vector<SvcBackend6>;

/// The `fwl_svclb_<id>` value for one service: `{__u32 count; __u32
/// pad; {__be32 ip; __be16 port; __u16 pad} slot[slots]}`.
auto SvcLbValue(const std::vector<SvcBackend>& table, uint32_t slots,
                uint32_t count) -> std::vector<uint8_t>;

/// The IPv6 value: `{__u32 count; __u32 pad; {__be32 ip[4]; __be16
/// port; __u16 pad} slot[slots]}`.
auto SvcLb6Value(const std::vector<SvcBackend6>& table, uint32_t slots,
                 uint32_t count) -> std::vector<uint8_t>;

/// A backend table key -- `{__u32 number; __be32 ip; __be16 port; __u16
/// pad}` -- as (number, backend).
auto SvcBackendFromKey(const TableKey& key)
    -> std::pair<uint32_t, SvcBackend>;

/// A `backend6` table key -- `{__u32 number; __be32 ip[4]; __be16 port;
/// __u16 pad}` -- as (number, backend).
auto SvcBackend6FromKey(const TableKey& key)
    -> std::pair<uint32_t, SvcBackend6>;

/// The selection map, as the derivation needs it. An interface so the
/// derivation is testable without bpffs: the tests hold a fake that
/// records every write and can be told to fail.
class SvcLbMap {
 public:
  virtual ~SvcLbMap() = default;
  /// Write one service's value (BPF_ANY: the program reads the old
  /// table or the new one, never a torn one). A message on failure.
  virtual auto Write(uint32_t number, const std::vector<uint8_t>& value)
      -> std::optional<std::string> = 0;
  /// Remove one service's entry. Absent is not an error.
  virtual auto Erase(uint32_t number) -> std::optional<std::string> = 0;
  /// Every service number the map holds.
  virtual auto Numbers() const
      -> std::expected<std::set<uint32_t>, std::string> = 0;
};

/// A SvcLbMap over a loaded map's fd, borrowed as MakeBpfTableMap's is.
auto MakeBpfSvcLbMap(int map_fd) -> std::unique_ptr<SvcLbMap>;

/// What one derivation did.
struct SvcLbReport {
  size_t written = 0;
  size_t erased = 0;
};

/// Bring `lb` in line with `backends` (a backend table's rows: key ->
/// ignored value). `numbers` limits it to those service numbers; null
/// is every number, including the ones `lb` holds that have no backend
/// left. A number with no backend has no entry: the program reads that
/// as "no backend" and refuses the connection. `v6`: `backends` is a
/// `backend6` table and `lb` an IPv6 selection map.
auto SyncSvcLb(SvcLbMap& lb, uint32_t slots,
               const std::map<TableKey, uint32_t>& backends,
               const std::set<uint32_t>* numbers, bool v6 = false)
    -> std::expected<SvcLbReport, std::string>;

}  // namespace f

#endif  // INCLUDE_F_SERVICES_H_
