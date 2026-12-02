/// @file spec.h
/// @brief The CNI 1.1 contract of `f-cni`: environment, network
/// configuration, results and errors.
///
/// RELEASE_GAP_MAP.md IV-A2. A container runtime runs a CNI plugin as a
/// short-lived process: the verb and the container in `CNI_*`
/// environment variables, the network configuration as JSON on stdin,
/// and a result -- or an error with a numeric code -- as JSON on
/// stdout. Everything here is that contract and nothing else: no
/// netlink, no `fd`, so every rule of the spec this plugin keeps is
/// checkable without root (`tests/test_cni_spec.cc`).
///
/// Versions: the plugin speaks 1.1.0 and accepts configurations
/// written for 0.3.0 through 1.1.0, answering in the version the
/// configuration names. The result's shape is the only thing that
/// differs between them that this plugin produces (an `ips` entry
/// carries `version` before 1.0.0), and CHECK does not exist before
/// 0.4.0.

#ifndef INCLUDE_F_CNI_SPEC_H_
#define INCLUDE_F_CNI_SPEC_H_

#include <array>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace f::cni {

/// The version this plugin implements, and reports from VERSION.
inline constexpr std::string_view kPluginCniVersion = "1.1.0";

/// Every configuration version this plugin accepts, oldest first.
auto SupportedVersions() -> const std::vector<std::string>&;

/// The verbs of CNI 1.1.
enum class Command : uint8_t { kAdd, kDel, kCheck, kVersion, kStatus, kGc };

/// `ADD`, `DEL`, ... as CNI_COMMAND spells them; nullopt otherwise.
auto ParseCommand(std::string_view text) -> std::optional<Command>;

/// The error codes of the spec (1-99 are the spec's, 100 and up the
/// plugin's own).
enum class ErrorCode : int {
  kIncompatibleVersion = 1,
  kUnsupportedField = 2,
  kUnknownContainer = 3,
  kInvalidEnv = 4,
  kIoFailure = 5,
  kDecodeFailure = 6,
  kInvalidConfig = 7,
  kTryAgainLater = 11,
  kNotAvailable = 50,
  kLimitedConnectivity = 51,
  /// The address range has no free address.
  kIpamExhausted = 100,
  /// `fd` answered and refused the endpoint.
  kDatapathRefused = 101,
  /// CHECK found the container's networking not as ADD left it.
  kCheckFailed = 102,
  /// A netlink operation failed.
  kNetlink = 103,
};

/// An error, as the plugin prints it.
struct CniError {
  ErrorCode code = ErrorCode::kIoFailure;
  std::string msg;
  std::string details;
};

/// The `CNI_*` environment of one invocation.
struct Env {
  Command command = Command::kVersion;
  std::string container_id;
  std::string netns;
  std::string ifname;
  std::string path;
  /// CNI_ARGS, `K=V;K=V` -- the runtime's extras, e.g. K8S_POD_NAME.
  std::map<std::string, std::string> args;
};

/// What reads an environment variable; std::getenv in the binary.
using Getenv = std::function<const char*(const char*)>;

/// Read and check the environment: which variables each verb requires,
/// and that the container ID and interface name have the spec's shape.
auto ParseEnv(const Getenv& getenv) -> std::expected<Env, CniError>;

/// Whether `id` is a container ID the spec admits: alphanumeric first,
/// then alphanumerics, `_`, `.` and `-`.
auto ValidContainerId(std::string_view id) -> bool;

/// Whether `name` can be an interface name: 1-15 bytes, none of `/`,
/// `:` or whitespace, and not `.` or `..`.
auto ValidIfName(std::string_view name) -> bool;

/// An IPv4 address, host byte order.
using Ipv4 = uint32_t;

/// `10.244.1.7`; nullopt for anything else.
auto ParseIpv4(std::string_view text) -> std::optional<Ipv4>;

/// Dotted quad.
auto FormatIpv4(Ipv4 addr) -> std::string;

/// An IPv4 prefix.
struct Cidr4 {
  Ipv4 network = 0;
  int prefix = 0;
  /// The network address with host bits cleared.
  auto First() const -> Ipv4;
  /// The broadcast address.
  auto Last() const -> Ipv4;
  auto Contains(Ipv4 addr) const -> bool;
};

/// `10.244.1.0/24`, host bits cleared; nullopt for anything else.
auto ParseCidr4(std::string_view text) -> std::optional<Cidr4>;

/// The host-local address range: a subnet and the part of it handed
/// out. Defaults to every address but the network and broadcast ones.
struct Range {
  Cidr4 subnet;
  Ipv4 start = 0;
  Ipv4 end = 0;
  /// An address never handed out (the range's `gateway`), or 0.
  Ipv4 reserved = 0;
};

/// An IPv6 address, the 16 bytes in network order. Compared as an
/// array, which is numeric order.
using Ipv6 = std::array<uint8_t, 16>;

/// `fd00:10:244:1::7`; nullopt for anything else (an IPv4 address
/// included).
auto ParseIpv6(std::string_view text) -> std::optional<Ipv6>;

/// RFC 5952 text.
auto FormatIpv6(const Ipv6& addr) -> std::string;

/// The next address, wrapping from ffff...ffff to ::.
auto NextIpv6(Ipv6 addr) -> Ipv6;

/// An IPv6 prefix.
struct Cidr6 {
  Ipv6 network{};
  int prefix = 0;
  /// The network address with host bits cleared.
  auto First() const -> Ipv6;
  /// The last address of the prefix.
  auto Last() const -> Ipv6;
  auto Contains(const Ipv6& addr) const -> bool;
};

/// `fd00:10:244:1::/64`, host bits cleared; nullopt for anything else.
auto ParseCidr6(std::string_view text) -> std::optional<Cidr6>;

/// The IPv6 host-local range: a subnet and the part of it handed out.
/// Defaults to every address but the first (the subnet-router anycast
/// address, RFC 4291 2.6.1); IPv6 has no broadcast address.
struct Range6 {
  Cidr6 subnet;
  Ipv6 start{};
  Ipv6 end{};
  /// An address never handed out (the range's `gateway`), if any.
  std::optional<Ipv6> reserved;
};

/// The pod side's default IPv6 gateway, `fe80::1`: a link-local
/// address that exists nowhere, answered by a permanent neighbour
/// entry, as 169.254.1.1 is for IPv4 (docs/kubernetes.md).
auto DefaultGateway6() -> Ipv6;

/// A (container, interface) pair that GC must keep.
struct Attachment {
  std::string container_id;
  std::string ifname;
  auto operator<=>(const Attachment&) const = default;
};

/// The network configuration on stdin, the parts this plugin reads.
struct NetConf {
  std::string cni_version;
  std::string name;
  std::string type;
  /// MTU of both ends of the veth.
  int mtu = 1500;
  /// The path of `fd`'s control socket (`ipc://` stripped).
  std::string socket = "/run/f/control.sock";
  /// The endpoints zone a pod's veth is attached in.
  std::string zone = "pods";
  /// The identity a new pod is attached with, until the agent knows
  /// its labels and relabels it (RELEASE_GAP_MAP IV-A2).
  uint32_t init_identity = 3;
  /// Where a record of each attachment is written for the agent.
  std::string record_dir = "/run/f/cni";
  /// The pod side's default gateway: a link-local address that exists
  /// nowhere, answered by a permanent neighbour entry (docs/kubernetes.md).
  Ipv4 gateway = 0xA9FE0101;
  /// ipam.type; only `host-local` is implemented (in process).
  std::string ipam_type;
  /// ipam.dataDir; the allocations live in `<data_dir>/<name>`.
  std::string data_dir = "/var/lib/cni/networks";
  /// The IPv4 range; absent on an IPv6-only node, whose `ipam.ranges`
  /// holds one IPv6 range set and nothing else.
  std::optional<Range> range;
  /// The IPv6 range, on a dual-stack node (`ipam.ranges` holds a second
  /// range set, of one IPv6 range) or an IPv6-only one. Every pod then
  /// gets an address from each range there is.
  std::optional<Range6> range6;
  /// The pod side's default IPv6 gateway (`gateway6`), fe80::1 unless
  /// configured; a link-local address that exists nowhere.
  Ipv6 gateway6 = DefaultGateway6();
  /// prevResult, for CHECK and DEL; null when absent.
  nlohmann::json prev_result;
  /// GC's `cni.dev/valid-attachments`.
  std::vector<Attachment> valid_attachments;
};

/// Parse the configuration for `command`. VERSION reads only
/// `cniVersion`; STATUS and GC need no `ipam` beyond what GC frees.
auto ParseNetConf(std::string_view text, Command command)
    -> std::expected<NetConf, CniError>;

/// Whether `version` (a configuration's cniVersion) is at least
/// `major.minor.patch`.
auto VersionAtLeast(std::string_view version, int major, int minor,
                    int patch) -> bool;

/// A MAC address as text, lower case, colon separated.
using MacText = std::string;

/// What ADD did, for the result.
struct AddResult {
  std::string host_ifname;
  MacText host_mac;
  std::string pod_ifname;
  MacText pod_mac;
  std::string sandbox;
  /// The pod's IPv4 address; none on an IPv6-only node.
  std::optional<Ipv4> address;
  Ipv4 gateway = 0;
  /// The pod's IPv6 address and gateway, on a dual-stack or IPv6-only
  /// node.
  std::optional<Ipv6> address6;
  Ipv6 gateway6{};
};

/// The ADD result in the shape `version` defines.
auto ResultJson(const AddResult& r, std::string_view version)
    -> nlohmann::json;

/// VERSION's answer.
auto VersionJson() -> nlohmann::json;

/// An error in the shape the spec defines, in `version` (the
/// configuration's, or the plugin's when the configuration could not
/// be read).
auto ErrorJson(const CniError& e, std::string_view version)
    -> nlohmann::json;

/// The host side of a pod's veth: `f` and 12 hex digits of
/// SHA-256(container ID "/" interface). Deterministic, so DEL finds the
/// interface ADD made with nothing but the environment, and 13 bytes,
/// inside IFNAMSIZ.
auto HostVethName(std::string_view container_id, std::string_view ifname)
    -> std::string;

}  // namespace f::cni

#endif  // INCLUDE_F_CNI_SPEC_H_
