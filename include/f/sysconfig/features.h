/// @file features.h
/// @brief What this box does at all: the hard feature switches.
///
/// f runs in three shapes: its own appliance, where it owns the whole
/// network; a firewall on a host that already has a network; and a
/// Kubernetes CNI. Most of what the appliance needs (interface and
/// address configuration, DHCP, DNS, NTP, the hostname) is somebody
/// else's on the other two, and "not configured" is not the same
/// promise as "cannot be configured". A features document makes the
/// second promise: a feature that is off is refused by f-confd, its
/// service units are stopped, and its verbs and pages are not there.
///
/// The document is not `system.yaml`, on purpose. The CLI and the
/// console edit that file, so a switch living in it is one `set` away
/// from being turned back on. This one is read by f and written by
/// nobody but root with an editor, an installer or an image builder:
///
///     /etc/f/features.yaml        this box's answer
///     /usr/share/f/features.yaml  the shape the image or package ships
///
/// The first that exists is the whole answer; they are not merged, so
/// what a box does can be read from one file. With neither, the box is
/// an appliance and every feature is on, which is what every box built
/// before this file existed already was.
///
///     profile: host
///     features:
///       dhcp: on
///
/// A feature added later is one row in `FeatureTable()`.
#ifndef INCLUDE_F_SYSCONFIG_FEATURES_H_
#define INCLUDE_F_SYSCONFIG_FEATURES_H_

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "f/sysconfig/model.h"

namespace f::sysconfig {

/// One switch. The order is the order `show features` lists them in.
enum class Feature {
  /// f addresses ports: names, addresses, gateway, MTU, link state
  /// and static routes.
  kInterfaces,
  /// 802.1Q subinterfaces.
  kVlans,
  /// Hostname and timezone.
  kIdentity,
  /// Zones and zone membership in system.yaml.
  kZones,
  /// The DHCP server, its reservations and its lease views.
  kDhcp,
  /// The DNS forwarder.
  kDns,
  /// NTP client and server.
  kNtp,
  /// Copying the log to a remote collector.
  kLogForwarding,
  /// Changing the policy from this box at all.
  kPolicyEdit,
  /// Port forwards (DNAT) written from this box.
  kForwards,
  /// Runtime tables: bans and table entries.
  kTables,
  /// Endpoint attachment (containers and pods).
  kEndpoints,
  /// The web console's own accounts.
  kConsoleUsers,
  /// The web console listens on a management zone's address. Off, it
  /// is on loopback only and reached through an SSH tunnel.
  kConsoleLan,
  /// f updates itself from its APT repository when an admin asks
  /// (`update check|apply`, Settings, Updates), with a confirm window.
  /// Off, the system's own apt updates f.
  kUpdates,
  /// The web console's terminal: einheit-f in the browser, for an
  /// operator or an admin (include/f/terminal.h).
  kWebTerminal,
  /// f runs sshd (`ssh:`), keeps the OS accounts of console users who
  /// have SSH keys, and their keys. Off, sshd and the box's accounts
  /// are the host's own administrator's.
  kSsh,
  /// The box backs its configuration up by itself, on a schedule or
  /// after every change, into /var/lib/f/backups (`backup now`,
  /// Settings, Backup). Off, only the download remains.
  kBackups,
  /// The configuration's history in git: a commit for every confirmed
  /// change, optionally pushed to a remote (`show history`, Settings,
  /// History). Off, nothing is recorded.
  kHistory,
  /// The box's own Prometheus endpoint (`metrics:`, f-metrics). Off on
  /// a Kubernetes node, where f-agent is the exporter.
  kMetrics,
};

/// How many features there are.
inline constexpr std::size_t kFeatureCount = 20;

/// A preset: one answer for every feature.
enum class Profile {
  /// f owns the box. Everything on.
  kAppliance,
  /// A firewall on a host with its own network.
  kHost,
  /// A Kubernetes node: the agent delivers policy and endpoints.
  kKubernetes,
};

/// One row of the feature table.
struct FeatureInfo {
  Feature id;
  /// The word in features.yaml and in `show features`.
  const char* key;
  /// How a sentence names it: "DHCP", "interface configuration".
  const char* title;
  /// What it gates, for `show features` and the reference page.
  const char* gates;
  /// Its state in each profile.
  bool appliance;
  bool host;
  bool kubernetes;
};

/// Every feature, in display order.
auto FeatureTable() -> const std::array<FeatureInfo, kFeatureCount>&;

/// The row for `f`.
auto InfoOf(Feature f) -> const FeatureInfo&;

/// The feature a key names, or nullopt.
auto FeatureByKey(std::string_view key) -> std::optional<Feature>;

/// "appliance", "host" or "kubernetes".
auto ProfileName(Profile p) -> std::string;

/// The profile a word names, or nullopt.
auto ProfileByName(std::string_view name) -> std::optional<Profile>;

/// What `p` says about `f`.
auto ProfileDefault(Profile p, Feature f) -> bool;

/// Where one feature's state was decided.
enum class FeatureOrigin {
  /// No features file: the box is an appliance.
  kDefault,
  /// The file's `profile:`.
  kProfile,
  /// A line under the file's `features:`.
  kOverride,
  /// The file could not be read as a features document, so nothing
  /// optional is on.
  kError,
};

/// "default", "profile", "override" or "error".
auto FeatureOriginName(FeatureOrigin o) -> std::string;

/// One feature, resolved.
struct FeatureState {
  bool on = true;
  FeatureOrigin origin = FeatureOrigin::kDefault;
};

/// Where the two documents live.
struct FeaturePaths {
  /// This box's answer.
  std::string etc = "/etc/f/features.yaml";
  /// The shape the image or package ships. Read only when `etc` does
  /// not exist.
  std::string packaged = "/usr/share/f/features.yaml";
};

/// Every feature, resolved, and how.
class FeatureSet {
 public:
  /// The appliance: everything on, origin `default`.
  FeatureSet();

  /// True when `f` is on.
  auto Enabled(Feature f) const -> bool;

  /// `f`'s state and where it came from.
  auto State(Feature f) const -> FeatureState;

  /// Set `f`. For tests and for the resolver.
  auto Set(Feature f, bool on, FeatureOrigin origin) -> void;

  /// True when the document was read without an error. When false,
  /// every feature is off: a switch that exists to keep something off
  /// must not turn it on because of a typing mistake.
  auto Ok() const -> bool { return errors.empty(); }

  /// "DHCP is turned off on this box (/etc/f/features.yaml)". What a
  /// refused verb, page or apply says. For a document in error it
  /// names the error instead.
  auto WhyOff(Feature f) const -> std::string;

  /// One line for a log or a report: the profile, the file, and what
  /// is off. "every feature is on (no features.yaml)" on an appliance
  /// that has no file.
  auto Summary() const -> std::string;

  /// The profile in force.
  Profile profile = Profile::kAppliance;

  /// The file the answer came from. Empty when there is none.
  std::string source;

  /// What is wrong with the document (`FT001`..`FT004`).
  std::vector<Diagnostic> errors;

 private:
  std::array<FeatureState, kFeatureCount> states_{};
};

/// Resolve one document's text. `source` is the path, for messages.
auto ParseFeatures(const std::string& text, const std::string& source)
    -> FeatureSet;

/// Read the first of `paths.etc`, `paths.packaged` that exists. With
/// neither, the appliance default.
auto LoadFeatures(const FeaturePaths& paths = {}) -> FeatureSet;

/// What `cfg` configures that `features` has turned off (`FT010`,
/// `FT011`), and the document's own errors when it has any. Empty
/// means the two agree. Every entry is an error: f-confd refuses the
/// apply.
auto CheckFeatures(const SystemConfig& cfg, const FeatureSet& features)
    -> std::vector<Diagnostic>;

/// `Validate(cfg)` with `CheckFeatures(cfg, features)` appended: the
/// one judgement of a system.yaml on this box. Every path that
/// checks, shows or applies the document goes through this, so that
/// `check system` cannot pass a document f-confd will refuse.
auto ValidateOnBox(const SystemConfig& cfg, const FeatureSet& features)
    -> ValidationResult;

/// The features a service unit serves, e.g. `f-dnsmasq.service` is
/// DHCP and DNS. Empty for a unit no feature owns.
auto UnitFeatures(const std::string& unit) -> std::vector<Feature>;

/// Whether a service unit may run on this box.
struct UnitGate {
  bool allowed = true;
  /// Why not, as one sentence. Empty when allowed.
  std::string reason;
};

/// Decide whether `unit` may run. It may not when the features
/// document is in error, when every feature it serves is off, or when
/// `cfg` (the running system.yaml; may be null when it cannot be read)
/// configures one of its features that is off. The last case stops the
/// whole unit, not half of it: f-dnsmasq serving DHCP from a document
/// written before DHCP was turned off is exactly what the switch is
/// for, and there is no running dnsmasq with its DHCP half removed
/// until the document is cleaned and applied.
auto GateUnit(const std::string& unit, const SystemConfig* cfg,
              const FeatureSet& features) -> UnitGate;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_FEATURES_H_
