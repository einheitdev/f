/// @file model.h
/// @brief The appliance system configuration model.
///
/// The layering the whole appliance hangs off:
///
///     physical port  ->  interface  ->  zone  ->  services bind here
///
/// Each arrow is a place where a name is assigned and validated.
/// **Services never name a kernel device.** A service carries a zone
/// and nothing else that decides placement, so "DHCP answers on the
/// uplink" is not a configuration mistake you can make — it is a
/// sentence the model has no words for.
///
/// The zone list lives here, not in FWL. A zone is fundamentally
/// *these ports*, which is a system fact; the firewall policy reads it.
/// That also means interfaces, DHCP and DNS come up before any policy
/// exists, which is how a box is actually commissioned.

#ifndef INCLUDE_F_SYSCONFIG_MODEL_H_
#define INCLUDE_F_SYSCONFIG_MODEL_H_

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <vector>

namespace f::sysconfig {

/// A location in the system config source. Both 1-based, mirroring
/// FWL's Span so diagnostics read the same on either side.
struct Span {
  int line = 0;
  int column = 0;
};

/// How an interface is pinned to physical hardware.
///
/// Probe order is not an identity. udev renumbering an i350 port
/// repoints the policy underneath itself, and a firewall pointing at
/// the wrong port is a bypass, not an outage — so an interface is
/// pinned to something the hardware carries, assigned once.
enum class MatchKind {
  /// Permanent MAC address, e.g. "52:54:00:11:22:33".
  kMac,
  /// Firmware/bus path, e.g. "pci-0000:01:00.0".
  kPath,
};

/// The hardware identity an interface name is pinned to.
struct HardwareMatch {
  MatchKind kind = MatchKind::kMac;
  std::string value;
};

/// Address configuration for an interface.
enum class AddressMode {
  /// Link is brought up, no L3 address. The normal state for a port
  /// that only carries filtered traffic.
  kUnconfigured,
  /// Operator-assigned address; `address` holds a CIDR.
  kStatic,
  /// The box is a DHCP *client* here. Typically the uplink.
  kDhcpClient,
};

/// Who configures an interface's addresses, MTU, routes and IPv6
/// autoconfiguration.
///
/// The appliance answer is f: the model is the only description of
/// the box's network, and networkd units are derived from it. That is
/// wrong on somebody else's VM or server, where netplan, cloud-init,
/// NetworkManager or ifupdown already describes the network and a
/// second writer does not merge with the first one -- it wins, because
/// `10-f-*` sorts before `10-netplan-*`, and it wins without the MTU
/// and the router advertisements the cloud's DHCP was providing.
///
/// `kExternal` is the other answer. The model then only says which
/// zone a port is in, which is what the firewall attaches to; the
/// port's L3 configuration is whatever the host gave it, and f writes
/// nothing for it and runs nothing against it.
enum class Addressing {
  /// f owns it: `.link`, `.network`, the IPv6 sysctls and routes are
  /// generated from the model. The default when a document does not
  /// say, because every document written before this choice existed
  /// describes an appliance.
  kOwned,
  /// The host owns it. The interface key is the name the kernel
  /// already uses, and f never renames, addresses or routes it.
  kExternal,
};

/// One durably-named interface.
struct Interface {
  /// The durable name. The label on the case and the name in the
  /// config are the same string.
  std::string name;
  HardwareMatch match;
  AddressMode mode = AddressMode::kUnconfigured;
  /// CIDR, e.g. "10.10.0.1/24". Only meaningful when mode is kStatic.
  std::string address;
  /// Optional static IPv6 CIDR, e.g. "fd00:10:10::1/64". Only a zone
  /// whose stance is `ra` may carry one: it is the prefix we
  /// advertise, so it exists to be handed out. On an `off` zone it is
  /// a contradiction and is refused rather than ignored.
  std::string address6;
  /// Optional default gateway for a static interface.
  std::string gateway;
  /// The zone this interface belongs to. An interface belongs to
  /// exactly one zone by construction — this is a scalar, not a list,
  /// so "in two zones at once" is unrepresentable. Empty means the
  /// interface is in no zone and carries no zone-bound service.
  std::string zone;
  /// 802.1Q VLAN this port is a subinterface for, or 0 for a real
  /// port. Valid IDs are 1..4094.
  ///
  /// A tagged subinterface exists so the SYSTEM can address a VLAN
  /// and bind services to it. It is the wrong attach point for the
  /// FIREWALL: native XDP runs on the physical device, before the
  /// kernel demuxes the tag, so a program attached to a VLAN device
  /// never sees the traffic. Filter the tag on the parent with
  /// `pkt.vlan_id` — which is why that field exists — and the
  /// validator says so rather than letting a policy attach to a
  /// device that will not carry it.
  int vlan = 0;
  /// The physical port this subinterface rides on. Required when
  /// `vlan` is set, meaningless otherwise.
  std::string parent;
  /// Who owns this port's addressing. Resolved at parse time: the
  /// interface's own `addressing:` if it has one, otherwise the
  /// document's.
  Addressing addressing = Addressing::kOwned;
  Span span;
};

/// A zone's stance on IPv6.
///
/// The office is flat L2 and may have router advertisements flying
/// around. A testnet device that autoconfigures v6 from an office RA
/// routes around the v4 firewall entirely while appearing to work, so
/// the stance is stated per zone rather than inherited from whatever
/// the upstream broadcasts.
///
/// The stance is a statement about *both directions*. `off` is not
/// "we do not send RAs" — that would leave the interesting direction
/// unstated, and the interesting direction is inbound.
enum class Ipv6Stance {
  /// No v6 on this zone, in either direction. An RA arriving here is
  /// counted and refused; nothing autoconfigures; no v6 is forwarded.
  /// The safe default.
  kOff,
  /// We are the router on this zone: we send the RAs, and we still
  /// take orders from nobody else's. Requires a v6 prefix on one of
  /// the zone's interfaces — there is nothing to advertise without
  /// one, and an RA config with no prefix is a stance that generates
  /// a config line and delivers nothing.
  kRouterAdvertise,
  /// Full dual stack: accept upstream RAs, forward v6, filter it like
  /// v4. **Refused today** — see validate.h SC030. The datapath cannot
  /// classify an ICMPv6 error as `related`, so `Packet Too Big` cannot
  /// reach a host in the zone; IPv6 routers never fragment, so PMTU
  /// discovery is the only mechanism there is and a path with a
  /// smaller MTU anywhere along it fails completely. It presents as
  /// "the network is slow", which is the failure this whole model
  /// exists to refuse. Representable so the refusal can name it.
  kFull,
};

/// A named grouping of interfaces. Owned by the system config; FWL
/// references these names.
struct Zone {
  std::string name;
  Ipv6Stance ipv6 = Ipv6Stance::kOff;
  Span span;
};

/// A static DHCP reservation, keyed by client MAC.
struct Reservation {
  std::string mac;
  std::string address;
  std::string hostname;
  Span span;
};

/// Where a service runs.
///
/// This struct is deliberately one field wide. It is the reason the
/// rogue-DHCP case is structural: there is nowhere to put an interface
/// name, so the set of interfaces a service touches is *always*
/// derived from the zone, never maintained by hand alongside it.
struct ServiceBinding {
  std::string zone;
  Span span;
};

/// One pool of addresses a DHCP server hands out, both ends included.
struct DhcpRange {
  std::string start;
  std::string end;
  /// Set when the pool was written as a network, `192.168.0.0/23`:
  /// every host address of it but this box's own (`ExpandDhcpPools`).
  /// `start` and `end` are then its first and last host address.
  std::string prefix;

  /// The pool as it is written in the document: the network, or
  /// `<first>-<last>`.
  auto Written() const -> std::string;
};

/// One pool as the operator writes it, `<first>-<last>` or a network
/// such as `192.168.0.0/23`, read strictly: both ends IPv4 addresses,
/// a network /30 or wider with its host bits clear.
///
/// The sentences are the ones the console's `ip4-range` field says
/// (einheit-ui `src/widgets/validate.cc`), so a slip reads the same in
/// the browser, in the CLI and in a validation of `system.yaml`.
///
/// @param text One pool, without a comma; surrounding spaces are
///     ignored.
/// @returns The pool, or why it is not one.
auto ParseDhcpRange(const std::string& text)
    -> std::expected<DhcpRange, std::string>;

/// The addresses a list of pools hands out: a pool written as a
/// network loses each of `own` inside it and is split around it; a
/// `<first>-<last>` pool is kept as written. A network the box's
/// addresses use up entirely contributes nothing.
///
/// @param ranges The pools as written, each already parsed.
/// @param own This box's addresses on the zone's ports, host order.
auto ExpandDhcpPools(const std::vector<DhcpRange>& ranges,
                     const std::vector<std::uint32_t>& own)
    -> std::vector<DhcpRange>;

/// One DHCP option by its number, for what the model has no key for:
/// 66 and 67 for network boot, 121 for classless routes, a vendor's
/// own.
struct DhcpOption {
  /// The option's code, 1 to 254.
  int code = 0;
  /// The value as dnsmasq reads it after `dhcp-option=<code>,`:
  /// an address, a text, or several separated by commas.
  std::string value;
  Span span;
};

/// DHCP server, bound to a zone.
struct DhcpServer {
  ServiceBinding bind;
  /// The first pool. `range:` is written `<first>-<last>` or as a
  /// network, `192.168.0.0/23`; `range_prefix` holds the network then.
  std::string range_start;
  std::string range_end;
  std::string range_prefix;
  /// Further pools on the same segment, for a range with a hole in
  /// it: `range: 10.0.0.50-10.0.0.99, 10.0.0.150-10.0.0.199`.
  std::vector<DhcpRange> more_ranges;
  /// Lease time in seconds.
  std::uint32_t lease_seconds = 43200;
  std::vector<Reservation> reservations;
  /// Optional DNS servers to advertise. Empty means "advertise the
  /// zone's own interface address" when a DNS forwarder is bound to
  /// the zone, and no DNS server at all when none is: an address
  /// that answers nothing on port 53 is worse than no address.
  std::vector<std::string> dns_servers;
  /// Optional NTP servers to advertise (option 42). Empty means the
  /// zone's own interface address when this box serves NTP on the
  /// zone, and no option otherwise.
  std::vector<std::string> ntp_servers;
  /// The router to advertise (option 3). Empty means the zone's own
  /// interface address, which is right whenever this box routes the
  /// segment.
  std::string gateway;
  /// The domain clients are given (option 15), and the one a lease's
  /// hostname is known under in this box's DNS forwarder.
  std::string domain;
  /// The DNS search list (option 119).
  std::vector<std::string> search;
  /// True to answer only clients that have a reservation. A device
  /// nobody listed gets no address from this server.
  bool static_only = false;
  /// Options by number, in the order written.
  std::vector<DhcpOption> options;

  /// Every pool, the first one first.
  auto Ranges() const -> std::vector<DhcpRange>;
};

/// What a DHCP server hands a client, after the defaults are applied:
/// the one derivation the generated dnsmasq file, `show dhcp` and the
/// console read, so none of them can say something the others do not.
struct DhcpHandout {
  /// False when the zone has no statically addressed interface: the
  /// server has no segment to serve and nothing below is filled in.
  bool served = false;
  /// The zone's own address on the segment.
  std::string address;
  /// The segment, as `10.9.0.0/24`, and its mask.
  std::string subnet;
  std::string netmask;
  /// The router handed out, and whether it is this box (the default).
  std::string gateway;
  bool gateway_is_box = false;
  /// The DNS servers handed out. Empty with `dns_is_box` false means
  /// clients get none.
  std::vector<std::string> dns;
  bool dns_is_box = false;
  /// The NTP servers handed out; empty means no option 42.
  std::vector<std::string> ntp;
  bool ntp_is_box = false;
  /// The addresses clients are given, as dnsmasq is told them: the
  /// pools with a network expanded to its host addresses, this box's
  /// own addresses left out (`ExpandDhcpPools`).
  std::vector<DhcpRange> pools;
};

/// DNS forwarder/cache, bound to a zone.
struct DnsForwarder {
  ServiceBinding bind;
  /// Upstream resolvers. Empty means inherit the system resolver,
  /// which on a DHCP uplink is whatever the upstream handed us.
  std::vector<std::string> upstreams;
  /// Discard upstream answers that point into private address space
  /// (dnsmasq `stop-dns-rebind`).
  ///
  /// **Off by default, deliberately.** This appliance sits inside an
  /// office or a plant, and inside an office every internal name — the
  /// file server, the git server, the printer — is private-addressed
  /// *by definition*. Turning this on makes every one of them resolve
  /// to an empty answer with no error code, visible only as
  /// `possible DNS-rebind attack detected` in a journal the operator
  /// has no reason to be reading. The protection is real, but it
  /// defends a browser against a hostile *public* zone, and it cannot
  /// tell that zone apart from the company intranet.
  ///
  /// Turn it on together with `rebind_ok`, which names the internal
  /// domains that are allowed to answer privately.
  bool stop_dns_rebind = false;
  /// Domains exempt from rebind protection (dnsmasq
  /// `rebind-domain-ok=/<d>/`). Meaningless unless
  /// `stop_dns_rebind` is set, and validated as such.
  std::vector<std::string> rebind_ok;
};

/// A name this box answers itself, wherever it forwards DNS: a host
/// override.
///
/// A forwarder alone can only repeat what its upstream says, and no
/// upstream knows the name of the NAS in the next room. A record is
/// box-wide and not a zone's: dnsmasq is one resolver with one set of
/// local data, so a name is the same answer on every zone it serves.
///
/// One record is one name and one address. A name may have one IPv4
/// and one IPv6 record; the name is answered exactly (not its
/// subdomains), and the address resolves back to it.
struct DnsHost {
  /// The name, a domain name: `nas.lab.example`, or a bare `nas`.
  std::string name;
  /// The IPv4 or IPv6 address it resolves to.
  std::string address;
  Span span;
};

/// NTP: a client on the uplink, and optionally a server for a zone.
///
/// Both halves are one entry because they are one daemon and one
/// answer to "where does this box get the time". The `zone` binding
/// governs only the server half; the client half has no placement,
/// because a client is outbound and needs none.
struct NtpService {
  ServiceBinding bind;
  /// Upstream time sources. Empty means this box learns the time
  /// from nowhere, which is a state `show time` names rather than a
  /// clock that merely happens to be wrong.
  std::vector<std::string> upstreams;
  /// Whether to answer NTP queries from the bound zone. False leaves
  /// the server port closed entirely — the same structural
  /// containment as the DHCP gate, and the reason it is opt-in.
  bool serve = true;
};

/// The whole model.
/// Somewhere off this box that the log is copied to.
///
/// A firewall whose log exists only on the firewall fails the first
/// question any audit asks, and fails it in exactly the case the
/// persistent log level was built for: something killed the
/// appliance and we want to know what. If the box is gone, so is the
/// evidence.
struct LogTarget {
  /// Address or hostname of the collector.
  std::string host;
  /// Syslog port. 514 is the convention for both transports.
  int port = 514;
  /// "udp", "tcp" or "tls". UDP is the default because it is what
  /// every collector accepts; TCP is what you want if losing lines
  /// silently is not acceptable; TLS is TCP that the collector has to
  /// prove itself on (`ca`) and nobody on the way can read.
  std::string protocol = "udp";
  /// How each line is written: `legacy` (rsyslog's traditional
  /// forward format, what this box sent before there was a choice),
  /// `rfc5424` or `json` (one JSON object per line).
  std::string format = "legacy";
  /// What goes: `all` (everything the box logs, the default) or any
  /// of `system` (the journal of f's own units), `drops`, `flows`,
  /// `leases`, `changes`, `updates`, `audit`. See
  /// `f/sysconfig/rsyslog.h` for what each one selects.
  std::vector<std::string> streams;
  /// With `tls`: the PEM file of the one CA the collector's
  /// certificate must chain to, under `/etc/f/logging/`. Nothing else
  /// is trusted for this collector, the system's store included.
  std::string ca;
  /// With `tls`: the name the collector's certificate must carry.
  /// Empty: `host`.
  std::string server_name;
  /// Lines a second this collector is sent at most; what is over is
  /// dropped and counted, so a drop flood cannot fill the link. 0:
  /// the default, `kLogRateDefault`.
  int rate = 0;
  Span span;
};

/// The default and the ceiling of `LogTarget::rate`, lines a second.
inline constexpr int kLogRateDefault = 500;
inline constexpr int kLogRateMax = 100000;

/// Where a TLS collector's CA files live.
inline constexpr const char* kLogCaDir = "/etc/f/logging";

/// The streams a log target may name.
inline constexpr const char* kLogStreams[] = {
    "all", "system", "drops", "flows", "leases", "changes", "updates",
    "audit"};

/// How much of the disk the box's logs may take (`logging.retention`).
/// 0 in a field is its default; `f/sysconfig/retention.h` names both
/// the defaults and the bounds.
struct LogRetention {
  bool stated = false;
  /// The system journal's cap, MiB (journald SystemMaxUse).
  int journal_mb = 0;
  /// How long the journal keeps a line, days (MaxRetentionSec).
  int journal_days = 0;
  /// One of f's own record files (the console's change log) before it
  /// is rotated and compressed, MiB.
  int file_mb = 0;
  /// Compressed generations of such a file that are kept.
  int keep = 0;
  /// The console's history on disk, MiB.
  int history_mb = 0;
  /// System configuration snapshots kept beyond what a revert or the
  /// commit history still names.
  int snapshots = 0;
  Span span;
};

/// The box's own Prometheus endpoint (`metrics:`), served by
/// f-metrics. docs/observability.md § On an appliance.
struct MetricsConfig {
  /// True when the document says `metrics:` at all.
  bool stated = false;
  bool enabled = false;
  /// TCP port. 9890, the port f-agent serves on a Kubernetes node.
  int port = 9890;
  /// Empty: the address of the first management zone whose policy
  /// admits `port` (the console's rule, never the uplink), else
  /// loopback. An address: that one.
  std::string bind;
  /// HTTPS with the console's certificate.
  bool tls = true;
  /// HTTP basic auth against `/etc/f/metrics-users`
  /// (`set metrics password`).
  bool auth = false;
  Span span;
};

/// The default metrics port.
inline constexpr int kMetricsPortDefault = 9890;

/// A static route: a destination prefix and the next hop to reach it.
///
/// The box had exactly one routing construct before this — a
/// `gateway` per interface — which expresses "the default route out
/// of this port" and nothing else. Any site with a second network
/// behind a router (which is most of them) could not be described at
/// all, and `bpf_fib_lookup` would consult a kernel FIB nobody could
/// configure through the config plane.
struct Route {
  /// Destination prefix in CIDR form. IPv4 or IPv6; `0.0.0.0/0` and
  /// `::/0` are the default routes.
  std::string to;
  /// Next-hop address. Must be reachable on one of this box's own
  /// interfaces, which is what `interface` resolves.
  std::string via;
  /// Which interface carries this route.
  ///
  /// Optional: when empty it is derived from the interface whose own
  /// subnet contains `via`. Naming it is required when that
  /// derivation cannot work — a DHCP-addressed port has no address
  /// at config time, so nothing can be shown to contain the gateway.
  std::string interface;
  /// Route metric. 0 means "let the kernel pick", which is the right
  /// default; it matters only when two routes reach the same prefix.
  int metric = 0;
  Span span;
};

/// `ssh:`, the box's SSH server, when f runs it (f/sysconfig/ssh.h).
///
/// A document without the section leaves sshd as the image or the
/// distribution set it up: f writes no drop-in and touches no unit.
/// Any `ssh:` at all, even an empty one, hands sshd to f.
struct SshService {
  /// The section is there: f owns sshd's settings.
  bool stated = false;
  /// `enabled: off` stops and disables ssh.service.
  bool enabled = true;
  /// TCP port sshd listens on. Which zones reach it is the policy's
  /// to say (the rule that admits it), never this document's.
  int port = 22;
  /// `password: on|off`. Unstated, it is off once any account has a
  /// key and on while none has (`ResolvePassword`).
  std::optional<bool> password;
  /// `keys` (root signs in with a key from its break-glass list and
  /// never with a password) or `off`.
  std::string root_login = "keys";
  Span span;
};

struct SystemConfig {
  /// The document-wide `addressing:`, the default for every
  /// interface that does not state its own. It also decides who owns
  /// the host's identity: with `kExternal` the hostname and timezone
  /// are the host's, and the model may not set them (SC083).
  Addressing addressing = Addressing::kOwned;
  /// True when the document said `addressing:` at top level, as
  /// opposed to inheriting the default. `show system` reports the
  /// difference, because "f owns this because you said so" and "f
  /// owns this because nobody said otherwise" are not the same
  /// sentence to someone who installed a package on their own server.
  bool addressing_stated = false;
  /// The box's own name. Empty means the model does not manage it and
  /// whatever the image set stands.
  ///
  /// It lives here rather than outside the model for the reason the
  /// whole design gives: one config plane covers everything that
  /// touches the system, and one audit trail records who changed it.
  /// The cost is that a rollback of the system configuration takes
  /// the name with it, which is the correct behaviour for a field
  /// that appears in logs, certificates and every operator's ssh
  /// history -- a box that answered to two names across a rollback
  /// would be worse.
  std::string hostname;
  /// IANA zone name, e.g. `Europe/Berlin`. Empty means the model does
  /// not manage it and whatever the image set stands.
  ///
  /// It is here rather than left to the shell's environment because
  /// every timestamp this box writes -- log lines, lease ages, commit
  /// records -- is read by someone deciding what happened when, and a
  /// box whose clock is right in a zone nobody declared produces
  /// evidence that is correct and unreadable.
  std::string timezone;
  /// The editor `edit` runs, a name from f/sysconfig/editors.h. Empty
  /// means none is configured and `edit` says so.
  ///
  /// It is configuration rather than an operator's preference because
  /// the console's terminal runs `einheit-f` as root for a person who
  /// has no account on the box: the environment there is nobody's to
  /// trust, and which program the box starts on their behalf is a
  /// decision that belongs with the other decisions about the box,
  /// made by a role that may change the policy and kept in its audit
  /// trail.
  std::string editor;
  std::vector<Zone> zones;
  std::vector<Interface> interfaces;
  std::vector<DhcpServer> dhcp;
  std::vector<DnsForwarder> dns;
  /// Names the box answers itself (`services.dns_hosts`), in
  /// declaration order.
  std::vector<DnsHost> dns_hosts;
  std::vector<NtpService> ntp;
  /// Static routes, in declaration order.
  std::vector<Route> routes;
  /// Where the log is copied to, in declaration order.
  std::vector<LogTarget> log_targets;
  /// How much disk the logs may take.
  LogRetention retention;
  /// The box's Prometheus endpoint.
  MetricsConfig metrics;
  /// The SSH server's settings; `ssh.stated` false leaves sshd alone.
  SshService ssh;

  /// Interfaces belonging to `zone`, in declaration order. This is the
  /// single derivation from zone to devices; every backend goes
  /// through it.
  auto InterfacesInZone(const std::string& zone) const
      -> std::vector<const Interface*>;

  /// Interface names belonging to `zone`, in declaration order.
  auto InterfaceNamesInZone(const std::string& zone) const
      -> std::vector<std::string>;

  /// Every declared interface name, in declaration order.
  auto AllInterfaceNames() const -> std::vector<std::string>;

  auto FindZone(const std::string& name) const -> const Zone*;
  auto FindInterface(const std::string& name) const
      -> const Interface*;

  /// True when any DHCP server is bound to `zone`.
  auto ZoneServesDhcp(const std::string& zone) const -> bool;

  /// True when a DNS forwarder is bound to `zone`.
  auto ZoneServesDns(const std::string& zone) const -> bool;

  /// True when this box answers NTP on `zone`.
  auto ZoneServesNtp(const std::string& zone) const -> bool;

  /// The DHCP server bound to `zone`, or null.
  auto FindDhcp(const std::string& zone) const -> const DhcpServer*;

  /// What the DHCP server `d` hands its clients.
  auto Handout(const DhcpServer& d) const -> DhcpHandout;

  /// This box's IPv4 addresses on the statically addressed ports of
  /// `zone`, host order: what a pool written as a network leaves out.
  auto OwnAddressesInZone(const std::string& zone) const
      -> std::vector<std::uint32_t>;

  /// True when `zone` carries a service dnsmasq provides. This is
  /// the predicate the dnsmasq interface list derives from, and it
  /// is deliberately narrower than `ZoneHasService`: an NTP server
  /// places chrony in a zone, not dnsmasq, and conflating the two
  /// would open a dnsmasq socket on a segment nobody asked it to
  /// answer on.
  auto ZoneHasDnsmasqService(const std::string& zone) const -> bool;

  /// True when any service at all is bound to `zone`. Used to decide
  /// whether an empty zone is a mistake, where every service counts.
  auto ZoneHasService(const std::string& zone) const -> bool;

  /// The stance of the zone `iface` belongs to. An interface in no
  /// zone gets `kOff`: an unzoned port carries no policy, so the only
  /// safe reading of it is the safe one.
  auto StanceOf(const Interface& iface) const -> Ipv6Stance;

  /// True when any zone asks for v6 to move through the box. When no
  /// zone does, v6 forwarding is turned off globally rather than left
  /// at whatever the distribution shipped.
  auto AnyZoneWantsIpv6() const -> bool;

  /// Interfaces whose addressing the host owns, in declaration order.
  auto ExternalInterfaceNames() const -> std::vector<std::string>;

  /// Interfaces whose addressing f owns, in declaration order.
  auto OwnedInterfaceNames() const -> std::vector<std::string>;

  /// True when any interface's addressing belongs to the host. The
  /// host-wide settings that would reach into those ports -- the
  /// `default`/`all` IPv6 sysctls -- are decided by it.
  auto AnyExternal() const -> bool;
};

/// What f owns on this box and what it leaves to the host, in the
/// words every apply and show path uses. One derivation, so `apply
/// system`, `show system`, f-confd's report and `f-sysconf` cannot
/// describe the same document differently.
struct AddressingStatement {
  /// Interfaces the host addresses.
  std::vector<std::string> external;
  /// Interfaces f addresses.
  std::vector<std::string> owned;
  /// "external", "f" or "mixed".
  std::string mode;
  /// The sentence about what the host owns. Empty when nothing is
  /// the host's.
  std::string host_owns;
  /// The sentence about what f owns. Always set.
  std::string f_owns;
};

/// Describe `cfg`'s addressing ownership.
auto DescribeAddressing(const SystemConfig& cfg) -> AddressingStatement;

/// "f" or "external", as written in system.yaml.
auto AddressingName(Addressing a) -> std::string;

/// Severity of a diagnostic.
enum class Severity { kError, kWarning };

/// One validation finding. Named, located, and — for kError —
/// refused, the way FWL reports a bad policy.
struct Diagnostic {
  /// Stable machine-readable id, e.g. "SC003".
  std::string code;
  Severity severity = Severity::kError;
  std::string message;
  Span span;
  /// What to do about it. Optional but strongly preferred.
  std::string hint;

  /// Single-line rendering: `error[SC003]: 12:3: message`.
  auto Format() const -> std::string;
};

/// Result of validating a SystemConfig.
struct ValidationResult {
  std::vector<Diagnostic> diagnostics;

  auto HasErrors() const -> bool;
  auto Errors() const -> std::vector<Diagnostic>;
};

/// Human-readable name for an address mode, as it appears in config
/// and in CLI output.
auto AddressModeName(AddressMode m) -> std::string;

/// Human-readable name for an IPv6 stance.
auto Ipv6StanceName(Ipv6Stance s) -> std::string;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_MODEL_H_
