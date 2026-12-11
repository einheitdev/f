/// @file edit.h
/// @brief Targeted edits to the system configuration document.
///
/// `set address wan0 10.0.0.5/24` at a console is the same statement
/// as an `address:` line in the system configuration — so it has to
/// *be* that line, not a second file saying the same thing somewhere
/// else. Two writers for one interface's addressing is how a box ends
/// up with a policy that points at the wrong port.
///
/// Rewriting the document from the parsed model would work and would
/// also delete every comment the operator wrote, which is why these
/// functions edit the text in place: they change the one line they are
/// about and leave the rest of the file — comments, ordering,
/// formatting — exactly as it was. Every edit is verified by
/// re-parsing the result before it is handed back, so a malformed edit
/// is never returned to a caller who is about to install it.

#ifndef INCLUDE_F_SYSCONFIG_EDIT_H_
#define INCLUDE_F_SYSCONFIG_EDIT_H_

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "f/sysconfig/model.h"

namespace f::sysconfig {

/// How to declare an interface the document does not mention yet.
struct InterfaceSeed {
  /// Hardware identity to pin the name to, e.g. the port's MAC. An
  /// interface with no identity is a name that survives nothing, so
  /// the edit refuses rather than declaring one without it.
  std::string mac;
};

/// Set (or replace) `interfaces.<name>.address`. `address` is a CIDR,
/// `dhcp`, or `none`. When the interface is not declared, it is added
/// with `seed`'s hardware identity.
/// @returns the edited document, or why the edit was refused.
auto SetInterfaceAddress(std::string_view document,
                         const std::string& iface,
                         const std::string& address,
                         const InterfaceSeed& seed = {})
    -> std::expected<std::string, std::string>;

/// Remove `interfaces.<name>.address`, leaving the interface declared
/// but unaddressed. Removing an address the interface does not have is
/// not an error.
auto ClearInterfaceAddress(std::string_view document,
                           const std::string& iface)
    -> std::expected<std::string, std::string>;

/// Remove one address of `iface`, of either family.
///
/// With `cidr`, exactly that address is removed: an IPv4 one from
/// `address:`, an IPv6 one from `address6:`. One the interface does
/// not carry is refused, naming what it does carry, so a typo never
/// reads as a removal that happened.
///
/// Without `cidr` the one address the interface has is removed. An
/// interface with both families is refused, naming both, because
/// "the address" is then two things and the caller has to say which.
/// An interface with none is refused as well: there is nothing to
/// remove.
///
/// @param document The system configuration text.
/// @param iface The interface.
/// @param cidr The address to remove, or empty for the only one.
/// @returns the edited document, or why the edit was refused.
auto RemoveInterfaceAddress(std::string_view document,
                            const std::string& iface,
                            const std::string& cidr)
    -> std::expected<std::string, std::string>;

/// Set (or replace) `interfaces.<name>.gateway`: the port's IPv4
/// default route.
///
/// Refused, with nothing changed, unless the gateway can be one: the
/// interface is declared and carries a static IPv4 address (a DHCP
/// port is told its router by the lease), the gateway is a neighbour
/// on that address's subnet (`CheckGateway`), and no other default
/// route is configured (another port's gateway, or a route to
/// `0.0.0.0/0`), because two default routes of one metric are a
/// choice nobody made.
///
/// @param document The system configuration text.
/// @param iface The interface the gateway is reached on.
/// @param gateway The next hop, an IPv4 address.
/// @returns the edited document, or why the edit was refused.
auto SetInterfaceGateway(std::string_view document,
                         const std::string& iface,
                         const std::string& gateway)
    -> std::expected<std::string, std::string>;

/// Remove `interfaces.<name>.gateway`. An interface that has none is
/// refused, naming the port that does, so a mistyped name never reads
/// as a default route that went away.
auto ClearInterfaceGateway(std::string_view document,
                           const std::string& iface)
    -> std::expected<std::string, std::string>;

/// Declare `zone`, or change the IPv6 stance of one already declared.
///
/// A zone is a name that interfaces join and services bind to, so
/// creating one is the first statement anybody makes about a new
/// segment — before there is an interface in it and long before there
/// is a policy. It therefore has to be legal to create an empty zone;
/// what is refused is a *service* bound to a zone with nothing in it
/// (SC021), which is a different sentence.
///
/// @param document The system configuration text.
/// @param zone The zone name.
/// @param ipv6 `off`, `ra` or `full`; empty leaves an existing
///     stance alone and omits the key on a new zone, which the model
///     reads as `off`.
/// @returns the edited document, or why the edit was refused.
auto SetZone(std::string_view document, const std::string& zone,
             const std::string& ipv6 = "")
    -> std::expected<std::string, std::string>;

/// Remove `zones.<name>`.
///
/// Refused while anything still points at it — an interface in it or a
/// service bound to it. Removing the zone first would leave a document
/// that names a zone it does not declare, and the operator would find
/// that out from a validation error about the *service* rather than
/// about the deletion they just made.
auto ClearZone(std::string_view document, const std::string& zone)
    -> std::expected<std::string, std::string>;

/// Put `iface` in `zone`, declaring the interface if the document does
/// not mention it yet.
///
/// Refuses when `zone` is not declared. A zone name is not created by
/// being referenced: the whole point of the zone list is that a typo
/// fails here rather than producing a second, empty segment that
/// carries no service and no policy.
auto SetInterfaceZone(std::string_view document,
                      const std::string& iface,
                      const std::string& zone,
                      const InterfaceSeed& seed = {})
    -> std::expected<std::string, std::string>;

/// Remove `interfaces.<name>.zone`, leaving the port declared and in
/// no zone. Taking an interface out of a zone it is not in is not an
/// error; taking out an interface that is not declared is.
auto ClearInterfaceZone(std::string_view document,
                        const std::string& iface)
    -> std::expected<std::string, std::string>;

/// Declare (or re-range) the DHCP server on `zone`.
///
/// A service names a zone and nothing else that decides placement,
/// which is why there is no interface argument here and why there
/// cannot be one: the set of ports the server answers on is derived
/// from zone membership every time the config is generated.
///
/// The zone must be declared. Whether it has a statically addressed
/// interface and whether the range falls inside that subnet are
/// questions `Validate` answers (SC024, SC026) — this edit does not
/// duplicate them, so the operator gets the located diagnostic rather
/// than a second, shorter version of it.
///
/// @param zone The zone to serve.
/// @param range_start First address of the pool.
/// @param range_end Last address of the pool.
/// @param lease Lease duration as written in the document
///     (`12h`, `30m`, `600s`); empty leaves an existing one alone and
///     omits the key on a new entry.
auto SetDhcpServer(std::string_view document, const std::string& zone,
                   const std::string& range_start,
                   const std::string& range_end,
                   const std::string& lease = "")
    -> std::expected<std::string, std::string>;

/// Declare the DHCP server on `zone`, or give the one that is there
/// other pools.
///
/// @param zone The zone to serve.
/// @param ranges The pools, each `<first>-<last>` or a network such as
///     `192.168.0.0/23` (`ParseDhcpRange`); at least one. They are
///     written on the one `range:` line as given, separated by commas:
///     a network stays a network in the document.
/// @param lease Lease duration as written in the document; empty
///     leaves an existing one alone and omits the key on a new entry.
auto SetDhcpRanges(std::string_view document, const std::string& zone,
                   const std::vector<std::string>& ranges,
                   const std::string& lease = "")
    -> std::expected<std::string, std::string>;

/// What `SetDhcpKey` sets on a DHCP server.
enum class DhcpKey {
  /// `dns_servers:` the resolvers handed out (IPv4 addresses).
  kDnsServers,
  /// `ntp_servers:` the time servers handed out (IPv4 addresses).
  kNtpServers,
  /// `gateway:` the router handed out, when it is not this box.
  kGateway,
  /// `domain:` the clients' domain.
  kDomain,
  /// `search:` the DNS search list.
  kSearch,
  /// `lease:` how long an address is lent.
  kLease,
  /// `static_only:` answer only devices with a reservation
  /// (`on`/`off`).
  kStaticOnly,
};

/// Set one key of the DHCP server on `zone`, or with no value take it
/// out so that its default applies again.
///
/// The values are checked for being what the key holds before a line
/// is written, because every one of them ends up in the generated
/// dnsmasq file. Whether a gateway is on the segment is the
/// validator's to say (SC033).
/// @param key Which key.
/// @param values Its value or values; empty restores the default.
auto SetDhcpKey(std::string_view document, const std::string& zone,
                DhcpKey key, const std::vector<std::string>& values)
    -> std::expected<std::string, std::string>;

/// Set DHCP option number `code` on the server bound to `zone`:
/// what the model has no key for (66 and 67 for network boot, 121 for
/// classless routes). The value is what dnsmasq reads after
/// `dhcp-option=<code>,`. Which numbers may be set this way is the
/// validator's to say (SC035).
auto SetDhcpOption(std::string_view document, const std::string& zone,
                   int code, const std::string& value)
    -> std::expected<std::string, std::string>;

/// Take option number `code` off the server bound to `zone`. One that
/// is not set is an error, not a no-op.
auto ClearDhcpOption(std::string_view document, const std::string& zone,
                     int code)
    -> std::expected<std::string, std::string>;

/// Set the resolvers the DHCP server on `zone` advertises.
///
/// Empty restores the default, which is to advertise the zone's own
/// interface address — what you want when the same box forwards DNS,
/// and the reason this is a separate verb rather than a fourth
/// positional on `set dhcp`.
auto SetDhcpDnsServers(std::string_view document,
                       const std::string& zone,
                       const std::vector<std::string>& servers)
    -> std::expected<std::string, std::string>;

/// Remove the DHCP server bound to `zone`, reservations included.
auto ClearDhcpServer(std::string_view document,
                     const std::string& zone)
    -> std::expected<std::string, std::string>;

/// Declare (or re-point) the DNS forwarder on `zone`.
/// @param upstreams Resolvers to forward to. Empty means inherit the
///     system resolver, which on a DHCP uplink is whatever the
///     upstream handed us.
auto SetDnsForwarder(std::string_view document,
                     const std::string& zone,
                     const std::vector<std::string>& upstreams)
    -> std::expected<std::string, std::string>;

/// Remove the DNS forwarder bound to `zone`.
auto ClearDnsForwarder(std::string_view document,
                       const std::string& zone)
    -> std::expected<std::string, std::string>;

/// Add the host record `name` -> `address` to `services.dns_hosts`, or
/// replace the address the name has in that family: a name has at
/// most one IPv4 and one IPv6 record.
///
/// Refused, with nothing changed, when `name` is not a domain name or
/// `address` is not an IPv4 or IPv6 address: both are written into
/// dnsmasq's configuration as they stand. A record that is already
/// there exactly is refused too, saying so.
auto SetDnsHost(std::string_view document, const std::string& name,
                const std::string& address)
    -> std::expected<std::string, std::string>;

/// Remove every record of `name` from `services.dns_hosts`. A name
/// that has none is refused.
auto ClearDnsHost(std::string_view document, const std::string& name)
    -> std::expected<std::string, std::string>;

/// Declare (or re-point) the time service.
///
/// `upstreams` are where this box learns the time. Empty means it
/// learns it from nowhere, which `show time` names rather than
/// leaving a clock that merely happens to be wrong.
///
/// `serve` decides whether the box also answers NTP on `zone`. It is
/// opt-in for the same reason DHCP is: a time server that appeared
/// because someone set an upstream would be answering a zone nobody
/// pointed it at.
/// Write `logging.retention` as `r` says, replacing what was there and
/// leaving the collectors as they are. Validated before it is handed
/// back.
auto SetLogRetention(std::string_view document, const LogRetention& r)
    -> std::expected<std::string, std::string>;

/// Write the `metrics:` section as `m` says, replacing whatever was
/// there. The result is re-parsed and validated before it is handed
/// back.
auto SetMetrics(std::string_view document, const MetricsConfig& m)
    -> std::expected<std::string, std::string>;

/// Add or replace the log collector at `host`.
///
/// Keyed on host: re-stating a collector changes it rather than
/// adding a second copy, which would silently double every line.
auto SetLogRemote(std::string_view document, const std::string& host,
                  int port, const std::string& protocol)
    -> std::expected<std::string, std::string>;

/// Add or replace the collector `t.host` with every setting of `t`:
/// transport, format, streams, CA, server name and rate. A setting at
/// its default is not written. Validated before it is handed back.
auto SetLogRemote(std::string_view document, const LogTarget& t)
    -> std::expected<std::string, std::string>;

/// Remove the log collector at `host`.
auto ClearLogRemote(std::string_view document,
                    const std::string& host)
    -> std::expected<std::string, std::string>;

/// Declare `iface` as an 802.1Q subinterface of `parent`.
///
/// The parent must already be declared: creating it here would mean
/// inventing a port with no hardware identity, which is the one
/// thing the interface model refuses to do. Addressing the
/// subinterface afterwards is `set address` as normal.
auto SetVlan(std::string_view document, const std::string& iface,
             const std::string& parent, int vid)
    -> std::expected<std::string, std::string>;

/// Remove the 802.1Q subinterface `iface`: its whole entry, with the
/// comment directly above it.
///
/// Refused for a name that is not declared and for one that is a port
/// and not a VLAN (a physical port is not deleted by this verb: it is
/// hardware, and taking its entry out would only make the box forget
/// its name). What still depends on the subinterface (a service bound
/// to a zone it was the only member of) is the validator's to say,
/// when the edited document is applied.
auto ClearVlan(std::string_view document, const std::string& iface)
    -> std::expected<std::string, std::string>;

/// Add or replace the static route to `dest`.
///
/// Idempotent on the destination: an existing entry for the same
/// prefix is replaced, not duplicated. `iface` and `metric` are
/// optional (empty / 0 omit the key).
auto SetRoute(std::string_view document, const std::string& dest,
              const std::string& via, const std::string& iface,
              int metric)
    -> std::expected<std::string, std::string>;

/// Remove the static route to `dest`. Errors when there is none.
auto ClearRoute(std::string_view document, const std::string& dest)
    -> std::expected<std::string, std::string>;

auto SetNtp(std::string_view document, const std::string& zone,
            const std::vector<std::string>& upstreams, bool serve)
    -> std::expected<std::string, std::string>;

/// Set the box's own name.
///
/// The name is a bare host label, not a dotted FQDN: the domain half
/// belongs in DNS and putting it here would make the box answer to a
/// name its own resolver does not know.
auto SetHostname(std::string_view document, const std::string& name)
    -> std::expected<std::string, std::string>;

/// Stop managing the box's name, leaving whatever it has now.
///
/// Not a rename to empty: the model's empty hostname means "this
/// config does not govern the name", which is a state an operator who
/// set one must be able to get back to.
auto ClearHostname(std::string_view document)
    -> std::expected<std::string, std::string>;

/// Stop managing the timezone, leaving whatever the box has now.
auto ClearTimezone(std::string_view document)
    -> std::expected<std::string, std::string>;

/// Set the box's timezone.
///
/// An IANA zone name (`Europe/Berlin`), or `UTC`. Existence is the
/// backend's business: this only rewrites the document.
auto SetTimezone(std::string_view document, const std::string& tz)
    -> std::expected<std::string, std::string>;

/// Set the editor `edit` runs: a name from f/sysconfig/editors.h.
///
/// Whether it is installed is the caller's to check, on the box that
/// will run it; this only refuses a name that is not on the list.
auto SetEditor(std::string_view document, const std::string& name)
    -> std::expected<std::string, std::string>;

/// Take the editor out of the configuration: `edit` then says none is
/// configured.
auto ClearEditor(std::string_view document)
    -> std::expected<std::string, std::string>;

/// Remove the time service bound to `zone`.
auto ClearNtp(std::string_view document, const std::string& zone)
    -> std::expected<std::string, std::string>;

/// Add or update the DHCP reservation for `mac` on the server bound to
/// `zone`.
///
/// A reservation is the operator saying "this board keeps this
/// address", so it belongs in the same document as the range it comes
/// out of — not in a dnsmasq file that the next `apply system` would
/// overwrite. An existing reservation for the same MAC is edited in
/// place so any comment beside it survives.
///
/// Refuses when the document declares no DHCP server on `zone`:
/// inventing a server (and a range for it) from a reservation command
/// would be guessing at the shape of the network.
/// @param document The system configuration text.
/// @param zone The zone whose DHCP server holds the reservation.
/// @param mac Client hardware address.
/// @param address The address to pin it to.
/// @param hostname Optional name; empty leaves it unset.
/// @returns the edited document, or why the edit was refused.
auto SetDhcpReservation(std::string_view document,
                        const std::string& zone,
                        const std::string& mac,
                        const std::string& address,
                        const std::string& hostname = "")
    -> std::expected<std::string, std::string>;

/// Remove the reservation for `mac` wherever it is declared. Removing
/// one that is not there is an error, not a no-op: an operator typing
/// a MAC by hand wants to know the deletion did not match.
auto ClearDhcpReservation(std::string_view document,
                          const std::string& mac)
    -> std::expected<std::string, std::string>;

/// Set one of sshd's settings under `ssh:` (`enabled`, `port`,
/// `password`, `root_login`), adding the section when there is none:
/// from then on f owns sshd (f/sysconfig/ssh.h). An empty `value`
/// takes the setting out, so it is its default again.
auto SetSshSetting(std::string_view document, const std::string& key,
                   const std::string& value)
    -> std::expected<std::string, std::string>;

/// Take the whole `ssh:` section out: f no longer manages sshd, and
/// the next apply removes its drop-in.
auto ClearSsh(std::string_view document)
    -> std::expected<std::string, std::string>;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_EDIT_H_
